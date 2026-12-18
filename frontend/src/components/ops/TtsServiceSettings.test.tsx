import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ApiError } from '@/api/client';
import { TTS_AVAILABILITY_KEY, TTS_CONFIG_KEY, ttsApi, type TtsAvailability, type TtsConfig, type TtsConfigUpdate, type TtsSynthesisResult } from '@/api/ops/tts';
import { TtsServiceSettings } from './TtsServiceSettings';

vi.mock('@/api/ops/tts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api/ops/tts')>();
  return { ...actual, ttsApi: { config: vi.fn(), availability: vi.fn(), updateConfig: vi.fn(), resetConfig: vi.fn(), test: vi.fn(), probe: vi.fn(), synthesize: vi.fn() } };
});
const cue = 'unit-ui-only-not-a-real-key';
const external = (over: Partial<TtsConfig> = {}): TtsConfig => ({
  provider: 'openai_compatible', base_url: 'https://tts.example.test/v1', model: 'tts-1', voice: 'alloy', speed: 1,
  audio_format: 'mp3', timeout_seconds: 10, extra_params: {}, fallback_policy: 'local', api_key_configured: true,
  credential_status: 'available', external_ready: true, updated_at: null, last_test: null, last_probe: null, ...over,
});
const local = (): TtsConfig => ({ ...external(), provider: 'local', base_url: '', model: '', voice: '', api_key_configured: false, credential_status: 'not_configured', external_ready: false });
const availability = (over: Partial<TtsAvailability> = {}): TtsAvailability => ({
  default_mode: 'local', configured_provider: 'local', local: { engine: 'browser_speechSynthesis', server_audio: false, requires_client_capability: true },
  external: { configured: false, provider: null, ready: false, credential_status: 'not_configured', last_probe: null },
  fallback_policy: 'local', effective_mode: 'local', degradation_order: ['external', 'local', 'text'], ...over,
});
const synth = (over: Partial<TtsSynthesisResult> = {}): TtsSynthesisResult => ({
  ok: true, mode: 'external', provider: 'openai_compatible', requested_provider: 'openai_compatible', synthesized: true, fallback_used: false,
  reason: null, audio_base64: 'UklGRg==', content_type: 'audio/wav', bytes: 6, text: '测试播报', ...over,
});
const audios: FakeAudio[] = [];
class FakeAudio {
  onended: (() => void) | null = null; onerror: (() => void) | null = null; volume = 1;
  pause = vi.fn(); play = vi.fn(() => Promise.resolve()); src: string;
  constructor(src: string) { this.src = src; audios.push(this); }
}
let qc: QueryClient;
const noticeText = (pattern: RegExp) => screen.getByText(pattern).closest('[role="status"],[role="alert"]')?.textContent ?? '';
function mount(canManage = true) {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: false } } });
  return render(<QueryClientProvider client={qc}><TtsServiceSettings canManage={canManage} localVolume={0.5} localVolumeDisabled={false} onLocalVolumeChange={() => {}} /></QueryClientProvider>);
}
beforeEach(() => {
  vi.clearAllMocks(); audios.length = 0;
  vi.mocked(ttsApi.config).mockResolvedValue(local());
  vi.mocked(ttsApi.availability).mockResolvedValue(availability());
});
afterEach(() => { qc?.clear(); vi.unstubAllGlobals(); });

describe('TtsServiceSettings 访问控制与脱敏视图', () => {
  it('只读账号见默认本地/脱敏状态，所有管理动作禁用且不展示外部配置表单', async () => {
    mount(false);
    expect(await screen.findByText(/外部 TTS 未启用：无需填写地址/)).toBeTruthy();
    expect(screen.getByText(/当前账号仅可查看脱敏/).textContent).toContain('仅可查看脱敏');
    expect(screen.getByText('本地语音 · 无需凭据').textContent).toContain('无需凭据');
    expect(screen.getByText(/当前生效：本地浏览器语音（默认）/).textContent).toContain('本地浏览器语音（默认）');
    for (const id of ['tts-service-enabled', 'tts-service-save', 'tts-service-test', 'tts-service-probe']) expect((screen.getByTestId(id) as HTMLButtonElement).disabled, id).toBe(true);
    expect(screen.queryByTestId('tts-service-base-url')).toBeNull();
    expect(screen.queryByTestId('tts-service-api-key')).toBeNull();
    expect(screen.queryByTestId('tts-service-reset')).toBeNull();
    expect(ttsApi.updateConfig).not.toHaveBeenCalled();
  });
  it('管理员看到已保存外部配置但 Key 输入永远为空，只显示已配置状态而非明文', async () => {
    vi.mocked(ttsApi.config).mockResolvedValue(external());
    mount();
    const key = await screen.findByTestId('tts-service-api-key') as HTMLInputElement;
    expect(key.type).toBe('password'); expect(key.value).toBe('');
    expect(key.getAttribute('autocomplete')).toBe('new-password');
    expect(screen.getByText(/API Key 已配置（仅显示状态，不回显）/).textContent).toContain('不回显');
    expect(screen.getByTestId('tts-service-base-url')).toHaveProperty('value', 'https://tts.example.test/v1');
    expect(qc.getQueryData(TTS_CONFIG_KEY)).not.toHaveProperty('api_key');
    expect(screen.getByTestId('tts-service-reset')).toBeTruthy();
  });
});

describe('TtsServiceSettings 保存与凭据生命周期', () => {
  it('留空修改非敏感字段不发送 Key，新 Key 只进写入载荷，成功后清空输入与缓存且从未落盘', async () => {
    vi.mocked(ttsApi.config).mockResolvedValue(external());
    vi.mocked(ttsApi.updateConfig).mockImplementation(async (body: TtsConfigUpdate) => { const { api_key: _credential, ...publicPatch } = body; return { ...external(), ...publicPatch, api_key_configured: true, credential_status: 'available' as const }; });
    mount();
    const model = await screen.findByTestId('tts-service-model') as HTMLInputElement;
    const save = screen.getByTestId('tts-service-save') as HTMLButtonElement;
    expect(save.disabled).toBe(true); expect((screen.getByTestId('tts-service-test') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.change(model, { target: { value: 'tts-compatible-v2' } });
    expect(screen.getByText('有未保存更改')).toBeTruthy();
    expect(save.disabled).toBe(false); expect((screen.getByTestId('tts-service-test') as HTMLButtonElement).disabled).toBe(true); expect((screen.getByTestId('tts-service-probe') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('tts-service-test-hint').textContent).toContain('请先保存');
    fireEvent.click(save);
    await waitFor(() => expect(ttsApi.updateConfig).toHaveBeenCalledTimes(1));
    const first = vi.mocked(ttsApi.updateConfig).mock.calls[0][0];
    expect(first).toMatchObject({ provider: 'openai_compatible', model: 'tts-compatible-v2', base_url: 'https://tts.example.test/v1', fallback_policy: 'local' });
    expect(first).not.toHaveProperty('api_key');
    await waitFor(() => expect(noticeText(/API Key 不回显/)).toContain('配置已保存'));
    expect(save.disabled).toBe(true);
    const key = screen.getByTestId('tts-service-api-key') as HTMLInputElement;
    expect(key.value).toBe('');
    fireEvent.change(key, { target: { value: '  ' + cue + '  ' } });
    expect(key.value).toBe('  ' + cue + '  ');
    expect(screen.getByText('有未保存更改')).toBeTruthy(); expect((screen.getByTestId('tts-service-test') as HTMLButtonElement).disabled).toBe(true);
    expect(JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage }, query: qc.getQueryCache().getAll().map((q) => q.state.data) })).not.toContain(cue);
    fireEvent.click(save);
    await waitFor(() => expect(ttsApi.updateConfig).toHaveBeenCalledTimes(2));
    expect(vi.mocked(ttsApi.updateConfig).mock.calls[1][0].api_key).toBe(cue);
    await waitFor(() => expect((screen.getByTestId('tts-service-api-key') as HTMLInputElement).value).toBe(''));
    expect(JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage }, query: qc.getQueryCache().getAll().map((q) => q.state.data) })).not.toContain(cue);
    expect(noticeText(/API Key 不回显/)).toContain('API Key 不回显');
  });
  it('切换供应商清空已输入的 Key，恢复 Azure 默认字段；缺新 Key 不提交，补全后只发送 Azure 载荷', async () => {
    vi.mocked(ttsApi.config).mockResolvedValue(external());
    vi.mocked(ttsApi.updateConfig).mockImplementation(async (body: TtsConfigUpdate) => { const { api_key: _credential, ...publicPatch } = body; return { ...external(), ...publicPatch, provider: 'azure_speech', credential_status: 'available' as const }; });
    mount();
    const key = await screen.findByTestId('tts-service-api-key') as HTMLInputElement;
    fireEvent.change(key, { target: { value: cue } }); expect(key.value).toBe(cue);
    fireEvent.change(screen.getByTestId('tts-service-provider'), { target: { value: 'azure_speech' } });
    expect((screen.getByTestId('tts-service-api-key') as HTMLInputElement).value).toBe('');
    expect((screen.getByTestId('tts-service-model') as HTMLInputElement).value).toBe('');
    expect((screen.getByTestId('tts-service-voice') as HTMLInputElement).value).toBe('zh-CN-XiaoxiaoNeural');
    expect((screen.getByTestId('tts-service-extra') as HTMLTextAreaElement).disabled).toBe(true);
    expect((screen.getByTestId('tts-service-audio-format') as HTMLSelectElement).textContent).not.toContain('ogg');
    fireEvent.click(screen.getByTestId('tts-service-save'));
    expect(await screen.findByText('外部 TTS 服务需要 API Key；请输入后保存')).toBeTruthy();
    expect(screen.getByText('请填写外部 TTS 服务地址')).toBeTruthy();
    expect(ttsApi.updateConfig).not.toHaveBeenCalled();
    fireEvent.change(screen.getByTestId('tts-service-base-url'), { target: { value: 'https://eastasia.tts.speech.microsoft.com' } });
    fireEvent.change(screen.getByTestId('tts-service-api-key'), { target: { value: cue } });
    fireEvent.click(screen.getByTestId('tts-service-save'));
    await waitFor(() => expect(ttsApi.updateConfig).toHaveBeenCalledTimes(1));
    expect(vi.mocked(ttsApi.updateConfig).mock.calls[0][0]).toMatchObject({ provider: 'azure_speech', base_url: 'https://eastasia.tts.speech.microsoft.com', model: '', voice: 'zh-CN-XiaoxiaoNeural', extra_params: {}, api_key: cue });
    await waitFor(() => expect((screen.getByTestId('tts-service-api-key') as HTMLInputElement).value).toBe(''));
  });
  it('字段级 422 映射到对应输入且保留原值；用户编辑后清除字段错误，不吞掉提交失败', async () => {
    vi.mocked(ttsApi.config).mockResolvedValue(external());
    vi.mocked(ttsApi.updateConfig).mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: '配置校验失败', details: [{ field: 'body.base_url', message: '服务端拒绝该服务地址' }] }));
    mount(); const url = await screen.findByTestId('tts-service-base-url') as HTMLInputElement;
    fireEvent.change(url, { target: { value: 'https://other.example.test/tts' } });
    fireEvent.change(screen.getByTestId('tts-service-api-key'), { target: { value: cue } });
    fireEvent.click(screen.getByTestId('tts-service-save'));
    expect(await screen.findByText('服务端拒绝该服务地址')).toBeTruthy();
    expect(noticeText(/TTS 配置请求失败/)).toContain('配置校验失败');
    expect(url.value).toBe('https://other.example.test/tts'); expect((screen.getByTestId('tts-service-api-key') as HTMLInputElement).value).toBe(cue);
    fireEvent.change(url, { target: { value: 'https://other.example.test/tts2' } });
    expect(screen.queryByText('服务端拒绝该服务地址')).toBeNull();
    expect(document.body.textContent).not.toContain(cue);
  });
});

describe('TtsServiceSettings 测试/探测如实反馈与恢复默认', () => {
  it('真实外部音频只报告请求播放，结束后可停；仅文字降级不假称播放或已读；探测失败不冒充成功', async () => {
    vi.stubGlobal('Audio', FakeAudio);
    vi.mocked(ttsApi.config).mockResolvedValue(external()); vi.mocked(ttsApi.availability).mockResolvedValue(availability({ configured_provider: 'openai_compatible', effective_mode: 'external' }));
    vi.mocked(ttsApi.test).mockResolvedValueOnce(synth()).mockResolvedValueOnce(synth({ ok: true, mode: 'text', synthesized: false, fallback_used: true, reason: 'outbound_blocked', audio_base64: null }));
    vi.mocked(ttsApi.probe).mockResolvedValue({ ok: false, available: false, provider: 'openai_compatible', status: 'outbound_blocked', reason: 'outbound_blocked', message: '管理员策略禁止访问', latency_ms: null });
    mount(); const test = await screen.findByTestId('tts-service-test') as HTMLButtonElement;
    expect(screen.getByText(/当前生效：外部 TTS/).textContent).toContain('当前生效：外部 TTS');
    fireEvent.click(test);
    await waitFor(() => expect(audios).toHaveLength(1)); expect(audios[0].src).toBe('data:audio/wav;base64,UklGRg==');
    expect(screen.queryByText('停止测试播报')).toBeTruthy();
    await waitFor(() => expect(noticeText(/外部 TTS 合成成功，已请求浏览器播放音频/)).toContain('外部 TTS 合成成功，已请求浏览器播放音频'));
    expect(noticeText(/外部 TTS 合成成功，已请求浏览器播放音频/)).toContain('实际发声取决于');
    expect(test.textContent).toContain('停止测试播报');
    fireEvent.click(test); await waitFor(() => expect(test.textContent).toContain('测试播报')); expect(audios[0].pause).toHaveBeenCalled();
    fireEvent.click(test);
    await waitFor(() => expect(noticeText(/当前仅显示文字提示，未播放语音或外部音频/)).toContain('当前仅显示文字提示，未播放语音或外部音频'));
    expect(noticeText(/当前仅显示文字提示，未播放语音或外部音频/)).toContain('出站地址被安全策略拒绝');
    expect(noticeText(/当前仅显示文字提示，未播放语音或外部音频/)).toContain('请手动标记已读'); expect(audios).toHaveLength(1);
    expect(test.textContent).toContain('测试播报');
    fireEvent.click(screen.getByTestId('tts-service-probe'));
    await waitFor(() => expect(noticeText(/外部 TTS 连通探测失败/)).toContain('外部 TTS 连通探测失败'));
    expect(noticeText(/外部 TTS 连通探测失败/)).toContain('出站地址被安全策略拒绝（outbound_blocked）');
    expect(ttsApi.probe).toHaveBeenCalledTimes(1);
  });
  it('恢复本地默认必须二次确认，只读/未确认不调用；确认后返回默认本地并清除表单通知', async () => {
    vi.mocked(ttsApi.config).mockResolvedValue(external());
    vi.mocked(ttsApi.resetConfig).mockResolvedValue(local());
    mount(); const reset = await screen.findByTestId('tts-service-reset');
    fireEvent.click(reset); expect(screen.getByTestId('tts-service-reset-confirm').textContent).toContain('清除服务端保存的供应商配置与 API Key');
    expect(ttsApi.resetConfig).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId('tts-service-reset-cancel')); expect(screen.queryByTestId('tts-service-reset-confirm')).toBeNull();
    fireEvent.click(reset); fireEvent.click(screen.getByTestId('tts-service-reset-confirm-button'));
    expect(await screen.findByText(/外部 TTS 未启用：无需填写地址/)).toBeTruthy();
    expect(ttsApi.resetConfig).toHaveBeenCalledTimes(1);
    expect(noticeText(/已恢复本地默认/)).toContain('已恢复本地默认');
    expect(screen.queryByTestId('tts-service-base-url')).toBeNull(); expect(screen.queryByTestId('tts-service-reset')).toBeNull();
    expect(qc.getQueryData(TTS_CONFIG_KEY)).toMatchObject({ provider: 'local', api_key_configured: false });
  });
});