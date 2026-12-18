import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { notificationsApi } from '@/api/ops/notifications';
import { ttsApi, type TtsAvailability, type TtsConfig, type TtsSynthesisResult } from '@/api/ops/tts';
import { useAuthStore } from '@/stores/auth';
import { useUiStore } from '@/stores/ui';
import { BroadcastsTab } from './BroadcastsTab';

vi.mock('@/api/ops/notifications', async (importOriginal) => { const actual = await importOriginal<typeof import('@/api/ops/notifications')>(); return { ...actual, notificationsApi: { ...actual.notificationsApi, broadcasts: vi.fn(), broadcastQueue: vi.fn(), ackBroadcast: vi.fn() } }; });
vi.mock('@/api/ops/tts', async (importOriginal) => { const actual = await importOriginal<typeof import('@/api/ops/tts')>(); return { ...actual, ttsApi: { ...actual.ttsApi, config: vi.fn(), availability: vi.fn(), synthesize: vi.fn() } }; });
vi.mock('@/api/ops/system', async (importOriginal) => { const actual = await importOriginal<typeof import('@/api/ops/system')>(); return { ...actual, systemOpsApi: { ...actual.systemOpsApi, settings: vi.fn(), updateSettings: vi.fn() } }; });
vi.mock('@/hooks/useSystemInfo', () => ({ useSystemInfo: () => ({ ttsEnabled: true, isLoading: false }) }));

const audios: FakeAudio[] = []; const utterances: FakeUtterance[] = [];
class FakeAudio { onended: (() => void) | null = null; onerror: (() => void) | null = null; volume = 1; pause = vi.fn(); play = vi.fn(() => Promise.resolve()); src: string; constructor(src: string) { this.src = src; audios.push(this); } }
class FakeUtterance { onend: (() => void) | null = null; onerror: ((event: { error: string }) => void) | null = null; rate = 1; volume = 1; pitch = 1; lang = ''; voice: unknown = null; constructor(public text: string) {} }
const synth = { speak: vi.fn((utterance: FakeUtterance) => { utterances.push(utterance); }), cancel: vi.fn(), getVoices: vi.fn(() => []), addEventListener: vi.fn(), removeEventListener: vi.fn() };
const queueItem = { id: 101, text: '生产网关异常流量告警（正文）', tts_text: '生产网关发现高风险告警，请立即处置', priority: 'urgent', mode: 'tts', broadcast_type: 'alert', status: 'pending', created_at: '2026-12-18T03:00:00+08:00' };
function av(provider: 'local' | 'openai_compatible'): TtsAvailability { return { default_mode: 'local', configured_provider: provider, local: { engine: 'browser_speechSynthesis', server_audio: false, requires_client_capability: true }, external: { configured: provider !== 'local', provider: provider === 'local' ? null : provider, ready: provider !== 'local', credential_status: provider === 'local' ? 'not_configured' : 'available', last_probe: null }, fallback_policy: 'local', effective_mode: provider === 'local' ? 'local' : 'external', degradation_order: ['external', 'local', 'text'] }; }
const savedConfig = (): TtsConfig => ({ provider: 'openai_compatible', base_url: 'https://tts.example.test/v1', model: 'tts-1', voice: 'alloy', speed: 1, audio_format: 'mp3', timeout_seconds: 10, extra_params: {}, fallback_policy: 'local', api_key_configured: true, credential_status: 'available', external_ready: true, updated_at: null, last_test: null, last_probe: null });
const externalAudio = (text = queueItem.tts_text): TtsSynthesisResult => ({ ok: true, mode: 'external', provider: 'openai_compatible', requested_provider: 'openai_compatible', synthesized: true, fallback_used: false, reason: null, audio_base64: 'UklGRg==', content_type: 'audio/wav', bytes: 6, voice: 'alloy', text });
let qc: QueryClient;
function mount() { qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity, refetchInterval: false }, mutations: { retry: false } } }); return render(<QueryClientProvider client={qc}><BroadcastsTab /></QueryClientProvider>); }
beforeEach(() => {
  vi.clearAllMocks(); audios.length = 0; utterances.length = 0;
  vi.stubGlobal('Audio', FakeAudio); vi.stubGlobal('SpeechSynthesisUtterance', FakeUtterance); vi.stubGlobal('speechSynthesis', synth);
  useAuthStore.setState({ status: 'authenticated', user: { role: 'admin', username: 'unit-test-operator' } as any });
  useUiStore.setState({ broadcastMuted: true });
  vi.mocked(notificationsApi.broadcasts).mockResolvedValue({ items: [], total: 0 });
  vi.mocked(notificationsApi.broadcastQueue).mockResolvedValue({ items: [{ ...queueItem }], total: 1, server_time: '2026-12-18T03:00:00+08:00' });
  vi.mocked(notificationsApi.ackBroadcast).mockResolvedValue({ status: 'spoken' });
  vi.mocked(ttsApi.config).mockResolvedValue(savedConfig()); vi.mocked(ttsApi.availability).mockResolvedValue(av('local')); vi.mocked(ttsApi.synthesize).mockResolvedValue(externalAudio());
});
afterEach(() => { qc?.clear(); vi.unstubAllGlobals(); localStorage.clear(); sessionStorage.clear(); });

describe('BroadcastsTab 外部 TTS、回退与人工确认', () => {
  it('默认静音不发请求；开启语音后仅把已选朗读文本发送一次，音频结束后回报一次且重复结束被忽略', async () => {
    vi.mocked(ttsApi.availability).mockResolvedValue(av('openai_compatible'));
    mount(); await screen.findByTestId('queue-item-101');
    expect(ttsApi.availability).toHaveBeenCalled(); expect(ttsApi.synthesize).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: '开启语音' }));
    await waitFor(() => expect(ttsApi.synthesize).toHaveBeenCalledWith({ text: queueItem.tts_text }));
    expect(ttsApi.synthesize).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(audios).toHaveLength(1));
    expect(audios[0].src).toBe('data:audio/wav;base64,UklGRg==');
    expect((await screen.findByTestId('broadcast-speaking')).textContent).toContain(queueItem.tts_text);
    expect(screen.getByRole('button', { name: '停止朗读' })).toBeTruthy();
    expect(within(screen.getByTestId('queue-item-101')).getByRole('button', { name: '朗读中' })).toBeTruthy();
    expect(notificationsApi.ackBroadcast).not.toHaveBeenCalled();
    const ended = audios[0].onended; expect(ended).toBeTypeOf('function');
    await act(async () => { ended?.(); ended?.(); });
    await waitFor(() => expect(notificationsApi.ackBroadcast).toHaveBeenCalledTimes(1));
    expect(notificationsApi.ackBroadcast).toHaveBeenCalledWith(101, { status: 'spoken', duration_seconds: expect.any(Number) });
    const ack = vi.mocked(notificationsApi.ackBroadcast).mock.calls[0][1];
    expect(Number.isFinite(ack.duration_seconds)).toBe(true); expect(ack.duration_seconds).toBeGreaterThanOrEqual(0);
    await waitFor(() => expect(screen.queryByTestId('broadcast-speaking')).toBeNull());
    expect(ttsApi.synthesize).toHaveBeenCalledTimes(1); expect(ttsApi.config).not.toHaveBeenCalled();
  });
  it('外部失败且策略只给文字时，不创建音频/不本地朗读/不自动已读，并保留手动标记入口', async () => {
    vi.mocked(ttsApi.availability).mockResolvedValue(av('openai_compatible'));
    vi.mocked(ttsApi.synthesize).mockResolvedValue({ ...externalAudio(), mode: 'text', synthesized: false, fallback_used: true, reason: 'outbound_blocked', audio_base64: null, content_type: null });
    mount(); await screen.findByTestId('queue-item-101'); fireEvent.click(screen.getByRole('button', { name: '开启语音' }));
    await waitFor(() => expect(ttsApi.synthesize).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/外部 TTS 未就绪：.*当前仅显示文字提示，未自动标记已播报，请手动标记已读/)).toBeTruthy();
    expect(audios).toHaveLength(0); expect(utterances).toHaveLength(0);
    expect(screen.queryByTestId('broadcast-speaking')).toBeNull(); expect(notificationsApi.ackBroadcast).not.toHaveBeenCalled();
    const row = screen.getByTestId('queue-item-101');
    expect(within(row).getByRole('button', { name: '朗读' })).toBeTruthy();
    fireEvent.click(within(row).getByRole('button', { name: '标记已读' }));
    await waitFor(() => expect(notificationsApi.ackBroadcast).toHaveBeenCalledWith(101, { status: 'spoken' }));
    expect(vi.mocked(notificationsApi.ackBroadcast).mock.calls[0][1]).not.toHaveProperty('duration_seconds');
    await waitFor(() => expect(notificationsApi.broadcastQueue).toHaveBeenCalledTimes(2));
    expect(ttsApi.synthesize).toHaveBeenCalledTimes(1); expect(audios).toHaveLength(0); expect(utterances).toHaveLength(0);
  });
  it('外部失败可本地回退时，按服务端 local_instruction 朗读并提示降级，仅本地结束才确认已播报', async () => {
    vi.mocked(ttsApi.availability).mockResolvedValue(av('openai_compatible'));
    vi.mocked(ttsApi.synthesize).mockResolvedValue({ ...externalAudio(), mode: 'local', synthesized: false, fallback_used: true, reason: 'configuration_incomplete', audio_base64: null, content_type: null, local_instruction: { engine: 'browser_speechSynthesis', text: '备用合成文本，来自服务端指令', rate: 1 } });
    mount(); await screen.findByTestId('queue-item-101'); fireEvent.click(screen.getByRole('button', { name: '开启语音' }));
    await waitFor(() => expect(utterances).toHaveLength(1));
    expect(utterances[0].text).toBe('备用合成文本，来自服务端指令');
    expect(utterances[0].rate).toBeCloseTo(1.05);
    expect(synth.speak).toHaveBeenCalledTimes(1); expect(audios).toHaveLength(0);
    expect(await screen.findByText(/外部 TTS 未就绪，已回退为本地浏览器语音：/)).toBeTruthy();
    expect(screen.getByTestId('broadcast-speaking').textContent).toContain(queueItem.tts_text);
    expect(notificationsApi.ackBroadcast).not.toHaveBeenCalled();
    await act(async () => { utterances[0].onend?.(); });
    await waitFor(() => expect(notificationsApi.ackBroadcast).toHaveBeenCalledTimes(1));
    expect(notificationsApi.ackBroadcast).toHaveBeenCalledWith(101, { status: 'spoken', duration_seconds: expect.any(Number) });
    await waitFor(() => expect(screen.queryByTestId('broadcast-speaking')).toBeNull());
    expect(audios).toHaveLength(0);
  });
  it('外部请求尚未返回就被停止时，迟到成功结果不得创建音频、进入播报或已读；再次手动朗读发送新请求', async () => {
    vi.mocked(ttsApi.availability).mockResolvedValue(av('openai_compatible'));
    let resolvePending!: (result: TtsSynthesisResult) => void;
    vi.mocked(ttsApi.synthesize).mockImplementationOnce(() => new Promise((resolve) => { resolvePending = resolve; }));
    mount(); await screen.findByTestId('queue-item-101'); fireEvent.click(screen.getByRole('button', { name: '开启语音' }));
    await waitFor(() => expect(ttsApi.synthesize).toHaveBeenCalledTimes(1));
    expect(await screen.findByTestId('broadcast-speaking')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '停止朗读' }));
    await waitFor(() => expect(screen.queryByTestId('broadcast-speaking')).toBeNull());
    await act(async () => { resolvePending(externalAudio()); await Promise.resolve(); await Promise.resolve(); });
    expect(audios).toHaveLength(0); expect(utterances).toHaveLength(0); expect(notificationsApi.ackBroadcast).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByTestId('queue-item-101')).getByRole('button', { name: '朗读' }));
    await waitFor(() => expect(ttsApi.synthesize).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(audios).toHaveLength(1)); expect(audios[0].src).toBe('data:audio/wav;base64,UklGRg==');
    expect(await screen.findByTestId('broadcast-speaking')).toBeTruthy();
  });
  it('默认打开本地语音页签，不提前读取外部配置；切到外部 TTS 才挂载脱敏配置，切回即卸载', async () => {
    mount(); await screen.findByTestId('queue-item-101');
    fireEvent.click(screen.getByTestId('broadcast-local-voice-open'));
    expect(await screen.findByTestId('broadcast-local-voice-modal')).toBeTruthy();
    expect(screen.getByText('当前为默认本地浏览器语音，无需配置 TTS 服务；音色来自操作系统或浏览器，播报文本仅在本地朗读，不会发送到外部语音服务。')).toBeTruthy();
    expect(screen.queryByTestId('tts-service-settings')).toBeNull(); expect(ttsApi.config).not.toHaveBeenCalled();
    fireEvent.mouseDown(screen.getByTestId('tts-settings-tab-external'), { button: 0 });
    expect(await screen.findByTestId('tts-service-settings')).toBeTruthy();
    expect(ttsApi.config).toHaveBeenCalledTimes(1);
    expect((await screen.findByTestId('tts-service-api-key') as HTMLInputElement).value).toBe('');
    expect(screen.getByText(/API Key 已配置（仅显示状态，不回显）/)).toBeTruthy();
    fireEvent.mouseDown(within(screen.getByTestId('broadcast-local-voice-modal')).getByTestId('tts-settings-tab-local'), { button: 0 });
    await waitFor(() => expect(screen.queryByTestId('tts-service-api-key')).toBeNull());
    expect(screen.getByTestId('broadcast-local-voice-modal')).toBeTruthy();
    expect(ttsApi.synthesize).not.toHaveBeenCalled();
  });
});
