// 外部 TTS 服务配置面板：GET 只显示脱敏状态；新输入的 API Key 仅驻留本组件内存，保存后立即清空。
import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, RefreshCw, RotateCcw, Save, Square, Volume2 } from 'lucide-react';
import { Banner, Button, Field, Input, Select, Slider, Spinner, Tag, Textarea } from '@/components/ui';
import { OpsErrorBanner } from '@/components/ops/common';
import { ApiError, errorMessage } from '@/api/client';
import { TTS_AVAILABILITY_KEY, TTS_CONFIG_KEY, ttsApi, type TtsAudioFormat, type TtsAvailability, type TtsCheckSummary, type TtsConfig, type TtsExternalProvider, type TtsSynthesisResult } from '@/api/ops/tts';
import { formatDateTime } from '@/lib/format';
import { TTS_PROVIDER_LABEL, credentialStatusLabel, describeTtsRouting, draftFromConfig, externalProviderDefaults, isDraftDirty, ttsAudioFormats, ttsReasonText, validateTtsDraft, type TtsConfigDraft, type TtsFieldErrors } from '@/lib/ttsService';
import { TtsOutput, type TtsOutputKind } from '@/lib/ttsOutput';
import { getTtsPrefsSnapshot, TTS_VOLUME_MAX, TTS_VOLUME_MIN } from '@/lib/tts';
import { toast } from '@/stores/toast';

export interface TtsServiceSettingsProps {
  canManage: boolean;
  /** 父级已订阅的服务可用性；单独挂载面板时组件自行订阅同一查询键。 */
  availability?: TtsAvailability;
  /** 本机播放音量（不上传）；用于外部音频与外部失败后的本地回退。 */
  localVolume: number;
  localVolumeDisabled: boolean;
  onLocalVolumeChange: (volume: number) => void;
}

type PanelNotice = { tone: 'info' | 'warn' | 'danger'; title: string; detail: string };
const API_FIELDS: Record<string, keyof TtsFieldErrors> = {
  api_key: 'apiKey', clear_api_key: 'apiKey', base_url: 'baseUrl', model: 'model', voice: 'voice', speed: 'speed',
  timeout_seconds: 'timeoutSeconds', extra_params: 'extraParams', audio_format: 'audioFormat', fallback_policy: 'form', provider: 'form',
};
function mapApiErrors(error: unknown): TtsFieldErrors {
  if (!(error instanceof ApiError)) return {};
  const out: TtsFieldErrors = {};
  for (const [raw, message] of Object.entries(error.fieldErrors)) {
    const field = API_FIELDS[raw.replace(/^body\./, '')];
    if (field && out[field] === undefined) out[field] = message;
  }
  return out;
}
function checkSummary(summary: TtsCheckSummary | null): { tone: 'ok' | 'gold' | 'cinnabar' | 'neutral'; text: string } {
  if (!summary) return { tone: 'neutral', text: '尚未执行' };
  const state = summary.ok === true ? '成功' : summary.ok === false ? '失败 / 降级' : '状态未知';
  const tone = summary.ok === true ? 'ok' : summary.ok === false ? 'cinnabar' : 'neutral';
  const latency = summary.latency_ms != null ? ` · ${summary.latency_ms} ms` : '';
  return { tone, text: `${state} · ${summary.status ?? '—'}${latency} · ${summary.message ?? '无说明'} · ${summary.at ? formatDateTime(summary.at) : '无时间'} · ${summary.ok === true ? '查看摘要不代表本机已发声' : '未完成外部合成，请查看原因'}` };
}

export function TtsServiceSettings({ canManage, availability, localVolume, localVolumeDisabled, onLocalVolumeChange }: TtsServiceSettingsProps) {
  const qc = useQueryClient();
  const configQuery = useQuery({ queryKey: TTS_CONFIG_KEY, queryFn: ({ signal }) => ttsApi.config(signal) });
  const availabilityQuery = useQuery({ queryKey: TTS_AVAILABILITY_KEY, queryFn: ({ signal }) => ttsApi.availability(signal), enabled: availability === undefined });
  const [saved, setSaved] = useState<TtsConfig | null>(null);
  const [draft, setDraft] = useState<TtsConfigDraft | null>(null);
  const [apiKey, setApiKey] = useState('');
  const [errors, setErrors] = useState<TtsFieldErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [notice, setNotice] = useState<PanelNotice | null>(null);
  const [pending, setPending] = useState<'save' | 'test' | 'probe' | 'reset' | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [output] = useState(() => new TtsOutput());
  const actionToken = useRef(0);

  useEffect(() => {
    const cfg = configQuery.data;
    if (!cfg) return;
    setSaved(cfg);
    setDraft((previous) => previous ?? draftFromConfig(cfg));
  }, [configQuery.data]);

  // 面板卸载（切回本地标签/关闭弹窗）即停止试听并丢弃一次性凭据；不写入存储或请求缓存。
  useEffect(() => () => { actionToken.current += 1; output.stop(); }, [output]);

  const stopTest = (clearPending = false) => {
    actionToken.current += 1; output.stop(); setPlaying(false);
    if (clearPending) setPending(null);
  };
  const clearFeedback = () => { setErrors({}); setSubmitError(null); setNotice(null); };
  const update = (patch: Partial<TtsConfigDraft>) => { setDraft((d) => d ? { ...d, ...patch } : d); clearFeedback(); };
  const handleEnabled = (enabled: boolean) => {
    stopTest(true); setApiKey(''); clearFeedback(); setConfirmReset(false);
    setDraft((d) => d ? { ...d, enabled } : d);
  };
  const handleProvider = (provider: TtsExternalProvider) => {
    stopTest(true); setApiKey(''); clearFeedback(); setConfirmReset(false);
    setDraft((d) => d ? { ...d, ...externalProviderDefaults(provider), enabled: true, provider } : d);
  };
  const refreshMode = async () => {
    await Promise.all([configQuery.refetch(), qc.invalidateQueries({ queryKey: TTS_AVAILABILITY_KEY })]);
  };

  if (!saved || !draft) {
    if (configQuery.error) return <OpsErrorBanner error={configQuery.error} title="TTS 服务配置加载失败" fallback="无法读取 TTS 服务配置" onRetry={() => void configQuery.refetch()} />;
    return <div className="flex items-center gap-2 rounded-md border border-line-1 bg-bg-1/50 px-3 py-6 text-body text-ink-3" data-testid="tts-service-loading"><Spinner size={16} /> 正在读取脱敏的 TTS 服务配置…</div>;
  }

  const readOnly = !canManage;
  const dirty = isDraftDirty(draft, saved);
  const keyEntered = apiKey.trim().length > 0;
  const busy = pending !== null;
  const testBlockedReason = dirty || keyEntered ? '请先保存更改，测试播报只使用已保存的配置' : readOnly ? '仅管理员可执行测试与探测' : null;
  const route = describeTtsRouting(availability ?? availabilityQuery.data ?? {
    configured_provider: saved.provider,
    effective_mode: saved.provider === 'local' ? 'local' : saved.external_ready ? 'external' : (saved.fallback_policy === 'text' ? 'text' : 'local'),
    default_mode: 'local', local: { engine: 'browser_speechSynthesis', server_audio: false, requires_client_capability: true },
    external: { configured: saved.provider !== 'local', provider: saved.provider === 'local' ? null : saved.provider, ready: saved.external_ready, credential_status: saved.credential_status, last_probe: saved.last_probe },
    fallback_policy: saved.fallback_policy, degradation_order: [],
  });
  const saveNotice = (message: string) => setNotice({ tone: 'info', title: '配置已保存', detail: message });

  const handleSave = async () => {
    if (readOnly || busy) return;
    stopTest(true); setSubmitError(null); setNotice(null); setConfirmReset(false);
    const checked = validateTtsDraft(draft, saved, apiKey);
    if (!checked.payload) { setErrors(checked.errors); return; }
    const payload = checked.payload; setErrors({}); setPending('save');
    try {
      const next = await ttsApi.updateConfig(payload);
      setApiKey(''); setSaved(next); setDraft(draftFromConfig(next)); qc.setQueryData(TTS_CONFIG_KEY, next);
      await qc.invalidateQueries({ queryKey: TTS_AVAILABILITY_KEY });
      saveNotice(next.provider === 'local' ? '已停用外部 TTS，恢复本地浏览器语音；旧外部凭据已由服务端清除。' : '外部 TTS 配置与凭据已交由服务端校验并保存。API Key 不回显，后续非敏感修改无需重新输入。');
    } catch (error) { setErrors(mapApiErrors(error)); setSubmitError(errorMessage(error, '保存 TTS 配置失败')); }
    finally { setPending(null); }
  };

  const explainTestResult = (result: TtsSynthesisResult, kind: TtsOutputKind) => {
    if (kind === 'audio' && result.mode === 'external') setNotice({ tone: 'info', title: '外部 TTS 合成成功，已请求浏览器播放音频', detail: `供应商 ${result.requested_provider} · 音色 ${result.voice ?? '默认'} · ${result.bytes} 字节。实际发声取决于浏览器解码、音频输出设备与音量；若失败会另行提示。` });
    else if (kind === 'local' && result.mode === 'local') setNotice({ tone: 'warn', title: result.reason ? '外部 TTS 未就绪，已回退为本地浏览器语音' : '本地浏览器语音模式（不需要外部 TTS）', detail: `${result.reason ? `${ttsReasonText(result.reason)}。` : ''}正在尝试使用本机 speechSynthesis 播放；此降级不是外部服务合成成功。` });
    else if (kind === 'text') setNotice({ tone: 'warn', title: '当前仅显示文字提示，未播放语音或外部音频', detail: `${result.reason ? `${ttsReasonText(result.reason)}。` : ''}播报正文：${result.text}。不会自动回报已播报，请手动标记已读。` });
  };

  const handleTest = async () => {
    if (readOnly) return;
    if (playing) { stopTest(true); return; }
    if (busy || dirty || keyEntered) return;
    actionToken.current += 1; output.stop(); setNotice(null); setSubmitError(null); setErrors({});
    const token = actionToken.current; const prefs = getTtsPrefsSnapshot(); setPending('test');
    try {
      const result = await ttsApi.test();
      if (token !== actionToken.current) return;
      const kind = output.playResult(result, {
        prefs, volume: prefs.volume,
        onEnded: () => { if (token === actionToken.current) setPlaying(false); },
        onError: (message) => { if (token !== actionToken.current) return; setPlaying(false); setNotice({ tone: 'danger', title: '测试播报未能播放外部音频', detail: message }); },
      });
      if (token !== actionToken.current) return;
      explainTestResult(result, kind);
      setPlaying(kind === 'audio' || kind === 'local');
      void refreshMode();
    } catch (error) { if (token === actionToken.current) setNotice({ tone: 'danger', title: '测试播报请求失败', detail: errorMessage(error, '无法请求 TTS 测试播报') }); }
    finally { if (token === actionToken.current) setPending(null); }
  };

  const handleProbe = async () => {
    if (readOnly || busy || dirty || keyEntered) return;
    stopTest(true); setNotice(null); setSubmitError(null); setErrors({});
    const token = actionToken.current + 1; actionToken.current = token; setPending('probe');
    try {
      const result = await ttsApi.probe();
      if (token !== actionToken.current) return;
      if (result.ok && result.available) setNotice({ tone: 'info', title: result.provider === 'local' ? '本地浏览器语音，无需外部连通探测' : '外部 TTS 连通探测成功', detail: `${result.message}${result.latency_ms != null ? ` · ${result.latency_ms} ms` : ''}${result.bytes != null ? ` · 探测音频 ${result.bytes} 字节` : ''}。此结果只说明探测时可用，不代表外部服务会一直可用，也不代表本机已播放声音。` });
      else setNotice({ tone: 'danger', title: '外部 TTS 连通探测失败', detail: `${result.reason ? `${ttsReasonText(result.reason)}（${result.reason}）。` : ''}${result.message}${result.latency_ms != null ? ` · ${result.latency_ms} ms` : ''}。请检查管理员保存的地址、凭据与出站策略。` });
      void refreshMode();
    } catch (error) { if (token === actionToken.current) setNotice({ tone: 'danger', title: '连通探测请求失败', detail: errorMessage(error, '无法请求 TTS 连通探测') }); }
    finally { if (token === actionToken.current) setPending(null); }
  };

  const handleReset = async () => {
    if (readOnly || busy) return;
    stopTest(true); setSubmitError(null); setNotice(null); setPending('reset');
    try {
      const next = await ttsApi.resetConfig(); setApiKey(''); setSaved(next); setDraft(draftFromConfig(next)); qc.setQueryData(TTS_CONFIG_KEY, next);
      setErrors({}); setConfirmReset(false); await qc.invalidateQueries({ queryKey: TTS_AVAILABILITY_KEY });
      setNotice({ tone: 'info', title: '已恢复本地默认', detail: '外部服务地址、供应商配置与 API Key 已清除；后续使用浏览器 speechSynthesis。' }); toast.success('已恢复本地语音默认设置');
    } catch (error) { setSubmitError(errorMessage(error, '恢复本地语音默认设置失败')); }
    finally { setPending(null); }
  };

  const extraDisabled = readOnly || draft.provider !== 'openai_compatible';
  const lastTest = checkSummary(saved.last_test); const lastProbe = checkSummary(saved.last_probe);
  return <div className="space-y-4" data-testid="tts-service-settings">
    <Banner tone={route.tone === 'ok' ? 'info' : route.tone} title={route.title} data-testid="tts-service-routing">{route.detail}</Banner>
    {readOnly ? <Banner tone="readonly" data-testid="tts-service-readonly">当前账号仅可查看脱敏的播报服务配置；启用、修改、保存、测试播报、连通探测与恢复默认均需管理员权限。</Banner> : null}
    <div className="flex flex-wrap items-center gap-2" data-testid="tts-service-status">
      <Tag tone={saved.provider === 'local' ? 'neutral' : 'cyan'}>{TTS_PROVIDER_LABEL[saved.provider]}</Tag>
      <Tag tone={saved.credential_status === 'available' ? 'ok' : saved.credential_status === 'unreadable' ? 'cinnabar' : saved.credential_status === 'not_configured' && saved.provider !== 'local' ? 'gold' : 'neutral'} data-testid="tts-service-credential-status">{credentialStatusLabel(saved)}</Tag>
      {dirty || keyEntered ? <Tag tone="gold" data-testid="tts-service-dirty">有未保存更改</Tag> : <Tag tone="ok" data-testid="tts-service-saved">配置已保存</Tag>}
      {dirty && saved.provider !== 'local' ? <span className="text-caption text-ink-3">测试播报与探测仅使用服务端已保存配置，请先保存。</span> : null}
    </div>
    <div className="rounded-md border border-line-1 bg-bg-2/60 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><div className="text-body font-medium text-ink-1">启用外部 TTS 服务</div><div className="text-small text-ink-3">默认关闭：使用本机浏览器语音。开启后，只有管理员保存有效的外部配置并成功后，后续队列播报才优先走外部服务。</div></div>
        <Button size="sm" variant={draft.enabled ? 'primary' : 'secondary'} disabled={readOnly || busy} onClick={() => handleEnabled(!draft.enabled)} data-testid="tts-service-enabled" aria-pressed={draft.enabled}>{draft.enabled ? '已启用 · 点击停用' : '未启用 · 点击启用'}</Button>
      </div>
    </div>
    {draft.enabled ? <>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="供应商" htmlFor="tts-provider" hint="切换供应商会恢复该供应商的默认模型/音色，且需要重新输入 API Key。">
          <Select id="tts-provider" value={draft.provider} disabled={readOnly || busy} data-testid="tts-service-provider" onChange={(e) => { if (e.target.value === 'openai_compatible' || e.target.value === 'azure_speech') handleProvider(e.target.value); }}><option value="openai_compatible">OpenAI 兼容服务</option><option value="azure_speech">Azure Speech</option></Select>
        </Field>
        <Field label="服务地址（HTTPS）" htmlFor="tts-base-url" required hint="只允许 HTTPS 公网地址；后端拒绝私网、回环、元数据地址及重定向。更改地址后需重新输入 API Key。" error={errors.baseUrl}>
          <Input id="tts-base-url" type="url" value={draft.baseUrl} invalid={!!errors.baseUrl} spellCheck={false} autoComplete="off" placeholder={draft.provider === 'azure_speech' ? 'https://<region>.tts.speech.microsoft.com' : 'https://api.openai.com/v1'} disabled={readOnly || busy} onChange={(e) => { const next=e.target.value; setApiKey(''); update({ baseUrl: next }); }} data-testid="tts-service-base-url" />
        </Field>
      </div>
      <Field label="API Key（仅写入，不回显）" htmlFor="tts-api-key" required={!saved.api_key_configured || saved.credential_status !== 'available' || saved.provider !== draft.provider || draft.baseUrl.trim() !== saved.base_url} hint="密钥只提交给当前溯澜后端加密保存；页面与查询缓存不保存、不日志记录，成功保存后输入框立即清空。留空表示沿用服务端已有凭据（仅同供应商、同地址且可读时）。" error={errors.apiKey}>
        <Input id="tts-api-key" type="password" value={apiKey} invalid={!!errors.apiKey} autoComplete="new-password" spellCheck={false} autoCapitalize="off" placeholder={saved.api_key_configured && saved.credential_status === 'available' ? '已配置，输入新值仅用于替换凭据' : '请输入外部 TTS 服务的 API Key'} disabled={readOnly || busy} onChange={(e) => { setApiKey(e.target.value); setErrors((prev) => { if (!prev.apiKey) return prev; const next = { ...prev }; delete next.apiKey; return next; }); setSubmitError(null); setNotice(null); }} data-testid="tts-service-api-key" />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={draft.provider === 'openai_compatible' ? '模型名称' : '模型名称（Azure 可留空）'} htmlFor="tts-model" required={draft.provider === 'openai_compatible'} hint={draft.provider === 'openai_compatible' ? '例如 tts-1 或服务商支持的兼容模型。' : 'Azure Speech 使用固定语音合成路径，此字段按兼容约定要求可留空。'} error={errors.model}>
          <Input id="tts-model" value={draft.model} invalid={!!errors.model} spellCheck={false} autoComplete="off" placeholder={draft.provider === 'openai_compatible' ? 'tts-1' : '可留空'} disabled={readOnly || busy} onChange={(e) => update({ model: e.target.value })} data-testid="tts-service-model" />
        </Field>
        <Field label="外部音色（voice）" htmlFor="tts-voice" required hint={draft.provider === 'openai_compatible' ? '例如 alloy、nova；也可填写兼容服务提供的音色。' : '例如 zh-CN-XiaoxiaoNeural。'} error={errors.voice}>
          <Input id="tts-voice" value={draft.voice} invalid={!!errors.voice} spellCheck={false} autoComplete="off" placeholder={draft.provider === 'openai_compatible' ? 'alloy' : 'zh-CN-XiaoxiaoNeural'} disabled={readOnly || busy} onChange={(e) => update({ voice: e.target.value })} data-testid="tts-service-voice" />
        </Field>
      </div>
      <div className="grid gap-3 sm:grid-cols-4">
        <Field label="语速（speed）" htmlFor="tts-speed" hint="0.25–4.0 倍，保存后供外部合成使用。" error={errors.speed}>
          <Input id="tts-speed" type="number" min={0.25} max={4} step={0.05} value={draft.speed} invalid={!!errors.speed} disabled={readOnly || busy} onChange={(e) => update({ speed: e.target.value })} data-testid="tts-service-speed" />
        </Field>
        <Field label="音频格式" htmlFor="tts-audio-format" hint="浏览器需能解码所选格式，否则会明确报播放失败。" error={errors.audioFormat}>
          <Select id="tts-audio-format" value={draft.audioFormat} invalid={!!errors.audioFormat} disabled={readOnly || busy} onChange={(e) => update({ audioFormat: e.target.value as TtsAudioFormat })} data-testid="tts-service-audio-format">{ttsAudioFormats(draft.provider).map((format) => <option key={format} value={format}>{format}</option>)}</Select>
        </Field>
        <Field label="请求超时（秒）" htmlFor="tts-timeout" hint="1–30 秒" error={errors.timeoutSeconds}>
          <Input id="tts-timeout" type="number" min={1} max={30} step={1} value={draft.timeoutSeconds} invalid={!!errors.timeoutSeconds} disabled={readOnly || busy} onChange={(e) => update({ timeoutSeconds: e.target.value })} data-testid="tts-service-timeout" />
        </Field>
        <Field label="外部失败后的回退策略" htmlFor="tts-fallback" hint={draft.fallbackPolicy === 'text' ? '仅显示文字提示，不用本地语音替代。' : '先尝试本地浏览器语音；不支持时再提示文字。'}>
          <Select id="tts-fallback" value={draft.fallbackPolicy} disabled={readOnly || busy} onChange={(e) => update({ fallbackPolicy: e.target.value === 'text' ? 'text' : 'local' })} data-testid="tts-service-fallback"><option value="local">回退本地浏览器语音（默认）</option><option value="text">仅文字提示</option></Select>
        </Field>
      </div>
      <Field label="扩展参数（仅 OpenAI 兼容，可选 JSON 对象）" htmlFor="tts-extra" hint={draft.provider === 'openai_compatible' ? '最多 24 项；值可为字符串、布尔、有限数字或 null。禁止覆盖 model/input/voice/speed/response_format 与凭据类字段。' : 'Azure Speech 不支持扩展参数，保存时按空对象处理。'} error={errors.extraParams}>
        <Textarea id="tts-extra" rows={3} value={draft.provider === 'openai_compatible' ? draft.extraParams : ''} disabled={extraDisabled || busy} readOnly={extraDisabled} invalid={!!errors.extraParams} spellCheck={false} autoComplete="off" placeholder="例如 { &quot;style&quot;: &quot;cheerful&quot; }；留空表示无扩展参数" onChange={(e) => update({ extraParams: e.target.value })} data-testid="tts-service-extra" className="font-mono text-small" />
      </Field>
      <div className="rounded-md border border-line-1 bg-bg-2/60 px-3 py-2.5">
        <div className="mb-1 flex items-center gap-2 text-small font-medium text-ink-1"><Volume2 size={14} aria-hidden /> 本机播放音量 {Math.round(localVolume * 100)}%</div>
        <Slider value={localVolume} min={TTS_VOLUME_MIN} max={TTS_VOLUME_MAX} step={0.05} disabled={localVolumeDisabled || readOnly} onChange={onLocalVolumeChange} aria-label="外部播报本机播放音量" data-testid="tts-service-volume" />
        <div className="mt-1 text-caption text-ink-3">音量只作用于本浏览器播放（包括外部失败后的本地降级），不会上传给 TTS 服务，也不等同于服务端语速。</div>
      </div>
    </> : <Banner tone="info" data-testid="tts-service-local-default">外部 TTS 未启用：无需填写地址或凭据。可在「本地语音」页签设置音色、语速与音量并试听；保存停用后服务端将清除之前保存的外部 API Key。</Banner>}
    {errors.form ? <Banner tone="danger" data-testid="tts-service-form-error">{errors.form}</Banner> : null}
    {submitError ? <Banner tone="danger" data-testid="tts-service-error" title="TTS 配置请求失败">{submitError}</Banner> : null}
    {notice ? <Banner tone={notice.tone} title={notice.title} data-testid="tts-service-result"><span data-testid="tts-service-result-detail">{notice.detail}</span></Banner> : null}
    <div className="flex flex-wrap items-center gap-2">
      <Button variant="primary" size="sm" icon={<Save size={13} />} loading={pending === 'save'} disabled={readOnly || busy || (!dirty && !keyEntered)} onClick={() => void handleSave()} data-testid="tts-service-save">{draft.enabled ? '保存外部 TTS 配置' : '保存并停用外部 TTS'}</Button>
      <Button variant="secondary" size="sm" icon={playing ? <Square size={13} /> : <Play size={13} />} loading={pending === 'test'} disabled={readOnly || (playing ? false : busy || dirty || keyEntered)} onClick={() => void handleTest()} data-testid="tts-service-test">{playing ? '停止测试播报' : '测试播报'}</Button>
      <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={pending === 'probe'} disabled={readOnly || busy || dirty || keyEntered} onClick={() => void handleProbe()} data-testid="tts-service-probe">连通探测</Button>
      {saved.provider !== 'local' ? <Button variant="ghost" size="sm" icon={<RotateCcw size={13} />} disabled={readOnly || busy} onClick={() => setConfirmReset(true)} data-testid="tts-service-reset">恢复本地默认</Button> : null}
    </div>
    {testBlockedReason && draft.enabled ? <div className="text-caption text-ink-3" data-testid="tts-service-test-hint">{testBlockedReason}。测试播报会调用已保存配置真实合成一次，并可能写入脱敏的测试摘要与审计事件。</div> : null}
    {confirmReset ? <div className="rounded-md border border-cinnabar-400/50 bg-cinnabar-soft p-3" data-testid="tts-service-reset-confirm"><Banner tone="warn" title="确认恢复本地默认？">这会立即清除服务端保存的供应商配置与 API Key，并停止外部合成；队列不会自动重播。此操作由管理员确认，不会删除历史播报。</Banner><div className="mt-2 flex gap-2"><Button size="sm" variant="danger" loading={pending === 'reset'} disabled={busy && pending !== 'reset'} onClick={() => void handleReset()} data-testid="tts-service-reset-confirm-button">确认恢复本地默认</Button><Button size="sm" variant="ghost" disabled={pending === 'reset'} onClick={() => setConfirmReset(false)} data-testid="tts-service-reset-cancel">取消</Button></div></div> : null}
    <div className="grid gap-2 rounded-md border border-line-1 bg-bg-0/50 p-3 text-small text-ink-2">
      <div data-testid="tts-service-last-test"><span className="font-medium text-ink-1">最近测试播报：</span><Tag tone={lastTest.tone}>摘要</Tag> {lastTest.text}</div>
      <div data-testid="tts-service-last-probe"><span className="font-medium text-ink-1">最近连通探测：</span><Tag tone={lastProbe.tone}>摘要</Tag> {lastProbe.text}</div>
    </div>
    <div className="text-caption text-ink-3">默认使用本机浏览器语音；外部 TTS 需管理员显式启用并保存有效地址、凭据与音色。API Key 只写入不读出，GET 配置仅返回是否已配置；服务端出站限制与错误脱敏由后端执行。此处测试/探测只验证已保存配置，不代表真实厂商或本机扬声器始终可用。</div>
  </div>;
}
