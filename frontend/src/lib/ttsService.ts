// 外部 TTS 配置的纯表单逻辑：白名单载荷、前端基本校验、回退原因说明。
// 服务端仍是权限/出站安全/加密的权威；本模块绝不存储、回显或记录 API Key。
import type { TtsAudioFormat, TtsAvailability, TtsConfig, TtsConfigUpdate, TtsExternalProvider, TtsFallbackPolicy, TtsProvider, TtsSynthesisResult } from '@/api/ops/tts';

export const TTS_PROVIDER_LABEL: Record<TtsProvider, string> = {
  local: '本地浏览器语音（默认）',
  openai_compatible: 'OpenAI 兼容服务',
  azure_speech: 'Azure Speech',
};
export const TTS_PROVIDER_DEFAULTS: Record<TtsExternalProvider, { model: string; voice: string }> = {
  openai_compatible: { model: 'tts-1', voice: 'alloy' },
  azure_speech: { model: '', voice: 'zh-CN-XiaoxiaoNeural' },
};
export const TTS_AUDIO_FORMATS: TtsAudioFormat[] = ['mp3', 'wav', 'ogg', 'opus', 'aac', 'flac'];
export const TTS_ALLOWED_FORMATS: Record<string, TtsAudioFormat[]> = {
  openai_compatible: ['mp3', 'wav', 'opus', 'aac', 'flac'],
  azure_speech: ['mp3', 'wav'],
};
export const TTS_SPEED_MIN = 0.25;
export const TTS_SPEED_MAX = 4;
export const TTS_TIMEOUT_MIN = 1;
export const TTS_TIMEOUT_MAX = 30;

export function isExternalProvider(value: unknown): value is TtsExternalProvider {
  return value === 'openai_compatible' || value === 'azure_speech';
}
export function ttsAudioFormats(provider: TtsExternalProvider): TtsAudioFormat[] {
  return TTS_ALLOWED_FORMATS[provider] ?? ['mp3'];
}
export interface TtsConfigDraft {
  enabled: boolean;
  provider: TtsExternalProvider;
  baseUrl: string;
  model: string;
  voice: string;
  speed: string;
  audioFormat: TtsAudioFormat;
  timeoutSeconds: string;
  fallbackPolicy: TtsFallbackPolicy;
  extraParams: string;
}

export function externalProviderDefaults(provider: TtsExternalProvider): TtsConfigDraft {
  const preset = TTS_PROVIDER_DEFAULTS[provider];
  return {
    enabled: true, provider, baseUrl: '', model: preset.model, voice: preset.voice,
    speed: '1', audioFormat: 'mp3', timeoutSeconds: '10', fallbackPolicy: 'local', extraParams: '',
  };
}

/** 服务端配置 → 草稿。只复制公开字段；根本没有 api_key 这个字段。 */
export function draftFromConfig(config: TtsConfig): TtsConfigDraft {
  const enabled = isExternalProvider(config.provider);
  if (!enabled) {
    return { ...externalProviderDefaults('openai_compatible'), enabled: false, speed: String(config.speed ?? 1), fallbackPolicy: 'local' };
  }
  const extra = config.extra_params && typeof config.extra_params === 'object' && Object.keys(config.extra_params).length ? JSON.stringify(config.extra_params, null, 2) : '';
  return {
    enabled: true, provider: config.provider as TtsExternalProvider, baseUrl: config.base_url ?? '', model: config.model ?? '', voice: config.voice ?? '',
    speed: String(config.speed ?? 1), audioFormat: config.audio_format ?? 'mp3', timeoutSeconds: String(config.timeout_seconds ?? 10),
    fallbackPolicy: config.fallback_policy === 'text' ? 'text' : 'local', extraParams: extra,
  };
}

/** 用于未保存提示；忽略文本外的空白差异。 */
export function draftFingerprint(draft: TtsConfigDraft): string {
  if (!draft.enabled) return JSON.stringify([false]);
  return JSON.stringify([true, draft.provider, draft.baseUrl.trim(), draft.model.trim(), draft.voice.trim(), draft.speed.trim(), draft.audioFormat, draft.timeoutSeconds.trim(), draft.fallbackPolicy, draft.extraParams.trim()]);
}
export function isDraftDirty(draft: TtsConfigDraft, saved: TtsConfig): boolean {
  return draftFingerprint(draft) !== draftFingerprint(draftFromConfig(saved));
}

export type TtsFieldErrors = Partial<Record<'apiKey' | 'baseUrl' | 'model' | 'voice' | 'speed' | 'timeoutSeconds' | 'extraParams' | 'audioFormat' | 'form', string>>;
export interface TtsValidationResult { errors: TtsFieldErrors; payload?: TtsConfigUpdate }
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const EXTRA_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const FORBIDDEN_EXTRA_KEYS = new Set(['model', 'input', 'voice', 'speed', 'response_format']);
const FORBIDDEN_EXTRA_PARTS = ['key', 'token', 'secret', 'password', 'passwd', 'authorization', 'credential', 'cookie'];

function validateExtraParams(draft: TtsConfigDraft, errors: TtsFieldErrors): Record<string, unknown> {
  if (draft.provider !== 'openai_compatible') return {};
  const raw = draft.extraParams.trim();
  if (!raw) return {};
  if (new TextEncoder().encode(raw).length > 4096) { errors.extraParams = '扩展参数 JSON 不能超过 4096 字节'; return {}; }
  let value: unknown;
  try { value = JSON.parse(raw); } catch { errors.extraParams = '扩展参数必须是合法的 JSON 对象'; return {}; }
  if (!value || typeof value !== 'object' || Array.isArray(value)) { errors.extraParams = '扩展参数必须是 JSON 对象（例如 {"style":"cheerful"}）'; return {}; }
  const record = value as Record<string, unknown>;
  const entries = Object.entries(record);
  if (entries.length > 24) { errors.extraParams = '扩展参数最多 24 项'; return {}; }
  for (const [key, item] of entries) {
    const lower = key.toLowerCase();
    if (!EXTRA_KEY_RE.test(key)) { errors.extraParams = '扩展参数名不合法：需以字母开头，仅含字母、数字、点、下划线或短横线，最长 64 字符'; return {}; }
    if (FORBIDDEN_EXTRA_KEYS.has(lower) || FORBIDDEN_EXTRA_PARTS.some((part) => lower.includes(part))) {
      errors.extraParams = '扩展参数不能覆盖核心合成参数或包含凭据类字段；请使用专用 API Key 输入框'; return {};
    }
    if (item === null || typeof item === 'boolean') continue;
    if (typeof item === 'string') { if (item.length > 1024) { errors.extraParams = '扩展参数字符串值不能超过 1024 字符'; return {}; } continue; }
    if (typeof item === 'number') { if (!Number.isFinite(item)) { errors.extraParams = '扩展参数数值必须是有限数'; return {}; } continue; }
    errors.extraParams = '扩展参数值仅支持字符串、布尔值、有限数字或 null'; return {};
  }
  return record;
}

/**
 * 返回仅含白名单字段的 PATCH 载荷，或逐字段错误。Key 写入规则：
 * 新配置、更换供应商/地址、服务端标记凭据不可读时，必须重新输入；只改非敏感项可留空保留服务端凭据。
 * 停用外部服务仅发送 provider=local + fallback_policy=local，由后端清除旧 Key/地址。
 */
export function validateTtsDraft(draft: TtsConfigDraft, saved: TtsConfig, apiKey = ''): TtsValidationResult {
  const errors: TtsFieldErrors = {};
  if (!draft.enabled) return { errors, payload: { provider: 'local', fallback_policy: 'local' } };
  const provider = draft.provider;
  if (!isExternalProvider(provider)) { errors.form = '不支持的 TTS 供应商'; return { errors }; }
  const baseUrl = draft.baseUrl.trim();
  if (!baseUrl) errors.baseUrl = '请填写外部 TTS 服务地址';
  else if (baseUrl.length > 2048) errors.baseUrl = '服务地址长度不能超过 2048';
  else {
    try {
      const url = new URL(baseUrl);
      if (url.protocol !== 'https:') errors.baseUrl = '外部 TTS 地址必须使用 HTTPS';
      else if (url.username || url.password) errors.baseUrl = '服务地址不能包含用户名或密码等凭据';
      else if (!url.hostname) errors.baseUrl = '服务地址缺少主机名';
    } catch { errors.baseUrl = '请输入合法的 HTTPS 服务地址'; }
  }
  const model = draft.model.trim();
  if (provider === 'openai_compatible' && !model) errors.model = 'OpenAI 兼容服务必须填写模型名称';
  else if (model.length > 128) errors.model = '模型名称最长 128 字符';
  const voice = draft.voice.trim();
  if (!voice) errors.voice = '请填写外部服务音色';
  else if (voice.length > 128) errors.voice = '音色最长 128 字符';
  const speedRaw = draft.speed.trim();
  const speed = speedRaw === '' ? Number.NaN : Number(speedRaw);
  if (!Number.isFinite(speed) || typeof speed !== 'number' || speed < TTS_SPEED_MIN || speed > TTS_SPEED_MAX) errors.speed = `语速必须在 ${TTS_SPEED_MIN}–${TTS_SPEED_MAX} 之间`;
  const timeoutRaw = draft.timeoutSeconds.trim();
  const timeout = timeoutRaw === '' ? Number.NaN : Number(timeoutRaw);
  if (!Number.isFinite(timeout) || timeout < TTS_TIMEOUT_MIN || timeout > TTS_TIMEOUT_MAX) errors.timeoutSeconds = `超时必须在 ${TTS_TIMEOUT_MIN}–${TTS_TIMEOUT_MAX} 秒之间`;
  if (!ttsAudioFormats(provider).includes(draft.audioFormat)) errors.audioFormat = `${TTS_PROVIDER_LABEL[provider]} 不支持该音频格式`;
  const extraParams = validateExtraParams(draft, errors);
  if (!['local', 'text'].includes(draft.fallbackPolicy)) errors.form = '不支持的回退策略';
  const trimmedKey = apiKey.trim();
  const sameProvider = saved.provider === provider;
  const endpointChanged = baseUrl !== (saved.base_url ?? '').trim();
  const needsKey = !saved.api_key_configured || saved.credential_status !== 'available' || !sameProvider || endpointChanged;
  if (needsKey && !trimmedKey) errors.apiKey = endpointChanged && sameProvider && saved.api_key_configured ? '更改服务地址时请重新输入 API Key，旧凭据不会自动发往新地址' : '外部 TTS 服务需要 API Key；请输入后保存';
  if (trimmedKey.length > 4096) errors.apiKey = 'API Key 最长 4096 字符';
  else if (CONTROL_RE.test(trimmedKey)) errors.apiKey = 'API Key 不能包含换行或其它控制字符';
  if (Object.keys(errors).length > 0) return { errors };
  const payload: TtsConfigUpdate = {
    provider, base_url: baseUrl, model, voice, speed, audio_format: draft.audioFormat, timeout_seconds: timeout,
    extra_params: extraParams, fallback_policy: draft.fallbackPolicy,
  };
  if (trimmedKey) payload.api_key = trimmedKey;
  return { errors, payload };
}

const REASON_TEXT: Record<string, string> = {
  invalid_configuration: 'TTS 服务配置无效',
  credentials_missing: '未配置外部 TTS 凭据',
  credentials_unreadable: '外部 TTS 凭据无法解密，请重新保存凭据',
  configuration_incomplete: '外部 TTS 配置不完整',
  outbound_blocked: '出站地址被安全策略拒绝',
  redirect_blocked: '外部 TTS 返回重定向，已拒绝跟随',
  timeout: '外部 TTS 请求超时',
  network_error: '无法连接外部 TTS 服务',
  invalid_content_type: '外部 TTS 未返回受支持的音频类型',
  empty_audio: '外部 TTS 返回空音频',
  response_too_large: '外部 TTS 音频超过大小上限',
  upstream_http_error: '外部 TTS 服务返回错误',
};
export function ttsReasonText(reason: string | null | undefined): string {
  return (reason && REASON_TEXT[reason]) || '外部 TTS 服务不可用';
}

export function credentialStatusLabel(config: TtsConfig): string {
  if (config.provider === 'local') return '本地语音 · 无需凭据';
  if (config.credential_status === 'available' && config.api_key_configured) return 'API Key 已配置（仅显示状态，不回显）';
  if (config.credential_status === 'unreadable') return 'API Key 不可读 · 请重新保存';
  return 'API Key 未配置';
}

export interface TtsRoutingNotice { tone: 'info' | 'ok' | 'warn'; title: string; detail: string }
export function describeTtsRouting(availability: TtsAvailability): TtsRoutingNotice {
  const configured = availability.configured_provider;
  if (configured === 'local') return { tone: 'info', title: '当前生效：本地浏览器语音（默认）', detail: '无需外部服务，不发送播报文本；语音由浏览器 speechSynthesis 在本机合成。' };
  if (availability.effective_mode === 'external') return { tone: 'ok', title: `当前生效：外部 TTS · ${TTS_PROVIDER_LABEL[configured]}`, detail: '后续实时队列中的语音播报优先调用已保存的外部服务；若调用失败，按下方回退策略处理。' };
  if (availability.effective_mode === 'text') return { tone: 'warn', title: '当前生效：仅文字提示（外部 TTS 未就绪）', detail: '已配置外部 TTS 但当前不可用，回退策略为仅显示文本，不会悄悄改用本地语音。' };
  return { tone: 'warn', title: '当前生效：本地浏览器语音（外部 TTS 未就绪）', detail: '已配置外部 TTS 但当前不可用；回退策略允许本地播报。保存有效配置并测试成功后会优先使用外部服务。' };
}

/** 仅用于测试播报状态判断；/test 与 /synthesize 的 HTTP 200 不等于外部合成成功。 */
export function isExternalSynthesisSuccess(result: TtsSynthesisResult): boolean {
  return result.ok === true && result.mode === 'external' && result.synthesized === true && result.fallback_used === false && typeof result.audio_base64 === 'string' && result.audio_base64.length > 0 && typeof result.content_type === 'string' && result.content_type.startsWith('audio/');
}
