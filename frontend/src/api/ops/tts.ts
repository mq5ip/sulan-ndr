// 语音播报 TTS 服务契约（后端 docs/TTS.md）；GET 仅返回脱敏配置，写入的 api_key 不回显、不缓存。
import { api } from '@/api/client';

export type TtsProvider = 'local' | 'openai_compatible' | 'azure_speech';
export type TtsExternalProvider = Exclude<TtsProvider, 'local'>;
export type TtsFallbackPolicy = 'local' | 'text';
export type TtsAudioFormat = 'mp3' | 'wav' | 'ogg' | 'opus' | 'aac' | 'flac';
export type TtsMode = 'external' | 'local' | 'text';
export interface TtsCheckSummary { at: string | null; ok: boolean | null; status: string | null; message: string | null; latency_ms: number | null }
export interface TtsConfig {
  provider: TtsProvider;
  base_url: string;
  model: string;
  voice: string;
  speed: number;
  audio_format: TtsAudioFormat;
  timeout_seconds: number;
  extra_params: Record<string, unknown>;
  fallback_policy: TtsFallbackPolicy;
  api_key_configured: boolean;
  credential_status: 'not_configured' | 'unreadable' | 'available';
  external_ready: boolean;
  updated_at: string | null;
  last_test: TtsCheckSummary | null;
  last_probe: TtsCheckSummary | null;
}
export interface TtsConfigUpdate {
  provider?: TtsProvider;
  base_url?: string;
  /** 仅写入；不得写入日志、持久化缓存或保存后回显。 */
  api_key?: string;
  clear_api_key?: boolean;
  model?: string;
  voice?: string;
  speed?: number;
  audio_format?: TtsAudioFormat;
  timeout_seconds?: number;
  extra_params?: Record<string, unknown>;
  fallback_policy?: TtsFallbackPolicy;
}
export interface TtsAvailability {
  default_mode: 'local';
  configured_provider: TtsProvider;
  local: { engine: string; server_audio: false; requires_client_capability: boolean };
  external: { configured: boolean; provider: TtsExternalProvider | null; ready: boolean; credential_status: string; last_probe: TtsCheckSummary | null };
  fallback_policy: TtsFallbackPolicy;
  effective_mode: TtsMode;
  degradation_order: string[];
}
export interface TtsLocalInstruction { engine: 'browser_speechSynthesis'; text: string; rate: number }
export interface TtsSynthesisResult {
  ok: boolean;
  mode: TtsMode;
  provider: string;
  requested_provider: string;
  synthesized: boolean;
  fallback_used: boolean;
  reason: string | null;
  audio_base64?: string | null;
  content_type?: string | null;
  bytes: number;
  voice?: string | null;
  speed?: number;
  text: string;
  local_instruction?: TtsLocalInstruction | null;
}
export interface TtsProbeResult { ok: boolean; available: boolean; provider: string; status: string; reason: string | null; message: string; latency_ms: number | null; bytes?: number; content_type?: string }
export interface TtsSynthesizeInput { text: string; voice?: string; speed?: number }

export const TTS_CONFIG_KEY = ['ops', 'tts', 'config'] as const;
export const TTS_AVAILABILITY_KEY = ['ops', 'tts', 'availability'] as const;

/** 所有端点均为 /api/v1/tts；权限与字段由服务端裁决。 */
export const ttsApi = {
  config(signal?: AbortSignal): Promise<TtsConfig> { return api.get<TtsConfig>('/tts/config', undefined, { signal }); },
  availability(signal?: AbortSignal): Promise<TtsAvailability> { return api.get<TtsAvailability>('/tts/availability', undefined, { signal }); },
  updateConfig(body: TtsConfigUpdate): Promise<TtsConfig> { return api.patch<TtsConfig>('/tts/config', body); },
  resetConfig(): Promise<TtsConfig> { return api.delete<TtsConfig>('/tts/config'); },
  test(): Promise<TtsSynthesisResult> { return api.post<TtsSynthesisResult>('/tts/test', {}); },
  probe(): Promise<TtsProbeResult> { return api.post<TtsProbeResult>('/tts/probe'); },
  synthesize(body: TtsSynthesizeInput): Promise<TtsSynthesisResult> { return api.post<TtsSynthesisResult>('/tts/synthesize', body); },
};
