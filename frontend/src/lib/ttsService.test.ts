import { describe, expect, it } from 'vitest';
import type { TtsAvailability, TtsConfig, TtsSynthesisResult } from '@/api/ops/tts';
import {
  credentialStatusLabel, describeTtsRouting, draftFingerprint, draftFromConfig, externalProviderDefaults,
  isDraftDirty, isExternalProvider, isExternalSynthesisSuccess, ttsAudioFormats, ttsReasonText, validateTtsDraft,
} from './ttsService';

const apiKeyCanary = 'unit-only-not-a-real-credential';
const config = (over: Partial<TtsConfig> = {}): TtsConfig => ({
  provider: 'openai_compatible', base_url: 'https://tts.example.test/v1', model: 'tts-1', voice: 'alloy', speed: 1,
  audio_format: 'mp3', timeout_seconds: 10, extra_params: {}, fallback_policy: 'local', api_key_configured: true,
  credential_status: 'available', external_ready: true, updated_at: null, last_test: null, last_probe: null, ...over,
});
const draft = (over: Partial<ReturnType<typeof externalProviderDefaults>> = {}) => ({
  ...externalProviderDefaults('openai_compatible'), baseUrl: 'https://tts.example.test/v1', ...over,
});
const success = (over: Partial<TtsSynthesisResult> = {}): TtsSynthesisResult => ({
  ok: true, mode: 'external', provider: 'openai_compatible', requested_provider: 'openai_compatible', synthesized: true,
  fallback_used: false, reason: null, audio_base64: 'UklGRg==', content_type: 'audio/wav', bytes: 6, text: '测试', ...over,
});
const availability = (over: Partial<TtsAvailability> = {}): TtsAvailability => ({
  default_mode: 'local', configured_provider: 'local', local: { engine: 'browser_speechSynthesis', server_audio: false, requires_client_capability: true },
  external: { configured: false, provider: null, ready: false, credential_status: 'not_configured', last_probe: null },
  fallback_policy: 'local', effective_mode: 'local', degradation_order: ['external', 'local', 'text'], ...over,
});

describe('TTS 配置草稿与凭据边界', () => {
  it('默认本地，外部配置只取公开白名单，不把任何 api_key 字段复制进草稿或指纹', () => {
    const local = draftFromConfig(config({ provider: 'local', speed: 1 }));
    expect(local.enabled).toBe(false);
    expect(local.provider).toBe('openai_compatible'); // 切回外部时可用的独立初始值
    expect(draftFingerprint(local)).toBe(JSON.stringify([false]));
    const s = config({ extra_params: { style: 'cheerful', speed_up: false }, speed: 1.25 });
    const withSecret = { ...s, api_key: apiKeyCanary } as TtsConfig;
    const d = draftFromConfig(withSecret);
    expect(d.enabled).toBe(true);
    expect(d.baseUrl).toBe(s.base_url);
    expect(d.speed).toBe('1.25');
    expect(JSON.parse(d.extraParams)).toEqual(s.extra_params);
    expect(d).not.toHaveProperty('api_key');
    expect(draftFingerprint(d)).not.toContain(apiKeyCanary);
    expect(isDraftDirty(d, s)).toBe(false);
    expect(isDraftDirty({ ...d, extraParams: '  ' + d.extraParams + '  ' }, s)).toBe(false);
    expect(isDraftDirty({ ...d, baseUrl: d.baseUrl + '  ' }, s)).toBe(false);
    expect(isDraftDirty({ ...d, model: 'tts-1-hd' }, s)).toBe(true);
  });
  it('供应商预设、格式白名单与 type guard', () => {
    expect(externalProviderDefaults('openai_compatible')).toMatchObject({ enabled: true, model: 'tts-1', voice: 'alloy', audioFormat: 'mp3', fallbackPolicy: 'local' });
    expect(externalProviderDefaults('azure_speech')).toMatchObject({ enabled: true, model: '', voice: 'zh-CN-XiaoxiaoNeural' });
    expect(isExternalProvider('azure_speech')).toBe(true);
    expect(isExternalProvider('local')).toBe(false);
    expect(isExternalProvider({ toString: () => 'openai_compatible' })).toBe(false);
    expect(ttsAudioFormats('openai_compatible')).toEqual(['mp3', 'wav', 'opus', 'aac', 'flac']);
    expect(ttsAudioFormats('azure_speech')).toEqual(['mp3', 'wav']);
    expect(ttsAudioFormats('unknown' as never)).toEqual(['mp3']);
  });
});

describe('TTS 配置校验与白名单 PATCH', () => {
  it('停用外部服务只发 provider/fallback_policy=local，不发送输入过的 Key 或旧地址', () => {
    const result = validateTtsDraft(draft({ enabled: false }), config(), '  not-a-real-key  ');
    expect(result).toEqual({ errors: {}, payload: { provider: 'local', fallback_policy: 'local' } });
  });
  it('同供应商/地址且凭据可读时留空保留服务端 Key；填写的新 Key 仅去除首尾空白并进入 PATCH', () => {
    const retained = validateTtsDraft(draft({ model: 'tts-1', speed: '1.25', timeoutSeconds: '12' }), config());
    expect(retained.errors).toEqual({});
    expect(retained.payload).toMatchObject({ provider: 'openai_compatible', base_url: 'https://tts.example.test/v1', model: 'tts-1', speed: 1.25, timeout_seconds: 12, audio_format: 'mp3', fallback_policy: 'local', extra_params: {} });
    expect(retained.payload).not.toHaveProperty('api_key');
    const replaced = validateTtsDraft(draft({ model: 'tts-1' }), config(), `  ${apiKeyCanary}  `);
    expect(replaced.payload?.api_key).toBe(apiKeyCanary);
    expect(Object.keys(replaced.payload ?? {}).sort()).toEqual(['api_key', 'audio_format', 'base_url', 'extra_params', 'fallback_policy', 'model', 'provider', 'speed', 'timeout_seconds', 'voice']);
  });
  it('新配置、未配置/不可读凭据、跨供应商或改地址都必须重新输入 Key；地址比较忽略首尾空白', () => {
    for (const saved of [
      config({ api_key_configured: false, credential_status: 'not_configured' }),
      config({ credential_status: 'unreadable' }),
      config({ provider: 'azure_speech' }),
    ]) {
      const result = validateTtsDraft(draft({ provider: 'openai_compatible' }), saved, '   ');
      expect(validateTtsDraft(draft(), saved).errors.apiKey).toBeTruthy();
    }
    expect(validateTtsDraft(draft({ baseUrl: 'https://tts.example.test/v1/' }), config()).errors.apiKey).toContain('更改服务地址');
    expect(validateTtsDraft(draft({ baseUrl: ' https://tts.example.test/v1 ' }), config()).errors.apiKey).toBeUndefined();
    expect(validateTtsDraft(draft(), config({ api_key_configured: false, credential_status: 'not_configured' }), ` ${apiKeyCanary} `).payload?.api_key).toBe(apiKeyCanary);
  });
  it('Azure 不要求 model，只接受 mp3/wav，且扩展参数仅计 OpenAI；OpenAI 空 model 与空白必填项报字段错误', () => {
    const azSaved = config({ provider: 'azure_speech', model: '', voice: 'zh-CN-XiaoxiaoNeural' });
    const az = validateTtsDraft(draft({ provider: 'azure_speech', model: '', voice: ' zh-CN-YunxiNeural ', audioFormat: 'wav', extraParams: '{not sent' }), azSaved);
    expect(az.errors).toEqual({});
    expect(az.payload).toMatchObject({ provider: 'azure_speech', model: '', voice: 'zh-CN-YunxiNeural', audio_format: 'wav', extra_params: {} });
    for (const format of ['ogg', 'opus', 'aac', 'flac'] as const) expect(validateTtsDraft(draft({ provider: 'azure_speech', model: '', audioFormat: format }), azSaved).errors.audioFormat).toBeTruthy();
    const open = validateTtsDraft(draft({ model: '  ', voice: '' }), config());
    expect(open.errors.model).toBeTruthy(); expect(open.errors.voice).toBeTruthy(); expect(open.payload).toBeUndefined();
    expect(validateTtsDraft(draft({ provider: 'bogus' as never }), config()).errors.form).toBeTruthy();
    expect(validateTtsDraft(draft({ fallbackPolicy: 'bogus' as never }), config()).errors.form).toBeTruthy();
  });
  it('只接受无内嵌凭据且长度有界的 HTTPS 地址', () => {
    for (const baseUrl of ['', 'http://tts.example.test', 'not-a-url', 'https://user:pass@tts.example.test', 'https://user@tts.example.test', 'https://example.test/' + 'a'.repeat(2050)]) {
      expect(validateTtsDraft(draft({ baseUrl }), config()).errors.baseUrl).toBeTruthy();
    }
    expect(validateTtsDraft(draft({ baseUrl: 'https://tts.example.test/v1/audio?region=cn' }), config(), apiKeyCanary).errors).toEqual({});
    expect(validateTtsDraft(draft({ model: 'm'.repeat(129), voice: 'v'.repeat(129) }), config()).errors).toMatchObject({ model: expect.any(String), voice: expect.any(String) });
  });
  it.each(['', 'abc', '0.24', '4.01', 'Infinity', 'NaN', '1e999'])('拒绝非法 speed=%j 而不是静默改为默认', (speed) => {
    expect(validateTtsDraft(draft({ speed }), config()).errors.speed).toBeTruthy();
  });
  it.each(['0.25', '4', '1.5'])('接受边界内 speed=%s', (speed) => {
    expect(validateTtsDraft(draft({ speed }), config()).errors.speed).toBeUndefined();
  });
  it.each(['', '0', '0.9', '30.1', '-1', 'Infinity', 'soon'])('拒绝非法 timeoutSeconds=%j', (timeoutSeconds) => {
    expect(validateTtsDraft(draft({ timeoutSeconds }), config()).errors.timeoutSeconds).toBeTruthy();
  });
  it.each(['1', '30'])('接受边界 timeoutSeconds=%s', (timeoutSeconds) => {
    expect(validateTtsDraft(draft({ timeoutSeconds }), config()).errors.timeoutSeconds).toBeUndefined();
  });
  it('Key 拒绝控制字符和超长值；仅写入、从不编辑或返回脱敏 Key 本身', () => {
    for (const key of ['line1\nline2', 'token\r\nmore', 'x'.repeat(4097)]) {
      const result = validateTtsDraft(draft(), config(), key);
      expect(result.errors.apiKey).toBeTruthy(); expect(result.payload).toBeUndefined();
    }
    expect(validateTtsDraft(draft(), config(), 'x'.repeat(4096)).errors.apiKey).toBeUndefined();
  });
  it('扩展参数仅允许 OpenAI 的普通 JSON 对象标量，拒绝核心字段/凭据字段与超限', () => {
    const result = validateTtsDraft(draft({ extraParams: '{"style":"cheerful","instruction":"clear","speaker_boost":true,"gain":1.25,"normalize":null,"x-custom.tag":"ok"}' }), config());
    expect(result.errors).toEqual({});
    expect(result.payload?.extra_params).toEqual({ style: 'cheerful', instruction: 'clear', speaker_boost: true, gain: 1.25, normalize: null, 'x-custom.tag': 'ok' });
    const invalid = [
      '{broken', '[]', '"text"', 'null', '{"1bad":"x"}', '{"model":"other"}', '{"INPUT":"override"}', '{"voice":"x"}', '{"speed":2}', '{"response_format":"mp3"}',
      '{"api_key":"x"}', '{"myToken":"x"}', '{"client_secret":"x"}', '{"authorization_header":"x"}', '{"cookie":"x"}', '{"password":"x"}', '{"passwd":"x"}', '{"credential":"x"}', '{"keyring":"x"}',
      '{"a":[]}', '{"a":{}}', '{"a":"' + 'x'.repeat(1025) + '"}', '{"style":"' + 'x'.repeat(4090) + '"}',
      JSON.stringify(Object.fromEntries(Array.from({ length: 25 }, (_, i) => ['p' + i, i]))),
    ];
    for (const extraParams of invalid) expect(validateTtsDraft(draft({ extraParams }), config()).errors.extraParams, extraParams).toBeTruthy();
    expect(validateTtsDraft(draft({ extraParams: '   ' }), config()).payload?.extra_params).toEqual({});
  });
});

describe('TTS 回退说明与成功判定', () => {
  it('本地默认与三种外部路由如实说明，未就绪不冒充外部生效', () => {
    expect(describeTtsRouting(availability())).toMatchObject({ tone: 'info', title: expect.stringContaining('本地浏览器语音（默认）') });
    expect(describeTtsRouting(availability({ configured_provider: 'azure_speech', effective_mode: 'external' }))).toMatchObject({ tone: 'ok', title: expect.stringContaining('Azure Speech') });
    expect(describeTtsRouting(availability({ configured_provider: 'openai_compatible', effective_mode: 'text' }))).toMatchObject({ tone: 'warn', title: expect.stringContaining('仅文字提示'), detail: expect.stringContaining('不会悄悄改用本地语音') });
    expect(describeTtsRouting(availability({ configured_provider: 'openai_compatible', effective_mode: 'local' }))).toMatchObject({ tone: 'warn', title: expect.stringContaining('外部 TTS 未就绪'), detail: expect.stringContaining('回退策略允许本地播报') });
  });
  it('常见回退原因有可操作中文说明，未知原因不泄漏服务端原文', () => {
    expect(ttsReasonText('outbound_blocked')).toContain('出站地址');
    expect(ttsReasonText('credentials_unreadable')).toContain('重新保存凭据');
    expect(ttsReasonText('redirect_blocked')).toContain('重定向');
    expect(ttsReasonText(null)).toBe('外部 TTS 服务不可用');
    expect(ttsReasonText('unexpected_internal_detail')).toBe('外部 TTS 服务不可用');
  });
  it('凭据状态只显示是否可读，不回显任何 Key 内容', () => {
    for (const value of [config({ provider: 'local' }), config(), config({ api_key_configured: false, credential_status: 'not_configured' }), config({ credential_status: 'unreadable' })]) {
      const label = credentialStatusLabel(value);
      expect(label).not.toContain(apiKeyCanary); expect(label.length).toBeGreaterThan(2);
    }
    expect(credentialStatusLabel(config({ provider: 'local' }))).toContain('无需凭据');
    expect(credentialStatusLabel(config())).toContain('不回显');
    expect(credentialStatusLabel(config({ credential_status: 'unreadable' }))).toContain('不可读');
  });
  it.each([
    ['HTTP 200 但普通 ok', { ok: false }], ['假装外部但回退', { fallback_used: true }], ['实际本地合成', { mode: 'local' }],
    ['仅文字', { mode: 'text' }], ['未合成', { synthesized: false }], ['缺音频', { audio_base64: '' }], ['非音频类型', { content_type: 'text/html' }],
    ['缺内容类型', { content_type: null }], ['base64 非字符串', { audio_base64: 123 as never }],
  ] as [string, Partial<TtsSynthesisResult>][])('拒绝伪成功：%s', (_name, patch) => {
    expect(isExternalSynthesisSuccess(success(patch))).toBe(false);
  });
  it('只有校验完全通过的外部真实合成结果才为成功', () => {
    expect(isExternalSynthesisSuccess(success())).toBe(true);
    expect(isExternalSynthesisSuccess(success({ content_type: 'audio/mpeg' }))).toBe(true);
  });
});
