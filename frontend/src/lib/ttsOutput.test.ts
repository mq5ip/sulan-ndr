import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { TtsSynthesisResult } from '@/api/ops/tts';
import { DEFAULT_TTS_PREFS } from './tts';
import { TtsOutput, externalAudioDataUrl } from './ttsOutput';

class FakeUtterance {
  text: string; lang = ''; voice: SpeechSynthesisVoice | null = null; rate = 1; volume = 1; pitch = 1;
  onend: (() => void) | null = null; onerror: ((event: { error: string }) => void) | null = null;
  constructor(text: string) { this.text = text; utterances.push(this); }
}
class FakeAudio {
  src: string; onended: (() => void) | null = null; onerror: (() => void) | null = null; volume = 1;
  pause = vi.fn(); play = vi.fn(() => Promise.resolve());
  constructor(src: string) { this.src = src; audios.push(this); }
}
let utterances: FakeUtterance[];
let audios: FakeAudio[];
let synth: { getVoices: ReturnType<typeof vi.fn>; speak: ReturnType<typeof vi.fn>; cancel: ReturnType<typeof vi.fn>; addEventListener: ReturnType<typeof vi.fn>; removeEventListener: ReturnType<typeof vi.fn> };
const prefs = { ...DEFAULT_TTS_PREFS, rate: 1.2, volume: 0.4 };
const result = (over: Partial<TtsSynthesisResult> = {}): TtsSynthesisResult => ({
  ok: true, mode: 'external', provider: 'openai_compatible', requested_provider: 'openai_compatible', synthesized: true, fallback_used: false,
  reason: null, audio_base64: 'UklGRg==', content_type: 'audio/wav', bytes: 6, text: '测试播报', ...over,
});
const callbacks = () => ({ prefs, onEnded: vi.fn(), onError: vi.fn() });
beforeEach(() => {
  utterances = []; audios = [];
  synth = { getVoices: vi.fn(() => []), speak: vi.fn(), cancel: vi.fn(), addEventListener: vi.fn(), removeEventListener: vi.fn() };
  vi.stubGlobal('speechSynthesis', synth);
  vi.stubGlobal('SpeechSynthesisUtterance', FakeUtterance);
  vi.stubGlobal('Audio', FakeAudio);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('externalAudioDataUrl 仅构造已确认的音频', () => {
  it('合法外部合成返回 data URL，保留 MIME 与原始 base64', () => {
    expect(externalAudioDataUrl(result())).toBe('data:audio/wav;base64,UklGRg==');
    expect(externalAudioDataUrl(result({ content_type: 'audio/mpeg', audio_base64: 'SUQz' }))).toBe('data:audio/mpeg;base64,SUQz');
    expect(externalAudioDataUrl(result({ content_type: 'audio/x-wav' }))).toBe('data:audio/x-wav;base64,UklGRg==');
  });
  it.each([
    ['未成功/回退', { fallback_used: true }], ['缺音频', { audio_base64: null }], ['空音频', { audio_base64: '' }], ['非字符串', { audio_base64: 123 as never }],
    ['错误 MIME', { content_type: 'image/png' }], ['空子类型', { content_type: 'audio/' }], ['带参数 MIME', { content_type: 'audio/wav; charset=x' }],
    ['类型注入', { content_type: 'audio/wav;x=data:text/html' }], ['缺类型', { content_type: null }],
  ] as [string, Partial<TtsSynthesisResult>][])('拒绝不是完整外部音频的响应：%s', (_name, patch) => {
    expect(externalAudioDataUrl(result(patch))).toBeNull();
  });
  it.each(['abc', 'ab$c', '====', 'A===', 'UklGRg=', 'UklGRg==\n', 'UklGRg==notbase64'])('拒绝畸形/未对齐 base64：%j', (audio_base64) => {
    expect(externalAudioDataUrl(result({ audio_base64 }))).toBeNull();
  });
});

describe('TtsOutput 外部音频播放', () => {
  it('只播放校验通过的 data URL，使用显式音量并只结束一次', () => {
    const output = new TtsOutput(); const cb = callbacks();
    expect(output.playResult(result(), { ...cb, volume: 0.75 })).toBe('audio');
    expect(audios[0].src).toBe('data:audio/wav;base64,UklGRg==');
    expect(audios[0].volume).toBe(0.75);
    expect(audios[0].play).toHaveBeenCalledTimes(1);
    expect(cb.onEnded).not.toHaveBeenCalled();
    audios[0].onended?.(); audios[0].onended?.();
    expect(cb.onEnded).toHaveBeenCalledTimes(1); expect(cb.onError).not.toHaveBeenCalled();
  });
  it('未指定音量时取偏好并夹取，停止仅暂停当前音频并移除回调', () => {
    const output = new TtsOutput(); const cb = callbacks();
    output.playResult(result(), cb); expect(audios[0].volume).toBe(0.4);
    output.playResult(result(), { ...cb, volume: 9 }); expect(audios[1].volume).toBe(1);
    const first = audios[0]; const second = audios[1];
    expect(first.pause).toHaveBeenCalledTimes(1); expect(second.pause).not.toHaveBeenCalled();
    output.stop(); expect(second.pause).toHaveBeenCalledTimes(1);
    second.onended?.(); second.onerror?.();
    expect(cb.onEnded).not.toHaveBeenCalled(); expect(cb.onError).not.toHaveBeenCalled();
  });
  it('解码失败/播放 Promise 被自动播放策略或设备拒绝时给出不同原因', async () => {
    const output = new TtsOutput(); let cb = callbacks(); output.playResult(result(), cb); audios[0].onerror?.();
    expect(cb.onError).toHaveBeenCalledWith(expect.stringContaining('无法解码或播放')); expect(cb.onEnded).not.toHaveBeenCalled();
    cb = callbacks(); vi.stubGlobal('Audio', class extends FakeAudio { override play = vi.fn(() => Promise.reject(Object.assign(new Error('blocked'), { name: 'NotAllowedError' }))); });
    expect(output.playResult(result(), cb)).toBe('audio'); await Promise.resolve(); await Promise.resolve();
    expect(cb.onError).toHaveBeenCalledWith(expect.stringContaining('点击朗读或与页面交互'));
    cb = callbacks(); vi.stubGlobal('Audio', class extends FakeAudio { override play = vi.fn(() => Promise.reject(new Error('device'))); });
    expect(output.playResult(result(), cb)).toBe('audio'); await Promise.resolve(); await Promise.resolve();
    expect(cb.onError).toHaveBeenCalledWith(expect.stringContaining('系统输出设备')); expect(cb.onEnded).not.toHaveBeenCalled();
  });
  it('同步 play 抛错或构造 Audio 抛错时返回无效并报错，不假称正在播放', () => {
    const output = new TtsOutput(); let cb = callbacks(); audios = [];
    vi.stubGlobal('Audio', function () { throw new Error('ctor'); });
    expect(output.playResult(result(), cb)).toBe('invalid'); expect(cb.onError).toHaveBeenCalledWith(expect.stringContaining('无法创建'));
    cb = callbacks(); audios = [];
    vi.stubGlobal('Audio', class extends FakeAudio { override play = vi.fn(() => { throw new Error('sync'); }); });
    expect(output.playResult(result(), cb)).toBe('invalid');
    expect(cb.onError).toHaveBeenCalledWith(expect.stringContaining('浏览器音频权限'));
  });
  it('旧音频异步成功/失败回调不污染新播放；本地降级也取消前一个外部音频', () => {
    const output = new TtsOutput(); const old = callbacks(); const next = callbacks();
    output.playResult(result(), old); const stalePlay = audios[0].play; const stale = audios[0];
    expect(output.playResult(result({ mode: 'local', synthesized: false, audio_base64: null, local_instruction: { engine: 'browser_speechSynthesis', text: '本地回退', rate: 1 } }), next)).toBe('local');
    expect(stale.pause).toHaveBeenCalledTimes(1);
    stale.onended?.(); stale.onerror?.(); expect(old.onEnded).not.toHaveBeenCalled(); expect(old.onError).not.toHaveBeenCalled();
    utterances[0].onend?.(); expect(next.onEnded).toHaveBeenCalledTimes(1); expect(old.onEnded).not.toHaveBeenCalled();
    expect(stalePlay).toHaveBeenCalledTimes(1);
  });
  it('非法外部/未知模式/畸形本地指令都报错且不创建音频、不调用语音合成', () => {
    const output = new TtsOutput();
    const malformed = [
      result({ audio_base64: '%%%' }), result({ content_type: 'audio/' }), result({ mode: 'unknown' as never }), result({ mode: undefined as never }),
      result({ mode: 'local', synthesized: true, local_instruction: { engine: 'browser_speechSynthesis', text: 'x', rate: 1 } }),
      result({ mode: 'local', synthesized: false, text: '仅正文', local_instruction: null }),
      result({ mode: 'local', synthesized: false, local_instruction: { engine: 'unknown' as never, text: 'x', rate: 1 } }),
      result({ mode: 'local', synthesized: false, text: '   ', local_instruction: { engine: 'browser_speechSynthesis', text: '   ', rate: 1 } }),
    ];
    for (const item of malformed) { const cb = callbacks(); expect(output.playResult(item, cb)).toBe('invalid'); expect(cb.onError).toHaveBeenCalledTimes(1); }
    expect(audios).toHaveLength(0); expect(utterances).toHaveLength(0); expect(synth.speak).not.toHaveBeenCalled();
    const cb = callbacks(); expect(output.playResult(result({ mode: 'text', synthesized: false, audio_base64: null }), cb)).toBe('text');
    expect(cb.onError).not.toHaveBeenCalled(); expect(cb.onEnded).not.toHaveBeenCalled(); expect(synth.speak).not.toHaveBeenCalled();
  });
});

describe('TtsOutput 本地回退与取消竞态', () => {
  it('本地降级朗读指令优先于正文，应用偏好声速并只结束一次', () => {
    const output = new TtsOutput(); const cb = callbacks();
    const res = result({ mode: 'local', synthesized: false, audio_base64: null, text: '仅作摘要', local_instruction: { engine: 'browser_speechSynthesis', text: '  服务端本地朗读文本  ', rate: 1 } });
    expect(output.playResult(res, { ...cb, rateMultiplier: 1.5, volume: 2 })).toBe('local');
    expect(utterances).toHaveLength(1); expect(utterances[0].text).toBe('服务端本地朗读文本');
    expect(utterances[0].lang).toBe('zh-CN'); expect(utterances[0].rate).toBeCloseTo(1.8); expect(utterances[0].volume).toBe(1);
    expect(synth.speak).toHaveBeenCalledWith(utterances[0]);
    utterances[0].onend?.(); utterances[0].onend?.(); expect(cb.onEnded).toHaveBeenCalledTimes(1); expect(cb.onError).not.toHaveBeenCalled();
  });
  it('本地播放器映射取消/设备/语音错误；interrupted/canceled 忽略且仍可正常结束', () => {
    for (const [code, text] of [['not-allowed', '阻止'], ['audio-busy', '忙碌'], ['audio-hardware', '输出设备'], ['language-unavailable', '中文语音'], ['voice-unavailable', '音色不可用'], ['text-too-long', '文本过长'], ['synthesis-failed', '合成失败'], ['synthesis-unavailable', '当前不可用'], ['network', '需要网络'], ['weird', 'weird']]) {
      const output = new TtsOutput(); const cb = callbacks(); expect(output.playResult(result({ mode: 'local', synthesized: false, local_instruction: { engine: 'browser_speechSynthesis', text: '本地', rate: 1 } }), cb)).toBe('local');
      utterances[utterances.length - 1].onerror?.({ error: code }); utterances[utterances.length - 1].onerror?.({ error: code });
      expect(cb.onError).toHaveBeenCalledTimes(1); expect(cb.onError.mock.calls[0][0]).toContain(text); expect(cb.onEnded).not.toHaveBeenCalled();
    }
    const output = new TtsOutput(); const cb = callbacks(); output.playResult(result({ mode: 'local', synthesized: false, local_instruction: { engine: 'browser_speechSynthesis', text: '本地', rate: 1 } }), cb);
    const latest = utterances[utterances.length - 1];
    latest.onerror?.({ error: 'canceled' }); latest.onerror?.({ error: 'interrupted' }); expect(cb.onError).not.toHaveBeenCalled();
    latest.onend?.(); expect(cb.onEnded).toHaveBeenCalledTimes(1);
  });
  it('无 onend 时最小 8 秒/按字数 320ms 兜底；新播放、stop 清除旧计时且旧 utterance 不可串播', () => {
    vi.useFakeTimers(); const output = new TtsOutput(); const first = callbacks();
    expect(output.playLocal('短', first)).toBe(true);
    vi.advanceTimersByTime(7999); expect(first.onEnded).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1); expect(first.onEnded).toHaveBeenCalledTimes(1);
    const second = callbacks(); const old = utterances[0]; expect(output.playLocal('长'.repeat(100), second)).toBe(true);
    vi.advanceTimersByTime(31999); expect(second.onEnded).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1); expect(second.onEnded).toHaveBeenCalledTimes(1);
    const third = callbacks(); const fourth = callbacks(); output.playLocal('第三', third); const thirdUtterance = utterances[utterances.length - 1];
    output.playLocal('第四', fourth); thirdUtterance.onend?.(); thirdUtterance.onerror?.({ error: 'audio-busy' }); expect(third.onEnded).not.toHaveBeenCalled(); expect(third.onError).not.toHaveBeenCalled();
    output.stop(); vi.advanceTimersByTime(120000); fourth.onEnded.mockClear(); expect(fourth.onEnded).not.toHaveBeenCalled(); expect(synth.cancel).toHaveBeenCalled();
  });
  it('本地异常与浏览器不支持均回调错误且不抛出异常', () => {
    const output = new TtsOutput(); const first = callbacks(); synth.speak.mockImplementationOnce(() => { throw new Error('device'); });
    expect(output.playLocal('测试', first)).toBe(false); expect(first.onError).toHaveBeenCalledWith(expect.stringContaining('本地语音调用失败'));
    Reflect.deleteProperty(window, 'speechSynthesis'); Reflect.deleteProperty(window, 'SpeechSynthesisUtterance'); const second = callbacks();
    expect(output.playLocal('测试', second)).toBe(false); expect(second.onError).toHaveBeenCalledWith(expect.stringContaining('不支持本地语音合成'));
  });
});
