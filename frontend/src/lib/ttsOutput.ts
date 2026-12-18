// 语音播报输出：外部音频与浏览器本地 fallback 共用一个可取消的播放器，防止旧异步结果串播。
import { applyTtsPrefs, clampTtsVolume, isSpeechSupported, listTtsVoices, type TtsPrefs } from './tts';
import { isExternalSynthesisSuccess } from './ttsService';
import type { TtsSynthesisResult } from '@/api/ops/tts';

export type TtsOutputKind = 'audio' | 'local' | 'text' | 'invalid';
export interface TtsOutputCallbacks { onEnded?: () => void; onError?: (message: string) => void }
export interface TtsOutputOptions extends TtsOutputCallbacks { prefs: TtsPrefs; rateMultiplier?: number; volume?: number }

function localErrorText(code: string): string {
  switch (code) {
    case 'not-allowed': return '浏览器阻止了语音播放，请先与页面交互并允许音频后重试';
    case 'audio-busy': return '当前音频设备忙碌，请稍后重试';
    case 'audio-hardware': return '未检测到可用的音频输出设备';
    case 'language-unavailable': return '浏览器语音列表中没有可用的中文语音';
    case 'voice-unavailable': return '所选本地音色不可用，请更换音色或选择自动';
    case 'text-too-long': return '文本过长，无法朗读';
    case 'synthesis-failed': return '本地语音合成失败，请更换音色或使用系统默认语音';
    case 'synthesis-unavailable': return '浏览器本地语音合成当前不可用';
    case 'network': return '本地音色需要网络且当前不可用，请选择离线音色';
    default: return `本地语音播放失败（${code || 'unknown'}）`;
  }
}

/** 只构造已确认成功的后端音频 data URL；不支持的类型或空/畸形 base64 一律拒绝。 */
export function externalAudioDataUrl(result: TtsSynthesisResult): string | null {
  if (!isExternalSynthesisSuccess(result)) return null;
  const mime = result.content_type ?? '';
  const payload = result.audio_base64 ?? '';
  if (!/^audio\/[a-z0-9.+-]+$/i.test(mime)) return null;
  if (!payload || payload.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(payload)) return null;
  return `data:${mime};base64,${payload}`;
}

export class TtsOutput {
  private generation = 0;
  private audio: HTMLAudioElement | null = null;
  private utterance: SpeechSynthesisUtterance | null = null;
  private timer: number | null = null;

  stop(): void {
    this.generation += 1;
    if (this.timer !== null) { window.clearTimeout(this.timer); this.timer = null; }
    if (this.audio) {
      const audio = this.audio; this.audio = null; audio.onended = null; audio.onerror = null;
      try { audio.pause(); } catch { /* ignore */ }
    }
    this.utterance = null;
    try { if (isSpeechSupported()) window.speechSynthesis.cancel(); } catch { /* ignore */ }
  }

  playLocal(text: string, options: TtsOutputOptions): boolean {
    this.stop();
    return this.localInternal(text, options, this.generation);
  }

  /** 同步返回播放路径；onEnded 只在仍为本次有效播放时回调，错误通过 onError 说明。 */
  playResult(result: TtsSynthesisResult, options: TtsOutputOptions): TtsOutputKind {
    this.stop();
    const token = this.generation;
    const content = String(result?.text ?? '').trim();
    if (result?.mode === 'text') return 'text';
    if (result?.mode === 'local') {
      const instruction = result.local_instruction;
      const localText = String(instruction?.text ?? content).trim();
      if (result.synthesized === true) { options.onError?.('服务端返回了不一致的本地语音结果，已停止播放'); return 'invalid'; }
      if (!instruction || instruction.engine !== 'browser_speechSynthesis' || !localText) { options.onError?.('服务端降级结果缺少可播放的本地语音指令'); return 'invalid'; }
      return this.localInternal(localText, options, token) ? 'local' : 'invalid';
    }
    if (result?.mode !== 'external') { options.onError?.('服务端返回了无法识别的语音结果'); return 'invalid'; }
    const url = externalAudioDataUrl(result);
    if (!url) { options.onError?.('外部 TTS 未返回完整且有效的音频，未播放任何声音'); return 'invalid'; }
    let audio: HTMLAudioElement;
    try { audio = new Audio(url); } catch { options.onError?.('浏览器无法创建外部语音音频'); return 'invalid'; }
    this.audio = audio;
    audio.volume = clampTtsVolume(options.volume ?? options.prefs.volume);
    let settled = false;
    const cleanup = () => { if (this.audio === audio) this.audio = null; };
    const end = () => { if (settled || token !== this.generation) return; settled = true; cleanup(); options.onEnded?.(); };
    const fail = (message: string) => { if (settled || token !== this.generation) return; settled = true; cleanup(); options.onError?.(message); };
    audio.onended = end;
    audio.onerror = () => fail('外部 TTS 已返回音频，但浏览器无法解码或播放该音频');
    let syncFailure = false;
    try {
      const playing = audio.play();
      if (playing && typeof playing.catch === 'function') {
        void playing.catch((error: unknown) => {
          const name = (error as { name?: string } | null)?.name;
          fail(name === 'NotAllowedError' ? '浏览器阻止了外部语音音频播放，请点击朗读或与页面交互后重试' : '外部语音音频播放失败，请检查系统输出设备');
        });
      }
    } catch { syncFailure = true; fail('外部语音音频播放失败，请检查浏览器音频权限'); }
    return syncFailure ? 'invalid' : 'audio';
  }

  private localInternal(content: string, options: TtsOutputOptions, token: number): boolean {
    const text = String(content ?? '').trim();
    if (!text) { options.onError?.('播报文本为空，无法朗读'); return false; }
    if (!isSpeechSupported()) { options.onError?.('当前浏览器不支持本地语音合成（speechSynthesis），无法朗读；可使用文字提示或手动标记已读'); return false; }
    try {
      const synth = window.speechSynthesis;
      synth.cancel();
      const utter = new window.SpeechSynthesisUtterance(text);
      const prefs = options.prefs;
      applyTtsPrefs(utter, prefs, listTtsVoices());
      const mult = options.rateMultiplier && Number.isFinite(options.rateMultiplier) ? options.rateMultiplier : 1;
      utter.rate = Math.min(10, Math.max(0.1, utter.rate * mult));
      utter.volume = clampTtsVolume(options.volume ?? prefs.volume);
      this.utterance = utter;
      let finished = false;
      const finish = () => {
        if (finished || token !== this.generation) return; finished = true;
        if (this.timer !== null) { window.clearTimeout(this.timer); this.timer = null; }
        if (this.utterance === utter) this.utterance = null;
        options.onEnded?.();
      };
      const fail = (message: string) => {
        if (finished || token !== this.generation) return; finished = true;
        if (this.timer !== null) { window.clearTimeout(this.timer); this.timer = null; }
        if (this.utterance === utter) this.utterance = null;
        options.onError?.(message);
      };
      utter.onend = finish;
      utter.onerror = (event) => {
        const code = String((event as SpeechSynthesisErrorEvent).error ?? 'unknown');
        if (code === 'interrupted' || code === 'canceled') return;
        fail(localErrorText(code));
      };
      synth.speak(utter);
      // 个别实现不触发 onend：按字数估算兜底，仅对当前有效播放结束一次。
      this.timer = window.setTimeout(finish, Math.min(120_000, Math.max(8_000, text.length * 320)));
      return true;
    } catch { options.onError?.('浏览器本地语音调用失败，请检查音频设备或前往「本地语音偏好」重试'); return false; }
  }
}
