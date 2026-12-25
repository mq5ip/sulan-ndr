// 本地语音合成 Hook：枚举浏览器音色、共享偏好（tj.ui.tts）、试听与降级提示
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import {
  DEFAULT_TTS_PREFS, applyTtsPrefs, clampTtsRate, clampTtsVolume, getTtsPrefsSnapshot, hasChineseVoice,
  isChineseVoice, isSpeechSupported, listTtsVoices, sanitizeSpeechText, sortVoicesForChinese, subscribeTtsPrefs, writeTtsPrefs,
  type TtsPrefs,
} from '@/lib/tts';

export interface SpeakOptions {
  onStart?: () => void;
  onEnd?: () => void;
  onError?: (message: string) => void;
  /** 在偏好语速基础上乘以该系数（如紧急广播略快） */
  rateMultiplier?: number;
  /** 是否先取消当前正在播放的语音（默认 true） */
  cancelCurrent?: boolean;
}

export interface UseLocalTtsResult {
  supported: boolean;
  /** 已按中文优先排序的语音列表 */
  voices: SpeechSynthesisVoice[];
  chineseVoices: SpeechSynthesisVoice[];
  hasChinese: boolean;
  prefs: TtsPrefs;
  setPrefs: (patch: Partial<TtsPrefs>) => void;
  setVoiceURI: (voiceURI: string) => void;
  setRate: (rate: number) => void;
  setVolume: (volume: number) => void;
  speaking: boolean;
  error: string | null;
  clearError: () => void;
  refreshVoices: () => void;
  /** 使用当前偏好朗读文本；返回是否已成功交给浏览器 */
  speak: (text: string, options?: SpeakOptions) => boolean;
  /** 取消全部播放（含其它组件发起的朗读） */
  stop: () => void;
  /** 使用偏好试听固定示例文本 */
  preview: (text?: string, options?: SpeakOptions) => boolean;
}

export const TTS_PREVIEW_TEXT = '溯澜 NDR 语音播报测试';

function speechErrorMessage(code: string): string {
  switch (code) {
    case 'not-allowed': return '浏览器阻止了语音播放，请先在页面上点击/交互并允许音频播放后重试';
    case 'audio-busy': return '当前音频设备忙碌，请稍后重试';
    case 'audio-hardware': return '未检测到可用的音频输出设备';
    case 'language-unavailable': return '浏览器语音列表中没有可用的中文语音';
    case 'voice-unavailable': return '所选语音当前不可用，请更换音色或选择自动';
    case 'text-too-long': return '文本过长，无法朗读';
    case 'synthesis-failed': return '语音合成失败，请尝试更换音色或使用系统默认语音';
    case 'synthesis-unavailable': return '浏览器语音合成服务当前不可用';
    case 'network': return '语音合成需要网络且当前不可用，请选择本地音色';
    default: return `语音播放失败（${code || 'unknown'}）`;
  }
}

export function useLocalTts(): UseLocalTtsResult {
  const supported = useMemo(() => isSpeechSupported(), []);
  const prefs = useSyncExternalStore(subscribeTtsPrefs, getTtsPrefsSnapshot, () => DEFAULT_TTS_PREFS);
  const [voices, setVoices] = useState<SpeechSynthesisVoice[]>(() => sortVoicesForChinese(listTtsVoices()));
  const [speaking, setSpeaking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const utteranceRef = useRef<SpeechSynthesisUtterance | null>(null);

  const refreshVoices = useCallback(() => {
    setVoices(sortVoicesForChinese(listTtsVoices()));
  }, []);

  useEffect(() => {
    if (!supported) return;
    refreshVoices();
    const synth = window.speechSynthesis;
    try { synth.addEventListener?.('voiceschanged', refreshVoices); } catch { /* 老浏览器无 addEventListener */ }
    // Chrome 首帧 getVoices 可能为空，稍后异步到来
    const timers: number[] = [];
    if (typeof window !== 'undefined' && typeof window.setTimeout === 'function') {
      timers.push(window.setTimeout(refreshVoices, 150));
      timers.push(window.setTimeout(refreshVoices, 600));
    }
    return () => {
      timers.forEach((t) => window.clearTimeout(t));
      try { synth.removeEventListener?.('voiceschanged', refreshVoices); } catch { /* ignore */ }
    };
  }, [supported, refreshVoices]);

  const chineseVoices = useMemo(() => voices.filter(isChineseVoice), [voices]);
  const hasChinese = useMemo(() => hasChineseVoice(voices), [voices]);

  const setPrefs = useCallback((patch: Partial<TtsPrefs>) => {
    writeTtsPrefs(patch);
  }, []);
  const setVoiceURI = useCallback((voiceURI: string) => setPrefs({ voiceURI }), [setPrefs]);
  const setRate = useCallback((rate: number) => setPrefs({ rate: clampTtsRate(rate) }), [setPrefs]);
  const setVolume = useCallback((volume: number) => setPrefs({ volume: clampTtsVolume(volume) }), [setPrefs]);

  const stop = useCallback(() => {
    try {
      if (isSpeechSupported()) window.speechSynthesis.cancel();
    } catch { /* ignore */ }
    utteranceRef.current = null;
    setSpeaking(false);
  }, []);

  const speak = useCallback((text: string, options: SpeakOptions = {}): boolean => {
    const content = sanitizeSpeechText(String(text ?? ''));
    if (!content) return false;
    if (!isSpeechSupported()) {
      const msg = '当前浏览器不支持本地语音合成（speechSynthesis），请使用 Chrome / Edge 等现代浏览器';
      setError(msg);
      options.onError?.(msg);
      return false;
    }
    try {
      const synth = window.speechSynthesis;
      const liveVoices = sortVoicesForChinese(listTtsVoices());
      if (liveVoices.length && liveVoices.length !== voices.length) setVoices(liveVoices);
      if (options.cancelCurrent !== false) {
        try { synth.cancel(); } catch { /* ignore */ }
      }
      const utterance = new window.SpeechSynthesisUtterance(content);
      const voice = applyTtsPrefs(utterance, prefs, liveVoices);
      if (options.rateMultiplier && Number.isFinite(options.rateMultiplier)) {
        utterance.rate = clampTtsRate(utterance.rate * options.rateMultiplier);
      }
      let finished = false;
      utterance.onstart = () => { finished = false; setSpeaking(true); setError(null); options.onStart?.(); };
      utterance.onend = () => { if (finished) return; finished = true; if (utteranceRef.current === utterance) utteranceRef.current = null; setSpeaking(false); options.onEnd?.(); };
      utterance.onerror = (ev) => {
        const code = String((ev as SpeechSynthesisErrorEvent)?.error ?? '');
        if (code === 'interrupted' || code === 'canceled') return;
        if (finished) return;
        finished = true;
        if (utteranceRef.current === utterance) utteranceRef.current = null;
        const msg = speechErrorMessage(code);
        setSpeaking(false);
        setError(msg);
        options.onError?.(msg);
      };
      utteranceRef.current = utterance;
      if (!voice && liveVoices.length > 0) {
        // 有语音列表但无中文音色：仍使用系统默认音色播放，并给出明确降级提示
        setError('未检测到中文语音，已使用系统默认音色朗读；可在本地语音设置中安装/选择中文音色');
      }
      synth.speak(utterance);
      return true;
    } catch (e) {
      const msg = `本地语音不可用：${e instanceof Error ? e.message : String(e)}`;
      setError(msg);
      options.onError?.(msg);
      return false;
    }
  }, [prefs, voices.length]);

  const preview = useCallback((text: string = TTS_PREVIEW_TEXT, options: SpeakOptions = {}) => speak(text, options), [speak]);
  const clearError = useCallback(() => setError(null), []);

  return {
    supported, voices, chineseVoices, hasChinese, prefs, setPrefs, setVoiceURI, setRate, setVolume,
    speaking, error, clearError, refreshVoices, speak, stop, preview,
  };
}

/** 不依赖 React 的快捷朗读（供屏幕大屏 hook 在非组件上下文中复用偏好） */
export function speakWithLocalTts(text: string, options: SpeakOptions & { prefs?: TtsPrefs } = {}): boolean {
  const content = sanitizeSpeechText(String(text ?? ''));
  if (!content || !isSpeechSupported()) return false;
  try {
    const synth = window.speechSynthesis;
    const prefs = options.prefs ?? getTtsPrefsSnapshot();
    const utterance = new window.SpeechSynthesisUtterance(content);
    applyTtsPrefs(utterance, prefs, listTtsVoices());
    if (options.rateMultiplier && Number.isFinite(options.rateMultiplier)) utterance.rate = clampTtsRate(utterance.rate * options.rateMultiplier);
    if (options.onStart) utterance.onstart = () => options.onStart?.();
    if (options.onEnd) utterance.onend = () => options.onEnd?.();
    if (options.onError) utterance.onerror = (ev) => {
      const code = String((ev as SpeechSynthesisErrorEvent)?.error ?? '');
      if (code !== 'interrupted' && code !== 'canceled') options.onError?.(speechErrorMessage(code));
    };
    synth.speak(utterance);
    return true;
  } catch {
    return false;
  }
}
