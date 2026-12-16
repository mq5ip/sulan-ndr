// 浏览器本地语音合成（speechSynthesis）偏好与工具：无需配置 TTS 服务器，偏好保存在 localStorage
export const TTS_PREF_KEY = 'tj.ui.tts';
export const TTS_RATE_MIN = 0.7;
export const TTS_RATE_MAX = 1.6;
export const TTS_VOLUME_MIN = 0;
export const TTS_VOLUME_MAX = 1;
export const TTS_PREFS_EVENT = 'tj:tts-prefs';

export interface TtsPrefs {
  /** 选中的语音 voiceURI；空字符串表示自动（优先中文） */
  voiceURI: string;
  rate: number;
  volume: number;
}
export const DEFAULT_TTS_PREFS: TtsPrefs = { voiceURI: '', rate: 1, volume: 1 };

function clampNumber(v: unknown, min: number, max: number, fallback: number): number {
  if (v === null || v === undefined || v === '' || typeof v === 'boolean') return fallback;
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(Math.min(max, Math.max(min, n)) * 100) / 100;
}

/** 解析/归一化偏好；非法或越界值回退默认/夹取范围 */
export function normalizeTtsPrefs(raw: unknown): TtsPrefs {
  let src: Record<string, unknown> = {};
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) src = raw as Record<string, unknown>;
  else if (typeof raw === 'string') {
    try { const parsed = JSON.parse(raw); if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) src = parsed; } catch { /* ignore */ }
  }
  return {
    voiceURI: typeof src.voiceURI === 'string' ? src.voiceURI.slice(0, 300) : '',
    rate: clampNumber(src.rate, TTS_RATE_MIN, TTS_RATE_MAX, DEFAULT_TTS_PREFS.rate),
    volume: clampNumber(src.volume, TTS_VOLUME_MIN, TTS_VOLUME_MAX, DEFAULT_TTS_PREFS.volume),
  };
}

export function readTtsPrefs(): TtsPrefs {
  if (typeof window === 'undefined') return DEFAULT_TTS_PREFS;
  try { return normalizeTtsPrefs(window.localStorage.getItem(TTS_PREF_KEY)); } catch { return DEFAULT_TTS_PREFS; }
}

let currentPrefs: TtsPrefs = readTtsPrefs();
const listeners = new Set<() => void>();

function emit() { listeners.forEach((fn) => { try { fn(); } catch { /* ignore listener error */ } }); }

/** useSyncExternalStore 使用的稳定快照 */
export function getTtsPrefsSnapshot(): TtsPrefs { return currentPrefs; }
export function subscribeTtsPrefs(listener: () => void): () => void { listeners.add(listener); return () => listeners.delete(listener); }

function setCurrent(next: TtsPrefs) { currentPrefs = next; emit(); }

export function writeTtsPrefs(patch: Partial<TtsPrefs>): TtsPrefs {
  const next = normalizeTtsPrefs({ ...currentPrefs, ...patch });
  setCurrent(next);
  if (typeof window !== 'undefined') {
    try { window.localStorage.setItem(TTS_PREF_KEY, JSON.stringify(next)); } catch { /* storage 不可用时仅内存生效 */ }
    try { window.dispatchEvent(new CustomEvent(TTS_PREFS_EVENT, { detail: next })); } catch { /* ignore */ }
  }
  return next;
}

export function resetTtsPrefs(): TtsPrefs { return writeTtsPrefs(DEFAULT_TTS_PREFS); }

/** 重新从 localStorage 读取（跨标签 storage 事件 / 手动同步） */
export function syncTtsPrefsFromStorage(raw?: string | null): TtsPrefs {
  let next: TtsPrefs;
  if (raw === undefined) { next = readTtsPrefs(); }
  else if (raw === null) { next = DEFAULT_TTS_PREFS; }
  else { next = normalizeTtsPrefs(raw); }
  const prev = currentPrefs;
  if (prev.voiceURI !== next.voiceURI || prev.rate !== next.rate || prev.volume !== next.volume) setCurrent(next);
  return next;
}

/** 跨标签页同步：storage 事件源自其它标签页；同标签页由 writeTtsPrefs 直接更新 */
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (e) => {
    if (e.key === TTS_PREF_KEY || e.key === null) syncTtsPrefsFromStorage(e.key === null ? null : e.newValue);
  });
}

export function isSpeechSupported(): boolean {
  return typeof window !== 'undefined' && 'speechSynthesis' in window
    && typeof window.SpeechSynthesisUtterance !== 'undefined';
}

/** 读取浏览器语音列表（对无 speechSynthesis/getVoices 的环境安全） */
export function listTtsVoices(): SpeechSynthesisVoice[] {
  try {
    if (!isSpeechSupported()) return [];
    const list = window.speechSynthesis.getVoices();
    return Array.isArray(list) ? list.slice() : [];
  } catch { return []; }
}

export function isChineseVoice(v: SpeechSynthesisVoice): boolean {
  const lang = String(v.lang ?? '').toLowerCase().replace('_', '-');
  return lang.startsWith('zh');
}

/** 音色排序：中文/zh-CN 在前，其次按语言与名称 */
export function sortVoicesForChinese(voices: SpeechSynthesisVoice[]): SpeechSynthesisVoice[] {
  const score = (v: SpeechSynthesisVoice) => {
    const lang = String(v.lang ?? '').toLowerCase().replace('_', '-');
    if (lang === 'zh-cn' || lang === 'zh-hans-cn') return 0;
    if (lang.startsWith('zh')) return 1;
    return 2;
  };
  return voices.slice().sort((a, b) => score(a) - score(b) || String(a.name ?? '').localeCompare(String(b.name ?? '')));
}

export function pickTtsVoice(prefs: Pick<TtsPrefs, 'voiceURI'>, voices: SpeechSynthesisVoice[]): SpeechSynthesisVoice | null {
  if (!voices.length) return null;
  if (prefs.voiceURI) {
    const exact = voices.find((v) => v.voiceURI === prefs.voiceURI);
    if (exact) return exact;
  }
  const zh = sortVoicesForChinese(voices).filter(isChineseVoice);
  const cn = zh.find((v) => String(v.lang ?? '').toLowerCase().replace('_', '-') === 'zh-cn');
  return cn ?? zh[0] ?? voices[0] ?? null;
}

export function hasChineseVoice(voices: SpeechSynthesisVoice[]): boolean {
  return voices.some(isChineseVoice);
}

export function voiceLabel(v: SpeechSynthesisVoice): string {
  const lang = v.lang ? `（${v.lang}）` : '';
  const suffix = v.default ? ' · 系统默认' : '';
  return `${v.name || '未命名语音'}${lang}${suffix}`;
}

/** 把偏好应用到 utterance（lang 固定为 zh-CN，若无 zh 音色则保留默认系统音色并在调用方提示） */
export function applyTtsPrefs(utterance: SpeechSynthesisUtterance, prefs: TtsPrefs, voices: SpeechSynthesisVoice[]): SpeechSynthesisVoice | null {
  const voice = pickTtsVoice(prefs, voices);
  if (voice) utterance.voice = voice;
  utterance.lang = voice?.lang || 'zh-CN';
  utterance.rate = normalizeTtsPrefs(prefs).rate;
  utterance.volume = normalizeTtsPrefs(prefs).volume;
  utterance.pitch = 1;
  return voice;
}

export function clampTtsRate(v: number): number { return clampNumber(v, TTS_RATE_MIN, TTS_RATE_MAX, 1); }
export function clampTtsVolume(v: number): number { return clampNumber(v, TTS_VOLUME_MIN, TTS_VOLUME_MAX, 1); }
