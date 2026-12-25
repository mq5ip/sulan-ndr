import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_TTS_PREFS, TTS_PREF_KEY, TTS_PREFS_EVENT, TTS_RATE_MAX, TTS_RATE_MIN, applyTtsPrefs, clampTtsRate,
  clampTtsVolume, getTtsPrefsSnapshot, hasChineseVoice, isSpeechSupported, normalizeTtsPrefs, pickTtsVoice,
  readTtsPrefs, resetTtsPrefs, sanitizeSpeechText, sortVoicesForChinese, subscribeTtsPrefs, syncTtsPrefsFromStorage, voiceLabel, writeTtsPrefs,
} from './tts';

function voice(name: string, lang: string, voiceURI = name, isDefault = false): SpeechSynthesisVoice {
  return { name, lang, voiceURI, default: isDefault, localService: true } as unknown as SpeechSynthesisVoice;
}
const zhCN = voice('Microsoft Xiaoxiao', 'zh-CN', 'xiaoxiao');
const zhTW = voice('Microsoft Yunjhe', 'zh-TW', 'yunjhe');
const enUS = voice('Microsoft David', 'en-US', 'david');

describe('本地语音偏好归一化', () => {
  it('非法输入回退默认值', () => {
    expect(normalizeTtsPrefs(null)).toEqual(DEFAULT_TTS_PREFS);
    expect(normalizeTtsPrefs('{bad json')).toEqual(DEFAULT_TTS_PREFS);
    expect(normalizeTtsPrefs([1, 2])).toEqual(DEFAULT_TTS_PREFS);
    expect(normalizeTtsPrefs({ voiceURI: 123, rate: 'x', volume: null })).toEqual(DEFAULT_TTS_PREFS);
  });
  it('语速/音量越界夹取并保留两位小数', () => {
    expect(normalizeTtsPrefs({ rate: 99, volume: 5 })).toEqual({ voiceURI: '', rate: TTS_RATE_MAX, volume: 1 });
    expect(normalizeTtsPrefs({ rate: 0.1, volume: -2 })).toEqual({ voiceURI: '', rate: TTS_RATE_MIN, volume: 0 });
    expect(normalizeTtsPrefs({ rate: 1.2345, volume: 0.567 })).toEqual({ voiceURI: '', rate: 1.23, volume: 0.57 });
    expect(clampTtsRate(Number.NaN)).toBe(1);
    expect(clampTtsVolume(-0.5)).toBe(0);
  });
  it('接受 JSON 字符串并截断超长 voiceURI', () => {
    const r = normalizeTtsPrefs(JSON.stringify({ voiceURI: 'v'.repeat(400), rate: 1.2, volume: 0.4 }));
    expect(r.rate).toBe(1.2);
    expect(r.volume).toBe(0.4);
    expect(r.voiceURI).toHaveLength(300);
  });
});

describe('本地语音偏好持久化与订阅', () => {
  beforeEach(() => {
    window.localStorage.clear();
    syncTtsPrefsFromStorage(null);
  });
  it('writeTtsPrefs 写 localStorage、更新快照并广播事件/通知订阅者', () => {
    const listener = vi.fn();
    const eventSpy = vi.fn();
    const unsubscribe = subscribeTtsPrefs(listener);
    window.addEventListener(TTS_PREFS_EVENT, eventSpy);
    const next = writeTtsPrefs({ voiceURI: 'xiaoxiao', rate: 1.4 });
    expect(next).toEqual({ voiceURI: 'xiaoxiao', rate: 1.4, volume: 1 });
    expect(getTtsPrefsSnapshot()).toEqual(next);
    expect(JSON.parse(window.localStorage.getItem(TTS_PREF_KEY) || '{}')).toEqual(next);
    expect(JSON.parse(readTtsPrefs() ? JSON.stringify(readTtsPrefs()) : '{}')).toEqual(next);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(eventSpy).toHaveBeenCalledTimes(1);
    unsubscribe();
    window.removeEventListener(TTS_PREFS_EVENT, eventSpy);
  });
  it('resetTtsPrefs 恢复默认并持久化', () => {
    writeTtsPrefs({ voiceURI: 'david', rate: 0.7, volume: 0.2 });
    expect(resetTtsPrefs()).toEqual(DEFAULT_TTS_PREFS);
    expect(JSON.parse(window.localStorage.getItem(TTS_PREF_KEY) || '{}')).toEqual(DEFAULT_TTS_PREFS);
  });
  it('syncTtsPrefsFromStorage 接受原始字符串/null，并响应跨标签 storage 事件', () => {
    const r = syncTtsPrefsFromStorage(JSON.stringify({ voiceURI: 'yunjhe', rate: 1.6, volume: 0.5 }));
    expect(r).toEqual({ voiceURI: 'yunjhe', rate: 1.6, volume: 0.5 });
    expect(getTtsPrefsSnapshot()).toEqual(r);
    expect(syncTtsPrefsFromStorage(null)).toEqual(DEFAULT_TTS_PREFS);
    const event = new StorageEvent('storage', { key: TTS_PREF_KEY, newValue: JSON.stringify({ voiceURI: 'david', rate: 0.9, volume: 0.7 }) });
    window.dispatchEvent(event);
    expect(getTtsPrefsSnapshot()).toEqual({ voiceURI: 'david', rate: 0.9, volume: 0.7 });
    window.dispatchEvent(new StorageEvent('storage', { key: 'other.key', newValue: 'x' }));
    expect(getTtsPrefsSnapshot()).toEqual({ voiceURI: 'david', rate: 0.9, volume: 0.7 });
  });
});

describe('浏览器语音能力与音色选择', () => {
  it('无 speechSynthesis 时安全降级', () => {
    expect(isSpeechSupported()).toBe(false);
    expect(() => pickTtsVoice(DEFAULT_TTS_PREFS, [])).not.toThrow();
    expect(pickTtsVoice(DEFAULT_TTS_PREFS, [])).toBeNull();
  });
  it('自动模式优先 zh-CN，其次其它中文，再回退任意音色', () => {
    expect(pickTtsVoice({ voiceURI: '' }, [enUS, zhTW, zhCN])?.voiceURI).toBe('xiaoxiao');
    expect(pickTtsVoice({ voiceURI: '' }, [enUS, zhTW])?.voiceURI).toBe('yunjhe');
    expect(pickTtsVoice({ voiceURI: '' }, [enUS])?.voiceURI).toBe('david');
    expect(pickTtsVoice({ voiceURI: 'david' }, [enUS, zhCN])?.voiceURI).toBe('david');
    expect(pickTtsVoice({ voiceURI: 'missing' }, [enUS, zhCN])?.voiceURI).toBe('xiaoxiao');
  });
  it('自动模式优先自然拟人中文音色（Natural/Online 优先于机械音色）', () => {
    const natural = voice('Microsoft Xiaoxiao Online (Natural) - Chinese (Mainland)', 'zh-CN', 'natural-xiaoxiao');
    const robotic = voice('Microsoft Huihui - Chinese (Simplified)', 'zh-CN', 'huihui');
    const espeak = voice('Chinese (Mandarin) espeak', 'zh-CN', 'espeak');
    expect(pickTtsVoice({ voiceURI: '' }, [espeak, robotic, natural])?.voiceURI).toBe('natural-xiaoxiao');
    expect(sortVoicesForChinese([espeak, robotic, natural]).map((v) => v.voiceURI)).toEqual(['natural-xiaoxiao', 'huihui', 'espeak']);
    const yunxi = voice('Microsoft Yunxi Online (Natural) - Chinese (Mainland)', 'zh-CN', 'natural-yunxi');
    expect(pickTtsVoice({ voiceURI: '' }, [robotic, yunxi])?.voiceURI).toBe('natural-yunxi');
  });
  it('sanitizeSpeechText 去除表情符号、前置英文标签与 Markdown 标记', () => {
    expect(sanitizeSpeechText('⚠️ 发现高危告警 🔥')).toBe('发现高危告警');
    expect(sanitizeSpeechText('[IDS] 🚨 SSH 暴力破解')).toBe('SSH 暴力破解');
    expect(sanitizeSpeechText('【AV】**恶意文件** ✅')).toBe('恶意文件');
    expect(sanitizeSpeechText('发现严重告警：勒索软件外联，来源地址 1.2.3.4')).toBe('发现严重告警：勒索软件外联，来源地址 1.2.3.4');
    expect(sanitizeSpeechText('   ')).toBe('');
  });
  it('中文音色识别/排序/标签', () => {
    expect(hasChineseVoice([enUS])).toBe(false);
    expect(hasChineseVoice([enUS, zhTW])).toBe(true);
    expect(sortVoicesForChinese([enUS, zhTW, zhCN]).map((v) => v.voiceURI)).toEqual(['xiaoxiao', 'yunjhe', 'david']);
    expect(voiceLabel(zhCN)).toBe('Microsoft Xiaoxiao（zh-CN）');
    expect(voiceLabel(voice('A', '', 'a', true))).toBe('A · 系统默认');
  });
  it('applyTtsPrefs 写入 voice/lang/rate/volume/pitch 并做范围归一', () => {
    const utter = { voice: null as SpeechSynthesisVoice | null, lang: '', rate: 0, volume: 2, pitch: 0 } as unknown as SpeechSynthesisUtterance;
    const chosen = applyTtsPrefs(utter, { voiceURI: 'xiaoxiao', rate: 9, volume: -1 }, [zhCN, enUS]);
    expect(chosen?.voiceURI).toBe('xiaoxiao');
    expect(utter.voice).toBe(zhCN);
    expect(utter.lang).toBe('zh-CN');
    expect(utter.rate).toBe(TTS_RATE_MAX);
    expect(utter.volume).toBe(0);
    expect(utter.pitch).toBe(1);
    const noVoice = { lang: '', rate: 0, volume: 0, pitch: 0 } as unknown as SpeechSynthesisUtterance;
    expect(applyTtsPrefs(noVoice, { voiceURI: '', rate: 1.2, volume: 0.6 }, [])).toBeNull();
    expect(noVoice.lang).toBe('zh-CN');
    expect(noVoice.rate).toBe(1.2);
  });
});
