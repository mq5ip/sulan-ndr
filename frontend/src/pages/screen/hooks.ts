import { useCallback, useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { broadcastsApi } from '@/api/alerts';
import { useSystemInfo } from '@/hooks/useSystemInfo';
import { useWsEvent } from '@/realtime/hooks';
import type { WsEvent } from '@/realtime/ws';
import type { BroadcastOut } from '@/types/api';
import { SCREEN_WINDOWS, type ScreenWindow } from '@/types/screen';
import { useAppearanceStore } from '@/stores/appearance';
import { isSpeechSupported } from '@/lib/tts';
import { speakWithLocalTts } from '@/hooks/useLocalTts';

/** 大屏订阅的 WS 事件：告警/事件/攻击链/播报/探针/采集/统计 tick */
export const SCREEN_LIVE_EVENT_TYPES = [
  'alert.created',
  'alert.updated',
  'incident.created',
  'incident.updated',
  'incident.timeline',
  'attack_chain.updated',
  'broadcast.created',
  'broadcast.updated',
  'probe.status',
  'capture.status',
  'stats.tick',
];

/** URL 状态的时间窗（默认实时；非默认窗口写入 ?window=...）；非法值回落默认；写回时使用 replace 避免污染历史 */
export function useScreenWindow(fallback: ScreenWindow = 'realtime'): [ScreenWindow, (next: ScreenWindow) => void] {
  const [sp, setSp] = useSearchParams();
  const raw = sp.get('window');
  const value = (SCREEN_WINDOWS.some((w) => w.key === raw) ? raw : fallback) as ScreenWindow;
  const setValue = useCallback(
    (next: ScreenWindow) => {
      setSp(
        (prev) => {
          const n = new URLSearchParams(prev);
          if (next === fallback) n.delete('window');
          else n.set('window', next);
          return n;
        },
        { replace: true },
      );
    },
    [setSp, fallback],
  );
  return [value, setValue];
}

/** 每秒跳动的本地时钟（毫秒），用于数据新鲜度「距今 x 秒」展示。 */
export function useNowTick(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

export interface ScreenLiveOptions {
  /** 失效的 queryKey 前缀（默认 ['screen']） */
  prefixes?: string[];
  /** 订阅的事件类型（默认 SCREEN_LIVE_EVENT_TYPES） */
  types?: string[];
  enabled?: boolean;
  /**
   * 当前屏幕时间窗。仅实时窗口（默认/未传保持既有行为）在 WS 事件后失效查询；
   * 非实时窗口仍触发 onEvent，但不做 WS 失效，避免 24h 等历史窗口被推送拉成高频刷新（轮询按既有低频逻辑）。
   */
  window?: ScreenWindow;
  /** 事件到达时的即时回调（如把新告警插入本地流） */
  onEvent?: (event: WsEvent) => void;
}

/**
 * 大屏实时联动：订阅 WS 事件 → 合并 600ms 窗口后失效 ['screen', ...] 查询。
 * 查询 key 必须以 'screen' 开头；15s 软刷新由 ScreenLayout 兜底。
 */
export function useScreenLive(options: ScreenLiveOptions = {}): void {
  const { prefixes = ['screen'], types = SCREEN_LIVE_EVENT_TYPES, enabled = true, onEvent, window: liveWindow } = options;
  const qc = useQueryClient();
  const timerRef = useRef<number | null>(null);
  const pendingRef = useRef<Set<string>>(new Set());
  const prefixKey = prefixes.join('|');
  const windowRef = useRef<ScreenWindow | undefined>(liveWindow);
  windowRef.current = liveWindow;

  useWsEvent(enabled ? types : [], (event) => {
    onEvent?.(event);
    // 非实时窗口：保留即时回调，但不失效查询（T78：切到 24h 等历史窗口后不再被 WS 推送拉成 3–5s 高频刷新）
    if (windowRef.current !== undefined && windowRef.current !== 'realtime') return;
    for (const p of prefixKey.split('|')) pendingRef.current.add(p);
    if (timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      const list = Array.from(pendingRef.current);
      pendingRef.current.clear();
      if (list.length === 0) return;
      // 合并窗口内切换到了非实时窗口时，放弃这次 WS 失效，避免把刚切好的历史窗口立刻再拉一遍
      if (windowRef.current !== undefined && windowRef.current !== 'realtime') return;
      void qc.invalidateQueries({
        predicate: (q) => list.includes(String(q.queryKey[0] ?? '')),
      });
    }, 600);
  });

  useEffect(
    () => () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      pendingRef.current.clear();
    },
    [],
  );
}

/** 是否偏好减少动效（系统偏好或外观设置中的"减少动效"任一开启） */
export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  const appearanceReduced = useAppearanceStore((s) => s.effectiveReduceMotion);
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const update = () => setReduced(Boolean(mq.matches));
    update();
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', update);
      return () => mq.removeEventListener('change', update);
    }
    return undefined;
  }, []);
  return reduced || appearanceReduced;
}

const TTS_PREF_KEY = 'tj.screen.tts.enabled';

function readTtsPref(): boolean {
  try {
    return window.localStorage.getItem(TTS_PREF_KEY) === '1';
  } catch {
    return false;
  }
}

function writeTtsPref(on: boolean): void {
  try {
    window.localStorage.setItem(TTS_PREF_KEY, on ? '1' : '0');
  } catch {
    /* localStorage 不可用时忽略 */
  }
}

export interface ScreenTtsState {
  /** 系统设置是否启用语音播报（features.tts_enabled） */
  available: boolean;
  /** 浏览器是否支持 Web Speech API */
  supported: boolean;
  /** 当前是否实际开启播报 */
  enabled: boolean;
  toggle: () => void;
  speaking: boolean;
  pendingCount: number;
  lastSpokenAt: number | null;
}

/**
 * 大屏语音播报：消费 GET /broadcasts/queue（仅 pending/queued 且未过期/已到点）。
 * - 开启后首次拉取只登记已有广播为基线，不回放历史；之后新广播通过 Web Speech API 播报。
 * - 已播报 id 记入内存集合避免 15s 软刷新 / WS 失效导致重复播报。
 * - 系统 features.tts_enabled=false 或浏览器不支持时开关禁用。
 */
export function useScreenTts(): ScreenTtsState {
  const { ttsEnabled } = useSystemInfo();
  const qc = useQueryClient();
  const supported = isSpeechSupported();
  const [pref, setPref] = useState<boolean>(() => readTtsPref());
  const [speakingId, setSpeakingId] = useState<number | null>(null);
  const [lastSpokenAt, setLastSpokenAt] = useState<number | null>(null);
  const active = pref && supported && ttsEnabled;
  const seenRef = useRef<Set<number>>(new Set());
  const primedRef = useRef(false);

  const queueQ = useQuery({
    queryKey: ['screen', 'broadcast-queue'],
    queryFn: ({ signal }) => broadcastsApi.queue(signal),
    enabled: active,
    staleTime: 5_000,
    refetchInterval: active ? 8_000 : false,
    retry: 1,
  });

  useWsEvent(
    active ? ['broadcast.created', 'broadcast.updated'] : [],
    () => {
      void qc.invalidateQueries({ queryKey: ['screen', 'broadcast-queue'] });
    },
  );

  // 停用/卸载时取消未播完的语音
  useEffect(() => {
    if (active) return undefined;
    try {
      window.speechSynthesis?.cancel();
    } catch {
      /* ignore */
    }
    setSpeakingId(null);
    return undefined;
  }, [active]);

  useEffect(() => {
    if (!active) {
      primedRef.current = false;
      return;
    }
    const items: BroadcastOut[] = queueQ.data?.items ?? [];
    if (!primedRef.current) {
      // 基线：把当前队列中的广播登记为已见，不播报历史
      if (queueQ.data) {
        for (const item of items) seenRef.current.add(item.id);
        primedRef.current = true;
      }
      return;
    }
    const fresh = items.filter((item) => !seenRef.current.has(item.id));
    if (fresh.length === 0) return;
    for (const item of fresh) seenRef.current.add(item.id);
    // 告警风暴时队列可能一次返回上百条广播（相同标题/不同 IP）：只朗读最新的
    // 3 条并按文本去重，跳过超过 10 分钟的陈旧广播，避免大屏连续不断播报。
    const nowMs = Date.now();
    const recent = fresh
      .filter((item) => {
        const created = item.created_at ? Date.parse(String(item.created_at)) : NaN;
        return !Number.isFinite(created) || nowMs - created <= 10 * 60_000;
      })
      .slice(-3);
    const spokenTexts = new Set<string>();
    for (const item of recent) {
      const text = (item.tts_text || item.text || '').trim();
      if (!text || spokenTexts.has(text)) continue;
      spokenTexts.add(text);
      // 共用「本地语音」偏好（音色/语速/音量，localStorage tj.ui.tts）；大屏队列与播报页手动朗读一致
      speakWithLocalTts(text, {
        rateMultiplier: item.priority === 'urgent' ? 1.05 : 1,
        onStart: () => setSpeakingId(item.id),
        onEnd: () => {
          setSpeakingId((cur) => (cur === item.id ? null : cur));
          setLastSpokenAt(Date.now());
        },
        onError: () => {
          setSpeakingId((cur) => (cur === item.id ? null : cur));
        },
      });
    }
  }, [active, queueQ.data]);

  useEffect(
    () => () => {
      try {
        window.speechSynthesis?.cancel();
      } catch {
        /* ignore */
      }
    },
    [],
  );

  const toggle = useCallback(() => {
    if (!supported) return;
    setPref((prev) => {
      const next = !prev;
      if (next && !ttsEnabled) return prev;
      writeTtsPref(next);
      if (next) primedRef.current = false;
      return next;
    });
  }, [supported, ttsEnabled]);

  return {
    available: ttsEnabled,
    supported,
    enabled: active,
    toggle,
    speaking: speakingId !== null,
    pendingCount: active ? (queueQ.data?.items?.length ?? 0) : 0,
    lastSpokenAt,
  };
}
