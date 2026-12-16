// 主机实时指标轮询 Hook：2 秒串行轮询（上一请求未返回绝不并发）、暂停/继续、立即刷新、切换时间窗取消旧请求
import { useCallback, useEffect, useRef, useState } from 'react';
import { systemOpsApi } from '@/api/ops/system';
import type { HostMetricsResponse, HostMetricsWindow, HostSwapSample } from '@/types/system';
import {
  DEFAULT_HOST_WINDOW,
  HOST_POLL_INTERVAL_MS,
  HOST_TOP_N,
  normalizeHostWindow,
} from '@/pages/system/hostMonitorUtils';

export interface UseHostMetricsOptions {
  windowSeconds?: HostMetricsWindow;
  topN?: number;
  includeProcesses?: boolean;
  intervalMs?: number;
  enabled?: boolean;
}

export interface UseHostMetricsResult {
  data: HostMetricsResponse | null;
  error: unknown | null;
  isLoading: boolean;
  isRefreshing: boolean;
  paused: boolean;
  windowSeconds: HostMetricsWindow;
  lastSuccessAt: number | null;
  swapSamples: HostSwapSample[];
  setWindowSeconds: (w: HostMetricsWindow) => void;
  setPaused: (p: boolean) => void;
  togglePaused: () => void;
  refresh: () => void;
}

function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as { name?: unknown }).name === 'AbortError');
}

export function useHostMetrics(options: UseHostMetricsOptions = {}): UseHostMetricsResult {
  const {
    windowSeconds: initialWindow = DEFAULT_HOST_WINDOW,
    topN = HOST_TOP_N,
    includeProcesses = true,
    intervalMs = HOST_POLL_INTERVAL_MS,
    enabled = true,
  } = options;

  const [windowSeconds, setWindowState] = useState<HostMetricsWindow>(() => normalizeHostWindow(initialWindow));
  const [paused, setPausedState] = useState(false);
  const [data, setData] = useState<HostMetricsResponse | null>(null);
  const [error, setError] = useState<unknown | null>(null);
  const [isLoading, setIsLoading] = useState(enabled);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastSuccessAt, setLastSuccessAt] = useState<number | null>(null);
  const [swapSamples, setSwapSamples] = useState<HostSwapSample[]>([]);

  const mountedRef = useRef(true);
  const paramsRef = useRef({ windowSeconds, topN, includeProcesses, intervalMs, enabled });
  paramsRef.current = { windowSeconds, topN, includeProcesses, intervalMs, enabled };
  const pausedRef = useRef(false);
  const inFlightRef = useRef(false);
  const queuedRef = useRef(false);
  const controllerRef = useRef<AbortController | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const generationRef = useRef(0);

  const run = useCallback(async (): Promise<void> => {
    const params = paramsRef.current;
    if (!params.enabled) return;
    if (inFlightRef.current) {
      queuedRef.current = true;
      return;
    }
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    const gen = generationRef.current;
    const controller = new AbortController();
    controllerRef.current = controller;
    inFlightRef.current = true;
    setIsRefreshing(true);
    try {
      const res = await systemOpsApi.hostMetrics(
        {
          window_seconds: params.windowSeconds,
          top_n: params.topN,
          include_processes: params.includeProcesses,
        },
        { signal: controller.signal },
      );
      if (!mountedRef.current || gen !== generationRef.current) return;
      setData(res);
      setError(null);
      setLastSuccessAt(Date.now());
      const swapPercent = res.memory?.swap_percent;
      if (swapPercent != null && Number.isFinite(Number(swapPercent))) {
        const ts = res.collected_at ?? new Date().toISOString();
        const cutoff = Date.now() - params.windowSeconds * 1000;
        setSwapSamples((prev) => {
          const next = prev.filter((s) => {
            if (s.ts === ts) return false;
            const t = s.ts ? Date.parse(s.ts) : NaN;
            return Number.isFinite(t) && t >= cutoff;
          });
          next.push({ ts, swap_percent: Number(swapPercent) });
          if (next.length > 480) next.splice(0, next.length - 480);
          return next;
        });
      }
      setIsLoading(false);
    } catch (err) {
      if (!mountedRef.current || gen !== generationRef.current) return;
      if (isAbortError(err)) return;
      setError(err);
      setIsLoading(false);
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        inFlightRef.current = false;
        if (mountedRef.current && gen === generationRef.current) {
          setIsRefreshing(false);
          if (queuedRef.current) {
            queuedRef.current = false;
            void run();
          } else if (!pausedRef.current) {
            timerRef.current = setTimeout(() => {
              timerRef.current = null;
              void run();
            }, paramsRef.current.intervalMs);
          }
        }
      }
    }
  }, []);

  // 挂载/卸载：卸载、切页时中止请求并清理定时器
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      generationRef.current += 1;
      queuedRef.current = false;
      inFlightRef.current = false;
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (controllerRef.current) {
        controllerRef.current.abort();
        controllerRef.current = null;
      }
    };
  }, []);

  // 时间窗 / 参数变化：取消旧请求并立即按新参数采样
  useEffect(() => {
    generationRef.current += 1;
    setSwapSamples([]);
    queuedRef.current = false;
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (controllerRef.current) {
      controllerRef.current.abort();
      controllerRef.current = null;
    }
    inFlightRef.current = false;
    setIsRefreshing(false);
    setError(null);
    if (!enabled) return;
    void run();
  }, [windowSeconds, topN, includeProcesses, enabled, intervalMs, run]);

  // 暂停：停止定时器并中止在途请求；继续：立即采样
  useEffect(() => {
    pausedRef.current = paused;
    if (paused) {
      queuedRef.current = false;
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (controllerRef.current) {
        controllerRef.current.abort();
        controllerRef.current = null;
        inFlightRef.current = false;
        setIsRefreshing(false);
      }
    } else if (enabled && mountedRef.current && !inFlightRef.current) {
      void run();
    }
  }, [paused, enabled, run]);

  const refresh = useCallback(() => {
    void run();
  }, [run]);

  const setPaused = useCallback((next: boolean) => {
    setPausedState(Boolean(next));
  }, []);

  const togglePaused = useCallback(() => {
    setPausedState((prev) => !prev);
  }, []);

  const setWindowSeconds = useCallback((next: HostMetricsWindow) => {
    setWindowState(normalizeHostWindow(next));
  }, []);

  return {
    data,
    error,
    isLoading,
    isRefreshing,
    paused,
    windowSeconds,
    lastSuccessAt,
    swapSamples,
    setWindowSeconds,
    setPaused,
    togglePaused,
    refresh,
  };
}
