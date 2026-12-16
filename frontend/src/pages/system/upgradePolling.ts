import { useCallback, useEffect, useRef, useState } from 'react';
import { systemOpsApi } from '@/api/ops/system';
import type { OfflineUpgradeJob } from '@/types/system';

export const UPGRADE_ACTIVE_POLL_MS = 2000;
export const UPGRADE_RESTART_BACKOFF_BASE_MS = 2000;
export const UPGRADE_RESTART_BACKOFF_CAP_MS = 30_000;
/** 服务重启期间最长自动重试等待时间（约 10 分钟）。 */
export const UPGRADE_RESTART_GRACE_MS = 10 * 60 * 1000;

/** 轮询失败是否属于「服务正在重启」类瞬态故障：网络错误或 5xx。 */
export function isRestartFailure(error: unknown): boolean {
  if (!error) return false;
  const e = error as { status?: unknown; code?: unknown; name?: unknown };
  if (e.name === 'AbortError') return false;
  if (typeof e.status === 'number') {
    return e.status === 0 || e.status >= 500;
  }
  return e.code === 'NETWORK_ERROR';
}

/** 失败退避：2s → 4s → 8s → 16s → 30s 封顶。 */
export function restartBackoffMs(failureCount: number): number {
  const n = Math.max(1, Math.floor(Number.isFinite(failureCount) ? failureCount : 1));
  return Math.min(UPGRADE_RESTART_BACKOFF_BASE_MS * 2 ** Math.min(n - 1, 4), UPGRADE_RESTART_BACKOFF_CAP_MS);
}

export interface JobPollIntervalInput {
  data?: Pick<OfflineUpgradeJob, 'terminal' | 'active'> | null;
  error?: unknown;
  failureCount?: number;
  /** 第一次进入服务重启失败态的时间戳；缺省回退 lastSuccessAt/now */
  restartSince?: number | null;
  lastSuccessAt?: number | null;
  now: number;
  hidden?: boolean;
}

/**
 * 轮询间隔计算（纯函数）：
 * - 页面隐藏 → 暂停（false）；
 * - 终态 → 停止（false）；
 * - 网络/5xx 失败（服务重启中）→ 指数退避重试，超过 10 分钟宽限后停止；
 * - 其他错误 → 停止（由 UI 提示手动重试）；
 * - 活跃/排队 → 2s。
 */
export function jobPollInterval(input: JobPollIntervalInput): number | false {
  if (input.hidden) return false;
  if (input.error) {
    if (!isRestartFailure(input.error)) return false;
    const since = input.restartSince ?? input.lastSuccessAt ?? input.now;
    if (input.now - since >= UPGRADE_RESTART_GRACE_MS) return false;
    return restartBackoffMs(input.failureCount ?? 1);
  }
  if (input.data?.terminal) return false;
  return UPGRADE_ACTIVE_POLL_MS;
}

export interface UseUpgradeJobOptions {
  enabled?: boolean;
  onTerminal?: (job: OfflineUpgradeJob) => void;
  onRecovered?: (job: OfflineUpgradeJob) => void;
}

export interface UseUpgradeJobResult {
  job: OfflineUpgradeJob | null;
  error: unknown | null;
  loading: boolean;
  /** 轮询因网络/5xx 失败（服务重启中）且尚在宽限内 */
  restarting: boolean;
  restartSince: number | null;
  failureCount: number;
  /** 服务重启等待超过 10 分钟，已停止自动轮询 */
  restartTimedOut: boolean;
  /** 手动重试（超时后继续等待/非瞬态错误重试） */
  retry: () => void;
}

function docHidden(): boolean {
  return typeof document !== 'undefined' && document.hidden === true;
}

/**
 * 轮询离线升级作业详情（GET /system/upgrade/offline/jobs/{id}）：
 * - active 时每 2s 轮询；终态停止并回调 onTerminal；
 * - 页面隐藏暂停、恢复可见立即继续；
 * - 服务重启（网络/5xx）指数退避重试最多约 10 分钟，恢复后回调 onRecovered；
 * - 切换 jobId / 卸载时取消在途请求（AbortController）并清除定时器。
 */
export function useUpgradeJob(jobId: string | null, options: UseUpgradeJobOptions = {}): UseUpgradeJobResult {
  const enabled = options.enabled !== false;
  const callbacksRef = useRef({ onTerminal: options.onTerminal, onRecovered: options.onRecovered });
  callbacksRef.current = { onTerminal: options.onTerminal, onRecovered: options.onRecovered };

  const [job, setJob] = useState<OfflineUpgradeJob | null>(null);
  const [error, setError] = useState<unknown | null>(null);
  const [loading, setLoading] = useState(false);
  const [restartSince, setRestartSince] = useState<number | null>(null);
  const [failureCount, setFailureCount] = useState(0);
  const [restartTimedOut, setRestartTimedOut] = useState(false);
  const [retryTick, setRetryTick] = useState(0);
  const lastJobIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!jobId || !enabled) {
      lastJobIdRef.current = null;
      setJob(null);
      setError(null);
      setLoading(false);
      setRestartSince(null);
      setFailureCount(0);
      setRestartTimedOut(false);
      return undefined;
    }
    const isNewJob = lastJobIdRef.current !== jobId;
    lastJobIdRef.current = jobId;
    if (isNewJob) {
      setJob(null);
      setRestartSince(null);
      setFailureCount(0);
      setRestartTimedOut(false);
    }
    setError(null);
    setLoading(true);

    let disposed = false;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let controller: AbortController | null = null;
    let failures = 0;
    let restartSinceLocal: number | null = null;
    let currentData: OfflineUpgradeJob | null = null;

    const clearTimer = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const schedule = (delay: number | false) => {
      clearTimer();
      if (disposed || stopped || delay === false) return;
      timer = setTimeout(() => {
        timer = null;
        void tick();
      }, delay);
    };

    const onVisibility = () => {
      if (disposed || stopped) return;
      if (docHidden()) {
        clearTimer();
      } else {
        clearTimer();
        void tick();
      }
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibility);
    }

    async function tick(): Promise<void> {
      if (disposed || stopped) return;
      if (docHidden()) {
        setLoading(false);
        return;
      }
      clearTimer();
      controller?.abort();
      const reqController = new AbortController();
      controller = reqController;
      setLoading(true);
      try {
        const data = await systemOpsApi.offlineUpgradeJob(jobId as string, { signal: reqController.signal });
        if (disposed) return;
        const wasRestarting = restartSinceLocal !== null;
        currentData = data;
        failures = 0;
        restartSinceLocal = null;
        setJob(data);
        setError(null);
        setLoading(false);
        setRestartSince(null);
        setFailureCount(0);
        setRestartTimedOut(false);
        if (wasRestarting) callbacksRef.current.onRecovered?.(data);
        if (data.terminal) {
          stopped = true;
          callbacksRef.current.onTerminal?.(data);
          return;
        }
        if (docHidden()) return;
        schedule(UPGRADE_ACTIVE_POLL_MS);
      } catch (err) {
        if (disposed) return;
        const name = (err as { name?: string } | null)?.name;
        if (name === 'AbortError' || name === 'CanceledError') return;
        if (isRestartFailure(err)) {
          failures += 1;
          if (restartSinceLocal === null) restartSinceLocal = Date.now();
          setError(err);
          setLoading(false);
          setRestartSince(restartSinceLocal);
          setFailureCount(failures);
          const delay = jobPollInterval({
            data: currentData,
            error: err,
            failureCount: failures,
            restartSince: restartSinceLocal,
            now: Date.now(),
            hidden: docHidden(),
          });
          if (delay === false) {
            setRestartTimedOut(true);
            clearTimer();
          } else {
            setRestartTimedOut(false);
            if (!docHidden()) schedule(delay);
          }
        } else {
          // 非瞬态错误（403/404/428 等）：停止自动轮询，由页面提示手动重试
          stopped = true;
          setError(err);
          setLoading(false);
          setRestartTimedOut(false);
          clearTimer();
        }
      }
    }

    void tick();

    return () => {
      disposed = true;
      clearTimer();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibility);
      }
      controller?.abort();
    };
  }, [jobId, enabled, retryTick]);

  const retry = useCallback(() => {
    setRetryTick((t) => t + 1);
  }, []);

  const restarting = error !== null && isRestartFailure(error) && (job === null || !job.terminal);

  return { job, error, loading, restarting, restartSince, failureCount, restartTimedOut, retry };
}
