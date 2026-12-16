// WebSocket 重连退避：1s → 2s → 4s … 上限 30s，±20% 抖动。
export const WS_BACKOFF_BASE_MS = 1000;
export const WS_BACKOFF_CAP_MS = 30_000;
export const WS_PING_INTERVAL_MS = 25_000;

/**
 * @param attempt 从 0 开始的连续重连序号
 * @param random 便于测试注入；默认 Math.random
 */
export function backoffDelay(attempt: number, random: () => number = Math.random): number {
  const safeAttempt = Number.isFinite(attempt) ? Math.max(0, Math.floor(attempt)) : 0;
  const exp = Math.min(WS_BACKOFF_CAP_MS, WS_BACKOFF_BASE_MS * 2 ** safeAttempt);
  const jitter = 0.8 + random() * 0.4; // [0.8, 1.2)
  return Math.min(WS_BACKOFF_CAP_MS, Math.max(0, Math.round(exp * jitter)));
}
