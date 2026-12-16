import { describe, expect, it } from 'vitest';
import { WS_BACKOFF_BASE_MS, WS_BACKOFF_CAP_MS, WS_PING_INTERVAL_MS, backoffDelay } from './backoff';

describe('WebSocket 重连退避', () => {
  it('常量：基准 1s、上限 30s、心跳 25s', () => {
    expect(WS_BACKOFF_BASE_MS).toBe(1000);
    expect(WS_BACKOFF_CAP_MS).toBe(30_000);
    expect(WS_PING_INTERVAL_MS).toBe(25_000);
  });

  it('指数增长 1s → 2s → 4s …（随机中值）', () => {
    expect(backoffDelay(0, () => 0.5)).toBe(1000);
    expect(backoffDelay(1, () => 0.5)).toBe(2000);
    expect(backoffDelay(2, () => 0.5)).toBe(4000);
    expect(backoffDelay(3, () => 0.5)).toBe(8000);
    expect(backoffDelay(4, () => 0.5)).toBe(16000);
  });

  it('±20% 抖动', () => {
    expect(backoffDelay(2, () => 0)).toBe(3200);
    expect(backoffDelay(2, () => 0.999)).toBe(Math.round(4000 * (0.8 + 0.999 * 0.4)));
  });

  it('封顶 30s（含抖动后也不超过上限）', () => {
    expect(backoffDelay(5, () => 0.5)).toBe(30000);
    expect(backoffDelay(10, () => 0.5)).toBe(30000);
    expect(backoffDelay(10, () => 0.999)).toBeLessThanOrEqual(30000);
    expect(backoffDelay(30, () => 0.5)).toBe(30000);
  });

  it('非法/负数 attempt 按 0 处理', () => {
    expect(backoffDelay(-5, () => 0.5)).toBe(1000);
    expect(backoffDelay(Number.NaN, () => 0.5)).toBe(1000);
  });
});
