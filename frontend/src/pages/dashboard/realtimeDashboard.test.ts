import { describe, expect, it } from 'vitest';
import {
  DASHBOARD_OVERVIEW_POLL_MS,
  dashboardOverviewQueryInterval,
  dashboardOverviewRefetchInterval,
  formatFlowsPerMinute,
  formatPacketsBrief,
} from '@/pages/screen/realtime';
import { REALTIME_STATUS_QUERY_KEY } from '@/pages/screen/components/RealtimeStatusBar';
import { dashboardInvalidationKeys } from './realtimeDashboard';

const keyJson = (keys: readonly (readonly unknown[])[]) => keys.map((key) => JSON.stringify(key));

function query(state: { data?: unknown; status?: string; errorUpdateCount?: number }) {
  return { state };
}

describe('dashboardOverviewRefetchInterval：实时 3s / 其他 30s', () => {
  it('实时窗口默认 3s，且不受旧 30s 常数影响', () => {
    expect(DASHBOARD_OVERVIEW_POLL_MS).toBe(30_000);
    expect(dashboardOverviewRefetchInterval('realtime', { hidden: false, paused: false })).toBe(3000);
  });

  it('实时窗口尊重 refresh_after_ms 并归一化到 2s–10s', () => {
    expect(dashboardOverviewRefetchInterval('realtime', { refreshAfterMs: 5000, hidden: false })).toBe(5000);
    expect(dashboardOverviewRefetchInterval('realtime', { refreshAfterMs: 500, hidden: false })).toBe(2000);
    expect(dashboardOverviewRefetchInterval('realtime', { refreshAfterMs: 60_000, hidden: false })).toBe(10_000);
    expect(dashboardOverviewRefetchInterval('realtime', { refreshAfterMs: null, hidden: false })).toBe(3000);
  });

  it('隐藏页面或暂停时返回 false（实时与非实时一致）', () => {
    expect(dashboardOverviewRefetchInterval('realtime', { hidden: true })).toBe(false);
    expect(dashboardOverviewRefetchInterval('realtime', { paused: true, hidden: false })).toBe(false);
    expect(dashboardOverviewRefetchInterval('24h', { hidden: true })).toBe(false);
    expect(dashboardOverviewRefetchInterval('24h', { paused: true, hidden: false })).toBe(false);
  });

  it('5m/15m/30m 短时窗口 15s 轮询，其他非实时窗口保持 30s 轮询（响应 refresh_after_ms 不生效）', () => {
    for (const w of ['5m', '15m', '30m'] as const) {
      expect(dashboardOverviewRefetchInterval(w, { hidden: false, refreshAfterMs: 3000 })).toBe(15_000);
      expect(dashboardOverviewRefetchInterval(w, { hidden: false, isError: true, errorUpdateCount: 1 })).toBe(30_000);
    }
    for (const w of ['1h', '6h', '24h', '7d', '30d'] as const) {
      expect(dashboardOverviewRefetchInterval(w, { hidden: false, refreshAfterMs: 3000 })).toBe(30_000);
      expect(dashboardOverviewRefetchInterval(w, { hidden: false }, 12_000)).toBe(12_000);
    }
  });

  it('实时窗口失败时指数退避，最多 30s', () => {
    expect(dashboardOverviewRefetchInterval('realtime', { hidden: false, isError: true, errorUpdateCount: 1 })).toBe(6000);
    expect(dashboardOverviewRefetchInterval('realtime', { hidden: false, isError: true, errorUpdateCount: 3 })).toBe(24_000);
    expect(dashboardOverviewRefetchInterval('realtime', { hidden: false, isError: true, errorUpdateCount: 10 })).toBe(30_000);
  });
});

describe('dashboardOverviewQueryInterval：由查询状态推导', () => {
  it('实时窗口读取响应 refresh_after_ms；非实时固定 30s', () => {
    expect(dashboardOverviewQueryInterval('realtime', query({ data: { refresh_after_ms: 4000 }, status: 'success' }), { hidden: false })).toBe(4000);
    expect(dashboardOverviewQueryInterval('realtime', query({ data: { refresh_after_ms: 1000 }, status: 'success' }), { hidden: false })).toBe(2000);
    expect(dashboardOverviewQueryInterval('24h', query({ data: { refresh_after_ms: 3000 }, status: 'success' }), { hidden: false })).toBe(30_000);
  });

  it('实时窗口请求失败按 errorUpdateCount 退避；隐藏暂停', () => {
    expect(dashboardOverviewQueryInterval('realtime', query({ data: { refresh_after_ms: 3000 }, status: 'error', errorUpdateCount: 2 }), { hidden: false })).toBe(12_000);
    expect(dashboardOverviewQueryInterval('realtime', query({ data: { refresh_after_ms: 3000 }, status: 'success' }), { hidden: true })).toBe(false);
    expect(dashboardOverviewQueryInterval('24h', query({ data: {}, status: 'success' }), { hidden: true })).toBe(false);
  });
});

describe('WS 失效粒度：实时总览与低频服务分离', () => {
  it('实时窗口只失效总览与实时状态，不触碰 services', () => {
    const keys = keyJson(dashboardInvalidationKeys('realtime'));
    expect(keys).toContain(JSON.stringify(['screen', 'dashboard', 'overview']));
    expect(keys).toContain(JSON.stringify(REALTIME_STATUS_QUERY_KEY));
    expect(keys.some((key) => key.includes('services'))).toBe(false);
  });

  it('非实时窗口只失效实时状态，总览保持 30s 轮询语义', () => {
    const keys = keyJson(dashboardInvalidationKeys('24h'));
    expect(keys).toEqual([JSON.stringify(REALTIME_STATUS_QUERY_KEY)]);
    expect(keys.some((key) => key.includes('overview'))).toBe(false);
  });
});

describe('最近 60 秒流量格式化：0 与缺失严格区分', () => {
  it('formatFlowsPerMinute', () => {
    expect(formatFlowsPerMinute(null)).toBe('—');
    expect(formatFlowsPerMinute(undefined)).toBe('—');
    expect(formatFlowsPerMinute({ flows_per_minute: null })).toBe('—');
    expect(formatFlowsPerMinute({ flows_per_minute: 0 })).toBe('0 流/分');
    expect(formatFlowsPerMinute({ flows_per_minute: 12 })).toBe('12 流/分');
  });

  it('formatPacketsBrief', () => {
    expect(formatPacketsBrief(null)).toBe('—');
    expect(formatPacketsBrief(undefined)).toBe('—');
    expect(formatPacketsBrief({})).toBe('— 包 · — pps');
    expect(formatPacketsBrief({ packets: 0, packets_per_second: 0 })).toBe('0 包 · 0 pps');
    expect(formatPacketsBrief({ packets: 20, packets_per_second: 3 })).toBe('20 包 · 3 pps');
    expect(formatPacketsBrief({ packets: 20, packets_per_second: null })).toBe('20 包 · — pps');
  });
});
