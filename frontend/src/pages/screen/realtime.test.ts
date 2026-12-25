import { describe, expect, it } from 'vitest';
import { SCREEN_WINDOWS } from '@/types/screen';
import {
  REALTIME_BACKOFF_MAX_MS,
  REALTIME_POLL_FALLBACK_MS,
  REALTIME_POLL_MAX_MS,
  REALTIME_POLL_MIN_MS,
  REALTIME_STALE_AFTER_MS,
  buildRealtimeBrief,
  buildRealtimeDetailRows,
  dashboardOverviewRefetchInterval,
  deriveRealtimeStatus,
  describeFreshness,
  formatBps,
  formatOptionalNumber,
  formatProbes,
  formatTrafficBrief,
  isHistoricalScreenQueryKey,
  isScreenWindow,
  normalizeRefreshMs,
  realtimeBackoffMs,
  realtimeReasonLabel,
  realtimeRefetchInterval,
  refreshAfterMsOf,
  resolveScreenWindow,
  screenQueryRefetchInterval,
  screenWindowRange,
  shouldScreenSoftRefresh,
  withAbortSignal,
} from './realtime';
import type { RealtimeStatusResponse } from '@/types/screen';

function sample(overrides: Partial<RealtimeStatusResponse> = {}): RealtimeStatusResponse {
  return {
    generated_at: '2026-12-15T08:00:00Z',
    refresh_after_ms: 3000,
    status: 'live',
    degraded_reasons: [],
    capture: {
      status: 'ready', ready: true, degraded_reasons: [],
      active_task: { id: 3, name: '边界镜像采集', mode: 'live', status: 'running', interface: 'eth0' },
      interface: 'eth0', last_packet_at: '2026-12-15T08:00:00Z', recent_packets: 42,
      receiving: true, live_tasks: [],
    },
    websocket: { available: true, connections: 2 },
    probes: { online: 1, total: 2 },
    traffic: { flows: 5, bytes: 1500, packets: 20, bytes_per_second: 250, packets_per_second: 3, flows_per_minute: 5 },
    threats: { alerts_new: 2, alerts_critical_new: 1, alerts_high_new: 1, alerts_open_critical: 1, incidents_active: 1, incidents_new: 1 },
    latest_alert_at: '2026-12-15T08:00:00Z',
    latest_flow_at: '2026-12-15T08:00:00Z',
    ...overrides,
  };
}

describe('T61 时间窗定义', () => {
  it('SCREEN_WINDOWS 以实时置前，紧跟 5M/15M/30M，并保留 1H/6H/24H/7D/30D', () => {
    expect(SCREEN_WINDOWS.map((w) => w.key)).toEqual(['realtime', '5m', '15m', '30m', '1h', '6h', '24h', '7d', '30d']);
    const rt = SCREEN_WINDOWS[0];
    expect(rt.label).toBe('实时');
    expect(rt.long).toBe('实时状态 · 最近60秒');
    expect(SCREEN_WINDOWS.map((w) => w.label)).toEqual(['实时', '5M', '15M', '30M', '1H', '6H', '24H', '7D', '30D']);
    const short = SCREEN_WINDOWS.filter((w) => ['5m', '15m', '30m'].includes(w.key));
    expect(short.map((w) => w.long)).toEqual(['最近 5 分钟', '最近 15 分钟', '最近 30 分钟']);
  });

  it('resolveScreenWindow 接受 realtime、非法值/缺失回落默认实时；显式 fallback 仍生效', () => {
    expect(resolveScreenWindow('realtime')).toBe('realtime');
    expect(resolveScreenWindow(undefined)).toBe('realtime');
    expect(resolveScreenWindow(null)).toBe('realtime');
    expect(resolveScreenWindow('')).toBe('realtime');
    expect(resolveScreenWindow('15m')).toBe('15m');
    expect(resolveScreenWindow('5m')).toBe('5m');
    expect(resolveScreenWindow('30m')).toBe('30m');
    expect(resolveScreenWindow('10m')).toBe('realtime');
    expect(resolveScreenWindow('24h')).toBe('24h');
    expect(resolveScreenWindow('30d')).toBe('30d');
    expect(resolveScreenWindow('REALTIME')).toBe('realtime');
    expect(resolveScreenWindow('30d', '24h')).toBe('30d');
    expect(resolveScreenWindow('10m', '24h')).toBe('24h');
    expect(resolveScreenWindow('15m', '24h')).toBe('15m');
    expect(resolveScreenWindow(null, '30d')).toBe('30d');
    expect(resolveScreenWindow('', '30d')).toBe('30d');
    expect(resolveScreenWindow('REALTIME', '24h')).toBe('24h');
    expect(isScreenWindow('realtime')).toBe(true);
    expect(isScreenWindow('15m')).toBe(true);
    expect(isScreenWindow('10m')).toBe(false);
    expect(isScreenWindow(undefined)).toBe(false);
  });

  it('screenWindowRange：realtime 固定 60 秒，30d 保持 null（无 start/end）', () => {
    const now = Date.parse('2026-12-15T08:00:00.000Z');
    const rt = screenWindowRange('realtime', now);
    expect(rt).toEqual({ start: '2026-12-15T07:59:00.000Z', end: '2026-12-15T08:00:00.000Z' });
    expect(Date.parse(rt!.end) - Date.parse(rt!.start)).toBe(60_000);
    expect(screenWindowRange('30d', now)).toBeNull();
    const h1 = screenWindowRange('1h', now)!;
    expect(Date.parse(h1.end) - Date.parse(h1.start)).toBe(3_600_000);
    const d7 = screenWindowRange('7d', now)!;
    expect(Date.parse(d7.end) - Date.parse(d7.start)).toBe(7 * 86_400_000);
    for (const [w, span] of [['5m', 5 * 60_000], ['15m', 15 * 60_000], ['30m', 30 * 60_000]] as const) {
      const r = screenWindowRange(w, now)!;
      expect(Date.parse(r.end) - Date.parse(r.start)).toBe(span);
      expect(r.end).toBe('2026-12-15T08:00:00.000Z');
    }
  });
});

describe('T61 刷新间隔选择与退避', () => {
  it('normalizeRefreshMs 将后端值保护在 2s–10s，缺失/非法回落 3000', () => {
    expect(normalizeRefreshMs(3000)).toBe(3000);
    expect(normalizeRefreshMs(100)).toBe(REALTIME_POLL_MIN_MS);
    expect(normalizeRefreshMs(60_000)).toBe(REALTIME_POLL_MAX_MS);
    expect(normalizeRefreshMs(null)).toBe(REALTIME_POLL_FALLBACK_MS);
    expect(normalizeRefreshMs(undefined)).toBe(3000);
    expect(normalizeRefreshMs('abc')).toBe(3000);
    expect(normalizeRefreshMs(-5)).toBe(3000);
    expect(normalizeRefreshMs('5000')).toBe(5000);
  });

  it('5m/15m/30m 短时窗口按 15s 轮询，页面隐藏/暂停时不轮询，其他历史窗口不轮询；realtime 使用 refresh_after_ms', () => {
    for (const w of ['5m', '15m', '30m'] as const) {
      expect(screenQueryRefetchInterval(w, { state: { status: 'success', data: {} } }, { paused: true })).toBe(false);
      expect(dashboardOverviewRefetchInterval(w, { hidden: false, paused: false })).toBe(15_000);
    }
    expect(realtimeRefetchInterval('24h')).toBe(false);
    expect(realtimeRefetchInterval('30d', { refreshAfterMs: 3000 })).toBe(false);
    expect(realtimeRefetchInterval('realtime')).toBe(3000);
    expect(realtimeRefetchInterval('realtime', { refreshAfterMs: 3000 })).toBe(3000);
    expect(realtimeRefetchInterval('realtime', { refreshAfterMs: 5000 })).toBe(5000);
    expect(realtimeRefetchInterval('realtime', { refreshAfterMs: 1 })).toBe(2000);
    expect(realtimeRefetchInterval('realtime', { refreshAfterMs: 999999 })).toBe(10000);
  });

  it('页面隐藏/手动暂停时不排轮询（回到前台由 React Query 自动恢复）', () => {
    expect(realtimeRefetchInterval('realtime', { hidden: true })).toBe(false);
    expect(realtimeRefetchInterval('realtime', { paused: true })).toBe(false);
    expect(realtimeRefetchInterval('realtime', { hidden: false, paused: false })).toBe(3000);
  });

  it('失败时指数退避并封顶 30s', () => {
    expect(realtimeBackoffMs(3000, 0)).toBe(3000);
    expect(realtimeBackoffMs(3000, 1)).toBe(6000);
    expect(realtimeBackoffMs(3000, 2)).toBe(12000);
    expect(realtimeBackoffMs(3000, 3)).toBe(24000);
    expect(realtimeBackoffMs(3000, 4)).toBe(REALTIME_BACKOFF_MAX_MS);
    expect(realtimeBackoffMs(3000, 99)).toBe(REALTIME_BACKOFF_MAX_MS);
    expect(realtimeRefetchInterval('realtime', { isError: true, errorUpdateCount: 1 })).toBe(6000);
    expect(realtimeRefetchInterval('realtime', { isError: true, errorUpdateCount: 9 })).toBe(30000);
  });

  it('screenQueryRefetchInterval 读取响应顶层或 meta 的 refresh_after_ms', () => {
    const q = { state: { data: { refresh_after_ms: 4000 }, status: 'success', errorUpdateCount: 0 } };
    expect(refreshAfterMsOf(q.state.data)).toBe(4000);
    expect(refreshAfterMsOf({ meta: { refresh_after_ms: 5000 } })).toBe(5000);
    expect(refreshAfterMsOf({})).toBeUndefined();
    expect(screenQueryRefetchInterval('realtime', q)).toBe(4000);
    expect(screenQueryRefetchInterval('24h', q)).toBe(false);
    const errQ = { state: { data: { meta: { refresh_after_ms: 3000 } }, status: 'error', errorUpdateCount: 2 } };
    expect(screenQueryRefetchInterval('realtime', errQ)).toBe(12000);
    const pausedQ = { state: { data: q.state.data, status: 'success', errorUpdateCount: 0 } };
    expect(screenQueryRefetchInterval('realtime', pausedQ, { paused: true })).toBe(false);
  });

  it('withAbortSignal 在取消时立即 reject，不应用迟到结果', async () => {
    const ctrl = new AbortController();
    let resolveFn!: (v: string) => void;
    const promise = new Promise<string>((res) => { resolveFn = res; });
    const wrapped = withAbortSignal(promise, ctrl.signal);
    ctrl.abort();
    await expect(wrapped).rejects.toMatchObject({ name: 'AbortError' });
    resolveFn('late');
    // 正常路径
    const ok = withAbortSignal(Promise.resolve(42), new AbortController().signal);
    await expect(ok).resolves.toBe(42);
    // 已中止信号
    const aborted = new AbortController();
    aborted.abort();
    await expect(withAbortSignal(Promise.resolve(1), aborted.signal)).rejects.toMatchObject({ name: 'AbortError' });
  });
});

describe('T61 数据新鲜度', () => {
  const now = Date.parse('2026-12-15T08:00:20.000Z');

  it('刚更新：显示最后更新 HH:MM:SS 与距今秒数，不陈旧', () => {
    const f = describeFreshness(now - 3000, now);
    expect(f.stale).toBe(false);
    expect(f.ageSeconds).toBe(3);
    expect(f.text).toMatch(/^最后更新 \d{2}:\d{2}:\d{2} · 距今 3 秒$/);
    expect(f.label).toBe(f.text);
  });

  it('超过 10 秒未更新标为数据陈旧', () => {
    expect(describeFreshness(now - REALTIME_STALE_AFTER_MS, now).stale).toBe(false);
    const stale = describeFreshness(now - REALTIME_STALE_AFTER_MS - 1, now);
    expect(stale.stale).toBe(true);
    expect(stale.label).toMatch(/^数据陈旧 · 最后更新 /);
  });

  it('请求失败标为更新失败/数据陈旧；加载中不显示 0', () => {
    const failed = describeFreshness(now - 1000, now, { failed: true });
    expect(failed.stale).toBe(true);
    expect(failed.label).toMatch(/^更新失败 · 数据陈旧 · 最后更新 /);
    const noDataFail = describeFreshness(null, now, { failed: true });
    expect(noDataFail.stale).toBe(true);
    expect(noDataFail.label).toBe('更新失败 · 尚无可用数据');
    const loading = describeFreshness(null, now, { loading: true });
    expect(loading.text).toBe('加载中…');
    expect(loading.stale).toBe(false);
    expect(describeFreshness(null, now).text).toBe('等待首次更新');
  });
});

describe('T61 实时状态语义推导', () => {
  const now = Date.parse('2026-12-15T08:00:20.000Z');

  it('live：status=live + capture.ready=true + websocket 可用', () => {
    const v = deriveRealtimeStatus({ data: sample(), updatedAt: now - 1000, now });
    expect(v.phase).toBe('live');
    expect(v.label).toBe('实时');
    expect(v.stale).toBe(false);
    expect(v.reasons).toEqual([]);
  });

  it('loading：无数据且加载中，不显示假数字', () => {
    const v = deriveRealtimeStatus({ data: null, updatedAt: null, now, isLoading: true });
    expect(v.phase).toBe('loading');
    expect(v.label).toBe('加载中');
    expect(v.data).toBeNull();
  });

  it('error：无数据且失败显示连接中断', () => {
    const v = deriveRealtimeStatus({ data: null, updatedAt: null, now, isError: true });
    expect(v.phase).toBe('error');
    expect(v.label).toBe('连接中断');
    expect(v.detail).toContain('实时状态接口不可用');
  });

  it('stale：有数据但请求失败 → 连接中断并保留旧快照；超阈值 → 数据陈旧', () => {
    const failed = deriveRealtimeStatus({ data: sample(), updatedAt: now - 2000, now, isError: true });
    expect(failed.phase).toBe('stale');
    expect(failed.label).toBe('连接中断');
    expect(failed.stale).toBe(true);
    expect(failed.data?.capture?.recent_packets).toBe(42);
    expect(failed.detail).toContain('保留上次快照');
    const old = deriveRealtimeStatus({ data: sample(), updatedAt: now - 15_000, now });
    expect(old.phase).toBe('stale');
    expect(old.label).toBe('数据陈旧');
    expect(old.stale).toBe(true);
  });

  it('degraded：后端 status=degraded 或 capture 未就绪或 WS 不可用，绝不显示实时', () => {
    const deg = deriveRealtimeStatus({
      data: sample({
        status: 'degraded',
        degraded_reasons: ['database_error', 'traffic_query_error'],
        capture: { ...sample().capture, status: 'degraded', ready: false, degraded_reasons: ['no_live_task'] },
      }),
      updatedAt: now - 1000, now,
    });
    expect(deg.phase).toBe('degraded');
    expect(deg.label).toBe('降级');
    expect(deg.reasons.map((r) => r.code)).toEqual(['database_error', 'traffic_query_error', 'no_live_task']);
    expect(deg.reasons.map((r) => r.label)).toEqual(['数据库异常', '流量统计查询异常', '未运行实时采集任务']);
    expect(deg.detail).toContain('数据库异常');
    // status 声称 live 但 capture 未 ready
    const capNotReady = deriveRealtimeStatus({
      data: sample({ capture: { ...sample().capture, ready: false, status: 'degraded' } }),
      updatedAt: now - 1000, now,
    });
    expect(capNotReady.phase).toBe('degraded');
    // status 声称 live 但 WS 不可用
    const wsDown = deriveRealtimeStatus({
      data: sample({ websocket: { available: false, connections: 0 } }),
      updatedAt: now - 1000, now,
    });
    expect(wsDown.phase).toBe('degraded');
    // 未知状态
    const unknown = deriveRealtimeStatus({ data: sample({ status: 'weird' }), updatedAt: now - 1000, now });
    expect(unknown.phase).toBe('degraded');
  });

  it('已知原因码转中文，未知码保留原码', () => {
    expect(realtimeReasonLabel('database_error')).toBe('数据库异常');
    expect(realtimeReasonLabel('websocket_unavailable')).toBe('实时通道服务端不可用');
    expect(realtimeReasonLabel('websocket_error')).toBe('实时通道查询异常');
    expect(realtimeReasonLabel('health_error')).toBe('健康检查异常');
    expect(realtimeReasonLabel('threats_query_error')).toBe('威胁统计查询异常');
    expect(realtimeReasonLabel('no_live_task')).toBe('未运行实时采集任务');
    expect(realtimeReasonLabel('custom_code')).toBe('custom_code');
  });
});

describe('T61 0 值与缺失值严格区分', () => {
  it('formatOptionalNumber：0 保留 0，缺失/空串为 —', () => {
    expect(formatOptionalNumber(0)).toBe('0');
    expect(formatOptionalNumber(null)).toBe('—');
    expect(formatOptionalNumber(undefined)).toBe('—');
    expect(formatOptionalNumber('')).toBe('—');
    expect(formatOptionalNumber(Number.NaN)).toBe('—');
  });

  it('formatBps / formatProbes / formatTrafficBrief', () => {
    expect(formatBps(0)).toBe('0.0 bps');
    expect(formatBps(null)).toBe('—');
    expect(formatBps(1250)).toBe('10.0 Kbps');
    expect(formatBps(125_000)).toBe('1.0 Mbps');
    expect(formatProbes({ online: 0, total: 0 })).toBe('0 / 0');
    expect(formatProbes({ online: 0, total: null })).toBe('0 / —');
    expect(formatProbes(null)).toBe('— / —');
    expect(formatTrafficBrief({ bytes_per_second: 0, flows: 0 })).toBe('0.0 bps·0流');
    expect(formatTrafficBrief({ bytes_per_second: null, flows: null })).toBe('—');
    expect(formatTrafficBrief(null)).toBe('—');
  });

  it('buildRealtimeDetailRows：字段缺失为 —，0 保留 0', () => {
    const full = buildRealtimeDetailRows(sample());
    expect(full.find((r) => r.key === 'probes')?.value).toBe('1 / 2');
    expect(full.find((r) => r.key === 'capture')?.value).toContain('采集正常');
    expect(full.find((r) => r.key === 'capture')?.value).toContain('eth0');
    expect(full.find((r) => r.key === 'capture')?.value).toContain('42包');
    expect(full.find((r) => r.key === 'active_task')?.value).toContain('边界镜像采集');
    expect(full.find((r) => r.key === 'receiving')?.value).toBe('是');
    expect(full.find((r) => r.key === 'alerts_new')?.value).toBe('2');
    expect(buildRealtimeDetailRows(null)).toEqual([]);

    const zeroData: RealtimeStatusResponse = {
      generated_at: null,
      refresh_after_ms: null,
      status: 'degraded',
      degraded_reasons: [],
      capture: { ready: false, status: 'degraded', degraded_reasons: [], active_task: null, interface: null, last_packet_at: null, recent_packets: 0, receiving: false },
      websocket: { available: false, connections: 0 },
      probes: { online: 0, total: null },
      traffic: { flows: 0, bytes: 0, packets: 0, bytes_per_second: 0, packets_per_second: 0, flows_per_minute: 0 },
      threats: { alerts_new: 0, alerts_critical_new: 0, alerts_high_new: 0, alerts_open_critical: 0, incidents_active: 0, incidents_new: 0 },
      latest_alert_at: null,
      latest_flow_at: null,
    };
    const rows = buildRealtimeDetailRows(zeroData);
    expect(rows.find((r) => r.key === 'active_task')?.value).toBe('—');
    expect(rows.find((r) => r.key === 'last_packet')?.value).toBe('—');
    expect(rows.find((r) => r.key === 'probes')?.value).toBe('0 / —');
    expect(rows.find((r) => r.key === 'alerts_new')?.value).toBe('0');
    expect(rows.find((r) => r.key === 'traffic_packets')?.value).toContain('0 包');
    expect(rows.find((r) => r.key === 'latest_alert')?.value).toBe('—');
    expect(rows.find((r) => r.key === 'generated')?.value).toBe('—');
    const brief = buildRealtimeBrief(zeroData);
    expect(brief.probes).toBe('0 / —');
    expect(brief.traffic).toBe('0.0 bps·0流');
    expect(brief.alertsNew).toBe('0');
    expect(brief.latestAlert).toBe('—');
    expect(buildRealtimeBrief(null).statusLabel).toBe('—');
  });
});

describe('screen soft refresh: historical windows are not invalidated every 15s', () => {
  it('treats non-realtime screen window keys as historical', () => {
    expect(isHistoricalScreenQueryKey(['screen', 'overview', '24h'])).toBe(true);
    expect(isHistoricalScreenQueryKey(['screen', 'geo', '1h'])).toBe(true);
    expect(isHistoricalScreenQueryKey(['screen', 'topology', 'realtime'])).toBe(false);
    expect(isHistoricalScreenQueryKey(['screen', 'overview'])).toBe(false);
    expect(isHistoricalScreenQueryKey(['alerts', 'list', '24h'])).toBe(false);
  });

  it('keeps realtime/status and non-screen prefixes refreshing, skips historical screen windows', () => {
    expect(shouldScreenSoftRefresh(['screen', 'overview', 'realtime'])).toBe(true);
    expect(shouldScreenSoftRefresh(['screen', 'realtime-status'])).toBe(true);
    expect(shouldScreenSoftRefresh(['alerts', 'latest'])).toBe(true);
    expect(shouldScreenSoftRefresh(['screen', 'overview', '24h'])).toBe(false);
    expect(shouldScreenSoftRefresh(['screen', 'traffic', '7d'])).toBe(false);
    expect(shouldScreenSoftRefresh(['screen', 'geo', '24h'])).toBe(false);
    expect(shouldScreenSoftRefresh(['other', 'x'])).toBe(false);
  });
});
