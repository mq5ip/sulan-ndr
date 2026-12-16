import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RealtimeStatusPanel } from '@/pages/screen/components/RealtimeStatusPanel';
import { DashboardRealtimeStatus } from './DashboardRealtimeStatus';
import { DashboardOverviewFreshness } from './DashboardOverviewFreshness';
import { dashboardsApi } from '@/api/ops/dashboards';
import type { RealtimeStatusResponse } from '@/types/screen';

function sample(overrides: Partial<RealtimeStatusResponse> = {}): RealtimeStatusResponse {
  return {
    generated_at: '2026-12-15T08:00:19Z',
    refresh_after_ms: 3000,
    status: 'live',
    degraded_reasons: [],
    capture: {
      status: 'ready',
      ready: true,
      degraded_reasons: [],
      active_task: { id: 3, name: '边界镜像采集', mode: 'live', status: 'running', interface: 'eth0' },
      interface: 'eth0',
      last_packet_at: '2026-12-15T08:00:19Z',
      recent_packets: 42,
      receiving: true,
      live_tasks: [],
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

const NOW = Date.parse('2026-12-15T08:00:20.000Z');

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('RealtimeStatusPanel 各状态', () => {
  it('loading：骨架占位、不显示任何数字、不脉冲，aria 播报加载中', () => {
    render(<RealtimeStatusPanel data={null} updatedAt={null} now={NOW} isLoading reducedMotion={false} />);
    const panel = screen.getByTestId('realtime-status-panel');
    expect(panel.getAttribute('data-phase')).toBe('loading');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('加载中');
    expect(screen.getByTestId('realtime-status-skeleton')).toBeTruthy();
    expect(screen.queryByTestId('realtime-tile-capture')).toBeNull();
    expect(screen.queryByTestId('realtime-tile-traffic')).toBeNull();
    expect(screen.getByTestId('realtime-status-dot').className).not.toContain('tj-rt-pulse');
    const announcer = screen.getByTestId('realtime-status-announcer');
    expect(announcer.getAttribute('role')).toBe('status');
    expect(announcer.getAttribute('aria-live')).toBe('polite');
    expect(announcer.textContent).toBe('实时状态：加载中');
    expect(screen.getByTestId('realtime-status-reasons').textContent).toContain('正在获取实时状态');
  });

  it('live：展示真实采集/WS/探针/流量/告警/事件/最新告警，脉冲且 aria 只播报状态标签', () => {
    render(<RealtimeStatusPanel data={sample()} updatedAt={NOW - 1000} now={NOW} reducedMotion={false} />);
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('live');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('实时');
    expect(screen.getByTestId('realtime-status-dot').className).toContain('tj-rt-pulse');
    expect(screen.getByTestId('realtime-status-dot').className).toContain('bg-ok');
    expect(screen.getByTestId('realtime-status-desc').textContent).toContain('真实采集与实时通道运行中');
    expect(screen.getByTestId('realtime-status-freshness').textContent).toContain('距今 1 秒');
    expect(screen.getByTestId('realtime-status-freshness').className).not.toContain('text-gold-500');
    expect(screen.getByTestId('realtime-status-announcer').textContent).toBe('实时状态：实时');
    expect(screen.getByTestId('realtime-status-no-reasons').textContent).toContain('运行正常');

    const capture = screen.getByTestId('realtime-tile-capture');
    expect(capture.textContent).toContain('采集正常');
    expect(screen.getByTestId('realtime-capture-task').textContent).toContain('边界镜像采集 #3 · running');
    expect(screen.getByTestId('realtime-capture-iface').textContent).toContain('网卡：eth0 · 接收中');
    expect(screen.getByTestId('realtime-capture-packets').textContent).toContain('近 60 秒 42 包');
    expect(screen.getByTestId('realtime-tile-ws').textContent).toContain('可用');
    expect(screen.getByTestId('realtime-tile-ws').textContent).toContain('连接数 2');
    expect(screen.getByTestId('realtime-probes').textContent).toBe('1 / 2');
    expect(screen.getByTestId('realtime-traffic-bps').textContent).toBe('2.0 Kbps');
    expect(screen.getByTestId('realtime-traffic-flows').textContent).toContain('5 流/分 · 5 流');
    expect(screen.getByTestId('realtime-traffic-packets').textContent).toBe('20 包 · 3 pps');
    expect(screen.getByTestId('realtime-alerts-new').textContent).toBe('2');
    expect(screen.getByTestId('realtime-alerts-breakdown').textContent).toContain('严重 1 · 高危 1 · 未处置严重 1');
    expect(screen.getByTestId('realtime-incidents-active').textContent).toBe('1');
    expect(screen.getByTestId('realtime-incidents-new').textContent).toContain('最近 60 秒新增 1 起');
    expect(screen.getByTestId('realtime-latest-alert').textContent).toMatch(/^\d{2}:\d{2}:\d{2}$/);
    expect(screen.getByTestId('realtime-snapshot-time').textContent).toContain('快照生成');
  });

  it('减少动效时不施加脉冲类（live/degraded 均不脉冲）', () => {
    const { unmount } = render(
      <RealtimeStatusPanel data={sample()} updatedAt={NOW - 1000} now={NOW} reducedMotion />,
    );
    expect(screen.getByTestId('realtime-status-dot').className).not.toContain('tj-rt-pulse');
    unmount();
    render(
      <RealtimeStatusPanel
        data={sample({ status: 'degraded' })}
        updatedAt={NOW - 1000}
        now={NOW}
        reducedMotion
      />,
    );
    expect(screen.getByTestId('realtime-status-dot').className).not.toContain('tj-rt-pulse');
  });

  it('degraded：显示降级与完整 degraded_reasons（含中文与原因码），采集/WS 降级如实展示', () => {
    const degraded = sample({
      status: 'degraded',
      degraded_reasons: ['database_error', 'websocket_unavailable'],
      capture: {
        status: 'degraded',
        ready: false,
        degraded_reasons: ['no_live_task'],
        active_task: null,
        interface: null,
        last_packet_at: null,
        recent_packets: 0,
        receiving: false,
      },
      websocket: { available: false, connections: 0 },
    });
    render(<RealtimeStatusPanel data={degraded} updatedAt={NOW - 1000} now={NOW} reducedMotion={false} />);
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('degraded');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('降级');
    expect(screen.getByTestId('realtime-status-dot').className).toContain('tj-rt-pulse');
    expect(screen.getByTestId('realtime-status-announcer').textContent).toBe('实时状态：降级');
    const reasons = screen.getAllByTestId('realtime-status-reason');
    expect(reasons).toHaveLength(3);
    expect(reasons.map((r) => r.getAttribute('data-code'))).toEqual(['database_error', 'websocket_unavailable', 'no_live_task']);
    const reasonsText = screen.getByTestId('realtime-status-reasons').textContent ?? '';
    expect(reasonsText).toContain('数据库异常');
    expect(reasonsText).toContain('实时通道服务端不可用');
    expect(reasonsText).toContain('未运行实时采集任务');
    expect(screen.getByTestId('realtime-status-desc').textContent).toContain('数据库异常');
    expect(screen.getByTestId('realtime-tile-capture').textContent).toContain('采集降级');
    expect(screen.getByTestId('realtime-capture-task').textContent).toContain('任务：—');
    expect(screen.getByTestId('realtime-capture-iface').textContent).toContain('网卡：— · 未收包');
    expect(screen.getByTestId('realtime-tile-ws').textContent).toContain('不可用');
    expect(screen.getByTestId('realtime-status-announcer').textContent).not.toContain('实时状态：实时');
  });

  it('0 值与缺失值区分：0 保留 0，缺失统一为 —', () => {
    const zero: RealtimeStatusResponse = {
      generated_at: null,
      refresh_after_ms: 3000,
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
    const { unmount } = render(<RealtimeStatusPanel data={zero} updatedAt={NOW - 1000} now={NOW} />);
    expect(screen.getByTestId('realtime-probes').textContent).toBe('0 / —');
    expect(screen.getByTestId('realtime-traffic-bps').textContent).toBe('0.0 bps');
    expect(screen.getByTestId('realtime-traffic-flows').textContent).toBe('流速率 0 流/分 · 0 流');
    expect(screen.getByTestId('realtime-traffic-packets').textContent).toBe('0 包 · 0 pps');
    expect(screen.getByTestId('realtime-capture-packets').textContent).toContain('近 60 秒 0 包 · 最近收包 —');
    expect(screen.getByTestId('realtime-alerts-new').textContent).toBe('0');
    expect(screen.getByTestId('realtime-alerts-breakdown').textContent).toContain('严重 0 · 高危 0 · 未处置严重 0');
    expect(screen.getByTestId('realtime-incidents-active').textContent).toBe('0');
    expect(screen.getByTestId('realtime-latest-alert').textContent).toBe('—');
    expect(screen.getByTestId('realtime-snapshot-time').textContent).toContain('快照生成 — · 最近流 —');
    unmount();

    const missing: RealtimeStatusResponse = {
      status: 'degraded',
      degraded_reasons: [],
      capture: null,
      websocket: null,
      probes: null,
      traffic: null,
      threats: null,
      latest_alert_at: null,
      latest_flow_at: null,
      generated_at: null,
    };
    render(<RealtimeStatusPanel data={missing} updatedAt={NOW - 1000} now={NOW} />);
    expect(screen.getByTestId('realtime-capture-task').textContent).toContain('任务：—');
    expect(screen.getByTestId('realtime-capture-iface').textContent).toContain('网卡：— · 收包状态 —');
    expect(screen.getByTestId('realtime-capture-packets').textContent).toContain('近 60 秒 — 包 · 最近收包 —');
    expect(screen.getByTestId('realtime-tile-ws').textContent).toContain('—');
    expect(screen.getByTestId('realtime-probes').textContent).toBe('— / —');
    expect(screen.getByTestId('realtime-traffic-bps').textContent).toBe('—');
    expect(screen.getByTestId('realtime-traffic-flows').textContent).toBe('流速率 — · — 流');
    expect(screen.getByTestId('realtime-traffic-packets').textContent).toBe('—');
    expect(screen.getByTestId('realtime-alerts-new').textContent).toBe('—');
    expect(screen.getByTestId('realtime-alerts-breakdown').textContent).toContain('严重 — · 高危 — · 未处置严重 —');
    expect(screen.getByTestId('realtime-incidents-active').textContent).toBe('—');
    expect(screen.getByTestId('realtime-latest-alert').textContent).toBe('—');
    expect(screen.getByTestId('realtime-status-no-reasons').textContent).toContain('后端未返回降级原因码');
  });

  it('stale：超过 10 秒未更新显示数据陈旧、不脉冲、保留旧值', () => {
    render(<RealtimeStatusPanel data={sample()} updatedAt={NOW - 12_000} now={NOW} reducedMotion={false} />);
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('stale');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('数据陈旧');
    expect(screen.getByTestId('realtime-status-dot').className).not.toContain('tj-rt-pulse');
    expect(screen.getByTestId('realtime-status-freshness').className).toContain('text-gold-500');
    expect(screen.getByTestId('realtime-status-freshness').textContent).toContain('距今 12 秒');
    expect(screen.getByTestId('realtime-status-desc').textContent).toContain('10 秒未更新');
    expect(screen.getByTestId('realtime-status-announcer').textContent).toBe('实时状态：数据陈旧');
    expect(screen.getByTestId('realtime-status-announcer').textContent).not.toContain('实时状态：实时');
    // 保留上次快照旧值
    expect(screen.getByTestId('realtime-tile-capture').textContent).toContain('采集正常');
    expect(screen.getByTestId('realtime-alerts-new').textContent).toBe('2');
  });

  it('请求失败但保留旧快照：连接中断样式 + 旧值仍可见', () => {
    render(<RealtimeStatusPanel data={sample()} updatedAt={NOW - 2000} now={NOW} isError reducedMotion={false} />);
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('stale');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('连接中断');
    expect(screen.getByTestId('realtime-status-desc').textContent).toContain('保留上次快照');
    expect(screen.getByTestId('realtime-status-freshness').className).toContain('text-gold-500');
    expect(screen.getByTestId('realtime-status-announcer').textContent).toBe('实时状态：连接中断');
    expect(screen.getByTestId('realtime-tile-capture').textContent).toContain('采集正常');
    expect(screen.getByTestId('realtime-probes').textContent).toBe('1 / 2');
  });

  it('error：无快照失败显示连接中断与重试提示，不渲染骨架和数字', () => {
    render(<RealtimeStatusPanel data={null} updatedAt={null} now={NOW} isError reducedMotion={false} />);
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('error');
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('连接中断');
    expect(screen.queryByTestId('realtime-status-skeleton')).toBeNull();
    expect(screen.queryByTestId('realtime-tile-capture')).toBeNull();
    expect(screen.getByTestId('realtime-status-unavailable').textContent).toContain('正在自动重试');
    expect(screen.getByTestId('realtime-status-announcer').textContent).toBe('实时状态：连接中断');
    expect(screen.getByTestId('realtime-status-dot').className).not.toContain('tj-rt-pulse');
  });
});

describe('DashboardRealtimeStatus 连接真实查询', () => {
  it('请求 GET /dashboards/realtime-status（带 AbortSignal）并渲染实时面板；刷新按钮重新请求', async () => {
    const spy = vi.spyOn(dashboardsApi, 'realtimeStatus').mockResolvedValue(sample());
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(
      <QueryClientProvider client={client}>
        <DashboardRealtimeStatus />
      </QueryClientProvider>,
    );
    expect(screen.getByTestId('dashboard-realtime-status')).toBeTruthy();
    expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('loading');
    await waitFor(() => {
      expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('live');
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0][0]).toBeInstanceOf(AbortSignal);
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('实时');
    expect(screen.getByTestId('realtime-alerts-new').textContent).toBe('2');
    fireEvent.click(screen.getByTestId('dashboard-realtime-refresh'));
    await waitFor(() => {
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
    client.clear();
  });

  it('接口失败且无数据时显示连接中断，不显示假数字', async () => {
    vi.spyOn(dashboardsApi, 'realtimeStatus').mockRejectedValue(new Error('network down'));
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, retryDelay: 1, gcTime: 0 } } });
    render(
      <QueryClientProvider client={client}>
        <DashboardRealtimeStatus />
      </QueryClientProvider>,
    );
    await waitFor(() => {
      expect(screen.getByTestId('realtime-status-panel').getAttribute('data-phase')).toBe('error');
    }, { timeout: 3000 });
    expect(screen.getByTestId('realtime-status-label').textContent).toBe('连接中断');
    expect(screen.getByTestId('realtime-status-unavailable')).toBeTruthy();
    expect(screen.queryByTestId('realtime-tile-capture')).toBeNull();
    client.clear();
  });
});

describe('DashboardOverviewFreshness 新鲜度', () => {
  it('新鲜：显示最后更新与距今秒数，不标陈旧', () => {
    render(<DashboardOverviewFreshness updatedAt={NOW - 2000} now={NOW} />);
    const el = screen.getByTestId('dashboard-overview-freshness');
    expect(el.getAttribute('data-stale')).toBe('false');
    expect(el.textContent).toContain('最后更新');
    expect(el.textContent).toContain('距今 2 秒');
    expect(el.className).not.toContain('text-gold-500');
  });

  it('超过 10 秒未更新：标为数据陈旧（金色）', () => {
    render(<DashboardOverviewFreshness updatedAt={NOW - 15_000} now={NOW} />);
    const el = screen.getByTestId('dashboard-overview-freshness');
    expect(el.getAttribute('data-stale')).toBe('true');
    expect(el.textContent).toContain('数据陈旧');
    expect(el.textContent).toContain('距今 15 秒');
    expect(el.className).toContain('text-gold-500');
  });

  it('刷新失败：更新失败 · 数据陈旧样式，仍显示上次更新时间', () => {
    render(<DashboardOverviewFreshness updatedAt={NOW - 1000} now={NOW} isError />);
    const el = screen.getByTestId('dashboard-overview-freshness');
    expect(el.getAttribute('data-stale')).toBe('true');
    expect(el.textContent).toContain('更新失败');
    expect(el.textContent).toContain('数据陈旧');
    expect(el.textContent).toContain('距今 1 秒');
    expect(el.className).toContain('text-gold-500');
  });

  it('尚无更新时间时不渲染', () => {
    const { container } = render(<DashboardOverviewFreshness updatedAt={null} now={NOW} />);
    expect(container.firstChild).toBeNull();
  });
});
