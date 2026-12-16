import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RealtimeStatusBarView, ScreenRealtimeStatusBar } from './RealtimeStatusBar';
import { dashboardsApi } from '@/api/ops/dashboards';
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

const NOW = Date.parse('2026-12-15T08:00:20.000Z');

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('RealtimeStatusBarView 各状态', () => {
  it('loading：骨架占位，不显示假数字、不脉冲', () => {
    render(<RealtimeStatusBarView data={null} updatedAt={null} now={NOW} isLoading reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.getAttribute('data-phase')).toBe('loading');
    expect(screen.getByTestId('screen-realtime-label').textContent).toContain('加载中');
    expect(screen.getByTestId('screen-realtime-skeleton')).toBeTruthy();
    expect(screen.getByTestId('screen-realtime-dot').className).not.toContain('tj-rt-pulse');
    expect(toggle.getAttribute('aria-label')).toContain('加载中');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    // 不渲染任何 brief 数字
    expect(screen.queryByTestId('rt-brief-traffic')).toBeNull();
  });

  it('live：脉冲点 + 实时标签 + brief 真实字段，aria 可读', () => {
    render(<RealtimeStatusBarView data={sample()} updatedAt={NOW - 1000} now={NOW} reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.tagName).toBe('BUTTON');
    expect(toggle.getAttribute('data-phase')).toBe('live');
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('实时');
    expect(screen.getByTestId('screen-realtime-dot').className).toContain('tj-rt-pulse');
    expect(screen.getByTestId('screen-realtime-dot').className).toContain('bg-ok');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('采集正常');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('eth0');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('42包');
    expect(screen.getByTestId('rt-brief-ws').textContent).toBe('WS 可用');
    expect(screen.getByTestId('rt-brief-probes').textContent).toBe('探针 1 / 2');
    expect(screen.getByTestId('rt-brief-traffic').textContent).toBe('60s 2.0 Kbps·5流');
    expect(screen.getByTestId('rt-brief-alerts').textContent).toBe('告警+2/严重1/事件1');
    expect(screen.getByTestId('rt-brief-updated').textContent).toContain('1 秒前');
    const aria = toggle.getAttribute('aria-label') ?? '';
    expect(aria).toContain('实时状态：实时');
    expect(aria).toContain('真实采集与实时通道运行中');
    expect(aria).toContain('最后更新');
    expect(aria).toContain('按回车查看详情');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(toggle.getAttribute('aria-controls')).toBeTruthy();
  });

  it('减少动效时不施加脉冲类', () => {
    render(<RealtimeStatusBarView data={sample()} updatedAt={NOW - 1000} now={NOW} reducedMotion />);
    expect(screen.getByTestId('screen-realtime-dot').className).not.toContain('tj-rt-pulse');
    expect(screen.getByTestId('screen-realtime-toggle').getAttribute('data-phase')).toBe('live');
  });

  it('degraded：显示降级与中文原因，展开详情可查看原因指引与字段', () => {
    const degraded = sample({
      status: 'degraded',
      degraded_reasons: ['database_error', 'websocket_unavailable'],
      capture: {
        ...sample().capture!,
        status: 'degraded', ready: false, receiving: false, recent_packets: 0,
        degraded_reasons: ['no_live_task'], active_task: null, interface: null,
      },
      websocket: { available: false, connections: 0 },
    });
    render(<RealtimeStatusBarView data={degraded} updatedAt={NOW - 1000} now={NOW} reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.getAttribute('data-phase')).toBe('degraded');
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('降级');
    expect(toggle.getAttribute('data-phase')).not.toBe('live');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('采集降级');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('网卡 —');
    expect(screen.getByTestId('rt-brief-ws').textContent).toBe('WS 不可用');
    expect(toggle.getAttribute('aria-label')).toContain('降级');
    expect(toggle.getAttribute('aria-label')).toContain('数据库异常');
    expect(toggle.getAttribute('aria-label')).not.toContain('实时状态：实时');

    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const dialog = screen.getByTestId('screen-realtime-detail');
    expect(dialog.getAttribute('role')).toBe('dialog');
    expect(toggle.getAttribute('aria-controls')).toBe(dialog.id);
    expect(screen.getByTestId('rt-detail-label').textContent).toBe('降级');
    expect(screen.getByTestId('rt-detail-reasons').textContent).toContain('数据库异常');
    expect(screen.getByTestId('rt-detail-reasons').textContent).toContain('实时通道服务端不可用');
    expect(screen.getByTestId('rt-detail-reasons').textContent).toContain('未运行实时采集任务');
    expect(screen.getByTestId('rt-detail-capture').textContent).toContain('采集降级');
    expect(screen.getByTestId('rt-detail-active_task').textContent).toContain('—');
    expect(screen.getByTestId('rt-detail-alerts_new').textContent).toContain('2');
    expect(screen.getByTestId('rt-detail-latest_alert').textContent).toMatch(/\d{2}:\d{2}:\d{2}/);

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByTestId('screen-realtime-detail')).toBeNull();
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
  });

  it('stale：超过 10 秒未更新显示数据陈旧，不显示实时、不脉冲', () => {
    render(<RealtimeStatusBarView data={sample()} updatedAt={NOW - 12_000} now={NOW} reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.getAttribute('data-phase')).toBe('stale');
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('数据陈旧');
    expect(screen.getByTestId('screen-realtime-dot').className).not.toContain('tj-rt-pulse');
    expect(toggle.getAttribute('aria-label')).toContain('实时状态：数据陈旧');
    expect(toggle.getAttribute('aria-label')).not.toContain('实时状态：实时');
    expect(screen.getByTestId('rt-brief-updated').className).toContain('text-gold-500');
    // 保留旧快照字段
    expect(screen.getByTestId('rt-brief-probes').textContent).toBe('探针 1 / 2');
    fireEvent.click(toggle);
    expect(screen.getByTestId('rt-detail-desc').textContent).toContain('10 秒未更新');
    expect(screen.getByTestId('rt-detail-freshness').textContent).toContain('数据陈旧');
    expect(screen.getByTestId('rt-detail-capture').textContent).toContain('采集正常');
  });

  it('error：无数据请求失败显示连接中断与重试提示，不显示骨架', () => {
    render(<RealtimeStatusBarView data={null} updatedAt={null} now={NOW} isError reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.getAttribute('data-phase')).toBe('error');
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('连接中断');
    expect(screen.queryByTestId('screen-realtime-skeleton')).toBeNull();
    expect(screen.getByTestId('screen-realtime-brief').textContent).toContain('实时状态接口不可用，正在重试');
    expect(toggle.getAttribute('aria-label')).toContain('连接中断');
  });

  it('stale(error)：有旧数据但刷新失败 → 连接中断并保留旧值', () => {
    render(<RealtimeStatusBarView data={sample()} updatedAt={NOW - 2000} now={NOW} isError reducedMotion={false} />);
    const toggle = screen.getByTestId('screen-realtime-toggle');
    expect(toggle.getAttribute('data-phase')).toBe('stale');
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('连接中断');
    expect(screen.getByTestId('rt-brief-capture').textContent).toContain('采集正常');
    fireEvent.click(toggle);
    expect(screen.getByTestId('rt-detail-desc').textContent).toContain('保留上次快照');
  });

  it('0 值与缺失值区分：0 保留 0，缺失显示 —', () => {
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
    render(<RealtimeStatusBarView data={zero} updatedAt={NOW - 1000} now={NOW} />);
    expect(screen.getByTestId('rt-brief-capture').textContent).toBe('采集降级·网卡 —·0包');
    expect(screen.getByTestId('rt-brief-ws').textContent).toBe('WS 不可用');
    expect(screen.getByTestId('rt-brief-probes').textContent).toBe('探针 0 / —');
    expect(screen.getByTestId('rt-brief-traffic').textContent).toBe('60s 0.0 bps·0流');
    expect(screen.getByTestId('rt-brief-alerts').textContent).toBe('告警+0/严重0/事件0');
    expect(screen.getByTestId('rt-brief-latest').textContent).toBe('最新告警 —');
    fireEvent.click(screen.getByTestId('screen-realtime-toggle'));
    expect(screen.getByTestId('rt-detail-active_task').textContent).toContain('—');
    expect(screen.getByTestId('rt-detail-probes').textContent).toContain('0 / —');
    expect(screen.getByTestId('rt-detail-alerts_new').textContent).toContain('0');
    expect(screen.getByTestId('rt-detail-latest_alert').textContent).toContain('—');
    expect(screen.getByTestId('rt-detail-generated').textContent).toContain('—');
  });

  it('按钮可反复开关详情，点击外部关闭', () => {
    render(
      <div>
        <RealtimeStatusBarView data={sample()} updatedAt={NOW - 1000} now={NOW} defaultOpen reducedMotion />
        <button type="button" data-testid="outside">outside</button>
      </div>,
    );
    expect(screen.getByTestId('screen-realtime-detail')).toBeTruthy();
    fireEvent.mouseDown(screen.getByTestId('outside'));
    expect(screen.queryByTestId('screen-realtime-detail')).toBeNull();
    fireEvent.click(screen.getByTestId('screen-realtime-toggle'));
    expect(screen.getByTestId('screen-realtime-detail')).toBeTruthy();
    fireEvent.click(screen.getByTestId('screen-realtime-toggle'));
    expect(screen.queryByTestId('screen-realtime-detail')).toBeNull();
  });
});

describe('ScreenRealtimeStatusBar 连接真实查询', () => {
  it('请求 GET /dashboards/realtime-status（带 AbortSignal）并渲染实时', async () => {
    const spy = vi.spyOn(dashboardsApi, 'realtimeStatus').mockResolvedValue(sample());
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(
      <QueryClientProvider client={client}>
        <ScreenRealtimeStatusBar />
      </QueryClientProvider>,
    );
    expect(screen.getByTestId('screen-realtime-toggle').getAttribute('data-phase')).toBe('loading');
    await waitFor(() => {
      expect(screen.getByTestId('screen-realtime-toggle').getAttribute('data-phase')).toBe('live');
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0][0]).toBeInstanceOf(AbortSignal);
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('实时');
    client.clear();
  });

  it('接口失败且无数据时显示连接中断', async () => {
    vi.spyOn(dashboardsApi, 'realtimeStatus').mockRejectedValue(new Error('network down'));
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false, retryDelay: 1, gcTime: 0 } },
    });
    render(
      <QueryClientProvider client={client}>
        <ScreenRealtimeStatusBar />
      </QueryClientProvider>,
    );
    await waitFor(() => {
      expect(screen.getByTestId('screen-realtime-toggle').getAttribute('data-phase')).toBe('error');
    }, { timeout: 3000 });
    expect(screen.getByTestId('screen-realtime-label').textContent).toBe('连接中断');
    client.clear();
  });
});
