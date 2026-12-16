import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type { RealtimeStatusResponse } from '@/types/screen';

// 模拟 deriveRealtimeStatus 返回 reasons 缺失（异常/旧版快照），组件必须以空数组兜底渲染
vi.mock('@/pages/screen/realtime', async () => {
  const actual = await vi.importActual<typeof import('@/pages/screen/realtime')>('@/pages/screen/realtime');
  return {
    ...actual,
    deriveRealtimeStatus: (args: Parameters<typeof actual.deriveRealtimeStatus>[0]) => {
      const view = actual.deriveRealtimeStatus(args);
      return { ...view, reasons: undefined as never };
    },
  };
});

import { RealtimeStatusBarView } from './RealtimeStatusBar';

const NOW = Date.parse('2026-12-15T08:00:20.000Z');

const degraded: RealtimeStatusResponse = {
  generated_at: '2026-12-15T08:00:18Z',
  refresh_after_ms: 3000,
  status: 'degraded',
  degraded_reasons: ['demo_mode'],
  capture: {
    status: 'degraded', ready: false, degraded_reasons: ['demo_mode'], active_task: null,
    interface: null, last_packet_at: null, recent_packets: 0, receiving: false, live_tasks: [],
  },
  websocket: { available: true, connections: 1 },
  probes: { online: 0, total: 1 },
  traffic: { flows: 0, bytes: 0, packets: 0, bytes_per_second: 0, packets_per_second: 0, flows_per_minute: 0 },
  threats: { alerts_new: 0, alerts_critical_new: 0, alerts_high_new: 0, alerts_open_critical: 0, incidents_active: 0, incidents_new: 0 },
  latest_alert_at: null,
  latest_flow_at: null,
};

afterEach(() => { cleanup(); });

describe('RealtimeStatusBarView reasons 缺失兜底', () => {
  it('view.reasons 为 undefined 时详情面板正常渲染且不展示原因列表', () => {
    render(
      <RealtimeStatusBarView
        data={degraded}
        updatedAt={NOW - 1000}
        now={NOW}
        defaultOpen
        reducedMotion
      />,
    );
    expect(screen.getByTestId('screen-realtime-toggle').getAttribute('data-phase')).toBe('degraded');
    expect(screen.getByTestId('screen-realtime-detail')).toBeTruthy();
    expect(screen.getByTestId('rt-detail-rows')).toBeTruthy();
    expect(screen.getByTestId('rt-detail-label').textContent).toBe('降级');
    expect(screen.queryByTestId('rt-detail-reasons')).toBeNull();
  });
});
