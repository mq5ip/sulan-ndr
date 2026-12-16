import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/api/client';
import { dashboardsApi } from '@/api/ops/dashboards';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('T78 dashboardsApi 默认窗口为实时', () => {
  it('未显式传 window 时 overview/traffic/threats/topology/geo/attackChains 均请求 realtime', async () => {
    const spy = vi.spyOn(api, 'get').mockResolvedValue({} as never);
    await dashboardsApi.overview();
    await dashboardsApi.traffic();
    await dashboardsApi.threats();
    await dashboardsApi.topology();
    await dashboardsApi.geo();
    await dashboardsApi.attackChains();
    const calls = spy.mock.calls;
    expect(calls.map((c) => c[0])).toEqual([
      '/dashboards/overview',
      '/dashboards/traffic',
      '/dashboards/threats',
      '/dashboards/topology',
      '/dashboards/geo',
      '/dashboards/attack-chains',
    ]);
    for (const call of calls) {
      expect(call[1]).toMatchObject({ window: 'realtime' });
    }
    expect(calls[3][1]).toMatchObject({ window: 'realtime', limit: 80, include_probes: true });
    expect(calls[5][1]).toMatchObject({ window: 'realtime', limit: 20 });
  });

  it('显式 window 仍优先，不被默认实时覆盖', async () => {
    const spy = vi.spyOn(api, 'get').mockResolvedValue({} as never);
    await dashboardsApi.overview('24h');
    await dashboardsApi.traffic('6h');
    await dashboardsApi.threats('30d');
    await dashboardsApi.topology({ window: '1h', limit: 10, include_probes: false });
    await dashboardsApi.geo('7d');
    await dashboardsApi.attackChains({ window: '30d', limit: 5 });
    const calls = spy.mock.calls;
    expect(calls[0][1]).toEqual({ window: '24h' });
    expect(calls[1][1]).toEqual({ window: '6h' });
    expect(calls[2][1]).toEqual({ window: '30d' });
    expect(calls[3][1]).toEqual({ window: '1h', limit: 10, include_probes: false });
    expect(calls[4][1]).toEqual({ window: '7d' });
    expect(calls[5][1]).toEqual({ window: '30d', limit: 5, incident_id: undefined });
  });
});
