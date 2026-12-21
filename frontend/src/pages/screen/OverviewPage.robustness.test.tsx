import { Component, type ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ overview: vi.fn(), traffic: vi.fn(), wsTypes: [] as string[][] }));

vi.mock('@/api/ops/dashboards', () => ({ dashboardsApi: { overview: mocks.overview, traffic: mocks.traffic } }));
vi.mock('echarts/core', () => ({
  use: vi.fn(),
  init: vi.fn((host: HTMLElement) => ({
    setOption: vi.fn(),
    resize: vi.fn(),
    on: vi.fn(),
    off: vi.fn(),
    dispose: vi.fn(() => {
      host.innerHTML = '';
    }),
  })),
}));
vi.mock('echarts/charts', () => ({ BarChart: {}, CustomChart: {}, EffectScatterChart: {}, GraphChart: {}, LinesChart: {}, MapChart: {}, PieChart: {}, ScatterChart: {}, LineChart: {} }));
vi.mock('echarts/components', () => ({ AriaComponent: {}, DataZoomComponent: {}, DatasetComponent: {}, GraphicComponent: {}, GridComponent: {}, LegendComponent: {}, MarkLineComponent: {}, MarkPointComponent: {}, TitleComponent: {}, ToolboxComponent: {}, TooltipComponent: {}, TransformComponent: {} }));
vi.mock('echarts/features', () => ({ LabelLayout: {}, UniversalTransition: {} }));
vi.mock('echarts/renderers', () => ({ CanvasRenderer: {} }));
vi.mock('@/realtime/hooks', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/realtime/hooks')>();
  return {
    ...actual,
    useWsEvent: (types: string[]) => {
      mocks.wsTypes.push([...types]);
    },
  };
});

import OverviewPage, { OVERVIEW_LIVE_EVENT_TYPES } from './OverviewPage';

// 与后端 service.py 规范形状一致的基线数据；后续用例只破坏其中某个字段。
const canonicalOverview: any = {
  kpi: { alerts_total: 5, alerts_open: 2, alerts_critical: 1, alerts_high: 1, incidents_active: 1, incidents_new: 1, flows_total: 100, bytes_total: 5000, packets_total: 200, assets_total: 10, assets_at_risk: 2, probes_online: 1, probes_total: 1, iocs_active: 3, iocs_hits: 1, files_malicious: 0 },
  trends: [{ bucket: '2026-12-17T00:00:00Z', alerts: 1, incidents: 0 }],
  severity_distribution: [{ severity: 'critical', count: 1 }, { severity: 'low', count: 2 }],
  top_sources: [{ source: 'ids', count: 3 }],
  top_alert_types: [{ alert_type: 'Port Scan', count: 3, engine: 'ids' }],
  recent_alerts: [{ id: 1, alert_uid: 'a1', title: 'scan', severity: 'high', status: 'open', src_ip: '1.1.1.1', dst_ip: '2.2.2.2', created_at: '2026-12-17T00:00:00Z', incident_id: null }],
  recent_incidents: [{ id: 1, title: 'incident', severity: 'high', status: 'open', risk_score: 70, attack_type: 'scan', attack_stage: 'recon', src_ip: '1.1.1.1', dst_ip: '2.2.2.2', alert_count: 2, last_seen: '2026-12-17T00:00:00Z' }],
  top_risky_assets: [{ id: 1, ip: '10.0.0.1', hostname: 'host', risk_score: 80, risk_level: 'high', alert_count: 2 }],
  health: { status: 'ok' }, window: 'realtime', start: '2026-12-17T00:00:00Z', end: '2026-12-17T00:01:00Z', degraded: false, refresh_after_ms: 3000,
};
const canonicalTraffic: any = {
  kpi: { flows: 100, bytes: 5000, packets: 200, avg_bytes_per_flow: 50 },
  timeline: [{ bucket: '2026-12-17T00:00:00Z', bytes: 5000, packets: 200, flows: 100 }],
  protocol_distribution: [{ protocol: 'TCP', bytes: 5000, flows: 100 }],
  app_protocol_distribution: [{ app_protocol: 'TLS', flows: 100 }],
  direction_distribution: [], top_conversations: [], top_assets: [], top_ports: [], window: 'realtime', start: '2026-12-17T00:00:00Z', end: '2026-12-17T00:01:00Z', degraded: false,
};

class Boundary extends Component<{ children: ReactNode }, { error: string }> {
  state = { error: '' };
  static getDerivedStateFromError(e: unknown) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
  render() {
    return this.state.error ? <div data-testid="boom">{this.state.error}</div> : this.props.children;
  }
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

let clients: QueryClient[] = [];
function renderOverview() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  clients.push(client);
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/screen/overview']}>
        <Routes>
          <Route path="/screen/overview" element={<Boundary><OverviewPage /></Boundary>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('OverviewPage 对真实响应形状漂移的韧性（回归：页面运行出错）', () => {
  beforeEach(() => {
    mocks.overview.mockReset();
    mocks.traffic.mockReset();
    mocks.wsTypes.length = 0;
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => {
    for (const c of clients) c.clear();
    clients = [];
    vi.restoreAllMocks();
  });

  it('规范数据正常渲染，且实时订阅不包含每 5 秒的 stats.tick 噪声事件', async () => {
    mocks.overview.mockResolvedValue(clone(canonicalOverview));
    mocks.traffic.mockResolvedValue(clone(canonicalTraffic));
    renderOverview();
    await screen.findByTestId('overview-alert-stream');
    expect(screen.getByTestId('overview-page')).toBeTruthy();
    expect(screen.getAllByText('scan').length).toBeGreaterThan(0);
    expect(screen.getByText('incident')).toBeTruthy();
    expect(screen.getByText('10.0.0.1')).toBeTruthy();
    expect(screen.getByText('Port Scan')).toBeTruthy();
    expect(screen.queryByTestId('boom')).toBeNull();
    expect(OVERVIEW_LIVE_EVENT_TYPES).toContain('alert.created');
    expect(OVERVIEW_LIVE_EVENT_TYPES).not.toContain('stats.tick');
    expect(mocks.wsTypes.length).toBeGreaterThan(0);
    for (const types of mocks.wsTypes) expect(types).not.toContain('stats.tick');
    expect(mocks.wsTypes.some((types) => types.includes('alert.created'))).toBe(true);
  });

  it('容器字段不是数组/对象时全部回退空态，不进入错误边界', async () => {
    const o = clone(canonicalOverview);
    Object.assign(o, { kpi: 'oops', trends: 7, severity_distribution: { a: 1 }, top_sources: 'oops', top_alert_types: 5, recent_alerts: { a: 1 }, recent_incidents: 'oops', top_risky_assets: 3, start: {}, end: [], degraded: 'yes' });
    const t = clone(canonicalTraffic);
    Object.assign(t, { kpi: 12, timeline: 'oops', protocol_distribution: {}, app_protocol_distribution: { a: 1 }, direction_distribution: {}, top_conversations: 'oops', top_assets: 3, top_ports: null });
    mocks.overview.mockResolvedValue(o);
    mocks.traffic.mockResolvedValue(t);
    renderOverview();
    expect(await screen.findByText('暂无告警')).toBeTruthy();
    expect(screen.getByText('暂无活跃事件')).toBeTruthy();
    expect(screen.getAllByText('时间窗内暂无流量数据').length).toBeGreaterThan(0);
    expect(screen.getByText('暂无来源数据')).toBeTruthy();
    expect(screen.getByText('暂无风险资产')).toBeTruthy();
    expect(screen.queryByTestId('boom')).toBeNull();
  });

  it('数组内字段为对象/数字/数组时逐项降级显示，不抛 .toLowerCase/.slice/React child 错误', async () => {
    const o = clone(canonicalOverview);
    o.trends = [{ bucket: { a: 1 }, alerts: 'x', incidents: {} }];
    o.severity_distribution = [{ severity: 5, count: 1 }, { severity: { a: 1 }, count: 'x' }];
    o.top_sources = [{ source: { a: 1 }, count: 'x' }, null, 'junk'];
    o.top_alert_types = [{ alert_type: { a: 1 }, count: [], engine: 5 }, { alert_type: 42, count: '3', engine: {} }];
    o.recent_alerts = [
      null,
      'junk',
      { id: 'bad', title: { a: 1 } },
      { id: 7, alert_uid: 5, title: { a: 1 }, severity: 12, status: { x: 1 }, src_ip: [], dst_ip: {}, created_at: 123, incident_id: 'x' },
      { id: 8, title: '', severity: { a: 1 }, status: 7, src_ip: '1.1.1.1', dst_ip: null },
    ];
    o.recent_incidents = [
      null,
      'junk',
      { id: { a: 1 }, title: {}, severity: 12, status: 3, attack_type: 7, attack_stage: { a: 1 }, src_ip: [], dst_ip: {}, last_seen: 5, risk_score: 'high', alert_count: 'many' },
      { id: 'inc-9', title: '', severity: [], status: 9, attack_type: 'scan', attack_stage: 'recon' },
    ];
    o.top_risky_assets = [
      { id: 1, ip: { a: 1 }, hostname: 5, alert_count: 'x', risk_score: { a: 1 } },
      { id: 2, ip: '10.0.0.2', hostname: '', alert_count: Number.NaN, risk_score: Number.POSITIVE_INFINITY },
    ];
    const t = clone(canonicalTraffic);
    t.timeline = [{ bucket: { a: 1 }, bytes: 'x', packets: {}, flows: [] }];
    t.app_protocol_distribution = [{ app_protocol: { a: 1 }, flows: 'x' }, { app_protocol: 5, flows: [] }];
    mocks.overview.mockResolvedValue(o);
    mocks.traffic.mockResolvedValue(t);
    renderOverview();
    expect(await screen.findByTestId('overview-alert-stream')).toBeTruthy();
    expect(screen.getAllByText('（无标题告警）').length).toBe(2);
    expect(screen.getByTestId('overview-incident-carousel')).toBeTruthy();
    expect(screen.getByText('#unknown')).toBeTruthy();
    expect(screen.getAllByText('（无标题事件）').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/未知主机/).length).toBe(2);
    expect(screen.getByText('10.0.0.2')).toBeTruthy();
    expect(screen.getByText('未知来源')).toBeTruthy();
    expect(screen.getAllByText('未分类').length).toBe(2);
    expect(screen.getAllByText('未知').length).toBeGreaterThan(0);
    expect(screen.queryByTestId('boom')).toBeNull();
  });

  it('overview / traffic 同时返回 null 时展示空态，不崩溃', async () => {
    mocks.overview.mockResolvedValue(null);
    mocks.traffic.mockResolvedValue(null);
    renderOverview();
    expect(await screen.findByText('暂无告警')).toBeTruthy();
    expect(screen.getByText('暂无活跃事件')).toBeTruthy();
    expect(screen.getByTestId('overview-page')).toBeTruthy();
    expect(screen.queryByTestId('boom')).toBeNull();
  });
});

describe('F26 OverviewPage 快照新鲜度与响应式结构', () => {
  beforeEach(() => {
    mocks.overview.mockReset();
    mocks.traffic.mockReset();
    mocks.wsTypes.length = 0;
  });
  afterEach(() => {
    for (const c of clients) c.clear();
    clients = [];
    vi.restoreAllMocks();
  });

  it('取最旧来源的 generated_at 显示陈旧，KPI/主栅格保留两列、三列与桌面六列响应式入口', async () => {
    const oldIso = new Date(Date.now() - 300_000).toISOString();
    const newIso = new Date(Date.now() - 10_000).toISOString();
    const o = clone(canonicalOverview);
    Object.assign(o, { generated_at: oldIso, snapshot_stale: true, snapshot_age_ms: 300_000 });
    const t = clone(canonicalTraffic);
    Object.assign(t, { generated_at: newIso });
    mocks.overview.mockResolvedValue(o);
    mocks.traffic.mockResolvedValue(t);
    renderOverview();
    await screen.findByTestId('overview-alert-stream');
    const badge = screen.getByTestId('backend-freshness');
    expect(badge.getAttribute('data-state')).toBe('stale');
    expect(badge.getAttribute('data-generated-at')).toBe(oldIso);
    expect(Number(badge.getAttribute('data-age-ms'))).toBeGreaterThanOrEqual(300_000);
    expect(badge.textContent).toContain('数据陈旧 · 后台重建中');
    expect(badge.textContent).toContain('不是客户端请求完成时间');
    expect(screen.queryByTestId('screen-freshness')).toBeNull();
    expect(screen.queryByTestId('boom')).toBeNull();

    const page = screen.getByTestId('overview-page');
    expect(page.className).toContain('tj-overview-page');
    const kpiRow = screen.getByTestId('overview-kpi-row');
    for (const cls of ['shrink-0', 'grid-cols-2', 'sm:grid-cols-3', 'xl:grid-cols-6']) {
      expect(kpiRow.className.split(/\s+/)).toContain(cls);
    }
    const main = page.querySelector('.tj-overview-main');
    expect(main).not.toBeNull();
    expect(main!.classList.contains('tj-screen-grid')).toBe(true);
    expect(main!.querySelectorAll('.tj-overview-col').length).toBe(3);
  });
});
