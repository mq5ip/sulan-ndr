import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { TopologyEdge, TopologyNode, TopologyResponse } from '@/types/screen';
import { formatBytes } from '@/lib/format';
import TopologyPage from './TopologyPage';
import { edgeKeyOf } from './topology/topologyLayout';

const mocks = vi.hoisted(() => ({ topology: vi.fn() }));
vi.mock('@/api/ops/dashboards', () => ({ dashboardsApi: { topology: mocks.topology } }));

const EXT1 = 'ip:203.0.113.9';
const EXT2 = 'ip:198.51.100.7';
const INT1 = 'asset:db-01';
const INT2 = 'ip:10.10.2.20';
const PROBE1 = 'probe:p1';

const BASE_NODES: TopologyNode[] = [
  {
    id: EXT1, kind: 'ip', label: '203.0.113.9', ip: '203.0.113.9', hostname: 'scanner.example',
    alert_count: 12, risk_score: 92, risk_level: 'critical', is_internal: false,
  },
  { id: EXT2, kind: 'ip', label: '198.51.100.7', ip: '198.51.100.7', alert_count: 0, is_internal: false },
  {
    id: INT1, kind: 'asset', label: '核心数据库', ip: '10.10.1.5', hostname: 'db-01', device_type: 'database',
    alert_count: 4, risk_score: 80, risk_level: 'high', is_internal: true, importance: 5, status: 'online',
  },
  { id: INT2, kind: 'ip', label: '办公终端', ip: '10.10.2.20', alert_count: 0, is_internal: true },
  { id: PROBE1, kind: 'probe', label: '核心探针', ip: '10.10.0.9', alert_count: 0, is_internal: true },
];

const BASE_EDGES: TopologyEdge[] = [
  {
    source: EXT1, target: INT1, bytes: 5_000_000, packets: 4_000, flows: 20,
    protocol: 'TCP', app_protocol: 'TLS', alert_count: 7, severity: 'high', direction: 'inbound',
  },
  {
    source: INT2, target: EXT2, bytes: 800_000, packets: 900, flows: 12,
    app_protocol: 'DNS', alert_count: 0,
  },
  { source: PROBE1, target: INT1, bytes: 40_000_000, packets: 30_000, flows: 600, protocol: 'TCP', alert_count: 0 },
  { source: INT1, target: INT2, bytes: 120_000, packets: 150, flows: 8, alert_count: 0 },
];
const K_RISK = edgeKeyOf(BASE_EDGES[0]);
const K_DNS = edgeKeyOf(BASE_EDGES[1]);
const K_BACK = edgeKeyOf(BASE_EDGES[3]);

function makeResponse(overrides: Partial<TopologyResponse> = {}): TopologyResponse {
  return {
    nodes: BASE_NODES,
    edges: BASE_EDGES,
    meta: {
      max_nodes: 80,
      truncated: false,
      include_probes: true,
      node_count: BASE_NODES.length,
      edge_count: BASE_EDGES.length,
    },
    window: 'realtime',
    ...overrides,
  };
}

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid='route-location'>{loc.pathname + loc.search}</div>;
}

function renderPage(initial = '/screen/topology') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const utils = render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initial]}>
        <Routes>
          <Route path='/screen/topology' element={<TopologyPage />} />
          <Route path='*' element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...utils, client };
}

async function mountReady() {
  const utils = renderPage();
  await screen.findByTestId('topology-node-' + INT1);
  return utils;
}

function node(id: string): HTMLElement {
  return screen.getByTestId('topology-node-' + id);
}

function hit(key: string): Element {
  const el = document.querySelector('[data-edge-hit="' + key + '"]');
  if (!el) throw new Error('missing edge hit ' + key);
  return el;
}

function externalNodeCount(container: HTMLElement): number {
  return container.querySelectorAll('[data-testid^="topology-node-"][data-lane="external"]').length;
}

beforeEach(() => {
  mocks.topology.mockReset();
  mocks.topology.mockImplementation((args: { window?: string; include_probes?: boolean }) =>
    Promise.resolve(
      makeResponse({
        window: args.window,
        nodes: args.include_probes === false ? BASE_NODES.filter((n) => n.kind !== 'probe') : BASE_NODES,
      }),
    ),
  );
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('TopologyPage 分层访问关系图', () => {
  it('按外部端点 → 内部资产 → 采集探针三栏渲染，并用箭头/流光/数据属性标出涉警关系', async () => {
    await mountReady();
    const laneIds = Array.from(document.querySelectorAll('[data-testid^="topology-lane-"]')).map(
      (el) => el.getAttribute('data-testid'),
    );
    expect(laneIds).toEqual(['topology-lane-external', 'topology-lane-internal', 'topology-lane-probe']);
    expect(screen.getByTestId('topology-graph-panel')).toBeTruthy();
    expect(node(EXT1).getAttribute('data-lane')).toBe('external');
    expect(node(INT1).getAttribute('data-lane')).toBe('internal');
    expect(node(INT2).getAttribute('data-lane')).toBe('internal');
    expect(node(PROBE1).getAttribute('data-lane')).toBe('probe');

    expect(node(EXT1).getAttribute('data-risk')).toBe('critical');
    expect(node(INT1).getAttribute('data-risk')).toBe('high');
    expect(node(EXT2).getAttribute('data-risk')).toBeNull();
    expect(node(EXT1).getAttribute('aria-label')).toBe('外部节点，203.0.113.9，scanner.example，告警 12，风险评分 92');
    expect(node(INT1).getAttribute('aria-label')).toBe('内部资产，核心数据库，10.10.1.5，告警 4，风险评分 80');
    expect(node(PROBE1).getAttribute('aria-label')).toContain('采集探针，核心探针');
    expect(node(EXT1).getAttribute('aria-pressed')).toBe('false');

    const legend = screen.getByTestId('topology-legend').textContent ?? '';
    expect(legend).toContain('外部端点');
    expect(legend).toContain('内部资产');
    expect(legend).toContain('采集探针');
    expect(legend).toContain('箭头 = 访问方向');
    expect(legend).toContain('流量由小到大');
    expect(legend).toContain('涉警关系');

    const risky = document.querySelector('[data-edge-key="' + K_RISK + '"]');
    expect(risky?.getAttribute('data-risky')).toBe('true');
    const riskyLine = risky?.querySelector('.tj-topology-edge-line');
    expect(riskyLine?.getAttribute('marker-end')).toContain('arrow-risky');
    expect(riskyLine?.getAttribute('marker-end')).toContain('url(#');
    expect(risky?.querySelector('.tj-topology-edge-glow')).toBeTruthy();
    expect(risky?.querySelector('.tj-topology-edge-flow')).toBeTruthy();

    const safe = document.querySelector('[data-edge-key="' + K_BACK + '"]');
    expect(safe?.getAttribute('data-risky')).toBe('false');
    expect(safe?.querySelector('.tj-topology-edge-glow')).toBeNull();
    expect(safe?.querySelector('.tj-topology-edge-flow')).toBeNull();
    expect(safe?.querySelector('.tj-topology-edge-line')?.getAttribute('marker-end')).toContain('arrow-normal');

    expect(hit(K_RISK).getAttribute('aria-label')).toBe(
      '访问关系 203.0.113.9 → 核心数据库，流量 ' + formatBytes(5_000_000) + '，TLS，涉警 7。点击或按回车查看详情',
    );
    expect(hit(K_BACK).getAttribute('aria-label')).toContain('无告警');
    expect(mocks.topology).toHaveBeenCalledWith(
      { window: 'realtime', limit: 80, include_probes: true },
      expect.anything(),
    );
    expect(screen.getByText('实时更新')).toBeTruthy();
    expect(screen.getByTestId('topology-top-edges-panel')).toBeTruthy();
    expect(screen.getByRole('group', { name: /网络访问关系拓扑图/ })).toBeTruthy();
  });

  it('无数据时展示空态，不渲染图例与图', async () => {
    mocks.topology.mockImplementation(() => Promise.resolve(makeResponse({ nodes: [], edges: [] })));
    renderPage();
    expect(await screen.findByText('暂无访问关系数据')).toBeTruthy();
    expect(screen.queryByTestId('topology-legend')).toBeNull();
    expect(screen.queryByTestId('topology-viewport')).toBeNull();
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('0 节点 · 0 条关系');
  });

  it('网段过滤在防抖后只保留匹配节点，未匹配时给出空态并可一键清空', async () => {
    renderPage();
    await screen.findByTestId('topology-node-' + INT1);
    const input = screen.getByLabelText('按网段或 IP 过滤拓扑') as HTMLInputElement;
    expect(document.querySelector('[data-edge-hit="' + K_DNS + '"]')).toBeTruthy();

    fireEvent.change(input, { target: { value: '198.51' } });
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + INT1)).toBeNull(), { timeout: 2000 });
    expect(node(EXT2)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + EXT1)).toBeNull();
    expect(document.querySelector('[data-edge-hit="' + K_DNS + '"]')).toBeNull();
    expect(screen.getByTestId('topology-legend')).toBeTruthy();

    fireEvent.change(input, { target: { value: 'no-such-host' } });
    expect(await screen.findByText('网段过滤未匹配到节点', {}, { timeout: 2000 })).toBeTruthy();
    expect(screen.queryByTestId('topology-legend')).toBeNull();
    expect(screen.queryByTestId('topology-viewport')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: '清空过滤' }));
    await screen.findByTestId('topology-node-' + INT1);
    expect(input.value).toBe('');
    expect(node(EXT1)).toBeTruthy();
    expect(screen.getByTestId('topology-legend')).toBeTruthy();
  });

  it('点击节点后右侧显示节点详情、高亮关联关系并可清除选中', async () => {
    await mountReady();
    const inspector = screen.getByTestId('topology-inspector-panel');
    expect(within(inspector).getByText('选择节点或关系')).toBeTruthy();

    fireEvent.click(node(EXT1));
    expect(node(EXT1).getAttribute('aria-pressed')).toBe('true');
    expect(node(INT1).getAttribute('aria-pressed')).toBe('false');
    expect(within(inspector).getByText('节点详情')).toBeTruthy();
    expect(within(inspector).getByText('告警 12')).toBeTruthy();
    expect(within(inspector).getByText('scanner.example')).toBeTruthy();
    expect(within(inspector).getByText('外部')).toBeTruthy();
    expect(within(inspector).getByText('相关告警')).toBeTruthy();
    expect(within(inspector).getByRole('button', { name: /检索该 IP 的全流量/ })).toBeTruthy();
    expect(within(inspector).queryByRole('button', { name: /下钻资产档案/ })).toBeNull();
    expect(screen.getByRole('button', { name: /清除选中/ })).toBeTruthy();

    const relatedLine = document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-line');
    const otherLine = document.querySelector('[data-edge-key="' + K_BACK + '"] .tj-topology-edge-line');
    expect(relatedLine?.getAttribute('marker-end')).toContain('arrow-risky');
    expect(otherLine?.getAttribute('marker-end')).toContain('arrow-dim');

    fireEvent.click(screen.getByRole('button', { name: /清除选中/ }));
    expect(within(inspector).getByText('选择节点或关系')).toBeTruthy();
    expect(node(EXT1).getAttribute('aria-pressed')).toBe('false');
    expect(
      document.querySelector('[data-edge-key="' + K_BACK + '"] .tj-topology-edge-line')?.getAttribute('marker-end'),
    ).toContain('arrow-normal');

    fireEvent.click(node(INT1));
    expect(within(inspector).getByRole('button', { name: /下钻资产档案/ })).toBeTruthy();
    expect(within(inspector).getByText('db-01')).toBeTruthy();
  });

  it('点击连线或键盘选中连线展示关系详情与涉警信息，并可切回源节点', async () => {
    await mountReady();
    const inspector = screen.getByTestId('topology-inspector-panel');
    const riskHit = hit(K_RISK);
    fireEvent.click(riskHit);
    expect(riskHit.getAttribute('aria-pressed')).toBe('true');
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    expect(within(inspector).getByText('涉警 7')).toBeTruthy();
    expect(within(inspector).getByText('TLS')).toBeTruthy();
    expect(within(inspector).getByText(formatBytes(5_000_000))).toBeTruthy();
    expect(within(inspector).getByRole('button', { name: /下钻该会话全流量/ })).toBeTruthy();
    expect(screen.getByTestId('topology-edge-label').textContent).toContain('告警 7');
    expect(
      document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-line')?.getAttribute('marker-end'),
    ).toContain('arrow-selected');

    const backHit = hit(K_BACK);
    fireEvent.keyDown(backHit, { key: 'Enter' });
    expect(backHit.getAttribute('aria-pressed')).toBe('true');
    expect(hit(K_RISK).getAttribute('aria-pressed')).toBe('false');
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    expect(screen.getByTestId('topology-edge-label').textContent).toBe(formatBytes(120_000));

    fireEvent.click(within(inspector).getByRole('button', { name: /查看源节点/ }));
    expect(within(inspector).getByText('节点详情')).toBeTruthy();
    expect(node(INT1).getAttribute('aria-pressed')).toBe('true');
    expect(screen.queryByTestId('topology-edge-label')).toBeNull();

    fireEvent.keyDown(hit(K_RISK), { key: ' ' });
    expect(hit(K_RISK).getAttribute('aria-pressed')).toBe('true');
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
  });

  it('双击资产节点下钻资产档案，双击 IP 节点进入全流量检索', async () => {
    await mountReady();
    fireEvent.doubleClick(node(INT1));
    expect((await screen.findByTestId('route-location')).textContent).toBe('/assets/db-01');

    cleanup();
    renderPage();
    await screen.findByTestId('topology-node-' + INT2);
    fireEvent.doubleClick(node(INT2));
    expect((await screen.findByTestId('route-location')).textContent).toBe('/search?q=ip%3A10.10.2.20');
  });

  it('键盘 +/−/0、方向键与视图按钮可缩放平移复位，输入控件内的按键不误触发', async () => {
    await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    const canvas = screen.getByTestId('topology-canvas');
    const initial = canvas.style.transform;
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(screen.getByTestId('topology-viewport-zoom-percent').textContent).toBe('100%');

    fireEvent.keyDown(viewport, { key: '+' });
    expect(viewport.getAttribute('data-zoom')).toBe('125');
    fireEvent.keyDown(viewport, { key: '=' });
    expect(viewport.getAttribute('data-zoom')).toBe('156');
    fireEvent.keyDown(viewport, { key: '-' });
    expect(viewport.getAttribute('data-zoom')).toBe('125');
    fireEvent.keyDown(viewport, { key: '0' });
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(canvas.style.transform).toBe(initial);

    fireEvent.keyDown(viewport, { key: '+', ctrlKey: true });
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    fireEvent.keyDown(screen.getByTestId('topology-viewport-zoom-in'), { key: '+' });
    expect(viewport.getAttribute('data-zoom')).toBe('100');

    fireEvent.keyDown(viewport, { key: 'ArrowLeft' });
    expect(canvas.style.transform).not.toBe(initial);
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    fireEvent.keyDown(viewport, { key: 'Escape' });
    expect(canvas.style.transform).toBe(initial);

    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    expect(viewport.getAttribute('data-zoom')).toBe('125');
    expect(screen.getByTestId('topology-viewport-zoom-percent').textContent).toBe('125%');
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-out'));
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-reset'));
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(canvas.style.transform).toBe(initial);
  });

  it('滚轮以指针为锚缩放并阻止页面滚动，拖拽只平移不改变缩放', async () => {
    await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    const stage = screen.getByTestId('topology-stage');
    const canvas = screen.getByTestId('topology-canvas');
    const initial = canvas.style.transform;

    const wheelIn = new WheelEvent('wheel', { deltaY: -300, clientX: 400, clientY: 250, bubbles: true, cancelable: true });
    const notCanceled = fireEvent(stage, wheelIn);
    expect(notCanceled).toBe(false);
    const zoomed = Number(viewport.getAttribute('data-zoom'));
    expect(zoomed).toBeGreaterThan(100);
    expect(canvas.style.transform).not.toBe(initial);

    fireEvent(stage, new WheelEvent('wheel', { deltaY: 300, clientX: 400, clientY: 250, bubbles: true, cancelable: true }));
    expect(Number(viewport.getAttribute('data-zoom'))).toBeLessThan(zoomed);
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-reset'));
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(canvas.style.transform).toBe(initial);

    const firePointer = (type: string, target: Element, x: number, y: number) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 0 });
      Object.defineProperty(ev, 'pointerId', { value: 1 });
      Object.defineProperty(ev, 'pointerType', { value: 'mouse' });
      act(() => {
        target.dispatchEvent(ev);
      });
    };

    firePointer('pointerdown', node(INT1), 400, 300);
    firePointer('pointermove', node(INT1), 460, 340);
    firePointer('pointerup', node(INT1), 460, 340);
    expect(canvas.style.transform).toBe(initial);

    firePointer('pointerdown', stage, 400, 300);
    firePointer('pointermove', stage, 405, 300);
    firePointer('pointermove', stage, 460, 340);
    expect(canvas.style.transform).not.toBe(initial);
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    firePointer('pointerup', stage, 460, 340);
    const dragged = canvas.style.transform;
    firePointer('pointerdown', stage, 460, 340);
    firePointer('pointermove', stage, 460, 340);
    expect(canvas.style.transform).toBe(dragged);
    firePointer('pointercancel', stage, 460, 340);

    fireEvent.keyDown(viewport, { key: '0' });
    expect(canvas.style.transform).toBe(initial);
  });

  it('realtime 数据刷新不重置缩放/平移，暂停只停止流光并可恢复', async () => {
    const { client } = await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    fireEvent.keyDown(viewport, { key: 'ArrowLeft' });
    expect(viewport.getAttribute('data-zoom')).toBe('125');
    const transformed = screen.getByTestId('topology-canvas').style.transform;
    const callsBefore = mocks.topology.mock.calls.length;

    await act(async () => {
      await client.invalidateQueries({ queryKey: ['screen', 'topology'] });
    });
    await waitFor(() => expect(mocks.topology.mock.calls.length).toBeGreaterThan(callsBefore));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('125');
    expect(screen.getByTestId('topology-canvas').style.transform).toBe(transformed);
    expect(screen.getByTestId('topology-viewport').getAttribute('data-motion')).toBe('on');
    expect(screen.getByTestId('topology-motion')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /暂停实时/ }));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-motion')).toBe('off');
    expect(screen.queryByTestId('topology-motion')).toBeNull();
    expect(screen.getByRole('button', { name: /恢复实时/ })).toBeTruthy();
    expect(screen.getByText(/已暂停 · 截至/)).toBeTruthy();
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('125');
    expect(screen.getByTestId('topology-canvas').style.transform).toBe(transformed);
    expect((document.querySelector('[data-window="1h"]') as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('156');
    fireEvent.click(screen.getByRole('button', { name: /恢复实时/ }));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-motion')).toBe('on');
    expect(screen.getByTestId('topology-motion')).toBeTruthy();
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('156');
  });

  it('切换时间窗与含探针开关会按新条件请求并复位视角', async () => {
    await mountReady();
    const first = screen.getByTestId('topology-viewport');
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    expect(first.getAttribute('data-zoom')).toBe('125');

    fireEvent.click(document.querySelector('[data-window="1h"]') as Element);
    await waitFor(() => expect(mocks.topology).toHaveBeenCalledWith(
      { window: '1h', limit: 80, include_probes: true },
      expect.anything(),
    ));
    await waitFor(() => expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('100'));
    expect((document.querySelector('[data-window="1h"]') as HTMLButtonElement).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('screen-window-realtime').getAttribute('aria-pressed')).toBe('false');
    await screen.findByTestId('topology-node-' + INT1);

    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('125');
    const probesToggle = screen.getByRole('button', { name: '含探针' });
    expect(probesToggle.getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(probesToggle);
    await waitFor(() => expect(mocks.topology).toHaveBeenCalledWith(
      { window: '1h', limit: 80, include_probes: false },
      expect.anything(),
    ));
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + PROBE1)).toBeNull());
    expect(screen.getByRole('button', { name: '含探针' }).getAttribute('aria-pressed')).toBe('false');
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('100');
  });

  it('超出默认上限时折叠并提示，展开后可看全部；刷新保留展开而切换范围后复位', async () => {
    const many: TopologyNode[] = [];
    for (let i = 1; i <= 8; i += 1) {
      const ip = '203.0.113.' + i;
      many.push({ id: 'ip:' + ip, kind: 'ip', label: ip, ip, alert_count: 9 - i, is_internal: false });
    }
    const nodes = [...many, ...BASE_NODES.filter((n) => n.id !== EXT1 && n.id !== EXT2)];
    const edges = BASE_EDGES.filter(
      (e) => e.source !== EXT1 && e.target !== EXT1 && e.source !== EXT2 && e.target !== EXT2,
    );
    mocks.topology.mockImplementation((args: { window?: string; include_probes?: boolean }) =>
      Promise.resolve(
        makeResponse({
          window: args.window,
          nodes: args.include_probes === false ? nodes.filter((n) => n.kind !== 'probe') : nodes,
          edges,
        }),
      ),
    );
    const { client, container } = await mountReady();
    expect(externalNodeCount(container)).toBe(6);
    expect(screen.queryByTestId('topology-node-ip:203.0.113.7')).toBeNull();
    const expand = screen.getByTestId('topology-expand-external');
    expect(expand.getAttribute('aria-label')).toBe('展开外部端点其余 2 个节点');
    expect(expand.textContent).toContain('展开其余 2 个节点');

    fireEvent.click(expand);
    await waitFor(() => expect(externalNodeCount(container)).toBe(8));
    expect(screen.getByTestId('topology-node-ip:203.0.113.8')).toBeTruthy();
    expect(screen.queryByTestId('topology-expand-external')).toBeNull();

    const callsBefore = mocks.topology.mock.calls.length;
    await act(async () => {
      await client.invalidateQueries({ queryKey: ['screen', 'topology'] });
    });
    await waitFor(() => expect(mocks.topology.mock.calls.length).toBeGreaterThan(callsBefore));
    expect(externalNodeCount(container)).toBe(8);

    fireEvent.click(screen.getByRole('button', { name: '含探针' }));
    await waitFor(() => expect(externalNodeCount(container)).toBe(6));
    expect(screen.getByTestId('topology-expand-external')).toBeTruthy();
  });

  it('截断与降级元数据会显示对应徽标', async () => {
    mocks.topology.mockImplementation(() =>
      Promise.resolve(makeResponse({ degraded: true, meta: { max_nodes: 50, truncated: true } })),
    );
    await mountReady();
    expect(screen.getByText('已截断 Top 50')).toBeTruthy();
    expect(screen.getByText('降级数据')).toBeTruthy();
    expect(screen.getByTestId('topology-node-' + INT1)).toBeTruthy();
  });

  it('加载失败时展示错误信息并可重新加载', async () => {
    mocks.topology.mockRejectedValueOnce(new Error('拓扑服务暂不可用'));
    renderPage();
    expect(await screen.findByText('拓扑服务暂不可用')).toBeTruthy();
    expect(screen.queryByTestId('topology-legend')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /重新加载/ }));
    expect(await screen.findByTestId('topology-node-' + INT1)).toBeTruthy();
    expect(screen.getByTestId('topology-legend')).toBeTruthy();
  });

  it('关系筛选按分区方向过滤连线与节点，并可恢复全部；跨区通道展示汇总标签', async () => {
    await mountReady();
    const filter = screen.getByTestId('topology-relation-filter');
    const all = within(filter).getByRole('button', { name: /全部 4/ });
    expect(all.getAttribute('aria-pressed')).toBe('true');
    const inbound = within(filter).getByRole('button', { name: /外→内 1/ });
    const outbound = within(filter).getByRole('button', { name: /内→外 1/ });
    const lateral = within(filter).getByRole('button', { name: /内→内 1/ });
    const probe = within(filter).getByRole('button', { name: /探针观测 1/ });
    const external = within(filter).getByRole('button', { name: /外→外 0/ });
    expect(inbound.getAttribute('aria-pressed')).toBe('false');

    // 通道汇总标签：外部端点↔内部资产、内部资产↔采集探针
    const pills = Array.from(document.querySelectorAll('.tj-topology-channel-pill')).map((el) => el.textContent ?? '');
    expect(pills.some((t) => t.includes('外→内'))).toBe(true);
    expect(pills.some((t) => t.includes('内→外'))).toBe(true);
    expect(pills.some((t) => t.includes('内→探针') || t.includes('探针→内'))).toBe(true);

    fireEvent.click(inbound);
    expect(inbound.getAttribute('aria-pressed')).toBe('true');
    expect(all.getAttribute('aria-pressed')).toBe('false');
    expect(document.querySelector('[data-edge-hit="' + K_RISK + '"]')).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_BACK + '"]')).toBeNull();
    expect(screen.queryByTestId('topology-node-' + EXT2)).toBeNull();
    expect(screen.queryByTestId('topology-node-' + PROBE1)).toBeNull();
    expect(screen.getByTestId('topology-node-' + INT1)).toBeTruthy();
    expect(screen.getByTestId('topology-top-edges-panel').textContent).toContain('203.0.113.9 → 10.10.1.5');
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('2 节点 · 1 条关系');

    fireEvent.click(lateral);
    expect(document.querySelector('[data-edge-hit="' + K_BACK + '"]')).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_RISK + '"]')).toBeNull();
    expect(screen.getByTestId('topology-node-' + INT2)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + EXT1)).toBeNull();

    fireEvent.click(probe);
    expect(hit(edgeKeyOf(BASE_EDGES[2]))).toBeTruthy();
    expect(screen.getByTestId('topology-node-' + PROBE1)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + INT2)).toBeNull();

    fireEvent.click(external);
    expect(screen.queryByTestId('topology-node-' + INT1)).toBeNull();
    expect(document.querySelector('[data-edge-hit]')).toBeNull();
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('0 节点 · 0 条关系');
    expect(screen.queryByTestId('topology-viewport')).toBeNull();
    expect(screen.getByText('暂无外→外访问关系')).toBeTruthy();

    fireEvent.click(within(filter).getByRole('button', { name: /全部 4/ }));
    expect(all.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_RISK + '"]')).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_BACK + '"]')).toBeTruthy();

    // 选中关系后切换筛选会清空选中，避免残留不可见的详情
    fireEvent.click(hit(K_BACK));
    expect(screen.getByTestId('topology-edge-label')).toBeTruthy();
    fireEvent.click(outbound);
    expect(screen.queryByTestId('topology-edge-label')).toBeNull();
    expect(hit(K_DNS)).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_BACK + '"]')).toBeNull();
    expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + INT1)).toBeNull();
  });
});
