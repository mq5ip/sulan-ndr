import { act } from 'react';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
  it('按外部端点 → 内部资产 → 采集探针三层轨道渲染，并用箭头/流光/数据属性标出涉警关系', async () => {
    await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    expect(viewport.getAttribute('data-projection')).toBe('perspective');
    expect(viewport.getAttribute('data-yaw')).toBe('-28');
    expect(viewport.getAttribute('data-pitch')).toBe('24');
    expect(screen.getByTestId('topology-camera-readout').textContent).toContain('3D 轨道');
    expect(node(EXT1).style.left).not.toBe(node(INT1).style.left);
    expect(node(EXT1).getAttribute('data-depth')).toBeTruthy();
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

  it('键盘 +/−/0、方向键与视图按钮可缩放旋转平移复位，输入控件内的按键不误触发', async () => {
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

    const leftBefore = node(EXT1).style.left;
    fireEvent.keyDown(viewport, { key: 'ArrowLeft' });
    expect(Number(viewport.getAttribute('data-yaw'))).toBeLessThan(-28);
    expect(node(EXT1).style.left).not.toBe(leftBefore);
    // 旋转由 3D 投影重算节点位置，画布 CSS transform 只负责缩放/平移。
    expect(canvas.style.transform).toBe(initial);
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    fireEvent.keyDown(viewport, { key: 'ArrowDown' });
    expect(viewport.getAttribute('data-pitch')).toBe('16');
    fireEvent.keyDown(viewport, { key: 'ArrowUp', shiftKey: true });
    expect(viewport.getAttribute('data-pan-y')).toBe('36');
    fireEvent.keyDown(viewport, { key: 'ArrowRight', shiftKey: true });
    expect(viewport.getAttribute('data-pan-x')).toBe('-36');
    expect(canvas.style.transform).not.toBe(initial);
    fireEvent.keyDown(viewport, { key: 'Escape' });
    expect(canvas.style.transform).toBe(initial);
    expect(viewport.getAttribute('data-yaw')).toBe('-28');
    expect(viewport.getAttribute('data-pitch')).toBe('24');
    expect(viewport.getAttribute('data-pan-x')).toBe('0');
    expect(viewport.getAttribute('data-pan-y')).toBe('0');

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

  it('普通滚轮不拦截页面滚动；显式滚轮缩放或 Ctrl+滚轮才缩放，左键拖拽旋转、Shift/右键拖拽平移', async () => {
    await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    const stage = screen.getByTestId('topology-stage');
    const canvas = screen.getByTestId('topology-canvas');
    const initial = canvas.style.transform;
    const yaw0 = viewport.getAttribute('data-yaw');

    const wheel = (deltaY: number, init: Partial<WheelEventInit> = {}): boolean => {
      let notCanceled = true;
      const event = new WheelEvent('wheel', {
        deltaY, clientX: 400, clientY: 250, bubbles: true, cancelable: true, ...init,
      });
      act(() => {
        notCanceled = stage.dispatchEvent(event);
      });
      return notCanceled;
    };

    // 默认：滚轮属于页面/网格滚动，不 preventDefault，也不改变相机。
    expect(viewport.getAttribute('data-wheel-mode')).toBe('scroll');
    expect(wheel(-300)).toBe(true);
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(canvas.style.transform).toBe(initial);

    const wheelMode = screen.getByTestId('topology-wheel-mode');
    expect(wheelMode.getAttribute('aria-pressed')).toBe('false');
    expect(wheelMode.textContent).toBe('滚轮翻页');
    fireEvent.click(wheelMode);
    expect(viewport.getAttribute('data-wheel-mode')).toBe('zoom');
    expect(wheelMode.getAttribute('aria-pressed')).toBe('true');
    expect(wheelMode.textContent).toBe('滚轮缩放');
    expect(wheel(-300)).toBe(false);
    const zoomed = Number(viewport.getAttribute('data-zoom'));
    expect(zoomed).toBeGreaterThan(100);
    expect(canvas.style.transform).not.toBe(initial);
    expect(wheel(300)).toBe(false);
    expect(Number(viewport.getAttribute('data-zoom'))).toBeLessThan(zoomed);
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-reset'));
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    expect(canvas.style.transform).toBe(initial);

    // 关闭滚轮缩放后恢复页面滚动；Ctrl+滚轮仍可在任何模式下缩放并阻止默认。
    fireEvent.click(wheelMode);
    expect(viewport.getAttribute('data-wheel-mode')).toBe('scroll');
    expect(wheel(-300, { ctrlKey: true })).toBe(false);
    expect(Number(viewport.getAttribute('data-zoom'))).toBeGreaterThan(100);
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-reset'));

    const firePointer = (
      type: string,
      target: Element,
      x: number,
      y: number,
      init: Partial<MouseEventInit> = {},
    ) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 0, ...init });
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
    expect(viewport.getAttribute('data-yaw')).toBe(yaw0);

    // 3px 以内的抖动不改变视角。
    firePointer('pointerdown', stage, 400, 300);
    firePointer('pointermove', stage, 402, 300);
    expect(viewport.getAttribute('data-yaw')).toBe(yaw0);
    firePointer('pointermove', stage, 460, 340);
    expect(viewport.getAttribute('data-yaw')).not.toBe(yaw0);
    expect(canvas.style.transform).toBe(initial);
    expect(viewport.getAttribute('data-zoom')).toBe('100');
    firePointer('pointerup', stage, 460, 340);

    const yawAfterRotate = viewport.getAttribute('data-yaw');
    firePointer('pointermove', stage, 560, 400);
    expect(viewport.getAttribute('data-yaw')).toBe(yawAfterRotate);

    firePointer('pointerdown', stage, 400, 300, { shiftKey: true });
    firePointer('pointermove', stage, 460, 340, { shiftKey: true });
    firePointer('pointerup', stage, 460, 340, { shiftKey: true });
    expect(viewport.getAttribute('data-pan-x')).toBe('60');
    expect(viewport.getAttribute('data-pan-y')).toBe('40');
    expect(canvas.style.transform).not.toBe(initial);
    const dragged = canvas.style.transform;

    firePointer('pointerdown', stage, 460, 340, { button: 2 });
    firePointer('pointermove', stage, 430, 330, { button: 2 });
    firePointer('pointercancel', stage, 430, 330, { button: 2 });
    expect(viewport.getAttribute('data-pan-x')).toBe('30');
    expect(viewport.getAttribute('data-pan-y')).toBe('30');
    expect(canvas.style.transform).not.toBe(dragged);

    fireEvent.keyDown(viewport, { key: '0' });
    expect(canvas.style.transform).toBe(initial);
    expect(viewport.getAttribute('data-yaw')).toBe('-28');
    expect(viewport.getAttribute('data-pitch')).toBe('24');
    expect(viewport.getAttribute('data-pan-x')).toBe('0');
    expect(viewport.getAttribute('data-pan-y')).toBe('0');
  });

  it('realtime 数据刷新不重置缩放/平移，暂停只停止流光并可恢复', async () => {
    const { client } = await mountReady();
    const viewport = screen.getByTestId('topology-viewport');
    fireEvent.click(screen.getByTestId('topology-viewport-zoom-in'));
    fireEvent.keyDown(viewport, { key: 'ArrowLeft' });
    expect(viewport.getAttribute('data-zoom')).toBe('125');
    const yawBeforeRefresh = viewport.getAttribute('data-yaw');
    const transformed = screen.getByTestId('topology-canvas').style.transform;
    const callsBefore = mocks.topology.mock.calls.length;

    await act(async () => {
      await client.invalidateQueries({ queryKey: ['screen', 'topology'] });
    });
    await waitFor(() => expect(mocks.topology.mock.calls.length).toBeGreaterThan(callsBefore));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-zoom')).toBe('125');
    expect(screen.getByTestId('topology-viewport').getAttribute('data-yaw')).toBe(yawBeforeRefresh);
    expect(screen.getByTestId('topology-canvas').style.transform).toBe(transformed);
    expect(screen.getByTestId('topology-viewport').getAttribute('data-motion')).toBe('on');
    expect(screen.getByTestId('topology-motion')).toBeTruthy();
    expect(document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-flow')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /暂停实时/ }));
    expect(screen.getByTestId('topology-viewport').getAttribute('data-motion')).toBe('off');
    expect(screen.queryByTestId('topology-motion')).toBeNull();
    expect(document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-flow')).toBeNull();
    expect(document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-glow')).toBeNull();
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
    expect(document.querySelector('[data-edge-key="' + K_RISK + '"] .tj-topology-edge-flow')).toBeTruthy();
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

  it('关系筛选按分区方向过滤连线与节点，并可恢复全部', async () => {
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

  it('默认展示可点选的访问关系清单；节点详情列出全部关联 IP、方向、关系类型、流量/会话/告警与探针归属', async () => {
    await mountReady();
    const K_PROBE = edgeKeyOf(BASE_EDGES[2]);
    const inspector = screen.getByTestId('topology-inspector-panel');
    expect(within(inspector).getByText('选择节点或关系')).toBeTruthy();
    const list = within(inspector).getByTestId('topology-relation-list');
    expect(within(list).getByTestId('topology-relation-' + K_RISK)).toBeTruthy();
    expect(within(list).getByTestId('topology-relation-' + K_DNS)).toBeTruthy();
    expect(within(list).getByTestId('topology-relation-' + K_BACK)).toBeTruthy();
    expect(within(list).getByTestId('topology-relation-' + K_PROBE)).toBeTruthy();

    // 全图仅 1 条探针，但只有探针端点的 1 条关系可直接归属；其余 3 条明确标注未提供归属
    const summary = within(inspector).getByTestId('topology-probe-summary').textContent ?? '';
    expect(summary).toMatch(/可直接归属\s*1\s*条/);
    expect(summary).toMatch(/未提供归属\s*3\s*条/);
    expect(summary).toContain('核心探针');

    const riskRow = within(list).getByTestId('topology-relation-' + K_RISK);
    expect(riskRow.textContent).toContain('203.0.113.9');
    expect(riskRow.textContent).toContain('核心数据库');
    expect(riskRow.textContent).toContain('外→内');
    expect(riskRow.textContent).toContain(formatBytes(5_000_000));
    expect(riskRow.textContent).toContain('会话 20');
    expect(riskRow.textContent).toContain('涉警 7');
    expect(riskRow.textContent).toContain('未提供探针归属');
    const probeRow = within(list).getByTestId('topology-relation-' + K_PROBE);
    expect(probeRow.textContent).toContain('探针观测');
    expect(probeRow.textContent).toContain('核心探针');

    // 从清单点选探针关系：可确认是来源探针，不显示未归属提示
    fireEvent.click(probeRow);
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    expect(within(inspector).getByTestId('topology-edge-probe').textContent).toContain('来源探针 · 核心探针');
    expect(within(inspector).queryByTestId('topology-edge-probe-note')).toBeNull();

    // 从清单点选普通涉警关系：明示未提供归属与接口边界
    fireEvent.click(screen.getByRole('button', { name: /清除选中/ }));
    fireEvent.click(within(screen.getByTestId('topology-relation-list')).getByTestId('topology-relation-' + K_RISK));
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    expect(within(inspector).getByTestId('topology-edge-relation').textContent).toContain('外→内');
    expect(within(inspector).getByTestId('topology-edge-probe').textContent).toContain('未提供探针归属');
    expect(within(inspector).getByTestId('topology-edge-probe-note').textContent).toContain('拓扑接口未返回该流量的采集探针归属');

    // 查看目的节点：INT1 的全部 3 条直连关系（含被访问与主动访问）
    fireEvent.click(within(inspector).getByRole('button', { name: /查看目的节点/ }));
    expect(within(inspector).getByText('节点详情')).toBeTruthy();
    expect(within(inspector).getAllByText(/^告警 \d+$/)).toHaveLength(1);
    const neighbors = within(inspector).getByTestId('topology-neighbor-list');
    expect(neighbors.querySelectorAll('button[data-testid^="topology-neighbor-"]')).toHaveLength(3);
    const nbRisk = within(neighbors).getByTestId('topology-neighbor-' + K_RISK);
    expect(nbRisk.getAttribute('data-direction')).toBe('incoming');
    expect(nbRisk.getAttribute('aria-pressed')).toBe('false');
    expect(nbRisk.textContent).toContain('被访问');
    expect(nbRisk.textContent).toContain('203.0.113.9');
    expect(nbRisk.textContent).toContain('外→内');
    expect(nbRisk.textContent).toContain(formatBytes(5_000_000));
    expect(nbRisk.textContent).toContain('会话 20');
    expect(nbRisk.textContent).toContain('涉警 7');
    expect(nbRisk.textContent).toContain('未提供探针归属');
    const nbProbe = within(neighbors).getByTestId('topology-neighbor-' + K_PROBE);
    expect(nbProbe.textContent).toContain('被访问');
    expect(nbProbe.textContent).toContain('核心探针');
    expect(nbProbe.textContent).toContain('探针观测');
    expect(nbProbe.textContent).toContain(formatBytes(40_000_000));
    expect(nbProbe.textContent).toContain('会话 600');
    const nbBack = within(neighbors).getByTestId('topology-neighbor-' + K_BACK);
    expect(nbBack.getAttribute('data-direction')).toBe('outgoing');
    expect(nbBack.textContent).toContain('访问');
    expect(nbBack.textContent).not.toContain('被访问');
    expect(nbBack.textContent).toContain('办公终端');
    expect(nbBack.textContent).toContain('10.10.2.20');
    expect(nbBack.textContent).toContain('内→内');
    expect(nbBack.textContent).toContain('会话 8');

    // 点邻居行切换到该关系详情
    fireEvent.click(nbRisk);
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    expect(within(inspector).getByText('涉警 7')).toBeTruthy();
    expect(within(inspector).getByText('TLS')).toBeTruthy();
    expect(within(inspector).getByTestId('topology-edge-probe').textContent).toContain('未提供探针归属');

    // 详情内返回目的节点，再用对端箭头切换节点：INT1 → INT2
    fireEvent.click(within(inspector).getByRole('button', { name: /查看目的节点/ }));
    fireEvent.click(within(inspector).getByRole('button', { name: '切换到节点 办公终端' }));
    expect(within(inspector).getByText('节点详情')).toBeTruthy();
    expect(node(INT2).getAttribute('aria-pressed')).toBe('true');
    expect(node(INT1).getAttribute('aria-pressed')).toBe('false');
    const wsNeighbors = within(inspector).getByTestId('topology-neighbor-list');
    expect(wsNeighbors.querySelectorAll('button[data-testid^="topology-neighbor-"]')).toHaveLength(2);
    const outRow = within(wsNeighbors).getByTestId('topology-neighbor-' + K_BACK);
    // K_BACK 的源是 INT1、目的是 INT2：站在 INT2 视角它是入方向，但不能把方向误标成内→外
    expect(outRow.getAttribute('data-direction')).toBe('incoming');
    expect(outRow.textContent).toContain('被访问');
    expect(outRow.textContent).not.toContain('内→外');
    expect(outRow.textContent).toContain('10.10.1.5');
    expect(outRow.textContent).toContain('内→内');
    expect(within(inspector).getByRole('button', { name: '切换到节点 核心数据库' })).toBeTruthy();
  });

  it('搜索资产名 / 探针名 / 完整 IP 时聚焦命中并带出直接关联节点与关系，可清空搜索恢复', async () => {
    await mountReady();
    const input = screen.getByLabelText('按网段或 IP 过滤拓扑') as HTMLInputElement;
    expect(input.getAttribute('aria-label')).toBe('按网段或 IP 过滤拓扑');
    expect(input.getAttribute('placeholder')).toContain('搜索 IP / 资产 / 探针');
    const K_PROBE = edgeKeyOf(BASE_EDGES[2]);
    const clearSearch = () => {
      const noteEl = screen.getByTestId('topology-search-note');
      fireEvent.click(within(noteEl).getByRole('button', { name: /清空搜索/ }));
    };

    // 资产名：命中「核心数据库」→ 带出 EXT1 / INT2 / PROBE1 与 3 条关系，非直连的 EXT2 不出现
    fireEvent.change(input, { target: { value: '核心数据库' } });
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + EXT2)).toBeNull(), { timeout: 2000 });
    expect(node(INT1)).toBeTruthy();
    expect(node(EXT1)).toBeTruthy();
    expect(node(INT2)).toBeTruthy();
    expect(node(PROBE1)).toBeTruthy();
    expect(hit(K_RISK)).toBeTruthy();
    expect(hit(K_BACK)).toBeTruthy();
    expect(hit(K_PROBE)).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_DNS + '"]')).toBeNull();
    const labelNote = screen.getByTestId('topology-search-note').textContent ?? '';
    expect(labelNote).toContain('聚焦');
    expect(labelNote).toContain('核心数据库');
    expect(labelNote).toContain('个直接关联节点');
    expect(labelNote).toContain('3 条关系');
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('4 节点 · 3 条关系');

    clearSearch();
    await waitFor(() => expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy(), { timeout: 2000 });
    expect(screen.queryByTestId('topology-search-note')).toBeNull();
    expect(input.value).toBe('');

    // 探针名：命中 PROBE1 → 只带出其直接相连的 INT1 与探针关系
    fireEvent.change(input, { target: { value: '核心探针' } });
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + EXT1)).toBeNull(), { timeout: 2000 });
    expect(node(PROBE1)).toBeTruthy();
    expect(node(INT1)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + INT2)).toBeNull();
    expect(screen.queryByTestId('topology-node-' + EXT2)).toBeNull();
    expect(hit(K_PROBE)).toBeTruthy();
    expect(document.querySelector('[data-edge-hit="' + K_RISK + '"]')).toBeNull();
    const probeNote = screen.getByTestId('topology-search-note').textContent ?? '';
    expect(probeNote).toContain('聚焦');
    expect(probeNote).toContain('核心探针');
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('2 节点 · 1 条关系');

    clearSearch();
    await waitFor(() => expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy(), { timeout: 2000 });

    // 完整 IP 不是网段前缀：同样带出直接邻居；IPv4 网段前缀才走严格过滤
    fireEvent.change(input, { target: { value: '10.10.1.5' } });
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + EXT2)).toBeNull(), { timeout: 2000 });
    expect(node(INT1)).toBeTruthy();
    expect(node(EXT1)).toBeTruthy();
    expect(node(INT2)).toBeTruthy();
    expect(node(PROBE1)).toBeTruthy();
    expect(screen.getByTestId('topology-search-note').textContent).toContain('聚焦');
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('4 节点 · 3 条关系');

    clearSearch();
    await waitFor(() => expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy(), { timeout: 2000 });

    fireEvent.change(input, { target: { value: '10.10.1' } });
    await waitFor(() => expect(screen.queryByTestId('topology-node-' + EXT1)).toBeNull(), { timeout: 2000 });
    expect(node(INT1)).toBeTruthy();
    expect(screen.queryByTestId('topology-node-' + INT2)).toBeNull();
    expect(screen.queryByTestId('topology-node-' + PROBE1)).toBeNull();
    expect(document.querySelector('[data-edge-hit]')).toBeNull();
    const scopeNote = screen.getByTestId('topology-search-note').textContent ?? '';
    expect(scopeNote).toContain('网段过滤');
    expect(scopeNote).toContain('仅保留两端都在网段内的关系');
    expect(screen.getByTestId('topology-graph-panel').textContent).toContain('1 节点 · 0 条关系');
    expect(screen.getByTestId('topology-inspector-panel').textContent).toContain('当前关系筛选范围内没有可列出的访问关系');

    clearSearch();
    await waitFor(() => expect(screen.getByTestId('topology-node-' + EXT2)).toBeTruthy(), { timeout: 2000 });
    expect(screen.getByTestId('topology-inspector-panel').textContent).toContain('访问关系清单');
  });

  it('节点关联清单不受图面折叠与 6 条悬停摘要限制，10 个对端全部列出且可点选', async () => {
    const hub: TopologyNode = {
      id: 'asset:hub', kind: 'asset', label: '枢纽服务器', ip: '10.20.0.1', hostname: 'hub-01',
      device_type: 'server', alert_count: 30, risk_score: 70, risk_level: 'high', is_internal: true,
    };
    const leaves: TopologyNode[] = Array.from({ length: 10 }, (_, i) => ({
      id: 'ip:203.0.113.' + (i + 1), kind: 'ip', label: '203.0.113.' + (i + 1),
      ip: '203.0.113.' + (i + 1), alert_count: i, is_internal: false,
    }));
    const edges: TopologyEdge[] = leaves.map((leaf, i) => ({
      source: leaf.id, target: hub.id, bytes: 10_000_000 * (10 - i), packets: 100,
      flows: 10 + i, app_protocol: 'TLS', alert_count: i, direction: 'inbound',
    }));
    mocks.topology.mockImplementation(() => Promise.resolve(makeResponse({ nodes: [hub, ...leaves], edges, window: 'realtime' })));
    renderPage();
    await screen.findByTestId('topology-node-' + hub.id);
    // 图面默认仅显示 external 前 6 个告警最高的端点
    expect(externalNodeCount(document.body)).toBe(6);
    fireEvent.click(node(hub.id));
    const inspector = screen.getByTestId('topology-inspector-panel');
    expect(within(inspector).getByText('节点详情')).toBeTruthy();
    const list = within(inspector).getByTestId('topology-neighbor-list');
    expect(list.querySelectorAll('button[data-testid^="topology-neighbor-"]')).toHaveLength(10);
    expect(list.textContent).toContain('共');
    leaves.forEach((leaf, i) => {
      const row = within(list).getByTestId('topology-neighbor-' + leaf.id + '->' + hub.id);
      expect(row.textContent).toContain(leaf.ip as string);
      expect(row.textContent).toContain('被访问');
      expect(row.textContent).toContain('外→内');
      expect(row.textContent).toContain(formatBytes(10_000_000 * (10 - i)));
      expect(row.textContent).toContain('会话 ' + (10 + i));
      if (i > 0) expect(row.textContent).toContain('涉警 ' + i);
      expect(row.textContent).toContain('未提供探针归属');
    });

    // 点选一个图面被折叠（第 1 个端点 alert 最低，默认不可见）的邻居：进入关系详情并自动展开
    const hiddenLeaf = leaves[0];
    expect(screen.queryByTestId('topology-node-' + hiddenLeaf.id)).toBeNull();
    fireEvent.click(within(list).getByTestId('topology-neighbor-' + hiddenLeaf.id + '->' + hub.id));
    expect(within(inspector).getByText('关系详情')).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId('topology-node-' + hiddenLeaf.id)).toBeTruthy());
    expect(externalNodeCount(document.body)).toBe(10);
    expect(screen.queryByTestId('topology-expand-external')).toBeNull();
    // 选中关系后右栏切换为该条关系的详情（清单仅用于未选中状态）
    expect(screen.queryByTestId('topology-relation-list')).toBeNull();
    expect(within(inspector).getByText('未提供探针归属')).toBeTruthy();
  });
});

const topologyCss = readFileSync(resolve(__dirname, 'topology/topology.css'), 'utf-8');

describe('TopologyPage pointer-events 交互契约', () => {
  it('SVG 背景网格的 pointer-events:none 不再命中页面布局或任何交互控件', async () => {
    const extras: TopologyNode[] = Array.from({ length: 6 }, (_, i) => {
      const ip = `198.51.100.${10 + i}`;
      return { id: `ip:${ip}`, kind: 'ip', label: ip, ip, alert_count: 0, is_internal: false };
    });
    mocks.topology.mockImplementation(() =>
      Promise.resolve(makeResponse({ nodes: [...BASE_NODES, ...extras], edges: BASE_EDGES })),
    );
    const style = document.createElement('style');
    style.textContent = topologyCss;
    document.head.appendChild(style);
    try {
      const { container } = await mountReady();
      const page = screen.getByTestId('topology-page');
      const layout = container.querySelector('.tj-screen-grid.tj-topology-layout-grid');
      expect(layout).not.toBeNull();
      expect(layout?.classList.contains('tj-topology-grid')).toBe(false);
      expect(window.getComputedStyle(layout as Element).pointerEvents).not.toBe('none');
      // 纵向滚动容器交给网格：页面固定满屏时，可在整个拓扑页上下滚动到详情/清单。
      expect(window.getComputedStyle(layout as Element).overflowY).toBe('auto');

      // 背景 rect 仍是唯一的 .tj-topology-grid，并继续不拦截指针；布局改用独立类名。
      const background = container.querySelector('svg.tj-topology-svg > rect.tj-topology-grid');
      expect(background).not.toBeNull();
      expect(container.querySelectorAll('.tj-topology-grid')).toHaveLength(1);
      expect(container.querySelector('.tj-topology-grid')).toBe(background);
      expect(window.getComputedStyle(background as Element).pointerEvents).toBe('none');

      // 真实加载拓扑 CSS 后读取 computed pointer-events：所有鼠标入口都不能继承 none。
      const edgeHit = hit(K_RISK);
      const interactive: Record<string, Element> = {
        图谱节点: node(INT1),
        访问关系筛选: within(screen.getByTestId('topology-relation-filter')).getByRole('button', { name: /^全部/ }),
        搜索框: screen.getByLabelText('按网段或 IP 过滤拓扑'),
        右侧关系清单: screen.getByTestId('topology-relation-' + K_RISK),
        展开节点: screen.getByTestId('topology-expand-external'),
        滚轮模式按钮: screen.getByTestId('topology-wheel-mode'),
        缩放控件: screen.getByTestId('topology-viewport-zoom-in'),
      };
      expect(page.contains(layout)).toBe(true);
      Object.entries(interactive).forEach(([label, el]) => {
        expect(window.getComputedStyle(el).pointerEvents, label).not.toBe('none');
      });
      expect(window.getComputedStyle(edgeHit).pointerEvents).toBe('stroke');

      // 选中节点后其余节点变暗，但必须仍能点击切换选中，不能把 pointer-events 也一起关掉。
      fireEvent.click(node(EXT1));
      expect(node(EXT1).getAttribute('aria-pressed')).toBe('true');
      expect(node(INT2).classList.contains('is-dim')).toBe(true);
      expect(window.getComputedStyle(node(INT2)).pointerEvents).not.toBe('none');
      fireEvent.click(node(INT2));
      expect(node(INT2).getAttribute('aria-pressed')).toBe('true');
      expect(node(EXT1).getAttribute('aria-pressed')).toBe('false');

      // 防止布局类名与 SVG 背景类名重新合流为同一条全局禁用规则。
      expect(topologyCss).toContain('.tj-topology-svg .tj-topology-grid {');
      expect(topologyCss).toContain('.tj-screen-grid.tj-topology-layout-grid {');
      expect(topologyCss).not.toMatch(/^\s*\.tj-topology-grid\s*\{/m);
      expect(topologyCss).not.toContain('.tj-screen-grid.tj-topology-grid {');
      expect(topologyCss).not.toMatch(/\.tj-topology-3d-node\.is-dim\s*\{[^}]*pointer-events:\s*none/);
      expect(topologyCss).toContain('.tj-topology-3d-wheel-mode {');
      expect(topologyCss).toContain('overscroll-behavior: contain;');
    } finally {
      style.remove();
    }
  });
});

describe('TopologyPage 工作台下钻', () => {
  it('节点详情的告警 / 事件 / 资产入口带 URL 编码的 IP 查询并跳转真实工作台路由', async () => {
    const cases: Array<[string, string]> = [
      ['topology-node-alerts', '/alerts?q=203.0.113.9'],
      ['topology-node-events', '/events?q=203.0.113.9'],
      ['topology-node-assets', '/assets?q=203.0.113.9'],
    ];
    for (const [testId, expected] of cases) {
      const view = renderPage();
      await screen.findByTestId('topology-node-' + EXT1);
      fireEvent.click(node(EXT1));
      const action = within(screen.getByTestId('topology-inspector-panel')).getByTestId(testId);
      fireEvent.click(action);
      await waitFor(() => expect(screen.getByTestId('route-location').textContent).toBe(expected));
      view.unmount();
    }
  });

  it('关系详情按可用的源 IP 进入告警与事件检索，不伪造精确关联', async () => {
    const cases: Array<[string, string]> = [
      ['topology-edge-alerts', '/alerts?q=203.0.113.9'],
      ['topology-edge-events', '/events?q=203.0.113.9'],
    ];
    for (const [testId, expected] of cases) {
      const view = renderPage();
      await screen.findByTestId('topology-node-' + EXT1);
      fireEvent.click(hit(K_RISK));
      const action = within(screen.getByTestId('topology-inspector-panel')).getByTestId(testId);
      fireEvent.click(action);
      await waitFor(() => expect(screen.getByTestId('route-location').textContent).toBe(expected));
      view.unmount();
    }
  });
});

describe('F26 TopologyPage 后端新鲜度与窄屏首屏结构', () => {
  it('后端 generated_at + snapshot_stale 驱动头部陈旧徽章，不用客户端更新时间伪装新鲜', async () => {
    const oldIso = new Date(Date.now() - 300_000).toISOString();
    mocks.topology.mockResolvedValue(makeResponse({ generated_at: oldIso, snapshot_stale: true, snapshot_age_ms: 300_000 }));
    await mountReady();
    const badge = screen.getByTestId('backend-freshness');
    expect(badge.getAttribute('data-state')).toBe('stale');
    expect(badge.getAttribute('data-stale')).toBe('true');
    expect(badge.getAttribute('data-generated-at')).toBe(oldIso);
    expect(Number(badge.getAttribute('data-age-ms'))).toBeGreaterThanOrEqual(300_000);
    expect(badge.querySelector('summary')!.textContent).toContain('数据陈旧 · 后台重建中');
    expect(badge.textContent).toContain('不是客户端请求完成时间');
    expect(screen.queryByTestId('screen-freshness')).toBeNull();
    // 陈旧徽章不表示冻结：3D 场景与选中入口仍然存在。
    expect(screen.getByTestId('topology-viewport')).not.toBeNull();
    expect(node(INT1)).not.toBeNull();
  });

  it('3D 视口外层保留独立响应式宿主，窄屏样式去掉标题占高并允许画布首屏出现', async () => {
    const { container } = await mountReady();
    const page = screen.getByTestId('topology-page');
    expect(page.className).toContain('tj-topology-page');
    const host = page.querySelector('.tj-topology-graph-host');
    expect(host).not.toBeNull();
    expect(host!.contains(screen.getByTestId('topology-viewport'))).toBe(true);
    expect(host!.contains(screen.getByTestId('topology-canvas'))).toBe(true);
    expect(screen.getByTestId('topology-legend').querySelector('.tj-topology-legend__hint')).not.toBeNull();
    // 页面图容器仍由既有独立滚动面承载，不引入第三个竖向压缩内框。
    const layout = container.querySelector('.tj-screen-grid.tj-topology-layout-grid');
    expect(layout).not.toBeNull();
    const extraCss = readFileSync(resolve(__dirname, 'screenF26.css'), 'utf-8');
    expect(extraCss).toContain('@media (max-width: 1279px)');
    expect(extraCss).toContain('@media (max-width: 640px)');
    expect(extraCss).toContain('.tj-topology-page .tj-topology-graph-host { min-height: 360px; }');
    expect(extraCss).toContain('.tj-topology-page .tj-topology-graph-host .tj-topology-viewport.tj-topology-viewport--3d { min-height: 360px; }');
    expect(extraCss).toContain('.tj-topology-page .tj-topology-legend__hint { display: none; }');
    expect(extraCss).toMatch(/\.tj-topology-page \[data-testid='topology-relation-filter'\][\s\S]*?overflow-x: auto;/);
    expect(extraCss).toMatch(/@media \(max-width: 640px\)[\s\S]*?\.tj-topology-page \.tj-topology-graph-host,[\s\S]*?min-height: 340px;/);
  });
});
