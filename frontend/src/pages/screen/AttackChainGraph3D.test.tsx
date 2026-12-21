import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AttackChainEdge, AttackChainNode } from '@/types/ops';
import { AttackChainGraph3D, type AttackChainGraph3DProps } from './AttackChainGraph3D';

const reduced = { matches: false };

const nodes: AttackChainNode[] = [
  { node_key: 'recon-node', label: '外部侦察', phase: 'recon', kind: 'ip', confidence: 0.9, order_index: 1, risk_score: 72 } as AttackChainNode,
  { node_key: 'exec-node', label: '命令执行', phase: 'execution', kind: 'process', confidence: 0.75, order_index: 2, is_inferred: true } as AttackChainNode,
  { node_key: 'impact-node', label: '数据外传', phase: 'impact', kind: 'file', confidence: 0.6, order_index: 3 } as AttackChainNode,
];
const edges: AttackChainEdge[] = [
  { id: 11, src_node_key: 'recon-node', dst_node_key: 'exec-node', relation: '横向移动', confidence: 0.82 },
  { id: 12, src_node_key: 'exec-node', dst_node_key: 'impact-node', relation: '数据外传', confidence: 0.7 },
  { id: 13, src_node_key: 'recon-node', dst_node_key: 'impact-node', label: '跳板路径' },
];

function mount(overrides: Partial<AttackChainGraph3DProps> = {}) {
  const onSelectNode = vi.fn();
  const props: AttackChainGraph3DProps = {
    nodes, edges, selectedNodeKey: null, selectedPhase: null, onSelectNode, scopeKey: 'incident:7|24h', ...overrides,
  };
  const rendered = render(<AttackChainGraph3D {...props} />);
  return { ...rendered, onSelectNode, props };
}
const graph = () => screen.getByTestId('attack-chain-graph');
const canvasTransform = () => screen.getByTestId('attack-chain-canvas').style.transform;
const hit = (key: string) => graph().querySelector<SVGPathElement>('[data-testid="attack-chain-edge-hit"][data-edge-key="' + key + '"]')!;
const edgePath = (key: string) => graph().querySelector<SVGPathElement>('[data-testid="attack-chain-edge-group"][data-edge-key="' + key + '"] [data-testid="attack-chain-edge"]')!;
const edgeGroup = (key: string) => graph().querySelector<SVGGElement>('[data-testid="attack-chain-edge-group"][data-edge-key="' + key + '"]')!;
const node = (key: string) => graph().querySelector<SVGGElement>('[data-testid="attack-chain-node"][data-node-key="' + key + '"]')!;
const arrow = (key: string) => edgePath(key).getAttribute('marker-end') ?? '';
const root = () => graph().parentElement as HTMLElement;

function firePointer(type: string, target: Element, x: number, y: number, init: Partial<MouseEventInit> & { pointerId?: number } = {}) {
  const { pointerId = 1, ...mouseInit } = init;
  const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 0, ...mouseInit });
  Object.defineProperty(ev, 'pointerId', { value: pointerId });
  Object.defineProperty(ev, 'pointerType', { value: 'mouse' });
  act(() => { target.dispatchEvent(ev); });
}
function fireKey(key: string, init: Partial<KeyboardEventInit> = {}, target: Element = graph()) {
  const ev = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  act(() => { target.dispatchEvent(ev); });
  return ev;
}
function wheel(deltaY: number, init: Partial<WheelEventInit> = {}): boolean {
  let notCanceled = true;
  const ev = new WheelEvent('wheel', { deltaY, clientX: 400, clientY: 250, bubbles: true, cancelable: true, ...init });
  act(() => { notCanceled = graph().dispatchEvent(ev); });
  return notCanceled;
}

beforeEach(() => {
  reduced.matches = false;
  vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
    matches: reduced.matches && query.includes('prefers-reduced-motion'), media: query, onchange: null,
    addListener: vi.fn(), removeListener: vi.fn(), addEventListener: vi.fn(), removeEventListener: vi.fn(), dispatchEvent: vi.fn(() => false),
  }) as unknown as MediaQueryList);
});

describe('F37-01 矮舞台 packed：阶段标签、真实 viewBox 与卡片边界', () => {
  it('1280 场景实际仅 606×201 时保持 138×48 可读节点；阶段标签跟随卡片，环境门环仍随旋转变化', () => {
    const original = HTMLElement.prototype.getBoundingClientRect;
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute?.('data-testid') === 'attack-chain-graph') {
        return { x: 0, y: 0, top: 0, left: 0, right: 606, bottom: 201, width: 606, height: 201, toJSON: () => ({}) } as DOMRect;
      }
      return original.call(this);
    });
    mount();
    const svg = graph().querySelector('svg')!;
    // 不再把 201px 的矮舞台抬起后等比缩为 77%；viewBox 与真实舞台一致。
    expect(svg.getAttribute('viewBox')).toBe('0 0 606 201');
    expect(graph().querySelectorAll('[data-phase-key] .tj-ac-3d-gate')).toHaveLength(3);
    const labels = [...graph().querySelectorAll<SVGTextElement>('.tj-ac-3d-packed-phase-label')];
    expect(labels).toHaveLength(nodes.length);
    expect(graph().querySelectorAll('.tj-ac-3d-phase-label:not(.tj-ac-3d-packed-phase-label)')).toHaveLength(0);

    const boxes = nodes.map((item) => {
      const el = node(item.node_key);
      const box = el.querySelector('.tj-ac-node-box')!;
      const w = Number(box.getAttribute('width'));
      const h = Number(box.getAttribute('height'));
      expect(w).toBe(138);
      expect(h).toBe(48);
      const x = Number(el.getAttribute('data-x'));
      const y = Number(el.getAttribute('data-y'));
      const label = graph().querySelector<SVGTextElement>('.tj-ac-3d-packed-phase-label[data-packed-node="' + item.node_key + '"]')!;
      expect(label).not.toBeNull();
      expect(label.getAttribute('data-packed-phase')).toBe(el.getAttribute('data-phase-key'));
      expect(Number(label.getAttribute('x'))).toBeCloseTo(x, 1);
      expect(Number(label.getAttribute('y'))).toBeCloseTo(y - h / 2 - 8, 1);
      expect(label.textContent).toMatch(/^\d{2} · .+ · 1$/);
      expect(x - w / 2).toBeGreaterThanOrEqual(2);
      expect(x + w / 2).toBeLessThanOrEqual(604);
      expect(y - h / 2).toBeGreaterThanOrEqual(40);
      expect(y + h / 2).toBeLessThanOrEqual(177);
      return { x, y };
    });
    for (let i = 0; i < boxes.length; i++) {
      for (let j = i + 1; j < boxes.length; j++) {
        expect(Math.abs(boxes[i].x - boxes[j].x) >= 138 || Math.abs(boxes[i].y - boxes[j].y) >= 48).toBe(true);
      }
    }

    const gateBefore = graph().querySelector('.tj-ac-3d-gate')!.getAttribute('d');
    const floor = root().querySelector('.tj-ac-3d-floor')!;
    firePointer('pointerdown', floor, 400, 300);
    firePointer('pointermove', graph(), 412, 300);
    firePointer('pointerup', graph(), 412, 300);
    expect(graph().getAttribute('data-yaw')).toBe('-13.2');
    expect(graph().querySelector('.tj-ac-3d-gate')!.getAttribute('d')).not.toBe(gateBefore);
  });
});
afterEach(() => { vi.restoreAllMocks(); });

describe('攻击链 3D 路径舞台：构图、方向与可访问语义', () => {
  it('阶段门环、纵深节点和带箭头的关系边从真实投影产生，默认动效开启且不预选关系', () => {
    mount();
    expect(graph().getAttribute('data-projection')).toBe('3d-perspective');
    expect(graph().getAttribute('data-zoom')).toBe('1.000');
    expect(graph().getAttribute('data-yaw')).toBe('-18.0');
    expect(graph().getAttribute('data-pitch')).toBe('22.0');
    expect(graph().getAttribute('data-pan-x')).toBe('0');
    expect(graph().getAttribute('data-pan-y')).toBe('0');
    expect(graph().getAttribute('data-motion')).toBe('on');
    expect(graph().getAttribute('data-wheel-mode')).toBe('scroll');
    expect(graph().hasAttribute('data-zoom-pan-ignore')).toBe(true);
    expect(graph().hasAttribute('data-zoom-pan-wheel-ignore')).toBe(true);
    expect(canvasTransform()).toBe('translate(0px, 0px) scale(1)');
    expect(screen.getByTestId('attack-chain-viewport').getAttribute('data-projection')).toBe('3d-perspective');
    expect(screen.getByTestId('attack-chain-viewport-zoom-percent').textContent).toBe('100%');
    expect(screen.getByTestId('attack-chain-camera-readout').textContent).toContain('偏航 -18°');
    expect(screen.getByTestId('attack-chain-camera-readout').textContent).toContain('俯仰 22°');
    expect(screen.getByTestId('attack-chain-motion-state').textContent).toBe('方向流转中');
    expect((screen.getByTestId('attack-chain-viewport-zoom-reset') as HTMLButtonElement).disabled).toBe(true);

    // 三张有向边和三道阶段门均真实渲染；每条边有独立命中区与方向箭头。
    expect(screen.getAllByTestId('attack-chain-edge')).toHaveLength(3);
    expect(screen.getAllByTestId('attack-chain-node')).toHaveLength(3);
    expect(graph().querySelectorAll('[data-phase-key] .tj-ac-3d-gate')).toHaveLength(3);
    for (const edge of edges) {
      expect(arrow('id:' + String(edge.id))).toContain('#tj-ac-arrow)');
      expect(hit('id:' + String(edge.id)).getAttribute('role')).toBe('button');
      expect(hit('id:' + String(edge.id)).getAttribute('tabindex')).toBe('0');
      expect(hit('id:' + String(edge.id)).getAttribute('aria-pressed')).toBe('false');
    }
    expect(hit('id:11').getAttribute('aria-label')).toBe('路径关系：外部侦察 → 命令执行，横向移动，置信度 82%。点击查看关系详情');
    expect(hit('id:13').getAttribute('aria-label')).toContain('跳板路径');
    expect(hit('id:13').getAttribute('aria-label')).not.toContain('置信度');
    expect(edgeGroup('id:11').getAttribute('data-risky')).toBe('true');
    expect(edgeGroup('id:12').getAttribute('data-risky')).toBe('false');
    expect(root().querySelectorAll('animateMotion')).toHaveLength(3);
    expect(graph().querySelectorAll('.tj-ac-edge--flow')).toHaveLength(3);
    expect(graph().querySelectorAll('.tj-ac-edge-halo')).toHaveLength(0);
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();

    const first = node('recon-node');
    expect(first.getAttribute('aria-label')).toBe('外部侦察，阶段：侦察，置信度 90%');
    expect(first.getAttribute('aria-pressed')).toBe('false');
    expect(node('exec-node').getAttribute('aria-label')).toContain('推断节点');
    expect(Number(first.getAttribute('data-depth'))).not.toBe(Number(node('exec-node').getAttribute('data-depth')));
  });

  it('选中节点高亮相邻有向边并淡化无关关系；点击或键盘选中边显示关系详情，端点可继续定位', () => {
    const { rerender, onSelectNode, props } = mount({ selectedNodeKey: 'recon-node' });
    expect(node('recon-node').getAttribute('aria-pressed')).toBe('true');
    expect(node('recon-node').querySelector('.tj-selected-pulse')).not.toBeNull();
    expect(node('impact-node').getAttribute('aria-pressed')).toBe('false');
    expect(edgeGroup('id:11').getAttribute('class')).toContain('is-active');
    expect(edgeGroup('id:13').getAttribute('class')).toContain('is-active');
    expect(edgeGroup('id:12').getAttribute('class')).toContain('is-dim');
    expect(arrow('id:11')).toContain('#tj-ac-arrow-active)');
    expect(arrow('id:12')).toContain('#tj-ac-arrow-dim)');
    expect(edgePath('id:12').getAttribute('stroke-opacity')).toBe('0.22');
    expect(graph().querySelectorAll('animateMotion')).toHaveLength(2);

    fireEvent.click(hit('id:12'));
    expect(hit('id:12').getAttribute('aria-pressed')).toBe('true');
    expect(edgeGroup('id:12').getAttribute('class')).toContain('is-selected');
    expect(arrow('id:12')).toContain('#tj-ac-arrow-selected)');
    expect(arrow('id:11')).toContain('#tj-ac-arrow-dim)');
    expect(edgePath('id:12').getAttribute('stroke-width')).toBe('2.3');
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('数据外传');
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('置信度 70%');
    expect(screen.getByTestId('attack-chain-edge-source').textContent).toContain('命令执行');
    fireEvent.click(screen.getByTestId('attack-chain-edge-source'));
    expect(onSelectNode).toHaveBeenLastCalledWith('exec-node');
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();

    // 键盘能选中任意可见关系并关闭详情；无置信度时如实显示未提供。
    fireEvent.keyDown(hit('id:13'), { key: 'Enter' });
    expect(hit('id:13').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('置信度未提供');
    fireEvent.click(screen.getByTestId('attack-chain-edge-close'));
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();
    fireEvent.keyDown(hit('id:11'), { key: ' ' });
    fireEvent.click(screen.getByTestId('attack-chain-edge-target'));
    expect(onSelectNode).toHaveBeenLastCalledWith('exec-node');
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();

    // 进入另一节点的证据面板（父级更新选中）后，旧关系选择失效。
    fireEvent.click(hit('id:11'));
    rerender(<AttackChainGraph3D {...props} selectedNodeKey='exec-node' />);
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();
    expect(node('exec-node').getAttribute('aria-pressed')).toBe('true');
    onSelectNode.mockClear();
    fireEvent.click(node('impact-node'));
    expect(onSelectNode).toHaveBeenCalledWith('impact-node');
    fireEvent.keyDown(node('impact-node'), { key: 'Enter' });
    fireEvent.keyDown(node('impact-node'), { key: ' ' });
    expect(onSelectNode).toHaveBeenCalledTimes(3);
  });

  it('选中阶段时隐藏不相干节点和关系（不可聚焦/命中），只保留可见阶段路径', () => {
    mount({ selectedPhase: 'execution' });
    expect(node('recon-node').getAttribute('class')).toContain('is-dim');
    expect(node('recon-node').getAttribute('tabindex')).toBe('-1');
    expect(node('recon-node').style.pointerEvents).toBe('none');
    expect(node('exec-node').getAttribute('tabindex')).toBe('0');
    expect(node('impact-node').getAttribute('class')).toContain('is-dim');
    expect(arrow('id:11')).toContain('#tj-ac-arrow)');
    expect(arrow('id:11')).not.toContain('arrow-dim');
    expect(arrow('id:12')).not.toContain('#tj-ac-arrow-dim)');
    expect(arrow('id:13')).toContain('#tj-ac-arrow-dim)');
    expect(hit('id:13').getAttribute('tabindex')).toBe('-1');
    fireEvent.click(hit('id:13'));
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();
    const phases = graph().querySelectorAll<SVGGElement>('.tj-ac-3d-phase');
    expect(phases).toHaveLength(3);
    expect(phases[1].getAttribute('class') ?? '').not.toContain('is-dim');
    expect(phases[1].getAttribute('opacity')).toBe('1');
    expect(phases[0].getAttribute('class')).toContain('is-dim');
    expect(phases[0].getAttribute('opacity')).toBe('0.28');
    fireEvent.click(hit('id:12'));
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('数据外传');
  });
});

describe('攻击链 3D 交互：滚轮归属、旋转平移、键盘与动效状态', () => {
  it('普通滚轮不拦截页面滚动也不改相机；显式滚轮缩放或 Ctrl/Meta 才缩放', () => {
    mount();
    const initial = canvasTransform();
    expect(wheel(-300)).toBe(true);
    expect(graph().getAttribute('data-zoom')).toBe('1.000');
    expect(canvasTransform()).toBe(initial);
    const mode = screen.getByTestId('attack-chain-wheel-mode') as HTMLButtonElement;
    expect(mode.getAttribute('aria-pressed')).toBe('false');
    expect(mode.textContent).toBe('滚轮翻页');
    fireEvent.click(mode);
    expect(graph().getAttribute('data-wheel-mode')).toBe('zoom');
    expect(mode.getAttribute('aria-pressed')).toBe('true');
    expect(mode.textContent).toBe('滚轮缩放');
    expect(wheel(-300)).toBe(false);
    expect(Number(graph().getAttribute('data-zoom'))).toBeGreaterThan(1);
    expect(canvasTransform()).not.toBe(initial);
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-reset'));
    expect(graph().getAttribute('data-zoom')).toBe('1.000');
    expect(canvasTransform()).toBe(initial);
    fireEvent.click(mode);
    expect(graph().getAttribute('data-wheel-mode')).toBe('scroll');
    expect(mode.getAttribute('aria-pressed')).toBe('false');
    expect(wheel(-300, { ctrlKey: true })).toBe(false);
    expect(Number(graph().getAttribute('data-zoom'))).toBeGreaterThan(1);
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-reset'));
    expect(wheel(-300, { metaKey: true })).toBe(false);
    expect(Number(graph().getAttribute('data-zoom'))).toBeGreaterThan(1);
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-reset'));
    expect(wheel(-300)).toBe(true);
    expect(graph().getAttribute('data-zoom')).toBe('1.000');
  });

  it('左键空白拖拽旋转，3px 内不抖动；Shift 与右键拖拽平移，节点/边命中不拖动画布', () => {
    const { onSelectNode } = mount();
    const g = graph();
    const initial = canvasTransform();
    for (const target of [node('recon-node'), hit('id:11')]) {
      firePointer('pointerdown', target, 400, 300);
      firePointer('pointermove', g, 460, 340);
      firePointer('pointerup', g, 460, 340);
    }
    expect(graph().getAttribute('data-yaw')).toBe('-18.0');
    expect(graph().getAttribute('data-pitch')).toBe('22.0');
    expect(canvasTransform()).toBe(initial);
    expect(onSelectNode).not.toHaveBeenCalled();

    const floor = root().querySelector('.tj-ac-3d-floor')!;
    firePointer('pointerdown', floor, 400, 300);
    expect(root().className).toContain('tj-ac-3d--dragging');
    firePointer('pointermove', g, 402, 300);
    expect(graph().getAttribute('data-yaw')).toBe('-18.0');
    firePointer('pointermove', g, 410, 300);
    expect(graph().getAttribute('data-yaw')).toBe('-14.0');
    expect(graph().getAttribute('data-pitch')).toBe('22.0');
    firePointer('pointermove', g, 410, 310);
    expect(graph().getAttribute('data-yaw')).toBe('-14.0');
    expect(graph().getAttribute('data-pitch')).toBe('25.0');
    firePointer('pointerup', g, 410, 310);
    expect(root().className).not.toContain('tj-ac-3d--dragging');
    firePointer('pointermove', g, 500, 400);
    expect(graph().getAttribute('data-yaw')).toBe('-14.0');
    firePointer('pointerup', g, 500, 400);

    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-reset'));
    firePointer('pointerdown', g, 400, 300, { shiftKey: true });
    firePointer('pointermove', g, 410, 308, { shiftKey: true });
    expect(graph().getAttribute('data-pan-x')).toBe('10');
    expect(graph().getAttribute('data-pan-y')).toBe('8');
    expect(canvasTransform()).toContain('translate(10px, 8px) scale(1)');
    expect(graph().getAttribute('data-yaw')).toBe('-18.0');
    firePointer('pointerup', g, 410, 308, { shiftKey: true });
    firePointer('pointermove', g, 500, 400, { shiftKey: true });
    expect(graph().getAttribute('data-pan-x')).toBe('10');

    firePointer('pointerdown', g, 200, 200, { button: 2 });
    firePointer('pointermove', g, 190, 206, { button: 2 });
    firePointer('pointercancel', g, 190, 206, { button: 2 });
    expect(graph().getAttribute('data-pan-x')).toBe('0');
    expect(graph().getAttribute('data-pan-y')).toBe('14');
    expect(canvasTransform()).toBe('translate(0px, 14px) scale(1)');
    expect(root().className).not.toContain('tj-ac-3d--dragging');
    firePointer('pointermove', g, 260, 240, { button: 2 });
    expect(graph().getAttribute('data-pan-y')).toBe('14');
  });

  it('方向键旋转，Shift+方向键平移，+/− 缩放，0/Escape 复位；修饰键和控件按键不重复触发', () => {
    mount();
    const g = graph();
    const initial = canvasTransform();
    let event = fireKey('ArrowRight');
    expect(event.defaultPrevented).toBe(true);
    expect(g.getAttribute('data-yaw')).toBe('-6.0');
    fireKey('ArrowUp');
    expect(g.getAttribute('data-pitch')).toBe('14.0');
    fireKey('ArrowLeft');
    expect(g.getAttribute('data-yaw')).toBe('-18.0');
    fireKey('ArrowDown');
    expect(g.getAttribute('data-pitch')).toBe('22.0');
    expect(canvasTransform()).toBe(initial);

    fireKey('ArrowRight', { shiftKey: true });
    expect(g.getAttribute('data-pan-x')).toBe('-36');
    expect(g.getAttribute('data-yaw')).toBe('-18.0');
    fireKey('ArrowDown', { shiftKey: true });
    expect(g.getAttribute('data-pan-y')).toBe('-36');
    expect(g.getAttribute('data-pitch')).toBe('22.0');
    fireKey('0');
    expect(canvasTransform()).toBe(initial);
    expect(g.getAttribute('data-pan-x')).toBe('0');
    expect(g.getAttribute('data-pan-y')).toBe('0');

    fireKey('+');
    expect(g.getAttribute('data-zoom')).toBe('1.250');
    expect(screen.getByTestId('attack-chain-viewport-zoom-percent').textContent).toBe('125%');
    expect((screen.getByTestId('attack-chain-viewport-zoom-reset') as HTMLButtonElement).disabled).toBe(false);
    fireKey('-');
    expect(g.getAttribute('data-zoom')).toBe('1.000');
    fireKey('=');
    expect(g.getAttribute('data-zoom')).toBe('1.250');
    fireKey('_');
    expect(g.getAttribute('data-zoom')).toBe('1.000');
    fireKey('ArrowRight');
    fireKey('Escape');
    expect(canvasTransform()).toBe(initial);
    expect(g.getAttribute('data-yaw')).toBe('-18.0');

    event = fireKey('+', { ctrlKey: true });
    expect(event.defaultPrevented).toBe(false);
    expect(g.getAttribute('data-zoom')).toBe('1.000');
    fireKey('ArrowRight', { metaKey: true });
    expect(g.getAttribute('data-yaw')).toBe('-18.0');
    const zoomIn = screen.getByTestId('attack-chain-viewport-zoom-in') as HTMLButtonElement;
    event = fireKey('+', {}, zoomIn);
    expect(event.defaultPrevented).toBe(false);
    expect(g.getAttribute('data-zoom')).toBe('1.000');
    fireEvent.click(zoomIn);
    expect(g.getAttribute('data-zoom')).toBe('1.250');
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-out'));
    expect(g.getAttribute('data-zoom')).toBe('1.000');
  });

  it('同一 scope 实时刷新保留缩放、旋转、平移、滚轮模式、动效暂停和关系选择；切 scope 才复位', () => {
    const { rerender, props } = mount();
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-in'));
    fireKey('ArrowRight');
    fireKey('ArrowDown', { shiftKey: true });
    fireEvent.click(screen.getByTestId('attack-chain-wheel-mode'));
    fireEvent.click(screen.getByTestId('attack-chain-motion-toggle'));
    fireEvent.click(hit('id:11'));
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('横向移动');
    const frozen = canvasTransform();
    const assertHeld = () => {
      expect(graph().getAttribute('data-zoom')).toBe('1.250');
      expect(graph().getAttribute('data-yaw')).toBe('-6.0');
      expect(graph().getAttribute('data-pan-y')).toBe('-36');
      expect(graph().getAttribute('data-wheel-mode')).toBe('zoom');
      expect(graph().getAttribute('data-motion')).toBe('off');
      expect(canvasTransform()).toBe(frozen);
    };
    assertHeld();
    const extraNode = { node_key: 'added', label: '续接证据', phase: 'execution', order_index: 9 } as AttackChainNode;
    const extraEdge = { id: 14, src_node_key: 'impact-node', dst_node_key: 'added', relation: '续接' } as AttackChainEdge;
    rerender(<AttackChainGraph3D {...props} nodes={[...nodes, extraNode]} edges={[...edges, extraEdge]} />);
    assertHeld();
    expect(screen.getAllByTestId('attack-chain-node')).toHaveLength(4);
    expect(screen.getAllByTestId('attack-chain-edge')).toHaveLength(4);
    expect(screen.getByTestId('attack-chain-motion-state').textContent).toBe('动效已暂停');
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('横向移动');
    expect((screen.getByTestId('attack-chain-motion-toggle') as HTMLButtonElement).getAttribute('aria-pressed')).toBe('true');

    rerender(<AttackChainGraph3D {...props} nodes={[...nodes, extraNode]} edges={[...edges, extraEdge]} scopeKey='incident:8|24h' />);
    expect(graph().getAttribute('data-zoom')).toBe('1.000');
    expect(graph().getAttribute('data-yaw')).toBe('-18.0');
    expect(graph().getAttribute('data-pan-y')).toBe('0');
    expect(graph().getAttribute('data-wheel-mode')).toBe('scroll');
    expect(graph().getAttribute('data-motion')).toBe('on');
    expect(canvasTransform()).toBe('translate(0px, 0px) scale(1)');
    expect(screen.queryByTestId('attack-chain-edge-detail')).toBeNull();
    expect(screen.getByTestId('attack-chain-motion-state').textContent).toBe('方向流转中');
    expect(screen.getAllByTestId('attack-chain-node')).toHaveLength(4);
  });

  it('减少动效偏好关闭飞线与粒子的渲染；暂停只停动效，不重置镜头', () => {
    reduced.matches = true;
    mount();
    expect(root().getAttribute('data-motion')).toBe('off');
    expect(graph().getAttribute('data-motion')).toBe('off');
    expect(screen.getByTestId('attack-chain-motion-state').textContent).toBe('减少动效');
    const reducedToggle = screen.getByTestId('attack-chain-motion-toggle') as HTMLButtonElement;
    expect(reducedToggle.disabled).toBe(true);
    expect(reducedToggle.getAttribute('aria-pressed')).toBe('true');
    expect(reducedToggle.textContent).toBe('已减少动效');
    expect(root().querySelectorAll('animateMotion')).toHaveLength(0);
    expect(root().querySelectorAll('.tj-ac-edge-particle')).toHaveLength(0);
    expect(root().querySelectorAll('.tj-ac-edge--flow')).toHaveLength(0);
    // 减少动效后方向箭头仍可用，选中关系仍可查看证据，不把动效降级等同于功能降级。
    expect(arrow('id:11')).toContain('#tj-ac-arrow)');
    fireEvent.click(hit('id:11'));
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('横向移动');
  });

  it('暂停动效时移除飞线粒子但保留选中关系、光环和镜头；恢复后重新流转', () => {
    mount();
    fireEvent.click(screen.getByTestId('attack-chain-viewport-zoom-in'));
    const paused = screen.getByTestId('attack-chain-motion-toggle') as HTMLButtonElement;
    expect(root().querySelectorAll('animateMotion')).toHaveLength(3);
    expect(paused.getAttribute('aria-pressed')).toBe('false');
    expect(paused.textContent).toBe('暂停动效');
    fireEvent.click(hit('id:11'));
    expect(root().querySelectorAll('.tj-ac-edge-halo').length).toBeGreaterThan(0);
    fireEvent.click(paused);
    expect(root().getAttribute('data-motion')).toBe('off');
    expect(graph().getAttribute('data-motion')).toBe('off');
    expect(paused.getAttribute('aria-pressed')).toBe('true');
    expect(paused.textContent).toBe('恢复动效');
    expect(screen.getByTestId('attack-chain-motion-state').textContent).toBe('动效已暂停');
    expect(root().querySelectorAll('animateMotion')).toHaveLength(0);
    expect(root().querySelectorAll('.tj-ac-edge--flow')).toHaveLength(0);
    expect(graph().getAttribute('data-zoom')).toBe('1.250');
    expect(canvasTransform()).toContain('scale(1.25)');
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('横向移动');
    expect(arrow('id:11')).toContain('#tj-ac-arrow-selected)');
    expect(root().querySelectorAll('.tj-ac-edge-halo').length).toBeGreaterThan(0);
    fireEvent.click(paused);
    expect(root().getAttribute('data-motion')).toBe('on');
    expect(paused.getAttribute('aria-pressed')).toBe('false');
    expect(paused.textContent).toBe('暂停动效');
    expect(root().querySelectorAll('animateMotion')).toHaveLength(1);
    expect(graph().getAttribute('data-zoom')).toBe('1.250');
  });

  it('空数据不崩溃；不存在端点的边被忽略，自环仍可有向且可查看关系', () => {
    const { rerender, props } = mount({ nodes: [], edges: [] });
    expect(graph().getAttribute('data-projection')).toBe('3d-perspective');
    expect(screen.queryAllByTestId('attack-chain-node')).toHaveLength(0);
    expect(screen.queryAllByTestId('attack-chain-edge')).toHaveLength(0);
    expect(root().querySelectorAll('.tj-ac-3d-gate')).toHaveLength(0);
    expect(root().querySelector('.tj-ac-3d-spine')?.getAttribute('d')).toBe('');
    const badEdge = { id: 90, src_node_key: 'missing', dst_node_key: 'recon-node', relation: '悬空' } as AttackChainEdge;
    const selfEdge = { id: 92, src_node_key: 'recon-node', dst_node_key: 'recon-node', label: '重复执行' } as AttackChainEdge;
    rerender(<AttackChainGraph3D {...props} nodes={[nodes[0]]} edges={[badEdge, selfEdge]} />);
    expect(screen.getAllByTestId('attack-chain-node')).toHaveLength(1);
    expect(screen.getAllByTestId('attack-chain-edge')).toHaveLength(1);
    expect(edgePath('id:92').getAttribute('d')).toContain(' C ');
    expect(edgePath('id:92').getAttribute('d')).not.toContain('NaN');
    expect(hit('id:92').getAttribute('aria-label')).toBe('路径关系：外部侦察 → 外部侦察，重复执行。点击查看关系详情');
    fireEvent.click(hit('id:92'));
    expect(screen.getByTestId('attack-chain-edge-detail').textContent).toContain('置信度未提供');
  });
});
