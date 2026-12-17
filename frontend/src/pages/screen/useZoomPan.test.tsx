import { act, renderHook } from '@testing-library/react';
import type { RefObject } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_MAX_ZOOM,
  DEFAULT_MIN_ZOOM,
  DOUBLE_CLICK_ZOOM,
  ZOOM_STEP,
  clampZoom,
  contentToScreen,
  identityViewport,
  normalizeViewport,
  panViewport,
  screenToContent,
  useZoomPan,
  wheelZoomFactor,
  zoomAt,
  zoomStep,
  type Viewport,
  type ViewportDims,
} from './useZoomPan';

const DIMS: ViewportDims = {
  contentWidth: 800,
  contentHeight: 400,
  viewportWidth: 400,
  viewportHeight: 200,
  minZoom: DEFAULT_MIN_ZOOM,
  maxZoom: DEFAULT_MAX_ZOOM,
};

afterEach(() => {
  document.body.innerHTML = '';
});

describe('useZoomPan 纯几何计算', () => {
  it('clampZoom 与 normalizeViewport 限制缩放并居中小于视口的内容', () => {
    expect(clampZoom(-2)).toBe(1);
    expect(clampZoom(99)).toBe(4);
    expect(clampZoom(Number.NaN)).toBe(1);
    const small = normalizeViewport({ k: 2, tx: 100, ty: 100 }, {
      contentWidth: 100,
      contentHeight: 50,
      viewportWidth: 400,
      viewportHeight: 200,
      minZoom: 1,
      maxZoom: 4,
    });
    // content*k = 200×100，小于视口 400×200，两轴居中：tx=100, ty=50。
    expect(small.tx).toBe(100);
    expect(small.ty).toBe(50);
  });

  it('zoomAt 以指针为锚点，缩放前后内容坐标不变', () => {
    const before: Viewport = { k: 1, tx: 0, ty: 0 };
    const anchor = { x: 100, y: 50 };
    const contentBefore = screenToContent(before, anchor.x, anchor.y);
    const after = zoomAt(before, 2, anchor.x, anchor.y, DIMS);
    expect(after.k).toBe(2);
    expect(after.tx).toBe(-100);
    expect(after.ty).toBe(-50);
    expect(screenToContent(after, anchor.x, anchor.y)).toEqual(contentBefore);
    expect(contentToScreen(after, contentBefore.x, contentBefore.y)).toEqual(anchor);
  });

  it('panViewport 受内容边界约束，identityViewport 回到 k=1', () => {
    const panned = panViewport({ k: 2, tx: -100, ty: -50 }, 20, -30, DIMS);
    expect(panned.tx).toBe(-80);
    expect(panned.ty).toBe(-80);
    const overPan = panViewport({ k: 2, tx: 0, ty: 0 }, -5000, 5000, DIMS);
    // k=2 时 x 允许 [-1200, 0]，y 允许 [-600, 0]。
    expect(overPan.tx).toBe(-1200);
    expect(overPan.ty).toBe(0);
    expect(identityViewport(DIMS)).toEqual({ k: 1, tx: 0, ty: 0 });
  });

  it('按钮/滚轮倍率遵循设计值', () => {
    expect(ZOOM_STEP).toBe(1.25);
    expect(DOUBLE_CLICK_ZOOM).toBe(1.6);
    expect(zoomStep(identityViewport(DIMS), 1, DIMS).k).toBeCloseTo(1.25);
    expect(wheelZoomFactor(-100)).toBeGreaterThan(1);
    expect(wheelZoomFactor(100)).toBeLessThan(1);
  });
});

describe('useZoomPan 交互状态机', () => {
  function setup() {
    const container = document.createElement('div');
    container.getBoundingClientRect = () => ({
      left: 0,
      top: 0,
      x: 0,
      y: 0,
      right: 400,
      bottom: 200,
      width: 400,
      height: 200,
      toJSON: () => ({}),
    });
    document.body.appendChild(container);
    const containerRef = { current: container } as RefObject<HTMLElement>;
    const onInteract = vi.fn();
    const hook = renderHook(() => useZoomPan({ ...DIMS, containerRef, onInteract }));
    return { container, containerRef, onInteract, hook };
  }

  it('放大/缩小/复位：比例正确、复位回到默认且复位不触发 onInteract', () => {
    const { onInteract, hook } = setup();
    expect(hook.result.current.percent).toBe(100);
    expect(hook.result.current.isDefault).toBe(true);
    act(() => hook.result.current.zoomIn());
    expect(hook.result.current.percent).toBe(125);
    expect(hook.result.current.canZoomOut).toBe(true);
    expect(onInteract).toHaveBeenCalledTimes(1);
    act(() => hook.result.current.reset());
    expect(hook.result.current.percent).toBe(100);
    expect(hook.result.current.isDefault).toBe(true);
    expect(onInteract).toHaveBeenCalledTimes(1);
    act(() => hook.result.current.zoomOut());
    expect(hook.result.current.percent).toBe(100);
  });

  it('键盘加减号缩放、方向键平移、0/Escape 复位', () => {
    const { container, hook } = setup();
    const key = (value: string) => ({
      key: value,
      altKey: false,
      ctrlKey: false,
      metaKey: false,
      preventDefault: vi.fn(),
      target: container,
      currentTarget: container,
    }) as unknown as Parameters<typeof hook.result.current.onKeyDown>[0];
    const plus = key('+');
    act(() => hook.result.current.onKeyDown(plus));
    expect(plus.preventDefault).toHaveBeenCalled();
    expect(hook.result.current.percent).toBe(125);
    const left = key('ArrowLeft');
    act(() => hook.result.current.onKeyDown(left));
    expect(left.preventDefault).toHaveBeenCalled();
    // 先以中心放大：tx = 200 - 200*1.25 = -50；方向键左移 +48px 后 tx = -2。
    expect(hook.result.current.view.tx).toBeCloseTo(-2);
    const reset = key('0');
    act(() => hook.result.current.onKeyDown(reset));
    expect(hook.result.current.percent).toBe(100);
    expect(hook.result.current.view.tx).toBe(0);
    act(() => hook.result.current.zoomIn());
    const escape = key('Escape');
    act(() => hook.result.current.onKeyDown(escape));
    expect(hook.result.current.isDefault).toBe(true);
  });

  it('指针拖拽超过阈值才平移，didPan 在复位后清零', () => {
    const { container, hook } = setup();
    const down = {
      pointerId: 1,
      pointerType: 'mouse',
      button: 0,
      clientX: 100,
      clientY: 100,
      target: container,
      currentTarget: container,
    } as unknown as Parameters<typeof hook.result.current.handlers.onPointerDown>[0];
    act(() => hook.result.current.handlers.onPointerDown(down));
    const belowThreshold = { ...down, clientX: 102 } as typeof down;
    act(() => hook.result.current.handlers.onPointerMove(belowThreshold));
    expect(hook.result.current.view.tx).toBe(0);
    // 向左拖拽：内容左移 30px，tx 从 0 变为 -30（放大后正方向拖拽会被右边界夹住）。
    const moved = { ...down, clientX: 70 } as typeof down;
    act(() => hook.result.current.handlers.onPointerMove(moved));
    expect(hook.result.current.view.tx).toBe(-30);
    expect(hook.result.current.didPan()).toBe(true);
    act(() => hook.result.current.handlers.onPointerUp(down));
    act(() => hook.result.current.reset());
    expect(hook.result.current.didPan()).toBe(false);
  });

  it('交互元素不触发画布平移；滚轮以指针为锚点缩放', () => {
    const { container, onInteract, hook } = setup();
    const button = document.createElement('button');
    container.appendChild(button);
    const down = {
      pointerId: 2,
      pointerType: 'mouse',
      button: 0,
      clientX: 100,
      clientY: 100,
      target: button,
      currentTarget: container,
    } as unknown as Parameters<typeof hook.result.current.handlers.onPointerDown>[0];
    act(() => hook.result.current.handlers.onPointerDown(down));
    act(() => hook.result.current.handlers.onPointerMove({ ...down, clientX: 160 } as typeof down));
    expect(hook.result.current.view.tx).toBe(0);
    act(() => {
      container.dispatchEvent(new WheelEvent('wheel', {
        deltaY: -100,
        clientX: 100,
        clientY: 50,
        cancelable: true,
        bubbles: true,
      }));
    });
    expect(hook.result.current.percent).toBeGreaterThan(100);
    expect(onInteract).toHaveBeenCalledTimes(1);
  });

  it('双击以落点放大', () => {
    const { container, hook } = setup();
    const dbl = {
      clientX: 100,
      clientY: 50,
      target: container,
      currentTarget: container,
    } as unknown as Parameters<typeof hook.result.current.handlers.onDoubleClick>[0];
    act(() => hook.result.current.handlers.onDoubleClick(dbl));
    expect(hook.result.current.percent).toBe(160);
    expect(screenToContent(hook.result.current.view, 100, 50)).toEqual({ x: 100, y: 50 });
  });
});
