import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type MouseEvent as ReactMouseEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type RefObject,
} from 'react';

/**
 * 态势大屏共享的缩放 / 平移视图原语（T81 §3）。
 *
 * 设计约束：
 * - 纯几何：视口状态只由 { k, tx, ty } 决定，与数据刷新 / 实时窗口完全解耦；
 *   数据更新不会改写视口，只有用户手势与工具条按钮会。
 * - SVG 变换为 translate(tx px) scale(k)；屏幕坐标 → 内容坐标：cx = (px - tx) / k。
 * - 指针锚定缩放：缩放前后锚点对应的内容坐标不变。
 * - 边界约束：放大后内容始终覆盖视口；小于视口的方向居中。
 * - 交互互斥：滚轮 / 拖拽 / 双指捏合 / 双击 / 键盘由同一状态机消费；
 *   带 [data-zoom-pan-ignore] 的交互元素（节点、弧线、按钮、浮层）不触发平移。
 */

export interface Viewport {
  k: number;
  tx: number;
  ty: number;
}

export interface ViewportDims {
  contentWidth: number;
  contentHeight: number;
  viewportWidth: number;
  viewportHeight: number;
  minZoom: number;
  maxZoom: number;
}

export type ViewportPoint = { x: number; y: number };
export type ViewportPointerMapper = (el: HTMLElement, clientX: number, clientY: number) => ViewportPoint;

export const VIEWPORT_IDENTITY: Viewport = Object.freeze({ k: 1, tx: 0, ty: 0 });
export const DEFAULT_MIN_ZOOM = 1;
export const DEFAULT_MAX_ZOOM = 4;
/** 按钮 / 键盘单步缩放倍率 */
export const ZOOM_STEP = 1.25;
/** 双击放大倍率 */
export const DOUBLE_CLICK_ZOOM = 1.6;
/** 拖拽超过该像素才视为平移（避免误触点击） */
export const PAN_THRESHOLD_PX = 3;
/** 滚轮每像素灵敏度：k *= exp(-deltaY * 0.0015) */
export const WHEEL_ZOOM_SENSITIVITY = 0.0015;
const MAX_WHEEL_DELTA = 600;
export const KEYBOARD_PAN_PX = 48;

const POINTER_IGNORE = 'button,a,input,select,textarea,[data-zoom-pan-ignore]';
const WHEEL_IGNORE = 'button,a,input,select,textarea,[data-zoom-pan-wheel-ignore]';

export function clampNumber(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

export function clampZoom(k: number, min = DEFAULT_MIN_ZOOM, max = DEFAULT_MAX_ZOOM): number {
  if (!Number.isFinite(k)) return min;
  return Math.min(max, Math.max(min, k));
}

function clampAxis(t: number, content: number, viewport: number, k: number): number {
  if (!Number.isFinite(t)) return 0;
  if (!(viewport > 0) || !(content > 0)) return t;
  const scaled = content * k;
  if (scaled <= viewport) return (viewport - scaled) / 2;
  return Math.min(0, Math.max(viewport - scaled, t));
}

/** 把任意视口归一化到合法范围（缩放 clamp + 平移边界 clamp）。 */
export function normalizeViewport(view: Viewport, dims: ViewportDims): Viewport {
  const k = clampZoom(view.k, dims.minZoom, dims.maxZoom);
  return {
    k,
    tx: clampAxis(view.tx, dims.contentWidth, dims.viewportWidth, k),
    ty: clampAxis(view.ty, dims.contentHeight, dims.viewportHeight, k),
  };
}

/** 复位目标：k=1，居中（内容小于视口时）或贴左上（内容大于视口时）。 */
export function identityViewport(dims: ViewportDims): Viewport {
  return normalizeViewport(VIEWPORT_IDENTITY, dims);
}

/** 以视口坐标 (ax, ay) 为锚点缩放；锚点下的内容坐标在缩放前后保持不变。 */
export function zoomAt(view: Viewport, factor: number, ax: number, ay: number, dims: ViewportDims): Viewport {
  const k = clampZoom(view.k * factor, dims.minZoom, dims.maxZoom);
  if (k === view.k) return normalizeViewport(view, dims);
  const ratio = k / view.k;
  return normalizeViewport({ k, tx: ax - (ax - view.tx) * ratio, ty: ay - (ay - view.ty) * ratio }, dims);
}

/** 平移（视口单位与内容坐标同单位，SVG 场景为 viewBox 单位，DOM 场景为 px）。 */
export function panViewport(view: Viewport, dx: number, dy: number, dims: ViewportDims): Viewport {
  return normalizeViewport({ k: view.k, tx: view.tx + dx, ty: view.ty + dy }, dims);
}

/** 按钮 / 键盘单步缩放：以视口中心为锚点。 */
export function zoomStep(view: Viewport, direction: 1 | -1, dims: ViewportDims): Viewport {
  const factor = direction > 0 ? ZOOM_STEP : 1 / ZOOM_STEP;
  return zoomAt(view, factor, dims.viewportWidth / 2, dims.viewportHeight / 2, dims);
}

export function wheelZoomFactor(deltaY: number): number {
  const delta = clampNumber(deltaY, -MAX_WHEEL_DELTA, MAX_WHEEL_DELTA);
  return Math.exp(-delta * WHEEL_ZOOM_SENSITIVITY);
}

/** 屏幕坐标 → 内容坐标（缩放后的内容空间）。 */
export function screenToContent(view: Viewport, px: number, py: number): ViewportPoint {
  return { x: (px - view.tx) / view.k, y: (py - view.ty) / view.k };
}

/** 内容坐标 → 屏幕坐标。 */
export function contentToScreen(view: Viewport, cx: number, cy: number): ViewportPoint {
  return { x: cx * view.k + view.tx, y: cy * view.k + view.ty };
}

export function viewportPercent(view: Viewport): number {
  return Math.round(view.k * 100);
}

export function isIdentityView(view: Viewport, dims: ViewportDims): boolean {
  const base = identityViewport(dims);
  return Math.abs(view.k - base.k) < 0.001 && Math.abs(view.tx - base.tx) < 0.5 && Math.abs(view.ty - base.ty) < 0.5;
}

const defaultMapPointer: ViewportPointerMapper = (el, clientX, clientY) => {
  const rect = el.getBoundingClientRect();
  return { x: clientX - rect.left, y: clientY - rect.top };
};

function isIgnored(target: EventTarget | null, selector: string): boolean {
  const el = target as Element | null;
  if (!el || typeof el.closest !== 'function') return false;
  return el.closest(selector) !== null;
}

function distance(a: ViewportPoint, b: ViewportPoint): number {
  return Math.hypot(a.x - b.x, a.y - b.y);
}

export interface UseZoomPanOptions {
  /** 内容原始尺寸（px 或 viewBox 单位） */
  contentWidth: number;
  contentHeight: number;
  /** 固定视口尺寸（如 SVG viewBox）；省略时从容器 DOM 尺寸实时测量 */
  viewportWidth?: number;
  viewportHeight?: number;
  minZoom?: number;
  maxZoom?: number;
  /** 容器（wheel 监听 / 尺寸测量 / pointer capture） */
  containerRef: RefObject<HTMLElement | null>;
  /** 自定义屏幕坐标映射（Geo 传 viewBox 映射）；默认按容器 getBoundingClientRect 取 px */
  mapPointer?: ViewportPointerMapper;
  /** 用户主动缩放 / 平移时回调（用于暂停自动轮播等），reset 不触发 */
  onInteract?: () => void;
  /** 是否响应键盘（默认 true；ECharts 自管漫游的页面传 false） */
  keyboard?: boolean;
  enabled?: boolean;
}

export interface ZoomPanHandlers {
  onPointerDown: (e: ReactPointerEvent<HTMLElement>) => void;
  onPointerMove: (e: ReactPointerEvent<HTMLElement>) => void;
  onPointerUp: (e: ReactPointerEvent<HTMLElement>) => void;
  onPointerCancel: (e: ReactPointerEvent<HTMLElement>) => void;
  /** React 的 onDoubleClick 派发 MouseEvent，而非 PointerEvent */
  onDoubleClick: (e: ReactMouseEvent<HTMLElement>) => void;
}

export interface ZoomPanApi {
  view: Viewport;
  dims: ViewportDims;
  percent: number;
  zoomIn: () => void;
  zoomOut: () => void;
  reset: () => void;
  /** 把内容坐标 (cx, cy) 移到视口中心（保持当前缩放）；用于选中节点 / 事件时定位，不触发 onInteract */
  focusOn: (cx: number, cy: number) => void;
  /** 键盘处理（挂在带 tabIndex 的包裹元素 onKeyDown 上） */
  onKeyDown: (e: ReactKeyboardEvent<HTMLElement>) => void;
  handlers: ZoomPanHandlers;
  canZoomIn: boolean;
  canZoomOut: boolean;
  isDefault: boolean;
  /** 最近一次手势是否发生了实际平移（用于抑制拖拽后的误点击） */
  didPan: () => boolean;
}

interface GestureState {
  mode: 'pan' | 'pinch' | null;
  startX: number;
  startY: number;
  lastX: number;
  lastY: number;
  moved: boolean;
  lastDistance: number;
  lastMidX: number;
  lastMidY: number;
}

const IDLE_GESTURE: GestureState = {
  mode: null,
  startX: 0,
  startY: 0,
  lastX: 0,
  lastY: 0,
  moved: false,
  lastDistance: 0,
  lastMidX: 0,
  lastMidY: 0,
};

export function useZoomPan(options: UseZoomPanOptions): ZoomPanApi {
  const {
    contentWidth,
    contentHeight,
    viewportWidth,
    viewportHeight,
    minZoom = DEFAULT_MIN_ZOOM,
    maxZoom = DEFAULT_MAX_ZOOM,
    containerRef,
    mapPointer,
    onInteract,
    keyboard = true,
    enabled = true,
  } = options;

  const fixedViewport = viewportWidth !== undefined && viewportHeight !== undefined;
  const [measured, setMeasured] = useState<{ w: number; h: number }>({ w: 0, h: 0 });

  // 测量容器尺寸（仅未提供固定视口时）
  useEffect(() => {
    if (fixedViewport) return undefined;
    const el = containerRef.current;
    if (!el) return undefined;
    const read = () => {
      const w = el.clientWidth;
      const h = el.clientHeight;
      setMeasured((prev) => (prev.w === w && prev.h === h ? prev : { w, h }));
    };
    read();
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(read);
      ro.observe(el);
    }
    window.addEventListener('resize', read);
    return () => {
      ro?.disconnect();
      window.removeEventListener('resize', read);
    };
  }, [containerRef, fixedViewport]);

  const dims = useMemo<ViewportDims>(
    () => ({
      contentWidth,
      contentHeight,
      viewportWidth: fixedViewport ? (viewportWidth as number) : measured.w,
      viewportHeight: fixedViewport ? (viewportHeight as number) : measured.h,
      minZoom,
      maxZoom,
    }),
    [contentWidth, contentHeight, fixedViewport, viewportWidth, viewportHeight, measured.w, measured.h, minZoom, maxZoom],
  );

  const dimsRef = useRef(dims);
  dimsRef.current = dims;
  const mapRef = useRef<ViewportPointerMapper>(mapPointer ?? defaultMapPointer);
  mapRef.current = mapPointer ?? defaultMapPointer;
  const onInteractRef = useRef(onInteract);
  onInteractRef.current = onInteract;
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;

  const [view, setView] = useState<Viewport>(() => identityViewport(dims));

  // 视口尺寸或内容尺寸变化（窗口缩放、切换攻击链布局）时重新归一化边界，保持当前缩放比例。
  useEffect(() => {
    setView((prev) => normalizeViewport(prev, dims));
  }, [dims]);

  const pointersRef = useRef<Map<number, ViewportPoint>>(new Map());
  const gestureRef = useRef<GestureState>({ ...IDLE_GESTURE });
  const didPanRef = useRef(false);
  const resetRef = useRef<() => void>(() => undefined);

  const interact = useCallback(() => {
    onInteractRef.current?.();
  }, []);

  const zoomIn = useCallback(() => {
    setView((v) => zoomStep(v, 1, dimsRef.current));
    interact();
  }, [interact]);

  const zoomOut = useCallback(() => {
    setView((v) => zoomStep(v, -1, dimsRef.current));
    interact();
  }, [interact]);

  const reset = useCallback(() => {
    pointersRef.current.clear();
    gestureRef.current = { ...IDLE_GESTURE };
    didPanRef.current = false;
    setView(identityViewport(dimsRef.current));
  }, []);
  resetRef.current = reset;

  const focusOn = useCallback((cx: number, cy: number) => {
    const d = dimsRef.current;
    if (!(d.viewportWidth > 0) || !(d.viewportHeight > 0)) return;
    setView((v) =>
      normalizeViewport(
        { k: v.k, tx: d.viewportWidth / 2 - cx * v.k, ty: d.viewportHeight / 2 - cy * v.k },
        d,
      ),
    );
  }, []);

  // 原生 wheel 监听：React 的 onWheel 是 passive，无法 preventDefault 阻止页面滚动。
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return undefined;
    const onWheel = (e: WheelEvent) => {
      if (!enabledRef.current) return;
      if (isIgnored(e.target, WHEEL_IGNORE)) return;
      e.preventDefault();
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1;
      const factor = wheelZoomFactor(e.deltaY * unit);
      const pt = mapRef.current(el, e.clientX, e.clientY);
      setView((v) => zoomAt(v, factor, pt.x, pt.y, dimsRef.current));
      interact();
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [containerRef, interact]);

  // 页面隐藏时释放进行中的手势，避免切回后状态错乱。
  useEffect(() => {
    const onVisibility = () => {
      if (document.visibilityState !== 'hidden') return;
      pointersRef.current.clear();
      gestureRef.current = { ...IDLE_GESTURE };
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  const onPointerDown = useCallback((e: ReactPointerEvent<HTMLElement>) => {
    if (!enabledRef.current) return;
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (isIgnored(e.target, POINTER_IGNORE)) return;
    const el = e.currentTarget;
    pointersRef.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const g = gestureRef.current;
    if (pointersRef.current.size === 1) {
      g.mode = 'pan';
      g.moved = false;
      g.startX = e.clientX;
      g.startY = e.clientY;
      g.lastX = e.clientX;
      g.lastY = e.clientY;
    } else if (pointersRef.current.size === 2) {
      const [a, b] = Array.from(pointersRef.current.values());
      g.mode = 'pinch';
      g.moved = true;
      g.lastDistance = distance(a, b);
      g.lastMidX = (a.x + b.x) / 2;
      g.lastMidY = (a.y + b.y) / 2;
    }
    try {
      el.setPointerCapture?.(e.pointerId);
    } catch {
      /* jsdom / 已释放的指针不支持 capture，忽略 */
    }
  }, []);

  const onPointerMove = useCallback((e: ReactPointerEvent<HTMLElement>) => {
    const p = pointersRef.current.get(e.pointerId);
    if (!p) return;
    p.x = e.clientX;
    p.y = e.clientY;
    const g = gestureRef.current;
    const el = e.currentTarget;
    const currentDims = dimsRef.current;
    if (g.mode === 'pinch' && pointersRef.current.size >= 2) {
      const [a, b] = Array.from(pointersRef.current.values());
      const dist = distance(a, b);
      const midX = (a.x + b.x) / 2;
      const midY = (a.y + b.y) / 2;
      if (dist > 0 && g.lastDistance > 0) {
        const cur = mapRef.current(el, midX, midY);
        const prev = mapRef.current(el, g.lastMidX, g.lastMidY);
        const scale = dist / g.lastDistance;
        setView((v) => zoomAt(panViewport(v, cur.x - prev.x, cur.y - prev.y, currentDims), scale, cur.x, cur.y, currentDims));
        interact();
      }
      g.lastDistance = dist;
      g.lastMidX = midX;
      g.lastMidY = midY;
      g.moved = true;
      didPanRef.current = true;
      return;
    }
    if (g.mode !== 'pan') return;
    if (!g.moved) {
      if (Math.hypot(e.clientX - g.startX, e.clientY - g.startY) < PAN_THRESHOLD_PX) return;
      g.moved = true;
      didPanRef.current = true;
    }
    const cur = mapRef.current(el, e.clientX, e.clientY);
    const prev = mapRef.current(el, g.lastX, g.lastY);
    g.lastX = e.clientX;
    g.lastY = e.clientY;
    const dx = cur.x - prev.x;
    const dy = cur.y - prev.y;
    if (dx === 0 && dy === 0) return;
    setView((v) => panViewport(v, dx, dy, currentDims));
    interact();
  }, [interact]);

  const endPointer = useCallback((e: ReactPointerEvent<HTMLElement>) => {
    pointersRef.current.delete(e.pointerId);
    try {
      e.currentTarget.releasePointerCapture?.(e.pointerId);
    } catch {
      /* ignore */
    }
    const g = gestureRef.current;
    if (pointersRef.current.size === 0) {
      g.mode = null;
      g.moved = false;
    } else if (pointersRef.current.size === 1) {
      // 双指松开一指后继续单指平移，不回到点击语义
      const [only] = Array.from(pointersRef.current.values());
      g.mode = 'pan';
      g.moved = true;
      g.startX = only.x;
      g.startY = only.y;
      g.lastX = only.x;
      g.lastY = only.y;
    }
  }, []);

  const onDoubleClick = useCallback(
    (e: ReactMouseEvent<HTMLElement>) => {
      if (!enabledRef.current) return;
      if (isIgnored(e.target, POINTER_IGNORE)) return;
      const pt = mapRef.current(e.currentTarget, e.clientX, e.clientY);
      setView((v) => zoomAt(v, DOUBLE_CLICK_ZOOM, pt.x, pt.y, dimsRef.current));
      interact();
    },
    [interact],
  );

  const onKeyDown = useCallback(
    (e: ReactKeyboardEvent<HTMLElement>) => {
      if (!keyboard || !enabledRef.current) return;
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      const target = e.target as HTMLElement | null;
      if (target && target !== e.currentTarget) {
        const tag = target.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable) return;
        // 仅当焦点在包裹容器自身或其后代非交互元素上时响应
        if (isIgnored(target, 'button,a,input,select,textarea')) return;
      }
      const currentDims = dimsRef.current;
      const centerX = currentDims.viewportWidth / 2;
      const centerY = currentDims.viewportHeight / 2;
      switch (e.key) {
        case '+':
        case '=':
          e.preventDefault();
          setView((v) => zoomAt(v, ZOOM_STEP, centerX, centerY, currentDims));
          interact();
          break;
        case '-':
        case '_':
          e.preventDefault();
          setView((v) => zoomAt(v, 1 / ZOOM_STEP, centerX, centerY, currentDims));
          interact();
          break;
        case '0':
        case 'Home':
          e.preventDefault();
          resetRef.current();
          break;
        case 'Escape':
          e.preventDefault();
          resetRef.current();
          break;
        case 'ArrowLeft':
          e.preventDefault();
          setView((v) => panViewport(v, KEYBOARD_PAN_PX, 0, currentDims));
          interact();
          break;
        case 'ArrowRight':
          e.preventDefault();
          setView((v) => panViewport(v, -KEYBOARD_PAN_PX, 0, currentDims));
          interact();
          break;
        case 'ArrowUp':
          e.preventDefault();
          setView((v) => panViewport(v, 0, KEYBOARD_PAN_PX, currentDims));
          interact();
          break;
        case 'ArrowDown':
          e.preventDefault();
          setView((v) => panViewport(v, 0, -KEYBOARD_PAN_PX, currentDims));
          interact();
          break;
        default:
          break;
      }
    },
    [interact, keyboard],
  );

  const handlers = useMemo<ZoomPanHandlers>(
    () => ({
      onPointerDown,
      onPointerMove,
      onPointerUp: endPointer,
      onPointerCancel: endPointer,
      onDoubleClick,
    }),
    [onPointerDown, onPointerMove, endPointer, onDoubleClick],
  );

  const didPan = useCallback(() => didPanRef.current, []);

  return useMemo<ZoomPanApi>(
    () => ({
      view,
      dims,
      percent: viewportPercent(view),
      zoomIn,
      zoomOut,
      reset,
      focusOn,
      onKeyDown,
      handlers,
      canZoomIn: view.k < dims.maxZoom - 0.001,
      canZoomOut: view.k > dims.minZoom + 0.001,
      isDefault: isIdentityView(view, dims),
      didPan,
    }),
    [view, dims, zoomIn, zoomOut, reset, focusOn, onKeyDown, handlers, didPan],
  );
}
