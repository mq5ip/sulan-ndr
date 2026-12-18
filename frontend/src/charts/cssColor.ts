// 将 ECharts option 中的 CSS 变量 / color-mix() 解析为 canvas 可绘制的实际颜色。
// 主题切换时由 EChart 重建 resolver（缓存随主题失效）。
// Chrome 对 color-mix() 的 computed color 可能是 CSS Color 4 的 color(srgb ...)；
// 原生 canvas 能画，但 zrender 的渐变插值只认 legacy rgb/rgba，会导致动画期 stop 变 undefined。
// 因此这里统一规范成 legacy rgba，并在共享 EChart 入口对渐变的非法字段做边界防御。

let probe: HTMLDivElement | null = null;

function getProbe(): HTMLDivElement | null {
  if (typeof document === 'undefined' || !document.body) return null;
  if (probe && probe.isConnected) return probe;
  probe = document.createElement('div');
  probe.setAttribute('aria-hidden', 'true');
  // transition:none 必须保留：主题切换时 html.tj-theme-switching * 会给所有元素加颜色过渡，
  // 若探针参与过渡，getComputedStyle 会读到期中/旧色，导致图表缓存在错误颜色并在切回后仍显示默认色。
  probe.style.cssText =
    'position:fixed;left:-9999px;top:-9999px;width:0;height:0;visibility:hidden;pointer-events:none;transition:none!important;';
  document.body.appendChild(probe);
  return probe;
}

const COLOR_EXPR_RE = /(?:var\(|color-mix\()/i;
const FALLBACK_COLOR = 'transparent';
const SRGB_RE = /^color\(\s*srgb\s+([^\s/)]+)\s+([^\s/)]+)\s+([^\s/)]+)\s*(?:\/\s*([^\s)]+))?\s*\)$/i;
const NUMBER = '[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:e[+-]?\\d+)?';
const RGB_RE = new RegExp('^rgba?\\(\\s*' + NUMBER + '%?\\s*,\\s*' + NUMBER + '%?\\s*,\\s*' + NUMBER + '%?\\s*(?:,\\s*' + NUMBER + '%?\\s*)?\\)$', 'i');
const HSL_RE = new RegExp('^hsla?\\(\\s*' + NUMBER + '(?:deg)?\\s*,\\s*' + NUMBER + '%\\s*,\\s*' + NUMBER + '%\\s*(?:,\\s*' + NUMBER + '%?\\s*)?\\)$', 'i');
const HEX_RE = /^#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
// zrender 自带常用 CSS 命名色的解析表；生产 resolver 会把颜色探针的 computed 值再规范为 rgb/rgba。
const NAMED_COLORS = new Set([
  'transparent', 'black', 'white', 'red', 'green', 'blue', 'yellow', 'orange', 'purple', 'gray', 'grey',
  'cyan', 'magenta', 'pink', 'brown', 'gold', 'navy', 'teal', 'lime', 'silver', 'maroon', 'olive',
  'aqua', 'fuchsia', 'coral', 'crimson', 'indigo', 'violet', 'rebeccapurple',
]);

function srgbChannel(token: string): number | null {
  if (token === 'none') return 0;
  const percent = token.endsWith('%');
  const n = Number(percent ? token.slice(0, -1) : token);
  if (!Number.isFinite(n)) return null;
  const unit = percent ? n / 100 : n;
  return Math.round(Math.max(0, Math.min(1, unit)) * 255);
}

function srgbAlpha(token: string | undefined): number {
  if (token === undefined) return 1;
  if (token === 'none') return 0;
  const percent = token.endsWith('%');
  const n = Number(percent ? token.slice(0, -1) : token);
  if (!Number.isFinite(n)) return 1;
  return Math.max(0, Math.min(1, percent ? n / 100 : n));
}

/**
 * 将 canvas/zrender 可安全消费的颜色字符串规范为 legacy 形式；无法识别的返回 null。
 * color(srgb r g b / a) 的通道支持 0..1 或百分比；输出 rgba(r,g,b,a)。
 */
export function normalizeCanvasColor(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const color = value.trim();
  if (!color) return null;
  const srgb = SRGB_RE.exec(color);
  if (srgb) {
    const r = srgbChannel(srgb[1]);
    const g = srgbChannel(srgb[2]);
    const b = srgbChannel(srgb[3]);
    if (r === null || g === null || b === null) return null;
    const alpha = srgbAlpha(srgb[4]);
    return 'rgba(' + r + ',' + g + ',' + b + ',' + alpha + ')';
  }
  if (HEX_RE.test(color) || RGB_RE.test(color) || HSL_RE.test(color)) return color;
  if (NAMED_COLORS.has(color.toLowerCase())) return color.toLowerCase();
  return null;
}

export type CssColorResolver = (value: string) => string;

function hasMissingVariable(value: string, el: HTMLElement): boolean {
  const vars = /var\(\s*(--[\w-]+)\s*(,)?/g;
  const cs = window.getComputedStyle(el);
  let match: RegExpExecArray | null;
  while ((match = vars.exec(value))) {
    // var(--token, fallback) 由浏览器按 fallback 解析；没有 fallback 且 token 未定义时
    // 浏览器会把属性当作合法并继承 currentColor，不能把派生出的白色/黑色当成主题色缓存。
    if (!match[2] && !cs.getPropertyValue(match[1]).trim()) return true;
  }
  return false;
}

/** 创建一个带缓存的颜色解析器；仅解析颜色表达式，无法解析时回退到透明，绝不把非法表达式送进 canvas。 */
export function createCssColorResolver(): CssColorResolver {
  const cache = new Map<string, string>();
  return (value: string): string => {
    if (typeof value !== 'string' || !value || !COLOR_EXPR_RE.test(value)) return value;
    const hit = cache.get(value);
    if (hit !== undefined) return hit;
    const el = getProbe();
    if (!el) {
      // SSR/无 DOM 的单测环境没有 canvas；保留原值由纯函数测试覆盖。
      cache.set(value, value);
      return value;
    }
    if (hasMissingVariable(value, el)) {
      cache.set(value, FALLBACK_COLOR);
      return FALLBACK_COLOR;
    }
    el.style.color = '';
    el.style.color = value;
    if (!el.style.color) {
      // 不是合法的 CSS <color>（例如被误传的整段 HTML）不得原样进入 CanvasGradient。
      el.style.color = '';
      cache.set(value, FALLBACK_COLOR);
      return FALLBACK_COLOR;
    }
    const computed = window.getComputedStyle(el).color;
    el.style.color = '';
    // color(srgb ...) 对 zrender 的动画插值不兼容；规范为 legacy rgba。
    // 其它无法识别的计算值（新色彩空间等）也回退为透明。
    const resolved = normalizeCanvasColor(computed) ?? FALLBACK_COLOR;
    cache.set(value, resolved);
    return resolved;
  };
}

export interface GradientColorStop {
  offset?: number;
  color?: string;
  [key: string]: unknown;
}

function stopColor(value: unknown, resolve: CssColorResolver): string {
  if (typeof value !== 'string' || !value.trim()) return FALLBACK_COLOR;
  const candidate = resolve(value.trim());
  if (typeof candidate !== 'string') return FALLBACK_COLOR;
  const normalized = normalizeCanvasColor(candidate);
  if (normalized) return normalized;
  // 自定义 resolver（非 EChart 生产 resolver）可能保留生僻的合法 CSS 命名色。
  if (/^[a-z]+$/i.test(candidate) && typeof CSS !== 'undefined' && typeof CSS.supports === 'function') {
    return CSS.supports('color', candidate) ? candidate : FALLBACK_COLOR;
  }
  return FALLBACK_COLOR;
}

function stopOffset(value: unknown, index: number, length: number): number {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.max(0, Math.min(1, value));
  return length <= 1 ? 0 : index / (length - 1);
}

/**
 * 只修复渐变的非法字段：非有限 offset 收敛为按序均分，非法/缺失 stop.color 回退透明。
 * 保留合法 stop 的额外字段，不修改调用方对象。ECharts/zrender 收到 stop 后不再有机会把
 * undefined/null/NaN 直接传给 CanvasGradient.addColorStop。
 */
function sanitizeColorStops(stops: unknown[], resolve: CssColorResolver): GradientColorStop[] {
  return stops.map((stop, index) => {
    if (!stop || typeof stop !== 'object' || Array.isArray(stop)) {
      return { offset: stopOffset(undefined, index, stops.length), color: FALLBACK_COLOR };
    }
    const source = stop as Record<string, unknown>;
    const out: GradientColorStop = {
      ...source,
      offset: stopOffset(source.offset, index, stops.length),
      color: stopColor(source.color, resolve),
    };
    return out;
  });
}

/**
 * 递归解析 option 中的颜色字符串；函数、HTML 片段与非颜色文本保持原样。
 * 不修改入参。重复引用与循环引用安全；共享渐变对象也会得到同一份已净化克隆。
 */
export function resolveChartOption<T>(value: T, resolve: CssColorResolver): T {
  const seen = new WeakMap<object, unknown>();
  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') {
      if (!COLOR_EXPR_RE.test(node) || node.includes('<') || node.length > 200) return node;
      return resolve(node);
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) return seen.get(node);
      const out: unknown[] = [];
      seen.set(node, out);
      for (const item of node) out.push(walk(item));
      return out;
    }
    if (node && typeof node === 'object') {
      if (seen.has(node)) return seen.get(node);
      const source = node as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      seen.set(node, out);
      const gradient = (source.type === 'linear' || source.type === 'radial') && Array.isArray(source.colorStops);
      for (const [key, val] of Object.entries(source)) {
        // stop.color 交给 sanitizeColorStops 统一解析一次；避免已被通用 walk 解析成 rgba 的 stop 再喂给 resolver。
        if (gradient && key === 'colorStops') continue;
        out[key] = typeof val === 'function' ? val : walk(val);
      }
      if (gradient) {
        out.colorStops = sanitizeColorStops(source.colorStops as unknown[], resolve);
      }
      return out;
    }
    return node;
  };
  return walk(value) as T;
}
