// 将 ECharts option 中的 CSS 变量 / color-mix() 解析为 canvas 可绘制的实际颜色。
// 主题切换时由 EChart 重建 resolver（缓存随主题失效）。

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

export type CssColorResolver = (value: string) => string;

/** 创建一个带缓存的颜色解析器（仅在浏览器环境生效；解析失败保留原值）。 */
export function createCssColorResolver(): CssColorResolver {
  const cache = new Map<string, string>();
  return (value: string): string => {
    if (!value || !COLOR_EXPR_RE.test(value)) return value;
    const hit = cache.get(value);
    if (hit !== undefined) return hit;
    const el = getProbe();
    if (!el) {
      cache.set(value, value);
      return value;
    }
    el.style.color = '';
    el.style.color = value;
    if (!el.style.color) {
      // 不是合法的 CSS <color>（例如整段 HTML / extraCssText），保留原样由 DOM 自行解析 var()
      el.style.color = '';
      cache.set(value, value);
      return value;
    }
    const computed = window.getComputedStyle(el).color;
    el.style.color = '';
    const resolved = computed && computed !== '' ? computed : value;
    cache.set(value, resolved);
    return resolved;
  };
}

/**
 * 递归解析 option 中的颜色字符串；函数、HTML 片段与非颜色文本保持原样。
 * 不修改入参。
 */
export function resolveChartOption<T>(value: T, resolve: CssColorResolver): T {
  const seen = new WeakSet<object>();
  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') {
      if (!COLOR_EXPR_RE.test(node) || node.includes('<') || node.length > 200) return node;
      return resolve(node);
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) return node;
      seen.add(node);
      return node.map(walk);
    }
    if (node && typeof node === 'object') {
      if (seen.has(node)) return node;
      seen.add(node);
      const out: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
        out[key] = typeof val === 'function' ? val : walk(val);
      }
      return out;
    }
    return node;
  };
  return walk(value) as T;
}
