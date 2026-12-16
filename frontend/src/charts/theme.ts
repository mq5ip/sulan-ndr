// ECharts 图表主题与公共片段（DESIGN_SYSTEM §9）
// 说明：canvas 不解析 CSS 变量，因此 CHART_* 常量统一引用 tokens.css 的 var(--tj-*)；
// EChart 组件在 setOption 前通过独立探针将 var()/color-mix() 解析为实际颜色，主题切换时重取。
import type { Severity } from '@/types/api';

export const CHART_COLORS = [
  'var(--tj-chart-1)',
  'var(--tj-chart-2)',
  'var(--tj-chart-3)',
  'var(--tj-chart-4)',
  'var(--tj-chart-5)',
  'var(--tj-chart-6)',
  'var(--tj-chart-7)',
  'var(--tj-chart-8)',
] as const;

export const CHART_SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'var(--tj-sev-critical)',
  high: 'var(--tj-sev-high)',
  medium: 'var(--tj-sev-medium)',
  low: 'var(--tj-sev-low)',
  info: 'var(--tj-sev-info)',
};

export const CHART_KILL_CHAIN_COLORS: Record<string, string> = {
  recon: 'var(--tj-sev-low)',
  initial_access: 'var(--tj-gold-500)',
  execution: 'var(--tj-sev-high)',
  persistence: 'var(--tj-simulated)',
  privilege_escalation: 'var(--tj-chart-7)',
  lateral_movement: 'var(--tj-cyan-500)',
  command_and_control: 'var(--tj-cinnabar-500)',
  exfiltration: 'var(--tj-cinnabar-600)',
  impact: 'var(--tj-cinnabar-500)',
  unknown: 'var(--tj-sev-info)',
};

export const CHART_CYAN = 'var(--tj-cyan-500)';
export const CHART_CYAN_LIGHT = 'var(--tj-cyan-400)';
export const CHART_CINNABAR = 'var(--tj-cinnabar-500)';
export const CHART_GOLD = 'var(--tj-gold-500)';
export const CHART_OK = 'var(--tj-ok)';
export const CHART_TEXT = 'var(--tj-text-3)';
export const CHART_TEXT_1 = 'var(--tj-text-1)';
export const CHART_TEXT_2 = 'var(--tj-text-2)';
export const CHART_TEXT_DIM = 'var(--tj-text-4)';
export const CHART_LINE = 'var(--tj-chart-grid)';
export const CHART_LINE_STRONG = 'var(--tj-chart-grid-strong)';
export const CHART_BG_0 = 'var(--tj-bg-0)';
export const CHART_BG_1 = 'var(--tj-bg-1)';
export const CHART_BG_2 = 'var(--tj-bg-2)';
export const CHART_BG_3 = 'var(--tj-bg-3)';
export const CHART_BG_4 = 'var(--tj-bg-4)';

export const CHART_FONT_SANS =
  '"Noto Sans SC","Source Han Sans SC","PingFang SC","Microsoft YaHei","Hiragino Sans GB","Segoe UI",system-ui,sans-serif';
export const CHART_FONT_MONO = '"JetBrains Mono","DejaVu Sans Mono","Cascadia Mono",Consolas,"SFMono-Regular",monospace';

export const TJ_ECHART_THEME_NAME = 'tj-mojian';

/** 注册到 ECharts 的默认主题模板（色值由 EChart 解析 CSS 变量后注册为具体主题） */
export const TJ_THEME = {
  color: [...CHART_COLORS],
  backgroundColor: 'transparent',
  textStyle: {
    fontFamily: CHART_FONT_SANS,
    color: CHART_TEXT,
    fontSize: 11,
  },
  title: {
    textStyle: { color: CHART_TEXT_1, fontSize: 14, fontWeight: 600 },
    subtextStyle: { color: CHART_TEXT, fontSize: 11 },
  },
  legend: {
    textStyle: { color: CHART_TEXT, fontSize: 11 },
    itemWidth: 8,
    itemHeight: 8,
    icon: 'rect',
    itemGap: 12,
  },
  tooltip: {
    backgroundColor: 'var(--tj-chart-tooltip-bg)',
    borderColor: 'var(--tj-chart-tooltip-border)',
    borderWidth: 1,
    padding: [8, 10],
    textStyle: { color: CHART_TEXT_1, fontSize: 12, fontFamily: CHART_FONT_SANS },
    extraCssText: 'box-shadow:0 8px 24px var(--tj-chart-tooltip-shadow);border-radius:6px;',
  },
  categoryAxis: {
    axisLine: { lineStyle: { color: CHART_LINE_STRONG } },
    axisTick: { show: false },
    axisLabel: { color: CHART_TEXT, fontSize: 11 },
    splitLine: { show: false },
  },
  valueAxis: {
    axisLine: { show: false },
    axisTick: { show: false },
    axisLabel: { color: CHART_TEXT, fontSize: 11 },
    splitLine: { lineStyle: { color: CHART_LINE, type: 'solid' } },
  },
} as const;

/** 主题感知的 tooltip 配置片段（HTML tooltip 内直接使用 CSS 变量，随主题实时变化） */
export const tjTooltip = {
  backgroundColor: 'var(--tj-chart-tooltip-bg)',
  borderColor: 'var(--tj-chart-tooltip-border)',
  borderWidth: 1,
  padding: [8, 10],
  confine: true,
  textStyle: { color: CHART_TEXT_1, fontSize: 12, fontFamily: CHART_FONT_SANS },
  extraCssText: 'box-shadow:0 8px 24px var(--tj-chart-tooltip-shadow);border-radius:6px;',
  axisPointer: {
    type: 'line' as const,
    lineStyle: { color: CHART_LINE_STRONG, type: 'dashed' as const },
  },
};

export const tjGrid = {
  left: 8,
  right: 16,
  top: 28,
  bottom: 4,
  containLabel: true,
};

/** 分类轴（时间/文本） */
export const tjCategoryAxis = {
  type: 'category' as const,
  boundaryGap: false,
  axisLine: { lineStyle: { color: CHART_LINE_STRONG } },
  axisTick: { show: false },
  axisLabel: {
    color: CHART_TEXT,
    fontSize: 11,
    hideOverlap: true,
    margin: 10,
  },
  splitLine: { show: false },
};

/** 数值轴（仅横向网格线） */
export const tjValueAxis = {
  type: 'value' as const,
  axisLine: { show: false },
  axisTick: { show: false },
  axisLabel: { color: CHART_TEXT, fontSize: 11, margin: 8 },
  splitLine: { show: true, lineStyle: { color: CHART_LINE, type: 'solid' as const } },
  splitNumber: 4,
};

export interface LegendLike {
  show?: boolean;
  textStyle?: { color?: string; fontSize?: number };
  itemWidth?: number;
  itemHeight?: number;
  icon?: string;
  itemGap?: number;
  right?: number | string;
  top?: number | string;
  selectedMode?: boolean | 'single' | 'multiple';
}

/** 顶部右侧图例（小方块） */
export const tjLegend = (show: boolean): LegendLike => ({
  show,
  right: 8,
  top: 2,
  icon: 'rect',
  itemWidth: 8,
  itemHeight: 8,
  itemGap: 12,
  textStyle: { color: CHART_TEXT, fontSize: 11 },
});

/** 时间轴标签：ISO 字符串 → 本地时区 */
export function formatChartTime(value: unknown, opts: { long?: boolean } = {}): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') {
    const d = new Date(value < 1e12 ? value * 1000 : value);
    return formatLocal(d, opts.long);
  }
  const s = String(value);
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return s.length > 16 ? s.slice(5, 16) : s;
  return formatLocal(d, opts.long);
}

function formatLocal(d: Date, long = false): string {
  const p = (n: number) => String(n).padStart(2, '0');
  const md = `${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  const hm = `${p(d.getHours())}:${p(d.getMinutes())}`;
  return long ? `${md} ${hm}` : hm;
}

/** 数值轴自动单位（K/M） */
export function formatChartNumber(value: number): string {
  const abs = Math.abs(value);
  if (abs >= 1_000_000) return `${(value / 1_000_000).toFixed(abs >= 10_000_000 ? 0 : 1)}M`;
  if (abs >= 1_000) return `${(value / 1_000).toFixed(abs >= 10_000 ? 0 : 1)}K`;
  if (!Number.isInteger(value)) return value.toFixed(abs < 10 ? 1 : 0);
  return String(value);
}

/** 图表空态（canvas 内兜底；外层组件已用 EmptyState 时不重复） */
export function emptyGraphicOption(text = '暂无数据') {
  return {
    graphic: {
      type: 'text',
      left: 'center',
      top: 'middle',
      silent: true,
      style: { text, fill: CHART_TEXT_DIM, fontSize: 12, fontFamily: CHART_FONT_SANS },
    },
  };
}

/** 一次性入场动画（数据刷新不重绘；系统或外观设置开启减少动效时关闭） */
export function chartAnimation(enable = false): {
  animation: boolean;
  animationDuration: number;
  animationEasing: 'cubicOut';
} {
  const reduced =
    typeof document !== 'undefined' && document.documentElement.dataset.reduceMotion === 'true'
      ? true
      : typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const on = enable && !reduced;
  return { animation: on, animationDuration: 400, animationEasing: 'cubicOut' };
}
