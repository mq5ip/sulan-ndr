import { useMemo } from 'react';
import type { TjChartOption } from './EChart';
import { EChart, type EChartClickParams } from './EChart';
import { asArray } from '@/lib/arrays';
import { normalizeCanvasColor } from './cssColor';
import {
  CHART_COLORS,
  CHART_FONT_MONO,
  CHART_TEXT,
  CHART_TEXT_1,
  CHART_TEXT_2,
  chartAnimation,
  formatChartNumber,
  formatChartTime,
  tjCategoryAxis,
  tjGrid,
  tjLegend,
  tjTooltip,
  tjValueAxis,
} from './theme';

export interface TrendSeriesDef {
  /** 数据行中的字段名 */
  key: string;
  /** 图例名 */
  name?: string;
  color?: string;
  /** line（默认）或 bar */
  type?: 'line' | 'bar';
  /** 面积渐隐（line 默认 true） */
  area?: boolean;
  /** 堆叠组名（如 'severity'） */
  stack?: string;
}

export type TrendRow = Record<string, unknown>;

export interface TrendChartProps {
  data: TrendRow[];
  /** 系列定义；传字符串数组时等价于 { key } */
  series: Array<TrendSeriesDef | string>;
  /** X 轴字段名；默认自动探测 time / bucket / timestamp / ts / date */
  xKey?: string;
  height?: number | string;
  loading?: boolean;
  empty?: boolean;
  emptyText?: string;
  stacked?: boolean;
  /** 是否按时间格式化 X 轴标签（默认 true） */
  timeAxis?: boolean;
  /** 数值格式化（tooltip / 轴） */
  valueFormatter?: (value: number) => string;
  /** 大屏入场动画（默认关闭） */
  animate?: boolean;
  className?: string;
  onClick?: (params: EChartClickParams) => void;
}

const X_CANDIDATES = ['time', 'bucket', 'timestamp', 'ts', 'date', 'label'];

function detectXKey(rows: TrendRow[]): string {
  if (rows.length === 0) return 'time';
  const first = rows[0];
  if (!first || typeof first !== 'object') return 'time';
  for (const k of X_CANDIDATES) {
    if (k in first) return k;
  }
  return 'time';
}

function toNumber(v: unknown): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return 0;
}

/** TrendChart：趋势/面积/堆叠柱图（线 1.5px、面积渐隐 8%、严重级色序由 series.color 指定） */
export function TrendChart({
  data,
  series,
  xKey,
  height = 260,
  loading = false,
  empty,
  emptyText = '暂无数据',
  stacked = false,
  timeAxis = true,
  valueFormatter,
  animate = false,
  className,
  onClick,
}: TrendChartProps) {
  // 上游仍可能因缓存/旧响应给出 undefined/null 或含空行的数据；渲染边界统一归一为空数组，
  // 避免 series.map / data.length / `k in first` 在渲染期抛出。
  const rows = useMemo(
    () => asArray<TrendRow>(data).filter((r): r is TrendRow => r !== null && typeof r === 'object'),
    [data],
  );
  const defs: TrendSeriesDef[] = useMemo(
    () =>
      asArray<TrendSeriesDef | string>(series)
        .filter((s): s is TrendSeriesDef | string => typeof s === 'string' || (s !== null && typeof s === 'object'))
        .map((s) => (typeof s === 'string' ? { key: s, name: s } : s)),
    [series],
  );
  const resolvedX = xKey ?? detectXKey(rows);
  const isEmpty = empty ?? rows.length === 0;

  const option = useMemo<TjChartOption>(() => {
    const categories = rows.map((row) => row[resolvedX] as string | number);
    const showLegend = defs.length > 1;
    const fmt = (v: number) => (valueFormatter ? valueFormatter(v) : formatChartNumber(v));
    const seriesOpts = defs.map((d, i) => {
      const color = typeof d.color === 'string' && d.color.trim() ? d.color.trim() : CHART_COLORS[i % CHART_COLORS.length];
      const isBar = d.type === 'bar';
      const area = d.area ?? !isBar;
      const values = rows.map((row) => toNumber(row[d.key]));
      if (isBar) {
        return {
          name: d.name ?? d.key,
          type: 'bar',
          stack: stacked ? (d.stack ?? 'total') : undefined,
          barMaxWidth: 18,
          itemStyle: { color, borderRadius: [2, 2, 0, 0] },
          emphasis: { focus: 'series' },
          data: values,
        };
      }
      return {
        name: d.name ?? d.key,
        type: 'line',
        smooth: 0.25,
        showSymbol: false,
        symbol: 'circle',
        symbolSize: 5,
        lineStyle: { width: 1.5, color },
        itemStyle: { color },
        stack: stacked ? (d.stack ?? 'total') : undefined,
        areaStyle: area
          ? {
              color: {
                type: 'linear',
                x: 0,
                y: 0,
                x2: 0,
                y2: 1,
                colorStops: [
                  { offset: 0, color: withAlpha(color, 0.22) },
                  { offset: 1, color: withAlpha(color, 0.02) },
                ],
              },
            }
          : undefined,
        emphasis: { focus: 'series' },
        data: values,
      };
    });
    return {
      ...chartAnimation(animate),
      grid: { ...tjGrid, top: showLegend ? 32 : 16 },
      legend: { ...tjLegend(showLegend), data: defs.map((d) => d.name ?? d.key) } as TjChartOption['legend'],
      tooltip: {
        ...tjTooltip,
        trigger: 'axis',
        valueFormatter: (v: unknown) => fmt(toNumber(v)),
      },
      xAxis: {
        ...tjCategoryAxis,
        boundaryGap: defs.some((d) => d.type === 'bar'),
        data: categories,
        axisLabel: {
          ...tjCategoryAxis.axisLabel,
          formatter: (v: string) => (timeAxis ? formatChartTime(v) : String(v)),
        },
      },
      yAxis: {
        ...tjValueAxis,
        axisLabel: { ...tjValueAxis.axisLabel, formatter: (v: number) => fmt(v) },
      },
      series: seriesOpts,
    };
  }, [rows, defs, resolvedX, stacked, timeAxis, valueFormatter, animate]);

  return (
    <EChart
      option={option}
      height={height}
      loading={loading}
      empty={isEmpty}
      emptyText={emptyText}
      className={className}
      ariaLabel="趋势图"
      onClick={onClick}
    />
  );
}

/** 给颜色加透明度：十六进制转 rgba，CSS 变量/color-mix 转 color-mix（由 EChart 解析） */
export function withAlpha(hex: string, alpha: number): string {
  const color = typeof hex === 'string' ? hex.trim() : '';
  // 缺失/非法 alpha 不应拼出 rgba(...,NaN) / undefined；默认完全不透明，有限值收敛到 [0,1]。
  const a = typeof alpha === 'number' && Number.isFinite(alpha) ? Math.max(0, Math.min(1, alpha)) : 1;
  if (!color) return 'transparent';
  const expression = /(?:var\(|color-mix\()/i.test(color);
  if (!expression) {
    const m = /^#([0-9a-fA-F]{6})$/.exec(color);
    if (m) {
      const n = parseInt(m[1], 16);
      const r = (n >> 16) & 255;
      const g = (n >> 8) & 255;
      const b = n & 255;
      return `rgba(${r},${g},${b},${a})`;
    }
    const normalized = normalizeCanvasColor(color);
    if (!normalized) return 'transparent';
    if (a >= 1) return normalized;
    return `color-mix(in srgb, ${normalized} ${Math.round(a * 100)}%, transparent)`;
  }
  if (a >= 1) return color;
  return `color-mix(in srgb, ${color} ${Math.round(a * 100)}%, transparent)`;
}

// 供调用方构造 tooltip 时的辅助（保留导出，避免重复常量）
export const TREND_AXIS_TEXT = CHART_TEXT;
export const TREND_TEXT_1 = CHART_TEXT_1;
export const TREND_TEXT_2 = CHART_TEXT_2;
export const TREND_MONO = CHART_FONT_MONO;
