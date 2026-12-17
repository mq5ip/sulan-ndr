import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import * as echarts from 'echarts/core';
import {
  BarChart,
  CustomChart,
  EffectScatterChart,
  GraphChart,
  LinesChart,
  MapChart,
  PieChart,
  ScatterChart,
  LineChart,
} from 'echarts/charts';
import {
  AriaComponent,
  DataZoomComponent,
  DatasetComponent,
  GraphicComponent,
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  MarkPointComponent,
  TitleComponent,
  ToolboxComponent,
  TooltipComponent,
  TransformComponent,
} from 'echarts/components';
import { LabelLayout, UniversalTransition } from 'echarts/features';
import { CanvasRenderer } from 'echarts/renderers';
import type { EChartsCoreOption } from 'echarts/core';
import { cn } from '@/lib/cn';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { TJ_ECHART_THEME_NAME, TJ_THEME } from './theme';
import { createCssColorResolver, resolveChartOption } from './cssColor';
import { useAppearanceStore } from '@/stores/appearance';

echarts.use([
  LineChart,
  BarChart,
  PieChart,
  GraphChart,
  MapChart,
  ScatterChart,
  EffectScatterChart,
  LinesChart,
  CustomChart,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  TitleComponent,
  GraphicComponent,
  DatasetComponent,
  TransformComponent,
  ToolboxComponent,
  MarkLineComponent,
  MarkPointComponent,
  DataZoomComponent,
  AriaComponent,
  LabelLayout,
  UniversalTransition,
  CanvasRenderer,
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** 用户显式配置优先，缺失字段回落到主题默认值（不激活用户未声明的组件）。 */
function mergeDefault(base: unknown, override: unknown): unknown {
  if (override === undefined) return base;
  if (isPlainObject(base) && isPlainObject(override)) {
    const out: Record<string, unknown> = { ...base };
    for (const [key, value] of Object.entries(override)) {
      if (value === undefined) continue;
      out[key] = key in base ? mergeDefault(base[key], value) : value;
    }
    return out;
  }
  return override;
}

function mergeComponentDefault(base: unknown, override: unknown): unknown {
  if (Array.isArray(override)) return override.map((item) => mergeDefault(base, item));
  return mergeDefault(base, override);
}

function applyAxisTheme(axis: unknown, baseTheme: Record<string, unknown>): unknown {
  const applyOne = (item: unknown): unknown => {
    if (!isPlainObject(item)) return item;
    const type = item.type;
    const axisBase = type === 'category' ? baseTheme.categoryAxis : type === 'value' ? baseTheme.valueAxis : undefined;
    return axisBase ? mergeDefault(axisBase, item) : item;
  };
  return Array.isArray(axis) ? axis.map(applyOne) : applyOne(axis);
}

/** 把解析后的主题默认项合并到用户 option 之下，主题切换通过 setOption 生效。 */
function mergeChartOption(baseTheme: Record<string, unknown>, option: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...option };
  for (const key of ['color', 'backgroundColor']) {
    if (out[key] === undefined && baseTheme[key] !== undefined) out[key] = baseTheme[key];
  }
  const mergedText = mergeDefault(baseTheme.textStyle, out.textStyle);
  if (mergedText !== undefined) out.textStyle = mergedText;
  for (const key of ['title', 'legend', 'tooltip']) {
    if (out[key] !== undefined && baseTheme[key] !== undefined) {
      out[key] = mergeComponentDefault(baseTheme[key], out[key]);
    }
  }
  for (const key of ['xAxis', 'yAxis']) {
    if (out[key] !== undefined) out[key] = applyAxisTheme(out[key], baseTheme);
  }
  return out;
}

export type TjChartOption = EChartsCoreOption;

export interface EChartClickParams {
  componentType?: string;
  seriesType?: string;
  dataType?: string;
  seriesName?: string;
  name?: string;
  value?: unknown;
  data?: unknown;
  dataIndex?: number;
  seriesIndex?: number;
}

export interface EChartProps {
  option: TjChartOption;
  /** 容器高度（数字 px 或 CSS 值）；默认 '100%'（父容器定高） */
  height?: number | string;
  className?: string;
  style?: CSSProperties;
  loading?: boolean;
  /** 无数据时显示 EmptyState（不渲染空画布） */
  empty?: boolean;
  emptyText?: string;
  emptyDescription?: string;
  /** setOption 的 notMerge（切换数据集时用 true） */
  notMerge?: boolean;
  /** 自定义事件（如 'legendselectchanged'） */
  onEvents?: Record<string, (params: unknown) => void>;
  /** 点击（节点/扇区/柱子） */
  onClick?: (params: EChartClickParams) => void;
  ariaLabel?: string;
  theme?: string;
  /** 图表实例就绪 / 销毁回调（用于读取漫游状态、外部复位等）；传 null 表示实例已销毁 */
  onChartReady?: (chart: EChartInstance | null) => void;
}

export type EChartInstance = ReturnType<typeof echarts.init>;

const EMPTY_FIXED_HEIGHT = 200;

/**
 * EChart：ECharts 5 按需引入封装。
 *  - 透明底、主题色随 CSS 变量解析后通过 setOption 更新（不重建 DOM/图表实例）
 *  - ResizeObserver 自适应
 *  - 空态/加载态使用独立覆盖层，不进入 ECharts 管理的容器，避免 React 节点被 dispose 清空
 *  - 仅组件卸载时 dispose；加载/空态切换、主题/option 变化只更新图表配置
 */
export function EChart({
  option,
  height = '100%',
  className,
  style,
  loading = false,
  empty = false,
  emptyText = '暂无数据',
  emptyDescription,
  notMerge = false,
  onEvents,
  onClick,
  ariaLabel = '图表',
  theme = TJ_ECHART_THEME_NAME,
  onChartReady,
}: EChartProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<EChartInstance | null>(null);
  const onChartReadyRef = useRef(onChartReady);
  onChartReadyRef.current = onChartReady;
  const [ready, setReady] = useState(false);
  const resolvedTheme = useAppearanceStore((s) => s.resolvedTheme);
  const themeVersion = useAppearanceStore((s) => s.themeVersion);
  const resolver = useMemo(
    () => createCssColorResolver(),
    // themeVersion 变化表示主题/密度/字号更新，重建缓存以读取最新 CSS 变量
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [themeVersion, resolvedTheme],
  );

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const chart = theme === TJ_ECHART_THEME_NAME
      ? echarts.init(el, undefined, { renderer: 'canvas' })
      : echarts.init(el, theme, { renderer: 'canvas' });
    chartRef.current = chart;
    setReady(true);
    onChartReadyRef.current?.(chart);
    let ro: ResizeObserver | null = null;
    let resizeRaf = 0;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(() => {
        // 一帧内合并多次尺寸变化；容器尺寸为 0 时跳过，避免 ECharts 警告
        if (resizeRaf) return;
        resizeRaf = requestAnimationFrame(() => {
          resizeRaf = 0;
          if (el.clientWidth > 0 && el.clientHeight > 0) chart.resize();
        });
      });
      ro.observe(el);
    }
    return () => {
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      ro?.disconnect();
      onChartReadyRef.current?.(null);
      chart.dispose();
      chartRef.current = null;
    };
  }, [theme]);

  useEffect(() => {
    if (!ready || !chartRef.current) return;
    const resolved = resolveChartOption(option, resolver);
    const resolvedThemeOption = resolveChartOption(TJ_THEME, resolver) as Record<string, unknown>;
    const merged = theme === TJ_ECHART_THEME_NAME
      ? mergeChartOption(resolvedThemeOption, resolved as Record<string, unknown>)
      : resolved;
    chartRef.current.setOption(merged, { notMerge, lazyUpdate: false });
  }, [ready, option, notMerge, resolver, theme]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!ready || !chart) return;
    const handlers: Array<{ name: string; fn: (params: unknown) => void }> = [];
    if (onClick) {
      const fn = (params: unknown) => onClick(params as EChartClickParams);
      chart.on('click', fn);
      handlers.push({ name: 'click', fn });
    }
    if (onEvents) {
      for (const [name, fn] of Object.entries(onEvents)) {
        chart.on(name, fn);
        handlers.push({ name, fn });
      }
    }
    return () => {
      for (const h of handlers) chart.off(h.name, h.fn);
    };
  }, [ready, onClick, onEvents]);

  const boxStyle: CSSProperties = {
    height: typeof height === 'number' ? `${height}px` : height,
    width: '100%',
    ...style,
  };

  return (
    <div
      className={cn('relative w-full overflow-hidden', className)}
      style={boxStyle}
      role={loading || empty ? undefined : 'img'}
      aria-label={loading || empty ? undefined : ariaLabel}
      aria-busy={loading ? true : undefined}
      data-chart-state={loading ? 'loading' : empty ? 'empty' : 'chart'}
    >
      {/* 专用图表宿主：不承载任何 React 子节点，zrender dispose 清空它不会影响兄弟覆盖层 */}
      <div
        ref={hostRef}
        className={cn('absolute inset-0', (loading || empty) && 'invisible')}
        aria-hidden={loading || empty ? true : undefined}
        data-testid="echart-host"
      />
      {loading ? (
        <div className="absolute inset-0 z-10" aria-busy="true" data-testid="echart-loading">
          <Skeleton className="h-full w-full" />
        </div>
      ) : null}
      {!loading && empty ? (
        <div className="absolute inset-0 z-10 flex items-center justify-center" data-testid="echart-empty">
          <EmptyState
            title={emptyText}
            description={emptyDescription}
            compact
            className={typeof height === 'number' ? 'h-full' : 'max-h-full overflow-auto'}
          />
        </div>
      ) : null}
    </div>
  );
}

export { echarts };
