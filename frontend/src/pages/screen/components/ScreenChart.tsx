import { EChart, type EChartProps } from '@/charts';

export type ChartRenderMode = 'loading' | 'empty' | 'chart';

/** 图表当前渲染模式：与 EChart 内部的 loading/empty 分支一一对应。 */
export function chartRenderMode(loading?: boolean, empty?: boolean): ChartRenderMode {
  if (loading) return 'loading';
  if (empty) return 'empty';
  return 'chart';
}

/**
 * 屏幕图表包装：t63 已根治共享 EChart 的 removeChild 崩溃——宿主 div 专用于 ECharts，
 * loading / empty 覆盖层是独立兄弟节点，且仅在卸载或显式 theme 变化时 dispose。
 * 这里仍按渲染模式加 key 作为额外保险，避免任何未来回归让画布与 React 覆盖层共用容器；
 * 正常切换时 EChart 本体不再 dispose/重建。
 */
export function ScreenChart(props: EChartProps) {
  const mode = chartRenderMode(props.loading, props.empty);
  return <EChart key={mode} {...props} />;
}
