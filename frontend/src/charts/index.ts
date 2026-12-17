// 图表封装统一出口（ECharts 5 按需引入 + 溯澜主题 #2FB6D9 开头的固定色序）
export { EChart, echarts } from './EChart';
export type { EChartProps, EChartClickParams, EChartInstance, TjChartOption } from './EChart';
export { TrendChart, withAlpha } from './TrendChart';
export type { TrendChartProps, TrendSeriesDef, TrendRow } from './TrendChart';
export { SeverityDonut } from './SeverityDonut';
export type { SeverityDonutProps, SeverityDatum } from './SeverityDonut';
export { TopBarList } from './TopBarList';
export type { TopBarListProps, TopBarItem } from './TopBarList';
export {
  CHART_COLORS,
  CHART_SEVERITY_COLORS,
  CHART_KILL_CHAIN_COLORS,
  CHART_CYAN,
  CHART_CYAN_LIGHT,
  CHART_CINNABAR,
  CHART_GOLD,
  CHART_OK,
  CHART_TEXT,
  CHART_TEXT_1,
  CHART_TEXT_2,
  CHART_TEXT_DIM,
  CHART_LINE,
  CHART_LINE_STRONG,
  CHART_BG_0,
  CHART_BG_1,
  CHART_BG_2,
  CHART_BG_3,
  CHART_BG_4,
  CHART_FONT_SANS,
  CHART_FONT_MONO,
  TJ_ECHART_THEME_NAME,
  TJ_THEME,
  tjTooltip,
  tjGrid,
  tjCategoryAxis,
  tjValueAxis,
  tjLegend,
  formatChartTime,
  formatChartNumber,
  emptyGraphicOption,
  chartAnimation,
} from './theme';
