import {
  CHART_CYAN,
  CHART_CYAN_LIGHT,
  CHART_GOLD,
  CHART_OK,
  CHART_TEXT,
  chartAnimation,
  formatChartNumber,
  formatChartTime,
  tjCategoryAxis,
  tjGrid,
  tjLegend,
  tjTooltip,
  tjValueAxis,
  type TjChartOption,
} from '@/charts';
import type { ScreenWindow } from '@/types/screen';
import { formatBytes, formatNumber, formatTime } from '@/lib/format';
import { tooltipRow, tooltipTitle } from './utils';

export interface TrafficTrendPoint {
  bucket: string;
  bytes: number;
  flows: number;
  packets: number;
}

/** 图例位于顶部 0px 起、高约 12px，绘图区顶部至少留出 34px，避免轴名/刻度与图例重叠 */
export const TRAFFIC_TREND_GRID_TOP = 34;

/**
 * 流量趋势双轴图配置（Mbps + 会话数）。
 * 设计约束：左右轴不再绘制 name（与图例“流量 Mbps / 会话数”语义重复且会在右上角重叠）；
 * 单位与序列含义完全由图例承载，轴标签只展示数值。该不变量由 overviewTrafficOption.test.ts 守护。
 */
export function buildTrafficTrendOption(args: {
  timeline: TrafficTrendPoint[];
  winSec: number;
  win: ScreenWindow;
}): TjChartOption {
  const { timeline, winSec, win } = args;
  const bucketSec = timeline.length > 0 && winSec > 0 ? winSec / timeline.length : 0;
  const x = timeline.map((p) => (win === 'realtime' ? formatTime(p.bucket) : formatChartTime(p.bucket, { long: win === '7d' || win === '30d' })));
  const mbps = timeline.map((p) => {
    if (bucketSec <= 0) return 0;
    return Number(((p.bytes * 8) / bucketSec / 1_000_000).toFixed(3));
  });
  const flows = timeline.map((p) => p.flows);
  const anim = chartAnimation(true);
  return {
    ...anim,
    grid: { ...tjGrid, top: TRAFFIC_TREND_GRID_TOP, right: 16, bottom: 0 },
    legend: { ...tjLegend(true), top: 0, data: [{ name: '流量 Mbps' }, { name: '会话数' }] },
    tooltip: {
      ...tjTooltip,
      trigger: 'axis',
      valueFormatter: undefined,
      formatter: (params: unknown) => {
        const arr = Array.isArray(params) ? params : [params];
        const first = arr[0] as { dataIndex?: number } | undefined;
        const i = first?.dataIndex ?? -1;
        const p = timeline[i];
        if (!p) return '';
        return (
          tooltipTitle(win === 'realtime' ? formatTime(p.bucket) : formatChartTime(p.bucket, { long: true })) +
          tooltipRow(CHART_CYAN, '流量', `${mbps[i] ?? 0} Mbps`) +
          tooltipRow(CHART_GOLD, '会话数', formatNumber(p.flows)) +
          tooltipRow(CHART_OK, '数据包', formatNumber(p.packets)) +
          tooltipRow(CHART_CYAN_LIGHT, '字节', formatBytes(p.bytes))
        );
      },
    },
    xAxis: { ...tjCategoryAxis, data: x },
    yAxis: [
      {
        ...tjValueAxis,
        axisLabel: { ...tjValueAxis.axisLabel, formatter: (v: number) => formatChartNumber(v) },
      },
      {
        ...tjValueAxis,
        splitLine: { show: false },
        axisLabel: { ...tjValueAxis.axisLabel, formatter: (v: number) => formatChartNumber(v) },
      },
    ],
    series: [
      {
        name: '流量 Mbps',
        type: 'line',
        yAxisIndex: 0,
        smooth: 0.3,
        showSymbol: false,
        data: mbps,
        lineStyle: { width: 1.8, color: CHART_CYAN },
        itemStyle: { color: CHART_CYAN },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [
              { offset: 0, color: 'color-mix(in srgb, var(--tj-cyan-500) 34%, transparent)' },
              { offset: 1, color: 'color-mix(in srgb, var(--tj-cyan-500) 2%, transparent)' },
            ],
          },
        },
      },
      {
        name: '会话数',
        type: 'line',
        yAxisIndex: 1,
        smooth: 0.3,
        showSymbol: false,
        data: flows,
        lineStyle: { width: 1.4, color: CHART_GOLD, type: 'dashed' },
        itemStyle: { color: CHART_GOLD },
      },
    ],
  } as TjChartOption;
}
