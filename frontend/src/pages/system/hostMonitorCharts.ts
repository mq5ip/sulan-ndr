// 主机实时监控页 ECharts 配置（纯函数，复用项目 EChart 封装与主题常量）
import type { TjChartOption } from '@/charts/EChart';
import {
  CHART_CINNABAR,
  CHART_CYAN,
  CHART_FONT_MONO,
  CHART_FONT_SANS,
  CHART_GOLD,
  CHART_LINE,
  CHART_TEXT,
  CHART_TEXT_2,
  tjLegend,
  tjTooltip,
} from '@/charts/theme';
import { formatTime } from '@/lib/format';
import type { HostHistoryPoint, HostSwapSample } from '@/types/system';
import {
  HOST_LEVEL_META,
  clampPercent,
  hostMetricLevel,
  toMBps,
  toMbps,
} from './hostMonitorUtils';

const CPU_COLOR = CHART_CYAN;
const MEM_COLOR = CHART_GOLD;
const SWAP_COLOR = 'var(--tj-simulated)';
const SEND_COLOR = 'var(--tj-cyan-500)';
const RECV_COLOR = 'var(--tj-sev-low)';
const READ_COLOR = CHART_GOLD;
const WRITE_COLOR = CHART_CINNABAR;
const AXIS_LABEL = { color: CHART_TEXT, fontSize: 10 };
// right 预留最右时间标签（10px 等宽字体约 42px 宽，居中于末刻度）超出网格边缘的半宽，避免尾部裁切
const BASE_GRID = { left: 6, right: 34, top: 30, bottom: 2, containLabel: true };

function toNumber(v: unknown): number | null {
  if (v == null) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function historyLabels(history: HostHistoryPoint[]): string[] {
  return history.map((p) => formatTime(p.ts, true));
}

function seriesPoints(history: HostHistoryPoint[], pick: (p: HostHistoryPoint) => number | null, digits = 2): Array<number | null> {
  return history.map((p) => {
    const n = pick(p);
    return n == null ? null : Number(n.toFixed(digits));
  });
}

/** CPU 总利用率环形图（中心数字由页面叠加，避免 canvas 文本在窄屏被裁切） */
export function buildCpuRingOption(percent: number | null | undefined): TjChartOption {
  const level = hostMetricLevel(percent);
  const meta = HOST_LEVEL_META[level];
  const valid = percent != null && Number.isFinite(Number(percent));
  const value = valid ? clampPercent(Number(percent)) : 0;
  return {
    animationDurationUpdate: 320,
    series: [
      {
        type: 'pie',
        radius: ['63%', '65%'],
        center: ['50%', '50%'],
        silent: true,
        label: { show: false },
        labelLine: { show: false },
        tooltip: { show: false },
        itemStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 18%, transparent)' },
        data: [{ value: 1 }],
      },
      {
        type: 'pie',
        radius: ['73%', '89%'],
        center: ['50%', '50%'],
        startAngle: 90,
        silent: true,
        animationDurationUpdate: 320,
        label: { show: false },
        labelLine: { show: false },
        emphasis: { disabled: true },
        data: [
          {
            value,
            itemStyle: { color: meta.hex, shadowBlur: valid ? 12 : 0, shadowColor: meta.hex },
          },
          { value: Math.max(0, 100 - value), itemStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 10%, transparent)' } },
        ],
      },
    ],
  };
}

/** 各逻辑核心使用率横向柱状图（核心 0 在最上方） */
export function buildCoreBarOption(perCore: number[] | null | undefined): TjChartOption {
  const cores = Array.isArray(perCore)
    ? perCore.map((v) => (Number.isFinite(Number(v)) ? clampPercent(Number(v)) : 0))
    : [];
  const dense = cores.length > 24;
  return {
    animationDurationUpdate: 280,
    tooltip: {
      ...tjTooltip,
      trigger: 'axis',
      axisPointer: { type: 'shadow', shadowStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 6%, transparent)' } },
      valueFormatter: (v: unknown) => `${v}%`,
    },
    grid: { left: 44, right: dense ? 18 : 42, top: 4, bottom: 18 },
    xAxis: {
      type: 'value',
      min: 0,
      max: 100,
      splitNumber: 2,
      axisLine: { show: false },
      axisTick: { show: false },
      splitLine: { lineStyle: { color: CHART_LINE } },
      axisLabel: { ...AXIS_LABEL, formatter: '{value}%' },
    },
    yAxis: {
      type: 'category',
      inverse: true,
      data: cores.map((_, i) => `C${String(i).padStart(2, '0')}`),
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: {
        color: CHART_TEXT,
        fontSize: 10,
        fontFamily: CHART_FONT_MONO,
        interval: dense ? 'auto' : 0,
        margin: 8,
      },
    },
    series: [
      {
        name: '核心使用率',
        type: 'bar',
        barMaxWidth: 7,
        barCategoryGap: '32%',
        showBackground: true,
        backgroundStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 8%, transparent)', borderRadius: 3 },
        itemStyle: { borderRadius: [0, 3, 3, 0] },
        label: {
          show: !dense,
          position: 'right',
          distance: 6,
          color: CHART_TEXT_2,
          fontSize: 10,
          fontFamily: CHART_FONT_MONO,
          formatter: '{c}%',
        },
        data: cores.map((v) => ({
          value: v,
          itemStyle: { color: HOST_LEVEL_META[hostMetricLevel(v)].hex },
        })),
      },
    ],
  };
}

/** 将前端累积的 Swap 采样按时间戳（±3 秒）对齐到后端 history 采样点；缺采样处保留 null */
function alignSwapSamples(history: HostHistoryPoint[], samples: HostSwapSample[] | null | undefined): Array<number | null> | null {
  const valid = (Array.isArray(samples) ? samples : [])
    .filter((s) => s.ts != null && s.swap_percent != null && Number.isFinite(Number(s.swap_percent)) && Number.isFinite(Date.parse(String(s.ts))))
    .map((s) => ({ t: Date.parse(String(s.ts)), v: Number(s.swap_percent) }));
  const historyHasSwap = history.some((p) => p.swap_percent != null && Number.isFinite(Number(p.swap_percent)));
  if (valid.length === 0) {
    return historyHasSwap ? history.map((p) => (p.swap_percent != null && Number.isFinite(Number(p.swap_percent)) ? Number(p.swap_percent) : null)) : null;
  }
  return history.map((p) => {
    if (p.swap_percent != null && Number.isFinite(Number(p.swap_percent))) return Number(p.swap_percent);
    const t = p.ts ? Date.parse(p.ts) : NaN;
    if (!Number.isFinite(t)) return null;
    let best: number | null = null;
    let bestDiff = Infinity;
    for (const s of valid) {
      const d = Math.abs(s.t - t);
      if (d < bestDiff) {
        bestDiff = d;
        best = s.v;
      }
    }
    return best != null && bestDiff <= 3000 ? best : null;
  });
}

/** CPU / 内存 / Swap 使用率趋势（%），含 75% / 90% 阈值线；Swap 序列仅在本次会话已有采样时显示 */
export function buildCpuMemoryTrendOption(
  history: HostHistoryPoint[] | null | undefined,
  swapSamples?: HostSwapSample[] | null,
): TjChartOption {
  const list = Array.isArray(history) ? history : [];
  const swapData = alignSwapSamples(list, swapSamples);
  const showSwap = swapData != null && swapData.some((v) => v != null);
  const legendData = ['CPU 使用率', '内存使用率'];
  if (showSwap) legendData.push('Swap 使用率');
  return {
    animationDurationUpdate: 260,
    tooltip: {
      ...tjTooltip,
      trigger: 'axis',
      valueFormatter: (v: unknown) => (v == null ? '—' : `${v}%`),
    },
    legend: { ...tjLegend(true), data: legendData },
    grid: BASE_GRID,
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: historyLabels(list),
      axisLine: { lineStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 22%, transparent)' } },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL, hideOverlap: true, margin: 10 },
    },
    yAxis: {
      type: 'value',
      min: 0,
      max: 100,
      splitNumber: 4,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL, formatter: '{value}%' },
      splitLine: { lineStyle: { color: CHART_LINE } },
    },
    series: [
      {
        name: 'CPU 使用率',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: CPU_COLOR, width: 2 },
        itemStyle: { color: CPU_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-cyan-500) 12%, transparent)' },
        data: seriesPoints(list, (p) => toNumber(p.cpu_percent), 1),
        markLine: {
          silent: true,
          symbol: ['none', 'none'],
          label: { show: false },
          data: [
            { yAxis: 75, lineStyle: { color: 'var(--tj-warn)', type: 'dashed', width: 1 } },
            { yAxis: 90, lineStyle: { color: 'var(--tj-cinnabar-500)', type: 'dashed', width: 1 } },
          ],
        },
      },
      {
        name: '内存使用率',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: MEM_COLOR, width: 2 },
        itemStyle: { color: MEM_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-gold-500) 7%, transparent)' },
        data: seriesPoints(list, (p) => toNumber(p.memory_percent), 1),
      },
      ...(showSwap
        ? [
            {
              name: 'Swap 使用率',
              type: 'line',
              smooth: 0.2,
              symbol: 'none',
              connectNulls: false,
              lineStyle: { color: SWAP_COLOR, width: 1.6, type: 'dashed' },
              itemStyle: { color: SWAP_COLOR },
              data: swapData!.map((v) => (v == null ? null : Number(v.toFixed(1)))),
            },
          ]
        : []),
    ],
  };
}

/** 网络总吞吐趋势（Mbps，由 bytes/s 换算） */
export function buildNetworkTrendOption(history: HostHistoryPoint[] | null | undefined): TjChartOption {
  const list = Array.isArray(history) ? history : [];
  return {
    animationDurationUpdate: 260,
    tooltip: {
      ...tjTooltip,
      trigger: 'axis',
      valueFormatter: (v: unknown) => (v == null ? '—' : `${v} Mbps`),
    },
    legend: { ...tjLegend(true), data: ['上行', '下行'] },
    grid: { left: 6, right: 34, top: 28, bottom: 2, containLabel: true },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: historyLabels(list),
      axisLine: { lineStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 22%, transparent)' } },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL, hideOverlap: true, margin: 8 },
    },
    yAxis: {
      type: 'value',
      min: 0,
      splitNumber: 3,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL },
      splitLine: { lineStyle: { color: CHART_LINE } },
    },
    series: [
      {
        name: '上行',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: SEND_COLOR, width: 2 },
        itemStyle: { color: SEND_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-cyan-500) 10%, transparent)' },
        data: seriesPoints(
          list,
          (p) => {
            const n = toNumber(p.net_sent_bps);
            return n == null ? null : toMbps(n, 3);
          },
          3,
        ),
      },
      {
        name: '下行',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: RECV_COLOR, width: 2 },
        itemStyle: { color: RECV_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-sev-low) 8%, transparent)' },
        data: seriesPoints(
          list,
          (p) => {
            const n = toNumber(p.net_recv_bps);
            return n == null ? null : toMbps(n, 3);
          },
          3,
        ),
      },
    ],
  };
}

/** 磁盘 IO 吞吐趋势（MB/s，由 bytes/s 换算） */
export function buildDiskIoTrendOption(history: HostHistoryPoint[] | null | undefined): TjChartOption {
  const list = Array.isArray(history) ? history : [];
  return {
    animationDurationUpdate: 260,
    tooltip: {
      ...tjTooltip,
      trigger: 'axis',
      valueFormatter: (v: unknown) => (v == null ? '—' : `${v} MB/s`),
    },
    legend: { ...tjLegend(true), data: ['读', '写'] },
    grid: { left: 6, right: 34, top: 28, bottom: 2, containLabel: true },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: historyLabels(list),
      axisLine: { lineStyle: { color: 'color-mix(in srgb, var(--tj-sev-info) 22%, transparent)' } },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL, hideOverlap: true, margin: 8 },
    },
    yAxis: {
      type: 'value',
      min: 0,
      splitNumber: 3,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { ...AXIS_LABEL },
      splitLine: { lineStyle: { color: CHART_LINE } },
    },
    series: [
      {
        name: '读',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: READ_COLOR, width: 2 },
        itemStyle: { color: READ_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-gold-500) 8%, transparent)' },
        data: seriesPoints(
          list,
          (p) => {
            const n = toNumber(p.disk_read_bps);
            return n == null ? null : toMBps(n, 3);
          },
          3,
        ),
      },
      {
        name: '写',
        type: 'line',
        smooth: 0.2,
        symbol: 'none',
        lineStyle: { color: WRITE_COLOR, width: 2 },
        itemStyle: { color: WRITE_COLOR },
        areaStyle: { color: 'color-mix(in srgb, var(--tj-cinnabar-500) 7%, transparent)' },
        data: seriesPoints(
          list,
          (p) => {
            const n = toNumber(p.disk_write_bps);
            return n == null ? null : toMBps(n, 3);
          },
          3,
        ),
      },
    ],
  };
}

export const hostChartFonts = { sans: CHART_FONT_SANS, mono: CHART_FONT_MONO };
