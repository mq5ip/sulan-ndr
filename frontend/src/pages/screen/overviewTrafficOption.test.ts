import { describe, expect, it } from 'vitest';
import { buildTrafficTrendOption, TRAFFIC_TREND_GRID_TOP } from './overviewTrafficOption';
import type { ScreenWindow } from '@/types/screen';

const timeline = [
  { bucket: '2026-12-15T10:00:00Z', bytes: 1_250_000, flows: 12, packets: 1200 },
  { bucket: '2026-12-15T10:05:00Z', bytes: 2_500_000, flows: 30, packets: 2400 },
];

const windows: ScreenWindow[] = ['realtime', '5m', '15m', '30m', '1h', '6h', '24h', '7d', '30d'];

describe('buildTrafficTrendOption', () => {
  it('双轴不再设置 name，避免“会话”与图例“会话数”在右上角重叠', () => {
    for (const win of windows) {
      const option = buildTrafficTrendOption({ timeline, winSec: 300, win }) as any;
      expect(Array.isArray(option.yAxis)).toBe(true);
      expect(option.yAxis).toHaveLength(2);
      for (const axis of option.yAxis) {
        expect(axis.name ?? '').toBe('');
        expect(axis.nameTextStyle).toBeUndefined();
        expect(typeof axis.axisLabel.formatter).toBe('function');
      }
    }
  });

  it('图例位于顶部且与绘图区之间留足间距，不被裁切也不压住轴标签', () => {
    const option = buildTrafficTrendOption({ timeline, winSec: 300, win: '24h' }) as any;
    const legendTop = Number(option.legend.top ?? 0);
    expect(legendTop).toBeGreaterThanOrEqual(0);
    // 图例文字 11px + 上下内边距约 4px，需在网格顶部之前结束
    expect(legendTop + 16).toBeLessThanOrEqual(option.grid.top);
    expect(option.grid.top).toBe(TRAFFIC_TREND_GRID_TOP);
    expect(option.grid.containLabel).toBe(true);
    expect(option.grid.top).toBeGreaterThanOrEqual(32);
    expect(option.legend.right).toBeGreaterThanOrEqual(0);
  });

  it('图例项与两条序列名称一一对应（点击图例可切换序列）', () => {
    const option = buildTrafficTrendOption({ timeline, winSec: 300, win: '24h' }) as any;
    const legendNames = option.legend.data.map((d: { name: string }) => d.name);
    const seriesNames = option.series.map((s: { name: string }) => s.name);
    expect(legendNames).toEqual(['流量 Mbps', '会话数']);
    expect(seriesNames).toEqual(legendNames);
    expect(seriesNames).toHaveLength(2);
    expect(new Set(legendNames).size).toBe(legendNames.length);
  });

  it('按窗口计算 Mbps 与会话数，tooltip 同时展示两条序列与单位', () => {
    const option = buildTrafficTrendOption({ timeline, winSec: 600, win: '24h' }) as any;
    // bucketSec = 600 / 2 = 300；1_250_000 * 8 / 300 / 1_000_000 ≈ 0.033
    expect(option.series[0].data).toHaveLength(2);
    expect(option.series[0].data[0]).toBeCloseTo(0.033, 3);
    expect(option.series[1].data).toEqual([12, 30]);
    expect(option.xAxis.data).toHaveLength(2);
    const html = option.tooltip.formatter([{ dataIndex: 0 }]);
    expect(html).toContain('会话数');
    expect(html).toContain('12');
    expect(html).toContain('Mbps');
    expect(html).toContain('数据包');
    expect(html).toContain('字节');
  });

  it('空时间线与零窗口不产生 NaN', () => {
    const option = buildTrafficTrendOption({ timeline: [], winSec: 0, win: 'realtime' }) as any;
    expect(option.series[0].data).toEqual([]);
    expect(option.series[1].data).toEqual([]);
    const zero = buildTrafficTrendOption({ timeline: [{ bucket: '2026-12-15T10:00:00Z', bytes: 100, flows: 0, packets: 0 }], winSec: 0, win: '24h' }) as any;
    expect(zero.series[0].data).toEqual([0]);
    expect(zero.series[1].data).toEqual([0]);
  });

  it('实时窗口 x 轴使用短时间标签，长窗口使用日期+时间', () => {
    const rt = buildTrafficTrendOption({ timeline, winSec: 300, win: 'realtime' }) as any;
    const d30 = buildTrafficTrendOption({ timeline, winSec: 300, win: '30d' }) as any;
    for (const label of rt.xAxis.data) expect(String(label)).toMatch(/^\d{2}:\d{2}/);
    for (const label of d30.xAxis.data) expect(String(label)).toMatch(/^\d{2}-\d{2} \d{2}:\d{2}$/);
  });
});
