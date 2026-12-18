import { StrictMode } from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAppearanceStore } from '@/stores/appearance';
import { buildTrafficTrendOption } from '@/pages/screen/overviewTrafficOption';
import { normalizeCanvasColor } from './cssColor';

const state = vi.hoisted(() => ({
  charts: [] as Array<{ option?: Record<string, unknown>; disposed: boolean; setOption: ReturnType<typeof vi.fn> }>,
}));

vi.mock('echarts/core', () => ({
  use: vi.fn(),
  init: vi.fn(() => {
    const chart = {
      option: undefined as Record<string, unknown> | undefined,
      disposed: false,
      setOption: vi.fn(function (this: void, option: Record<string, unknown>) { chart.option = option; }),
      resize: vi.fn(), on: vi.fn(), off: vi.fn(),
      dispose: vi.fn(() => { chart.disposed = true; }),
    };
    state.charts.push(chart);
    return chart;
  }),
}));
vi.mock('echarts/charts', () => ({
  BarChart: {}, CustomChart: {}, EffectScatterChart: {}, GraphChart: {}, LinesChart: {},
  MapChart: {}, PieChart: {}, ScatterChart: {}, LineChart: {},
}));
vi.mock('echarts/components', () => ({
  AriaComponent: {}, DataZoomComponent: {}, DatasetComponent: {}, GraphicComponent: {}, GridComponent: {},
  LegendComponent: {}, MarkLineComponent: {}, MarkPointComponent: {}, TitleComponent: {}, ToolboxComponent: {},
  TooltipComponent: {}, TransformComponent: {},
}));
vi.mock('echarts/features', () => ({ LabelLayout: {}, UniversalTransition: {} }));
vi.mock('echarts/renderers', () => ({ CanvasRenderer: {} }));

import { EChart } from './EChart';

function activeOption(): Record<string, unknown> {
  const chart = [...state.charts].reverse().find((item) => !item.disposed);
  if (!chart?.option) throw new Error('no active chart option');
  return chart.option;
}

function traffic(win: 'realtime' | '24h') {
  return buildTrafficTrendOption({
    timeline: win === 'realtime'
      ? [{ bucket: '2026-12-18T03:00:00+08:00', bytes: 1_250_000, flows: 12, packets: 1000 }]
      : [
          { bucket: '2026-12-18T02:00:00+08:00', bytes: 7_250_000, flows: 64, packets: 7000 },
          { bucket: '2026-12-18T03:00:00+08:00', bytes: 2_500_000, flows: 22, packets: 2000 },
        ],
    winSec: win === 'realtime' ? 60 : 3600,
    win,
  }) as unknown as Record<string, unknown>;
}

beforeEach(() => {
  state.charts = [];
  useAppearanceStore.setState({ resolvedTheme: 'xuanqing', themeVersion: 1 });
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('EChart shared entry protects every chart gradient in StrictMode', () => {
  it('passes only finite legacy gradient stops to setOption; theme and window updates reuse a live instance', () => {
    const first = traffic('realtime');
    const firstGradient = ((first.series as Array<{ areaStyle: { color: { colorStops: unknown[] } } }>)[0]).areaStyle.color;
    const view = render(<StrictMode><EChart option={first} height={240} /></StrictMode>);
    expect(screen.getByTestId('echart-host')).toBeTruthy();
    const active = [...state.charts].reverse().find((item) => !item.disposed)!;
    expect(active).toBeTruthy();
    expect(state.charts.filter((chart) => chart.disposed).length).toBe(state.charts.length - 1);
    const readStops = () => {
      const series = activeOption().series as Array<{ areaStyle?: { color?: { colorStops?: Array<{ offset: number; color: string }> } } }>;
      return series[0].areaStyle?.color?.colorStops ?? [];
    };
    const assertSafe = () => {
      const stops = readStops();
      expect(stops.length).toBe(2);
      expect(stops.map((stop) => stop.offset)).toEqual([0, 1]);
      for (const stop of stops) {
        expect(typeof stop.color).toBe('string');
        expect(stop.color).not.toMatch(/undefined|null|NaN|color-mix|var\(/);
        expect(normalizeCanvasColor(stop.color)).not.toBeNull();
      }
      // 原 option 仍保持声明式 color-mix 字面量，不被渲染层改写。
      expect((firstGradient.colorStops[0] as { color: string }).color).toContain('color-mix');
      expect((firstGradient.colorStops[1] as { color: string }).color).toContain('color-mix');
    };
    assertSafe();
    const callsBeforeTheme = active.setOption.mock.calls.length;

    act(() => { useAppearanceStore.setState({ resolvedTheme: 'haoyue', themeVersion: 2 }); });
    expect(active.disposed).toBe(false);
    expect(active.setOption.mock.calls.length).toBeGreaterThan(callsBeforeTheme);
    assertSafe();

    view.rerender(<StrictMode><EChart option={traffic('24h')} height={240} /></StrictMode>);
    expect(active.disposed).toBe(false);
    expect(state.charts.filter((chart) => chart.disposed).length).toBe(state.charts.length - 1);
    assertSafe();
    expect((activeOption().xAxis as { data: unknown[] }).data.length).toBe(2);
  });

  it('sanitizes malformed gradient stops injected into a live chart update', () => {
    const view = render(<EChart option={traffic('realtime')} height={240} />);
    const active = state.charts.at(-1)!;
    const broken = traffic('realtime');
    broken.series = [
      ...(broken.series as unknown[]),
      {
        type: 'line', data: [1, null, 'bad'],
        areaStyle: { color: { type: 'linear', colorStops: [
          { offset: Number.NaN, color: undefined },
          { offset: Number.POSITIVE_INFINITY, color: null },
          null,
          { offset: 1.5, color: 'color-mix(in srgb, var(--tj-cyan-500) 34%, transparent)' },
        ] } },
      },
    ];
    const before = active.setOption.mock.calls.length;
    view.rerender(<EChart option={broken} height={240} />);
    expect(active.disposed).toBe(false);
    expect(active.setOption.mock.calls.length).toBeGreaterThan(before);
    const allSeries = activeOption().series as Array<{ areaStyle?: { color?: { colorStops?: Array<{ offset: number; color: string }> } } }>;
    const stops = allSeries.at(-1)?.areaStyle?.color?.colorStops ?? [];
    expect(stops.map((stop) => stop.offset)).toEqual([0, 1 / 3, 2 / 3, 1]);
    for (const stop of stops) {
      expect(Number.isFinite(stop.offset)).toBe(true);
      expect(typeof stop.color).toBe('string');
      expect(normalizeCanvasColor(stop.color)).not.toBeNull();
    }
    view.unmount();
  });
});
