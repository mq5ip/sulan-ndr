import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAppearanceStore } from '@/stores/appearance';

const state = vi.hoisted(() => ({
  initCount: 0,
  disposeCount: 0,
  setOptionCalls: [] as unknown[],
  chart: null as null | {
    setOption: ReturnType<typeof vi.fn>; resize: ReturnType<typeof vi.fn>; on: ReturnType<typeof vi.fn>;
    off: ReturnType<typeof vi.fn>; dispose: ReturnType<typeof vi.fn>;
  },
}));

vi.mock('echarts/core', () => ({
  use: vi.fn(),
  init: vi.fn((host: HTMLElement, _theme?: string, opts?: unknown) => {
    state.initCount += 1;
    const chart = {
      setOption: vi.fn((option: unknown) => { state.setOptionCalls.push(option); }),
      resize: vi.fn(),
      on: vi.fn(),
      off: vi.fn(),
      dispose: vi.fn(() => {
        state.disposeCount += 1;
        // 模拟 zrender Painter.dispose 的清空行为：只清空图表专用宿主，不触碰 React 管理的覆盖层
        host.innerHTML = '';
      }),
    };
    state.chart = chart;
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

const option = { series: [{ type: 'bar', data: [1, 2, 3] }] };

beforeEach(() => {
  state.initCount = 0;
  state.disposeCount = 0;
  state.setOptionCalls = [];
  state.chart = null;
  useAppearanceStore.setState({ resolvedTheme: 'xuanqing', themeVersion: 1 });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('EChart 共享组件容器生命周期', () => {
  it('empty 与 loading 覆盖层独立于图表宿主，切换不 dispose、不重建实例', () => {
    const { container, rerender } = render(<EChart option={option} height={240} />);
    const wrapper = container.firstElementChild as HTMLElement;
    const host = screen.getByTestId('echart-host');
    expect(wrapper.getAttribute('data-chart-state')).toBe('chart');
    expect(wrapper.getAttribute('role')).toBe('img');
    expect(host.children.length).toBe(0);
    expect(state.initCount).toBe(1);
    expect(state.setOptionCalls.length).toBeGreaterThanOrEqual(1);
    const hostRefBefore = host;

    // 非空 -> 空态：不清空宿主、不 dispose 实例，覆盖层由 React 独立管理
    rerender(<EChart option={option} height={240} empty emptyText="时间窗内暂无告警" />);
    expect(screen.getByTestId('echart-empty')).toBeTruthy();
    expect(screen.getByText('时间窗内暂无告警')).toBeTruthy();
    expect(screen.getByTestId('echart-host')).toBe(hostRefBefore);
    expect(screen.getByTestId('echart-host').className).toContain('invisible');
    expect(wrapper.getAttribute('data-chart-state')).toBe('empty');
    expect(state.disposeCount).toBe(0);
    expect(state.initCount).toBe(1);

    // 空态 -> 加载态
    rerender(<EChart option={option} height={240} loading />);
    expect(screen.getByTestId('echart-loading')).toBeTruthy();
    expect(screen.queryByTestId('echart-empty')).toBeNull();
    expect(screen.getByTestId('echart-host').className).toContain('invisible');
    expect(wrapper.getAttribute('data-chart-state')).toBe('loading');
    expect(wrapper.getAttribute('aria-busy')).toBe('true');
    expect(state.disposeCount).toBe(0);
    expect(state.initCount).toBe(1);

    // 加载态 -> 图表：复用同一宿主，仅 setOption
    rerender(<EChart option={option} height={240} />);
    expect(screen.queryByTestId('echart-loading')).toBeNull();
    expect(screen.getByTestId('echart-host')).toBe(hostRefBefore);
    expect(screen.getByTestId('echart-host').className).not.toContain('invisible');
    expect(state.disposeCount).toBe(0);
    expect(state.initCount).toBe(1);
    // 加载/空态切换期间 option/theme 未变化，仅保留原配置；实例与宿主均未重建
    expect(state.setOptionCalls.length).toBe(1);
  });

  it('空态/图表多次往返更新不会触发 React 节点冲突（dispose 清空宿主也不影响覆盖层）', () => {
    const { rerender } = render(<EChart option={option} height={200} empty />);
    expect(screen.getByTestId('echart-empty')).toBeTruthy();
    rerender(<EChart option={option} height={200} />);
    expect(screen.queryByTestId('echart-empty')).toBeNull();
    rerender(<EChart option={option} height={200} empty />);
    expect(screen.getByTestId('echart-empty')).toBeTruthy();
    rerender(<EChart option={option} height={200} />);
    expect(state.initCount).toBe(1);
    expect(state.disposeCount).toBe(0);
  });

  it('主题切换只重建 resolver 并 setOption 更新配色，不 dispose 实例', () => {
    render(<EChart option={option} height={200} />);
    expect(state.initCount).toBe(1);
    const before = state.setOptionCalls.length;
    act(() => {
      useAppearanceStore.setState({ resolvedTheme: 'haoyue', themeVersion: 2 });
    });
    expect(state.disposeCount).toBe(0);
    expect(state.initCount).toBe(1);
    expect(state.setOptionCalls.length).toBeGreaterThan(before);
  });

  it('卸载时 dispose 一次；显式更换 theme 时销毁旧实例并复用同一宿主重新初始化', () => {
    const { rerender, unmount } = render(<EChart option={option} height={200} />);
    expect(state.initCount).toBe(1);
    expect(state.disposeCount).toBe(0);
    rerender(<EChart option={option} height={200} theme="custom-dark" />);
    expect(state.disposeCount).toBe(1);
    expect(state.initCount).toBe(2);
    expect(screen.getByTestId('echart-host')).toBeTruthy();
    unmount();
    expect(state.disposeCount).toBe(2);
  });

  it('onChartReady 暴露实例供缩放复位，并在卸载时回收引用', () => {
    const ready = vi.fn();
    const { unmount } = render(<EChart option={option} height={200} onChartReady={ready} />);
    expect(ready).toHaveBeenCalledTimes(1);
    expect(ready).toHaveBeenCalledWith(state.chart);
    unmount();
    expect(ready).toHaveBeenLastCalledWith(null);
  });
});
