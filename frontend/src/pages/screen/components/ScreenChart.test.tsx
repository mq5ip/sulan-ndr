import { useEffect, useRef } from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { chartRenderMode, ScreenChart } from './ScreenChart';

const state = vi.hoisted(() => ({ mounts: 0, unmounts: 0 }));

/** 模拟真实 EChart 的关键行为：非空阶段持有容器，状态切换时 dispose 会清空容器 innerHTML。 */
vi.mock('@/charts', async () => {
  const React = await import('react');
  return {
    EChart: (props: { loading?: boolean; empty?: boolean }) => {
      const ref = React.useRef<HTMLDivElement | null>(null);
      React.useEffect(() => {
        state.mounts += 1;
        return () => {
          state.unmounts += 1;
          if (ref.current) ref.current.innerHTML = '';
        };
      }, []);
      React.useEffect(() => {
        if (props.loading || props.empty) return undefined;
        return () => {
          if (ref.current) ref.current.innerHTML = '';
        };
      }, [props.loading, props.empty]);
      return (
        <div ref={ref} data-testid="fake-echart-root">
          {props.loading ? <span data-testid="fake-skeleton">loading</span> : null}
          {!props.loading && props.empty ? <span data-testid="fake-empty">empty</span> : null}
        </div>
      );
    },
  };
});

describe('chartRenderMode', () => {
  it('loading 优先于 empty，其次为非空图表', () => {
    expect(chartRenderMode(true, true)).toBe('loading');
    expect(chartRenderMode(true, false)).toBe('loading');
    expect(chartRenderMode(false, true)).toBe('empty');
    expect(chartRenderMode(false, false)).toBe('chart');
    expect(chartRenderMode(undefined, undefined)).toBe('chart');
  });
});

describe('ScreenChart', () => {
  it('空态与图表之间切换时整树重挂载，不会触发 React removeChild 崩溃', () => {
    state.mounts = 0;
    state.unmounts = 0;
    const options = { series: [] };
    const { rerender } = render(<ScreenChart option={options} empty={false} />);
    expect(screen.getByTestId('fake-echart-root')).toBeTruthy();
    expect(state.mounts).toBe(1);

    // 模拟 60 秒窗口内告警过期：非空图表切到空态
    rerender(<ScreenChart option={options} empty />);
    expect(screen.getByTestId('fake-empty')).toBeTruthy();
    expect(state.unmounts).toBe(1);
    expect(state.mounts).toBe(2);

    // 新告警进入窗口：空态切回图表，若复用旧容器会在这里抛 NotFoundError
    rerender(<ScreenChart option={options} empty={false} />);
    expect(screen.getByTestId('fake-echart-root')).toBeTruthy();
    expect(screen.queryByTestId('fake-empty')).toBeNull();
    expect(state.mounts).toBe(3);
    expect(state.unmounts).toBe(2);
  });

  it('loading → 空态 → 图表均按模式重挂载', () => {
    state.mounts = 0;
    state.unmounts = 0;
    const options = { series: [] };
    const { rerender } = render(<ScreenChart option={options} loading empty />);
    expect(screen.getByTestId('fake-skeleton')).toBeTruthy();
    rerender(<ScreenChart option={options} loading={false} empty />);
    expect(screen.getByTestId('fake-empty')).toBeTruthy();
    rerender(<ScreenChart option={options} loading={false} empty={false} />);
    expect(screen.queryByTestId('fake-skeleton')).toBeNull();
    expect(state.mounts).toBe(3);
    expect(state.unmounts).toBe(2);
  });
});