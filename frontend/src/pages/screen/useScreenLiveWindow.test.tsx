import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render } from '@testing-library/react';
import type { ScreenWindow } from '@/types/screen';
import { useScreenLive } from './hooks';

const mocks = vi.hoisted(() => ({
  handler: null as null | ((event: { type: string; data?: unknown }) => void),
  invalidateQueries: vi.fn(),
  onEvent: vi.fn(),
}));

vi.mock('@/realtime/hooks', () => ({
  useWsEvent: (_types: unknown, handler: (event: { type: string; data?: unknown }) => void) => {
    mocks.handler = handler;
  },
}));

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-query')>();
  return { ...actual, useQueryClient: () => ({ invalidateQueries: mocks.invalidateQueries }) };
});

function Probe({ win }: { win?: ScreenWindow }) {
  useScreenLive({ window: win, onEvent: mocks.onEvent });
  return null;
}

function fireEvent() {
  act(() => {
    mocks.handler?.({ type: 'alert.created', data: { id: 1 } });
  });
}

describe('T78 useScreenLive 按时间窗控制 WS 失效', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    mocks.invalidateQueries.mockReset();
    mocks.onEvent.mockReset();
    mocks.handler = null;
  });

  it('实时窗口：WS 事件合并 600ms 后失效 screen 前缀查询并保留 onEvent', () => {
    vi.useFakeTimers();
    render(<Probe win="realtime" />);
    fireEvent();
    expect(mocks.onEvent).toHaveBeenCalledTimes(1);
    expect(mocks.invalidateQueries).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(600);
    });
    expect(mocks.invalidateQueries).toHaveBeenCalledTimes(1);
    const arg = mocks.invalidateQueries.mock.calls[0][0] as { predicate: (q: { queryKey: unknown[] }) => boolean };
    expect(arg.predicate({ queryKey: ['screen', 'overview', 'realtime'] })).toBe(true);
    expect(arg.predicate({ queryKey: ['alerts'] })).toBe(false);
  });

  it('非实时窗口（24h/30d）：WS 事件只触发 onEvent，不失效查询', () => {
    vi.useFakeTimers();
    const { rerender } = render(<Probe win="24h" />);
    fireEvent();
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(mocks.onEvent).toHaveBeenCalledTimes(1);
    expect(mocks.invalidateQueries).not.toHaveBeenCalled();
    rerender(<Probe win="30d" />);
    fireEvent();
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(mocks.onEvent).toHaveBeenCalledTimes(2);
    expect(mocks.invalidateQueries).not.toHaveBeenCalled();
  });

  it('实时窗口事件在 600ms 合并期内切到 24h 后放弃失效，避免立刻重拉历史窗口', () => {
    vi.useFakeTimers();
    const { rerender } = render(<Probe win="realtime" />);
    fireEvent();
    rerender(<Probe win="24h" />);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(mocks.onEvent).toHaveBeenCalledTimes(1);
    expect(mocks.invalidateQueries).not.toHaveBeenCalled();
  });

  it('未传 window 的旧调用保持原有行为：WS 事件仍失效查询', () => {
    vi.useFakeTimers();
    render(<Probe />);
    fireEvent();
    act(() => {
      vi.advanceTimersByTime(600);
    });
    expect(mocks.invalidateQueries).toHaveBeenCalledTimes(1);
  });
});
