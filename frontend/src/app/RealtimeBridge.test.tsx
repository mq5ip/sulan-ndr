import { act, cleanup, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({
  authStatus: 'authenticated',
  wsHandler: null as null | ((event: { type: string }) => void),
  realtime: { start: vi.fn(), stop: vi.fn(), onReconnected: undefined as undefined | (() => void) },
  queryClient: { invalidateQueries: vi.fn((_options?: { refetchType?: string; queryKey?: unknown }) => Promise.resolve()) },
}));

vi.mock('@/realtime/ws', () => ({ realtime: h.realtime }));
vi.mock('@/realtime/hooks', () => ({ useWsEvent: (_types: unknown, handler: (event: { type: string }) => void) => { h.wsHandler = handler; } }));
vi.mock('@/stores/auth', () => ({ useAuthStore: (selector: (state: { status: string }) => unknown) => selector({ status: h.authStatus }) }));
vi.mock('@tanstack/react-query', () => ({ useQueryClient: () => h.queryClient }));
vi.mock('@/hooks/useAlertsCenter', () => ({ ALERT_CENTER_KEY: ['alerts', 'center'] }));

import { createRealtimeInvalidationScheduler, RealtimeBridge } from './RealtimeBridge';

const ALERT_KEY = ['alerts', 'center'];
const BROADCAST_KEY = ['broadcasts', 'queue'];

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
  h.authStatus = 'authenticated';
  h.wsHandler = null;
  h.realtime.onReconnected = undefined;
  h.queryClient.invalidateQueries.mockImplementation(() => Promise.resolve());
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe('RealtimeBridge 合并失效', () => {
  it('告警与播报事件按 350ms 窗口合并，分别只失效对应活跃查询', async () => {
    const scheduler = createRealtimeInvalidationScheduler(h.queryClient);
    scheduler.handleEvent({ type: 'alert.created' });
    scheduler.handleEvent({ type: 'alert.updated' });
    scheduler.handleEvent({ type: 'broadcast.created' });
    scheduler.handleEvent({ type: 'broadcast.updated' });
    scheduler.handleEvent({ type: 'stats.tick' });
    await vi.advanceTimersByTimeAsync(349);
    expect(h.queryClient.invalidateQueries).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledTimes(2);
    expect(h.queryClient.invalidateQueries).toHaveBeenNthCalledWith(1, { queryKey: ALERT_KEY, refetchType: 'active' });
    expect(h.queryClient.invalidateQueries).toHaveBeenNthCalledWith(2, { queryKey: BROADCAST_KEY, refetchType: 'active' });
    scheduler.dispose();
  });

  it('连续重连只触发一次全量活跃查询失效，不与告警事件叠加', async () => {
    const scheduler = createRealtimeInvalidationScheduler(h.queryClient);
    scheduler.handleReconnected();
    scheduler.handleReconnected();
    scheduler.handleEvent({ type: 'alert.created' });
    scheduler.handleEvent({ type: 'broadcast.updated' });
    await vi.advanceTimersByTimeAsync(499);
    expect(h.queryClient.invalidateQueries).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledTimes(1);
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledWith({ refetchType: 'active' });
    expect(h.queryClient.invalidateQueries.mock.calls[0][0]).not.toHaveProperty('queryKey');
    scheduler.dispose();
  });

  it('dispose 清除待执行窗口，卸载后不追加失效请求', async () => {
    const scheduler = createRealtimeInvalidationScheduler(h.queryClient);
    scheduler.handleEvent({ type: 'alert.created' });
    scheduler.handleReconnected();
    scheduler.dispose();
    await vi.advanceTimersByTimeAsync(1000);
    expect(h.queryClient.invalidateQueries).not.toHaveBeenCalled();
    scheduler.handleEvent({ type: 'alert.created' });
    scheduler.handleReconnected();
    await vi.advanceTimersByTimeAsync(1000);
    expect(h.queryClient.invalidateQueries).not.toHaveBeenCalled();
  });

  it('认证后启动，事件与重连经组件桥接；清理时 stop、解绑并取消失效', async () => {
    const view = render(<RealtimeBridge />);
    expect(h.realtime.start).toHaveBeenCalledTimes(1);
    expect(h.realtime.onReconnected).toBeTypeOf('function');
    expect(h.wsHandler).toBeTypeOf('function');
    act(() => h.wsHandler?.({ type: 'alert.created' }));
    await act(async () => { await vi.advanceTimersByTimeAsync(350); });
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledTimes(1);
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledWith({ queryKey: ALERT_KEY, refetchType: 'active' });
    act(() => h.realtime.onReconnected?.());
    await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledTimes(2);
    expect(h.queryClient.invalidateQueries).toHaveBeenLastCalledWith({ refetchType: 'active' });
    act(() => h.wsHandler?.({ type: 'alert.updated' }));
    view.unmount();
    expect(h.realtime.stop).toHaveBeenCalled();
    expect(h.realtime.onReconnected).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1000);
    expect(h.queryClient.invalidateQueries).toHaveBeenCalledTimes(2);
  });

  it('未认证只停止实时客户端，不启动也不安排失效', async () => {
    h.authStatus = 'unauthenticated';
    render(<RealtimeBridge />);
    expect(h.realtime.stop).toHaveBeenCalledTimes(1);
    expect(h.realtime.start).not.toHaveBeenCalled();
    expect(h.realtime.onReconnected).toBeUndefined();
    expect(h.queryClient.invalidateQueries).not.toHaveBeenCalled();
  });
});
