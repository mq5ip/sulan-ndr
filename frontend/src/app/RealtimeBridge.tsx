import { useEffect, useRef } from 'react';
import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { realtime, type WsEvent } from '@/realtime/ws';
import { useWsEvent } from '@/realtime/hooks';
import { useAuthStore } from '@/stores/auth';
import { ALERT_CENTER_KEY } from '@/hooks/useAlertsCenter';

const EVENT_FLUSH_MS = 350;
const RECONNECT_FLUSH_MS = 500;

/** 合并短时间内的重复 WS 事件 / 重连，只失效活跃查询；避免每个 stats.tick 都触发全屏重取。 */
export interface RealtimeInvalidationScheduler {
  handleEvent: (event: WsEvent) => void;
  handleReconnected: () => void;
  dispose: () => void;
}
export function createRealtimeInvalidationScheduler(qc: Pick<QueryClient, 'invalidateQueries'>): RealtimeInvalidationScheduler {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let alerts = false;
  let broadcasts = false;
  let allActive = false;
  let disposed = false;
  const flush = () => {
    timer = null;
    if (disposed) return;
    const full = allActive;
    const alertDirty = alerts;
    const broadcastDirty = broadcasts;
    alerts = false; broadcasts = false; allActive = false;
    const run = (promise: unknown) => { if (promise && typeof (promise as Promise<unknown>).catch === 'function') void (promise as Promise<unknown>).catch(() => undefined); };
    if (full) { run(qc.invalidateQueries({ refetchType: 'active' })); return; }
    if (alertDirty) run(qc.invalidateQueries({ queryKey: ALERT_CENTER_KEY, refetchType: 'active' }));
    if (broadcastDirty) run(qc.invalidateQueries({ queryKey: ['broadcasts', 'queue'], refetchType: 'active' }));
  };
  const schedule = (delay: number) => {
    if (disposed || timer !== null) return;
    timer = setTimeout(flush, delay);
  };
  return {
    handleEvent(event) {
      const type = typeof event?.type === 'string' ? event.type : '';
      if (type.startsWith('alert.')) { alerts = true; schedule(EVENT_FLUSH_MS); }
      else if (type.startsWith('broadcast.')) { broadcasts = true; schedule(EVENT_FLUSH_MS); }
    },
    handleReconnected() { allActive = true; schedule(RECONNECT_FLUSH_MS); },
    dispose() { disposed = true; if (timer !== null) clearTimeout(timer); timer = null; alerts = false; broadcasts = false; allActive = false; },
  };
}

/** 实时通道桥接：认证生命周期、断线重连合并失效、告警/播报事件节流。 */
export function RealtimeBridge() {
  const status = useAuthStore((s) => s.status);
  const queryClient = useQueryClient();
  const schedulerRef = useRef<RealtimeInvalidationScheduler | null>(null);

  useEffect(() => {
    if (status !== 'authenticated') {
      realtime.stop();
      return undefined;
    }
    const scheduler = createRealtimeInvalidationScheduler(queryClient);
    schedulerRef.current = scheduler;
    realtime.onReconnected = scheduler.handleReconnected;
    realtime.start();
    return () => {
      if (schedulerRef.current === scheduler) schedulerRef.current = null;
      scheduler.dispose();
      realtime.onReconnected = undefined;
      realtime.stop();
    };
  }, [status, queryClient]);

  useWsEvent('*', (event) => { schedulerRef.current?.handleEvent(event); });
  return null;
}
