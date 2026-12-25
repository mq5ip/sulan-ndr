import { useEffect, useRef } from 'react';
import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { realtime, type WsEvent } from '@/realtime/ws';
import { useWsEvent } from '@/realtime/hooks';
import { useAuthStore } from '@/stores/auth';
import { ALERT_CENTER_KEY } from '@/hooks/useAlertsCenter';

const EVENT_FLUSH_MS = 350;
const RECONNECT_FLUSH_MS = 500;
/**
 * 告警/播报事件在高峰期会持续不断（主机上实时采集可能每秒产生多条 alert.created）。
 * 首个 350ms 合并窗口保持不变；之后同一类事件的最小失效间隔用于避免每 350ms
 * 反复失效告警中心/播报队列查询，导致 /alerts 与 /broadcasts/queue 被请求风暴拖垮。
 */
const ALERT_MIN_INTERVAL_MS = 3000;
const BROADCAST_MIN_INTERVAL_MS = 1000;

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
  let lastAlertFlush = 0;
  let lastBroadcastFlush = 0;
  const nowMs = () => Date.now();
  const flush = () => {
    timer = null;
    if (disposed) return;
    const full = allActive;
    const alertDirty = alerts;
    const broadcastDirty = broadcasts;
    alerts = false; broadcasts = false; allActive = false;
    const now = nowMs();
    if (alertDirty) lastAlertFlush = now;
    if (broadcastDirty) lastBroadcastFlush = now;
    const run = (promise: unknown) => { if (promise && typeof (promise as Promise<unknown>).catch === 'function') void (promise as Promise<unknown>).catch(() => undefined); };
    if (full) { run(qc.invalidateQueries({ refetchType: 'active' })); return; }
    if (alertDirty) run(qc.invalidateQueries({ queryKey: ALERT_CENTER_KEY, refetchType: 'active' }));
    if (broadcastDirty) run(qc.invalidateQueries({ queryKey: ['broadcasts', 'queue'], refetchType: 'active' }));
  };
  const schedule = (delay: number) => {
    if (disposed || timer !== null) return;
    timer = setTimeout(flush, delay);
  };
  const alertDelay = () => {
    const now = nowMs();
    const throttle = lastAlertFlush > 0 ? lastAlertFlush + ALERT_MIN_INTERVAL_MS - now : 0;
    return Math.max(EVENT_FLUSH_MS, throttle);
  };
  const broadcastDelay = () => {
    const now = nowMs();
    const throttle = lastBroadcastFlush > 0 ? lastBroadcastFlush + BROADCAST_MIN_INTERVAL_MS - now : 0;
    return Math.max(EVENT_FLUSH_MS, throttle);
  };
  return {
    handleEvent(event) {
      const type = typeof event?.type === 'string' ? event.type : '';
      if (type.startsWith('alert.')) { alerts = true; schedule(alertDelay()); }
      else if (type.startsWith('broadcast.')) { broadcasts = true; schedule(broadcastDelay()); }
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
