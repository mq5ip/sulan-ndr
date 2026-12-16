import { useEffect } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { realtime } from '@/realtime/ws';
import { useWsEvent } from '@/realtime/hooks';
import { useAuthStore } from '@/stores/auth';
import { ALERT_CENTER_KEY } from '@/hooks/useAlertsCenter';

/**
 * 实时通道桥接：
 * - 已认证 → 启动 WS 单例；未认证/退出 → 断开；
 * - 断线重连成功 → 全量失效进行中的查询（重取快照）；
 * - alert.* / broadcast.* 事件 → 失效顶栏告警中心与播报队列缓存。
 */
export function RealtimeBridge() {
  const status = useAuthStore((s) => s.status);
  const queryClient = useQueryClient();

  useEffect(() => {
    if (status !== 'authenticated') {
      realtime.stop();
      return;
    }
    realtime.onReconnected = () => {
      void queryClient.invalidateQueries();
    };
    realtime.start();
    return () => {
      realtime.onReconnected = undefined;
      realtime.stop();
    };
  }, [status, queryClient]);

  useWsEvent('*', (event) => {
    const type = event.type || '';
    if (type.startsWith('alert.')) {
      void queryClient.invalidateQueries({ queryKey: ALERT_CENTER_KEY });
    } else if (type.startsWith('broadcast.')) {
      void queryClient.invalidateQueries({ queryKey: ['broadcasts', 'queue'] });
    }
  });

  return null;
}
