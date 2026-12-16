import { useQuery } from '@tanstack/react-query';
import { alertsApi } from '@/api/alerts';
import type { Page, AlertOut } from '@/types/api';

/** 顶栏告警中心 / 大屏示警计数共享的查询键（WS alert.* 事件到达时整体失效） */
export const ALERT_CENTER_KEY = ['alerts', 'center'] as const;

/**
 * 最近告警（按最近发生时间倒序，最多 20 条）。
 * 供顶栏告警中心抽屉、未确认计数与大屏 ticker 复用；接口不可用时静默降级为空。
 */
export function useAlertCenterData(enabled = true) {
  return useQuery<Page<AlertOut>>({
    queryKey: ALERT_CENTER_KEY,
    queryFn: () => alertsApi.list({ page: 1, page_size: 20, sort: '-last_seen' }),
    staleTime: 15_000,
    refetchInterval: 60_000,
    retry: 1,
    enabled,
  });
}
