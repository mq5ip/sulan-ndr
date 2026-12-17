import { apiFetch, type QueryParams } from './client';
import { normalizeAlertPage, normalizeBroadcastQueue } from './normalize';
import type { AlertOut, BroadcastQueueResponse, Page } from '@/types/api';

// 顶栏「告警中心」与「待播播报」指示使用的最小接口集合（其余告警能力由 alerts 域页面自行封装）。
export const alertsApi = {
  list(params: QueryParams = {}): Promise<Page<AlertOut>> {
    return apiFetch<Page<AlertOut>>('/alerts', { query: { page: 1, page_size: 20, sort: '-last_seen', ...params } })
      .then(normalizeAlertPage);
  },
};

export const broadcastsApi = {
  queue(signal?: AbortSignal): Promise<BroadcastQueueResponse> {
    return apiFetch<BroadcastQueueResponse>('/broadcasts/queue', { signal }).then(normalizeBroadcastQueue);
  },
};
