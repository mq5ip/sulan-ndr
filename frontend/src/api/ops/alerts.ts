// 告警域完整 API（t16）：列表/详情/创建/更新/删除/升级事件/批量更新/统计/PCAP 提取。
// 与 alert-detail 抽屉、告警中心页共用；保留原 api/alerts.ts 的 alertsApi.list 以兼容顶栏壳层。
import { api } from '@/api/client';
import { downloadFile } from './download';
import { asArray } from '@/lib/arrays';
import { normalizeAlertPage, normalizeAlertRecord, normalizeAlertStats } from '@/api/normalize';
import type { BatchDeleteResult, Page } from '@/types/api';
import type { AlertBulkUpdate, AlertEscalateResponse, AlertPatch, AlertRecord, AlertStats, PcapExtractResult } from '@/types/ops';

type Params = Record<string, string | number | boolean | null | undefined>;

export const alertsOpsApi = {
  list(params: Params = {}): Promise<Page<AlertRecord>> {
    return api.get<Page<AlertRecord>>('/alerts', { page: 1, page_size: 20, sort: '-last_seen', ...params }).then(normalizeAlertPage);
  },
  stats(params: Params = {}): Promise<AlertStats> {
    return api.get<AlertStats>('/alerts/stats', params).then(normalizeAlertStats);
  },
  get(id: number | string): Promise<AlertRecord> {
    return api.get<AlertRecord>(`/alerts/${id}`, { include: 'evidence' }).then(normalizeAlertRecord);
  },
  create(body: Record<string, unknown>): Promise<AlertRecord> {
    return api.post<AlertRecord>('/alerts', body).then(normalizeAlertRecord);
  },
  update(id: number | string, body: AlertPatch): Promise<AlertRecord> {
    return api.patch<AlertRecord>(`/alerts/${id}`, body).then(normalizeAlertRecord);
  },
  remove(id: number | string): Promise<void> {
    return api.delete<void>(`/alerts/${id}`);
  },
  batchRemove(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/alerts/batch-delete', { ids });
  },
  exportAlerts(format: 'csv' | 'json', params: Params = {}): Promise<string> {
    return downloadFile('/alerts/export', { ...params, format }, `alerts.${format}`);
  },
  escalate(id: number | string, body: { title?: string; summary?: string; severity?: string; incident_id?: number; note?: string } = {}): Promise<AlertEscalateResponse> {
    return api.post<AlertEscalateResponse>(`/alerts/${id}/escalate`, body);
  },
  bulkUpdate(body: AlertBulkUpdate): Promise<{ updated: number; errors?: { id: number; message: string }[] }> {
    return api.post<{ updated: number; errors?: { id: number; message: string }[] }>('/alerts/bulk-update', body)
      .then((res) => ({ ...res, errors: asArray(res?.errors) }));
  },
  extractPcap(id: number | string): Promise<PcapExtractResult> {
    return api.post<PcapExtractResult>('/search/pcap/extract', { mode: 'alert', ref_id: id });
  },
};
