import { api } from '@/api/client';
import { systemApi } from '@/api/system';
import { downloadFile } from './download';
import type { Rec } from './ai';
import type { BatchDeleteResult } from '@/types/api';
import type {
  GeoipConfig,
  GeoipRollbackResult,
  GeoipSource,
  GeoipSourceTestResult,
  GeoipStatus,
  GeoipUpgradeResult,
  HostMetricsParams,
  HostMetricsResponse,
  OfflineUpgradeJob,
  OfflineUpgradeJobList,
  OfflineUpgradeStatus,
  OfflineUpgradeSubmitResponse,
  OnlineUpgradeCheckResult,
  OnlineUpgradeStatus,
  OnlineUpgradeSubmitResponse,
  StorageDiskGuardResult,
  StorageOverview,
  StoragePurgePreview,
  StoragePurgeResult,
  StoragePurgeTarget,
} from '@/types/system';
type Params = Record<string, string | number | boolean | null | undefined>;

export const systemOpsApi = {
  ...systemApi,
  updateSettings(items: { key: string; value: unknown }[]): Promise<{ updated: number }> {
    return api.put('/system/settings', { items });
  },
  geoipRecords(params: Params = {}): Promise<Rec> { return api.get('/system/geoip/records', params); },
  createGeoip(body: Rec): Promise<Rec> { return api.post('/system/geoip/records', body); },
  updateGeoip(id: number, body: Rec): Promise<Rec> { return api.patch(`/system/geoip/records/${id}`, body); },
  deleteGeoip(id: number): Promise<void> { return api.delete(`/system/geoip/records/${id}`); },
  batchDeleteGeoip(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/system/geoip/records/batch-delete', { ids }); },
  importGeoip(body: { format: 'csv' | 'json'; content: string; mode: 'skip' | 'upsert' }): Promise<Rec> { return api.post('/system/geoip/import', body); },
  exportGeoip(format: 'csv' | 'json'): Promise<string> { return downloadFile('/system/geoip/export', { format }, `geoip.${format}`); },
  lookupGeoip(ip: string): Promise<Rec> { return api.get('/system/geoip/lookup', { ip }); },
  reloadGeoip(): Promise<Rec> { return api.post('/system/geoip/reload', {}); },
  geoipStatus(): Promise<GeoipStatus> { return api.get<GeoipStatus>('/system/geoip/status'); },
  updateGeoipConfig(body: { auto_update_enabled?: boolean; interval_minutes?: number }): Promise<GeoipConfig> {
    return api.put<GeoipConfig>('/system/geoip/config', body);
  },
  geoipSources(): Promise<{ items: GeoipSource[]; total: number }> {
    return api.get<{ items: GeoipSource[]; total: number }>('/system/geoip/sources');
  },
  createGeoipSource(body: Partial<GeoipSource>): Promise<GeoipSource> {
    return api.post<GeoipSource>('/system/geoip/sources', body);
  },
  updateGeoipSource(id: number, body: Partial<GeoipSource>): Promise<GeoipSource> {
    return api.patch<GeoipSource>(`/system/geoip/sources/${id}`, body);
  },
  deleteGeoipSource(id: number): Promise<void> {
    return api.delete<void>(`/system/geoip/sources/${id}`);
  },
  testGeoipSource(id: number): Promise<GeoipSourceTestResult> {
    return api.post<GeoipSourceTestResult>(`/system/geoip/sources/${id}/test`, {});
  },
  upgradeGeoip(sourceId?: number | null): Promise<GeoipUpgradeResult> {
    return api.post<GeoipUpgradeResult>('/system/geoip/upgrade', sourceId ? { source_id: sourceId } : {});
  },
  rollbackGeoip(): Promise<GeoipRollbackResult> {
    return api.post<GeoipRollbackResult>('/system/geoip/rollback', {});
  },
  restartService(name: string, confirmToken?: string | null): Promise<Rec> {
    return api.post(`/system/services/${encodeURIComponent(name)}/restart`, confirmToken ? { confirm_token: confirmToken } : {}, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  rebootHost(body: { delay_seconds?: number; confirm_token?: string }): Promise<Rec> { return api.post('/system/host/reboot', body); },
  confirmations(): Promise<Rec> { return api.get('/system/confirmations'); },
  hostMetrics(params: HostMetricsParams = {}, opts: { signal?: AbortSignal } = {}): Promise<HostMetricsResponse> {
    return api.get<HostMetricsResponse>('/system/host/metrics', params as Params, opts);
  },
  // ---- 离线整机升级（系统内升级） ----
  offlineUpgradeStatus(opts: { signal?: AbortSignal } = {}): Promise<OfflineUpgradeStatus> {
    return api.get<OfflineUpgradeStatus>('/system/upgrade/offline/status', undefined, opts);
  },
  /** 每次调用都重新构造 FormData（428 确认后重试同一 File 引用；由浏览器生成 boundary）。 */
  submitOfflineUpgrade(
    file: File,
    opts: { sha256?: string; sha256File?: File | null; signal?: AbortSignal } = {},
    confirmToken?: string | null,
  ): Promise<OfflineUpgradeSubmitResponse> {
    const form = new FormData();
    form.append('file', file, file.name);
    const sha = opts.sha256?.trim();
    if (sha) form.append('sha256', sha);
    if (opts.sha256File) form.append('sha256_file', opts.sha256File, opts.sha256File.name);
    const headers: Record<string, string> = {};
    if (confirmToken) headers['X-Confirm-Token'] = confirmToken;
    return api.post<OfflineUpgradeSubmitResponse>('/system/upgrade/offline', form, {
      headers,
      signal: opts.signal,
    });
  },
  offlineUpgradeJobs(params: { page?: number; page_size?: number } = {}, opts: { signal?: AbortSignal } = {}): Promise<OfflineUpgradeJobList> {
    return api.get<OfflineUpgradeJobList>('/system/upgrade/offline/jobs', params as Params, opts);
  },
  offlineUpgradeJob(jobId: string, opts: { signal?: AbortSignal } = {}): Promise<OfflineUpgradeJob> {
    return api.get<OfflineUpgradeJob>(`/system/upgrade/offline/jobs/${encodeURIComponent(jobId)}`, undefined, opts);
  },
  // ---- 在线自动升级（Gitee Releases，t2 契约） ----
  onlineUpgradeStatus(opts: { signal?: AbortSignal } = {}): Promise<OnlineUpgradeStatus> {
    return api.get<OnlineUpgradeStatus>('/system/upgrade/online/status', undefined, opts);
  },
  onlineUpgradeCheck(opts: { signal?: AbortSignal } = {}): Promise<OnlineUpgradeCheckResult> {
    return api.post<OnlineUpgradeCheckResult>('/system/upgrade/online/check', {}, { signal: opts.signal });
  },
  /** 需要 X-Confirm-Token（action=system.online_upgrade, target=system）；428 由 useConfirmedAction 处理。 */
  onlineUpgradeSubmit(confirmToken?: string | null, opts: { signal?: AbortSignal } = {}): Promise<OnlineUpgradeSubmitResponse> {
    const headers: Record<string, string> = {};
    if (confirmToken) headers['X-Confirm-Token'] = confirmToken;
    return api.post<OnlineUpgradeSubmitResponse>('/system/upgrade/online/upgrade', {}, { headers, signal: opts.signal });
  },
  // ---- 存储水位与手动清理（/system/storage/*） ----
  storageOverview(opts: { signal?: AbortSignal } = {}): Promise<StorageOverview> {
    return api.get<StorageOverview>('/system/storage/overview', undefined, opts);
  },
  storageDiskGuard(force: boolean, confirmToken?: string | null): Promise<StorageDiskGuardResult> {
    const headers: Record<string, string> = {};
    if (confirmToken) headers['X-Confirm-Token'] = confirmToken;
    return api.post<StorageDiskGuardResult>('/system/storage/disk-guard', { force }, { headers });
  },
  storagePurgePreview(body: { targets: StoragePurgeTarget[]; older_than_days: number }): Promise<StoragePurgePreview> {
    return api.post<StoragePurgePreview>('/system/storage/purge/preview', body);
  },
  storagePurge(
    body: { targets: StoragePurgeTarget[]; older_than_days: number },
    confirmToken?: string | null,
  ): Promise<StoragePurgeResult> {
    const headers: Record<string, string> = {};
    if (confirmToken) headers['X-Confirm-Token'] = confirmToken;
    return api.post<StoragePurgeResult>('/system/storage/purge', body, { headers });
  },
};
