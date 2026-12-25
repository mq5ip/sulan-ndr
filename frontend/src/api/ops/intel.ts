import { api } from '@/api/client';
import type { BatchDeleteResult, Page } from '@/types/api';
import type {
  BulkResult,
  IntelLookupResult,
  IntelProvider,
  IntelQueryRecord,
  IocRecord,
  IocSource,
  IocSourceListResponse,
  IocSourceSyncAllResult,
  IocSourceSyncResult,
  IocSourceTestResult,
  IocStats,
  ProviderTestResult,
  RuleImportResult,
  SandboxSubmission,
} from '@/types/ops';
import { downloadFile } from './download';

type Params = Record<string, string | number | boolean | null | undefined>;

export const intelApi = {
  // ---- IOC ----
  listIocs(params: Params = {}): Promise<Page<IocRecord>> {
    return api.get<Page<IocRecord>>('/intel/iocs', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },
  getIoc(id: number): Promise<IocRecord> {
    return api.get<IocRecord>(`/intel/iocs/${id}`);
  },
  createIoc(body: Record<string, unknown>): Promise<IocRecord> {
    return api.post<IocRecord>('/intel/iocs', body);
  },
  updateIoc(id: number, body: Record<string, unknown>): Promise<IocRecord> {
    return api.patch<IocRecord>(`/intel/iocs/${id}`, body);
  },
  deleteIoc(id: number): Promise<void> {
    return api.delete<void>(`/intel/iocs/${id}`);
  },
  importIocs(body: { format: 'csv' | 'json' | 'txt'; content: string; mode?: 'skip' | 'upsert'; source?: string; source_ref?: string; dry_run?: boolean }): Promise<RuleImportResult> {
    return api.post<RuleImportResult>('/intel/iocs/import', body);
  },
  exportIocs(format: 'csv' | 'json', params: Params = {}): Promise<string> {
    return downloadFile('/intel/iocs/export', { ...params, format }, `iocs.${format}`);
  },
  batchIocs(body: { action: 'delete' | 'enable' | 'disable'; ids: number[] }): Promise<BulkResult> {
    return api.post<BulkResult>('/intel/iocs/batch', body);
  },
  stats(): Promise<IocStats> {
    return api.get<IocStats>('/intel/stats');
  },

  // ---- 情报查询 ----
  lookup(body: { indicator: string; indicator_type?: string }): Promise<IntelLookupResult> {
    return api.post<IntelLookupResult>('/intel/lookup', body);
  },
  queries(params: Params = {}): Promise<Page<IntelQueryRecord>> {
    return api.get<Page<IntelQueryRecord>>('/intel/queries', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },

  // ---- 情报源 ----
  providers(): Promise<{ items: IntelProvider[]; total?: number }> {
    return api.get<{ items: IntelProvider[]; total?: number }>('/intel/providers');
  },
  createProvider(body: Record<string, unknown>): Promise<IntelProvider> {
    return api.post<IntelProvider>('/intel/providers', body);
  },
  updateProvider(id: number, body: Record<string, unknown>): Promise<IntelProvider> {
    return api.patch<IntelProvider>(`/intel/providers/${id}`, body);
  },
  deleteProvider(id: number): Promise<void> {
    return api.delete<void>(`/intel/providers/${id}`);
  },
  batchDeleteProviders(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/intel/providers/batch-delete', { ids });
  },
  testProvider(id: number): Promise<ProviderTestResult> {
    return api.post<ProviderTestResult>(`/intel/providers/${id}/test`, {});
  },

  // ---- IOC 订阅源（批量订阅入库）----
  listIocSources(params: Params = {}): Promise<IocSourceListResponse> {
    return api.get<IocSourceListResponse>('/intel/ioc-sources', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },
  createIocSource(body: Record<string, unknown>): Promise<IocSource> {
    return api.post<IocSource>('/intel/ioc-sources', body);
  },
  updateIocSource(id: number, body: Record<string, unknown>): Promise<IocSource> {
    return api.patch<IocSource>(`/intel/ioc-sources/${id}`, body);
  },
  deleteIocSource(id: number): Promise<void> {
    return api.delete<void>(`/intel/ioc-sources/${id}`);
  },
  batchDeleteIocSources(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/intel/ioc-sources/batch-delete', { ids });
  },
  testIocSource(id: number): Promise<IocSourceTestResult> {
    return api.post<IocSourceTestResult>(`/intel/ioc-sources/${id}/test`, {});
  },
  syncIocSource(id: number): Promise<IocSourceSyncResult> {
    return api.post<IocSourceSyncResult>(`/intel/ioc-sources/${id}/sync`, {});
  },
  syncAllIocSources(dueOnly = false): Promise<IocSourceSyncAllResult> {
    return api.post<IocSourceSyncAllResult>(`/intel/ioc-sources/sync-all${dueOnly ? '?due_only=true' : ''}`, {});
  },

  // ---- 沙箱 ----
  listSubmissions(params: Params = {}): Promise<Page<SandboxSubmission>> {
    return api.get<Page<SandboxSubmission>>('/intel/sandbox/submissions', { page: 1, page_size: 20, ...params });
  },
  getSubmission(id: number): Promise<SandboxSubmission> {
    return api.get<SandboxSubmission>(`/intel/sandbox/submissions/${id}`);
  },
  submitSandbox(body: { file_id: number; engine?: string; force?: boolean }): Promise<SandboxSubmission> {
    return api.post<SandboxSubmission>('/intel/sandbox/submissions', body);
  },
};
