import { api } from '@/api/client';
import type { BatchDeleteResult, Page } from '@/types/api';
import type {
  AppSignature,
  AvSignature,
  DetectionSummary,
  EngineListResponse,
  FileScanResult,
  IdsRule,
  RescanRequest,
  RuleExportResponse,
  RuleImportResult,
} from '@/types/ops';

type Params = Record<string, string | number | boolean | null | undefined>;

export const detectionApi = {
  summary(): Promise<DetectionSummary> {
    return api.get<DetectionSummary>('/detection/summary');
  },
  engines(): Promise<EngineListResponse> {
    return api.get<EngineListResponse>('/detection/engines');
  },
  updateEngine(name: string, body: { enabled?: boolean }): Promise<unknown> {
    return api.patch(`/detection/engines/${encodeURIComponent(name)}`, body);
  },
  rescan(body: RescanRequest): Promise<unknown> {
    return api.post('/detection/rescan', body);
  },
  scanFile(fileId: number | string): Promise<FileScanResult> {
    return api.post<FileScanResult>(`/detection/files/${encodeURIComponent(String(fileId))}/scan`, {});
  },

  // ---- IDS 规则 ----
  listIdsRules(params: Params = {}): Promise<Page<IdsRule>> {
    return api.get<Page<IdsRule>>('/detection/ids-rules', params);
  },
  getIdsRule(id: number): Promise<IdsRule> {
    return api.get<IdsRule>(`/detection/ids-rules/${id}`);
  },
  createIdsRule(body: Record<string, unknown>): Promise<IdsRule> {
    return api.post<IdsRule>('/detection/ids-rules', body);
  },
  updateIdsRule(id: number, body: Record<string, unknown>): Promise<IdsRule> {
    return api.patch<IdsRule>(`/detection/ids-rules/${id}`, body);
  },
  deleteIdsRule(id: number): Promise<void> {
    return api.delete<void>(`/detection/ids-rules/${id}`);
  },
  batchDeleteIdsRules(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/detection/ids-rules/batch-delete', { ids });
  },
  importIdsRules(body: { rules: Record<string, unknown>[]; mode: 'skip' | 'upsert'; dry_run?: boolean }): Promise<RuleImportResult> {
    return api.post<RuleImportResult>('/detection/ids-rules/import', body);
  },
  exportIdsRules(): Promise<RuleExportResponse> {
    return api.get<RuleExportResponse>('/detection/ids-rules/export', { format: 'json' });
  },

  // ---- AV 特征 ----
  listAvSignatures(params: Params = {}): Promise<Page<AvSignature>> {
    return api.get<Page<AvSignature>>('/detection/av-signatures', params);
  },
  getAvSignature(id: number): Promise<AvSignature> {
    return api.get<AvSignature>(`/detection/av-signatures/${id}`);
  },
  createAvSignature(body: Record<string, unknown>): Promise<AvSignature> {
    return api.post<AvSignature>('/detection/av-signatures', body);
  },
  updateAvSignature(id: number, body: Record<string, unknown>): Promise<AvSignature> {
    return api.patch<AvSignature>(`/detection/av-signatures/${id}`, body);
  },
  deleteAvSignature(id: number): Promise<void> {
    return api.delete<void>(`/detection/av-signatures/${id}`);
  },
  batchDeleteAvSignatures(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/detection/av-signatures/batch-delete', { ids });
  },
  importAvSignatures(body: { rules: Record<string, unknown>[]; mode: 'skip' | 'upsert'; dry_run?: boolean }): Promise<RuleImportResult> {
    return api.post<RuleImportResult>('/detection/av-signatures/import', body);
  },
  exportAvSignatures(): Promise<RuleExportResponse> {
    return api.get<RuleExportResponse>('/detection/av-signatures/export', { format: 'json' });
  },

  // ---- 应用特征（应用指纹）----
  listAppSignatures(params: Params = {}): Promise<Page<AppSignature>> {
    return api.get<Page<AppSignature>>('/detection/app-signatures', params);
  },
  getAppSignature(id: number): Promise<AppSignature> {
    return api.get<AppSignature>(`/detection/app-signatures/${id}`);
  },
  createAppSignature(body: Record<string, unknown>): Promise<AppSignature> {
    return api.post<AppSignature>('/detection/app-signatures', body);
  },
  updateAppSignature(id: number, body: Record<string, unknown>): Promise<AppSignature> {
    return api.patch<AppSignature>(`/detection/app-signatures/${id}`, body);
  },
  deleteAppSignature(id: number): Promise<void> {
    return api.delete<void>(`/detection/app-signatures/${id}`);
  },
  batchDeleteAppSignatures(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/detection/app-signatures/batch-delete', { ids });
  },
  importAppSignatures(body: { rules: Record<string, unknown>[]; mode: 'skip' | 'upsert'; dry_run?: boolean }): Promise<RuleImportResult> {
    return api.post<RuleImportResult>('/detection/app-signatures/import', body);
  },
  exportAppSignatures(): Promise<RuleExportResponse> {
    return api.get<RuleExportResponse>('/detection/app-signatures/export', { format: 'json' });
  },
};
