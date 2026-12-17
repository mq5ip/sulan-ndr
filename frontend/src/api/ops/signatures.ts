import { api } from '@/api/client';
import type { Page } from '@/types/api';
import type {
  BuiltinRestoreResponse,
  SignaturePackage,
  SignatureStatus,
  UpgradeCheckResponse,
  UpgradeHistoryItem,
  UpgradeRunResponse,
  UpgradeSource,
  UpgradeSourceTestResult,
  UpgradeSummary,
} from '@/types/ops';
import { downloadFile, uploadMultipart } from './download';

type Params = Record<string, string | number | boolean | null | undefined>;

export const signaturesApi = {
  status(): Promise<SignatureStatus> {
    return api.get<SignatureStatus>('/signatures/status');
  },
  packages(params: Params = {}): Promise<Page<SignaturePackage>> {
    return api.get<Page<SignaturePackage>>('/signatures/packages', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },
  packageDetail(id: number): Promise<SignaturePackage> {
    return api.get<SignaturePackage>(`/signatures/packages/${id}`);
  },
  importPackage(file: File, kind?: 'ips' | 'av' | 'app'): Promise<SignaturePackage> {
    const form = new FormData();
    form.append('file', file, file.name);
    if (kind) form.append('kind', kind);
    return uploadMultipart<SignaturePackage>('/signatures/packages/import', form);
  },
  exportPackage(id: number, fallbackName = `signature-package-${id}.json`): Promise<string> {
    return downloadFile(`/signatures/packages/${id}/export`, undefined, fallbackName);
  },
  activate(id: number): Promise<unknown> {
    return api.post(`/signatures/packages/${id}/activate`, {});
  },
  rollback(id: number): Promise<unknown> {
    return api.post(`/signatures/packages/${id}/rollback`, {});
  },
  removePackage(id: number): Promise<void> {
    return api.delete<void>(`/signatures/packages/${id}`);
  },

  // ---- 升级源 ----
  sources(params: Params = {}): Promise<Page<UpgradeSource>> {
    return api.get<Page<UpgradeSource>>('/signatures/upgrade-sources', params);
  },
  createSource(body: Record<string, unknown>): Promise<UpgradeSource> {
    return api.post<UpgradeSource>('/signatures/upgrade-sources', body);
  },
  updateSource(id: number, body: Record<string, unknown>): Promise<UpgradeSource> {
    return api.patch<UpgradeSource>(`/signatures/upgrade-sources/${id}`, body);
  },
  deleteSource(id: number): Promise<void> {
    return api.delete<void>(`/signatures/upgrade-sources/${id}`);
  },
  testSource(id: number): Promise<UpgradeSourceTestResult> {
    return api.post<UpgradeSourceTestResult>(`/signatures/upgrade-sources/${id}/test`, {});
  },
  runUpgrade(body: { kind?: 'ips' | 'av' | 'app'; source_id?: number } = {}): Promise<UpgradeRunResponse> {
    return api.post<UpgradeRunResponse>('/signatures/upgrade/run', body);
  },
  upgradeSummary(): Promise<UpgradeSummary> {
    return api.get<UpgradeSummary>('/signatures/upgrade/summary');
  },
  checkUpgrade(body: { source_id?: number } = {}): Promise<UpgradeCheckResponse> {
    return api.post<UpgradeCheckResponse>('/signatures/upgrade/check', body);
  },
  restoreBuiltin(kind: 'ips' | 'av' | 'app'): Promise<BuiltinRestoreResponse> {
    return api.post<BuiltinRestoreResponse>(`/signatures/builtin/${kind}/restore`, {});
  },
  upgradeHistory(params: Params = {}): Promise<Page<UpgradeHistoryItem>> {
    return api.get<Page<UpgradeHistoryItem>>('/signatures/upgrade-history', { page: 1, page_size: 20, ...params });
  },
  upgradeHistoryDetail(id: number): Promise<UpgradeHistoryItem> {
    return api.get<UpgradeHistoryItem>(`/signatures/upgrade-history/${id}`);
  },
};
