import { api } from '@/api/client';
import type { Page } from '@/types/api';
import type {
  AssetImportResult,
  AssetMergeResult,
  AssetProfile,
  AssetRecord,
  AssetStats,
  ConfirmCandidateResult,
  DiscoveryCandidate,
  DiscoveryRunResult,
} from '@/types/ops';
import { downloadFile } from './download';

type Params = Record<string, string | number | boolean | null | undefined>;

export const assetsApi = {
  list(params: Params = {}): Promise<Page<AssetRecord>> {
    return api.get<Page<AssetRecord>>('/assets', { page: 1, page_size: 20, sort: '-risk_score', ...params });
  },
  stats(): Promise<AssetStats> {
    return api.get<AssetStats>('/assets/stats');
  },
  get(id: number | string): Promise<AssetRecord> {
    return api.get<AssetRecord>(`/assets/${id}`);
  },
  create(body: Record<string, unknown>): Promise<AssetRecord> {
    return api.post<AssetRecord>('/assets', body);
  },
  update(id: number, body: Record<string, unknown>): Promise<AssetRecord> {
    return api.patch<AssetRecord>(`/assets/${id}`, body);
  },
  remove(id: number): Promise<void> {
    return api.delete<void>(`/assets/${id}`);
  },
  profile(id: number | string): Promise<AssetProfile> {
    return api.get<AssetProfile>(`/assets/${id}/profile`);
  },
  importAssets(body: { format: 'csv' | 'json'; content: string; mode: 'skip' | 'upsert'; dry_run: boolean }): Promise<AssetImportResult> {
    return api.post<AssetImportResult>('/assets/import', body);
  },
  exportAssets(format: 'csv' | 'json', params: Params = {}): Promise<string> {
    return downloadFile('/assets/export', { ...params, format }, `assets.${format}`);
  },
  merge(id: number, mergeAssetIds: number[]): Promise<AssetMergeResult> {
    return api.post<AssetMergeResult>(`/assets/${id}/merge`, { merge_asset_ids: mergeAssetIds });
  },

  // ---- 被动发现候选 ----
  candidates(params: Params = {}): Promise<Page<DiscoveryCandidate>> {
    return api.get<Page<DiscoveryCandidate>>('/assets/discovery-candidates', { page: 1, page_size: 20, status: 'pending', ...params });
  },
  runDiscovery(body: { lookback_hours?: number; sources?: string[] } = {}): Promise<DiscoveryRunResult> {
    return api.post<DiscoveryRunResult>('/assets/discovery/run', body);
  },
  confirmCandidate(id: number, body: { asset_id?: number; importance?: string; owner?: string } = {}): Promise<ConfirmCandidateResult> {
    return api.post<ConfirmCandidateResult>(`/assets/discovery-candidates/${id}/confirm`, body);
  },
  ignoreCandidate(id: number, body: { reason?: string } = {}): Promise<unknown> {
    return api.post(`/assets/discovery-candidates/${id}/ignore`, body);
  },
};
