import { api } from '@/api/client';
import { asArray, asStringArray } from '@/lib/arrays';
import {
  normalizeAssetPage,
  normalizeAssetProfile,
  normalizeAssetRecord,
  normalizeAssetStats,
  normalizePage,
} from '@/api/normalize';
import type { BatchDeleteResult, Page } from '@/types/api';
import type {
  AssetImportResult,
  AssetMergeResult,
  AssetProfile,
  AssetRecord,
  AssetStats,
  AssetSubnetBatchResult,
  ConfirmCandidateResult,
  DiscoveryCandidate,
  DiscoveryRunResult,
} from '@/types/ops';
import { downloadFile } from './download';

type Params = Record<string, string | number | boolean | null | undefined>;

export const assetsApi = {
  list(params: Params = {}): Promise<Page<AssetRecord>> {
    return api.get<Page<AssetRecord>>('/assets', { page: 1, page_size: 20, sort: '-risk_score', ...params }).then(normalizeAssetPage);
  },
  stats(): Promise<AssetStats> {
    return api.get<AssetStats>('/assets/stats').then(normalizeAssetStats);
  },
  get(id: number | string): Promise<AssetRecord> {
    return api.get<AssetRecord>(`/assets/${id}`).then(normalizeAssetRecord);
  },
  create(body: Record<string, unknown>): Promise<AssetRecord> {
    return api.post<AssetRecord>('/assets', body).then(normalizeAssetRecord);
  },
  /** 按 CIDR 原子批量创建资产：跳过已有 IP，不覆盖；单次上限由后端常量裁决。 */
  batchSubnet(body: Record<string, unknown>): Promise<AssetSubnetBatchResult> {
    return api.post<AssetSubnetBatchResult>('/assets/batch-subnet', body);
  },
  update(id: number, body: Record<string, unknown>): Promise<AssetRecord> {
    return api.patch<AssetRecord>(`/assets/${id}`, body).then(normalizeAssetRecord);
  },
  remove(id: number): Promise<void> {
    return api.delete<void>(`/assets/${id}`);
  },
  batchRemove(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/assets/batch-delete', { ids });
  },
  profile(id: number | string): Promise<AssetProfile> {
    return api.get<AssetProfile>(`/assets/${id}/profile`).then(normalizeAssetProfile);
  },
  importAssets(body: { format: 'csv' | 'json'; content: string; mode: 'skip' | 'upsert'; dry_run: boolean }): Promise<AssetImportResult> {
    return api.post<AssetImportResult>('/assets/import', body).then((res) => ({ ...res, errors: asArray(res?.errors) }));
  },
  exportAssets(format: 'csv' | 'json', params: Params = {}): Promise<string> {
    return downloadFile('/assets/export', { ...params, format }, `assets.${format}`);
  },
  merge(id: number, mergeAssetIds: number[]): Promise<AssetMergeResult> {
    return api.post<AssetMergeResult>(`/assets/${id}/merge`, { merge_asset_ids: mergeAssetIds })
      .then((res) => ({
        ...res,
        asset: normalizeAssetRecord(res?.asset),
        merged_ids: asArray(res?.merged_ids).filter((v): v is number => typeof v === 'number'),
      }));
  },

  // ---- 被动发现候选 ----
  candidates(params: Params = {}): Promise<Page<DiscoveryCandidate>> {
    return api.get<Page<DiscoveryCandidate>>('/assets/discovery-candidates', { page: 1, page_size: 20, status: 'pending', ...params })
      .then((res) => normalizePage<DiscoveryCandidate>(res));
  },
  runDiscovery(body: { lookback_hours?: number; sources?: string[] } = {}): Promise<DiscoveryRunResult> {
    return api.post<DiscoveryRunResult>('/assets/discovery/run', body)
      .then((res) => ({ ...res, sources: asStringArray(res?.sources) }));
  },
  confirmCandidate(id: number, body: { asset_id?: number; importance?: string; owner?: string } = {}): Promise<ConfirmCandidateResult> {
    return api.post<ConfirmCandidateResult>(`/assets/discovery-candidates/${id}/confirm`, body)
      .then((res) => ({
        ...res,
        candidate: res?.candidate == null ? res?.candidate : normalizeAssetRecord(res.candidate) as unknown as DiscoveryCandidate,
        asset: res?.asset == null ? res?.asset : normalizeAssetRecord(res.asset),
      }));
  },
  ignoreCandidate(id: number, body: { reason?: string } = {}): Promise<unknown> {
    return api.post(`/assets/discovery-candidates/${id}/ignore`, body);
  },
};
