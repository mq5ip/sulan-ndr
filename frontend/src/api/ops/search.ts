import { api } from '@/api/client';
import type {
  FlowDetail,
  PcapExtractRequest,
  PcapExtractResult,
  SavedSearch,
  SavedSearchListResponse,
  SearchAllResponse,
  SearchSingleResponse,
} from '@/types/ops';

type Params = Record<string, string | number | boolean | null | undefined>;

export const searchApi = {
  /** 统一检索：scope=all 时返回分组结果，否则返回单 scope 分页结果。 */
  search(params: Params): Promise<SearchAllResponse | SearchSingleResponse> {
    return api.get<SearchAllResponse | SearchSingleResponse>('/search', params);
  },
  saved(params: Params = {}): Promise<SavedSearchListResponse> {
    return api.get<SavedSearchListResponse>('/search/saved', params);
  },
  createSaved(body: { name: string; description?: string; query: Record<string, unknown>; is_shared?: boolean }): Promise<SavedSearch> {
    return api.post<SavedSearch>('/search/saved', body);
  },
  updateSaved(id: number, body: Partial<{ name: string; description: string; query: Record<string, unknown>; is_shared: boolean }>): Promise<SavedSearch> {
    return api.patch<SavedSearch>(`/search/saved/${id}`, body);
  },
  deleteSaved(id: number): Promise<void> {
    return api.delete<void>(`/search/saved/${id}`);
  },
  extractPcap(body: PcapExtractRequest): Promise<PcapExtractResult> {
    return api.post<PcapExtractResult>('/search/pcap/extract', body);
  },
  flow(id: number | string): Promise<FlowDetail> {
    return api.get<FlowDetail>(`/capture/flows/${id}`);
  },
};
