import { api } from '@/api/client';
import type { Rec } from './ai';
import type { BatchDeleteResult } from '@/types/api';
type Params = Record<string, string | number | boolean | null | undefined>;

export const networkApi = {
  interfaces(): Promise<Rec> { return api.get('/network/interfaces'); },
  updateInterface(name: string, body: Rec, confirmToken?: string | null): Promise<Rec> {
    return api.patch(`/network/interfaces/${encodeURIComponent(name)}`, body, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  previewInterface(name: string, body: Rec): Promise<Rec> { return api.post(`/network/interfaces/${encodeURIComponent(name)}/preview`, body); },
  routes(params: Params = {}): Promise<Rec> { return api.get('/network/routes', params); },
  createRoute(body: Rec): Promise<Rec> { return api.post('/network/routes', body); },
  updateRoute(id: number, body: Rec): Promise<Rec> { return api.patch(`/network/routes/${id}`, body); },
  deleteRoute(id: number): Promise<void> { return api.delete(`/network/routes/${id}`); },
  batchDeleteRoutes(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/network/routes/batch-delete', { ids }); },
  previewRoutes(body: Rec = {}): Promise<Rec> { return api.post('/network/routes/preview', body); },
  applyRoutes(body: Rec, confirmToken?: string | null): Promise<Rec> {
    return api.post('/network/routes/apply', body, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  dns(): Promise<Rec> { return api.get('/network/dns'); },
  updateDns(body: Rec, confirmToken?: string | null): Promise<Rec> {
    return api.put('/network/dns', body, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  previewDns(body: Rec): Promise<Rec> { return api.post('/network/dns/preview', body); },
};
