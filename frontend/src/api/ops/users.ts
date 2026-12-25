import { api } from '@/api/client';
import { downloadFile } from './download';
import type { Rec } from './ai';
import type { BatchDeleteResult } from '@/types/api';
type Params = Record<string, string | number | boolean | null | undefined>;

export const usersApi = {
  list(params: Params = {}): Promise<Rec> { return api.get('/users', params); },
  create(body: Rec): Promise<Rec> { return api.post('/users', body); },
  update(id: number, body: Rec): Promise<Rec> { return api.patch(`/users/${id}`, body); },
  unlock(id: number): Promise<Rec> { return api.post(`/users/${id}/unlock`, {}); },
  reset2fa(id: number): Promise<Rec> { return api.post(`/users/${id}/2fa/reset`, {}); },
  remove(id: number): Promise<void> { return api.delete(`/users/${id}`); },
  batchRemove(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/users/batch-delete', { ids }); },
  tokens(params: Params = {}): Promise<Rec> { return api.get('/api-tokens', params); },
  createToken(body: Rec): Promise<Rec> { return api.post('/api-tokens', body); },
  revokeToken(id: number): Promise<void> { return api.delete(`/api-tokens/${id}`); },
};

export const auditApi = {
  list(params: Params = {}): Promise<Rec> { return api.get('/audit-logs', params); },
  export(format: 'csv' | 'json'): Promise<string> { return downloadFile('/audit-logs/export', { format }, `audit-logs.${format}`); },
};
