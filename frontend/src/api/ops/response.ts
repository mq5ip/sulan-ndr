import { api } from '@/api/client';
import type { Rec } from './ai';
import type { BatchDeleteResult } from '@/types/api';
type Params = Record<string, string | number | boolean | null | undefined>;

export const responseApi = {
  vendors(): Promise<{ items: Rec[] }> { return api.get('/response/vendors'); },
  firewalls(params: Params = {}): Promise<Rec> { return api.get('/response/firewalls', params); },
  firewall(id: number): Promise<Rec> { return api.get(`/response/firewalls/${id}`); },
  createFirewall(body: Rec): Promise<Rec> { return api.post('/response/firewalls', body); },
  updateFirewall(id: number, body: Rec): Promise<Rec> { return api.patch(`/response/firewalls/${id}`, body); },
  deleteFirewall(id: number): Promise<void> { return api.delete(`/response/firewalls/${id}`); },
  batchDeleteFirewalls(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/response/firewalls/batch-delete', { ids }); },
  testFirewall(id: number): Promise<Rec> { return api.post(`/response/firewalls/${id}/test`, {}); },
  policies(params: Params = {}): Promise<Rec> { return api.get('/response/policies', params); },
  policy(id: number): Promise<Rec> { return api.get(`/response/policies/${id}`); },
  createPolicy(body: Rec): Promise<Rec> { return api.post('/response/policies', body); },
  updatePolicy(id: number, body: Rec): Promise<Rec> { return api.patch(`/response/policies/${id}`, body); },
  deletePolicy(id: number): Promise<void> { return api.delete(`/response/policies/${id}`); },
  batchDeletePolicies(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/response/policies/batch-delete', { ids }); },
  actions(params: Params = {}): Promise<Rec> { return api.get('/response/actions', params); },
  action(id: number): Promise<Rec> { return api.get(`/response/actions/${id}`); },
  actionLogs(id: number): Promise<{ items: Rec[]; total: number }> { return api.get(`/response/actions/${id}/logs`); },
  createAction(body: Rec, confirmToken?: string | null): Promise<Rec> {
    return api.post('/response/actions', body, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  approveAction(id: number, body: Rec = {}, confirmToken?: string | null): Promise<Rec> {
    return api.post(`/response/actions/${id}/approve`, body, confirmToken ? { headers: { 'X-Confirm-Token': confirmToken } } : undefined);
  },
  rejectAction(id: number, body: Rec = {}): Promise<Rec> { return api.post(`/response/actions/${id}/reject`, body); },
  cancelAction(id: number): Promise<Rec> { return api.post(`/response/actions/${id}/cancel`, {}); },
  retryAction(id: number): Promise<Rec> { return api.post(`/response/actions/${id}/retry`, {}); },
  rollbackAction(id: number): Promise<Rec> { return api.post(`/response/actions/${id}/rollback`, {}); },
  stats(): Promise<Rec> { return api.get('/response/stats'); },
};
