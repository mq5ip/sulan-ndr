import { api } from '@/api/client';
import type { Rec } from './ai';
import type { BatchDeleteResult } from '@/types/api';
type Params = Record<string, string | number | boolean | null | undefined>;

export const notificationsApi = {
  channels(params: Params = {}): Promise<Rec> { return api.get('/notifications/channels', params); },
  channel(id: number): Promise<Rec> { return api.get(`/notifications/channels/${id}`); },
  createChannel(body: Rec): Promise<Rec> { return api.post('/notifications/channels', body); },
  updateChannel(id: number, body: Rec): Promise<Rec> { return api.patch(`/notifications/channels/${id}`, body); },
  deleteChannel(id: number): Promise<void> { return api.delete(`/notifications/channels/${id}`); },
  batchDeleteChannels(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/notifications/channels/batch-delete', { ids }); },
  testChannel(id: number): Promise<Rec> { return api.post(`/notifications/channels/${id}/test`, {}); },
  routes(params: Params = {}): Promise<Rec> { return api.get('/notifications/routes', params); },
  createRoute(body: Rec): Promise<Rec> { return api.post('/notifications/routes', body); },
  updateRoute(id: number, body: Rec): Promise<Rec> { return api.patch(`/notifications/routes/${id}`, body); },
  deleteRoute(id: number): Promise<void> { return api.delete(`/notifications/routes/${id}`); },
  batchDeleteRoutes(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/notifications/routes/batch-delete', { ids }); },
  deliveries(params: Params = {}): Promise<Rec> { return api.get('/notifications/deliveries', params); },
  delivery(id: number): Promise<Rec> { return api.get(`/notifications/deliveries/${id}`); },
  retryDelivery(id: number): Promise<Rec> { return api.post(`/notifications/deliveries/${id}/retry`, {}); },
  stats(): Promise<Rec> { return api.get('/notifications/stats'); },
  // 播报（/broadcasts 前缀）
  broadcasts(params: Params = {}): Promise<Rec> { return api.get('/broadcasts', params); },
  broadcastQueue(): Promise<{ items: Rec[]; total: number; server_time: string }> { return api.get('/broadcasts/queue'); },
  broadcast(id: number): Promise<Rec> { return api.get(`/broadcasts/${id}`); },
  createBroadcast(body: Rec): Promise<Rec> { return api.post('/broadcasts', body); },
  ackBroadcast(id: number, body: Rec): Promise<Rec> { return api.post(`/broadcasts/${id}/ack`, body); },
  suppressBroadcast(id: number, body: { reason?: string } = {}): Promise<Rec> { return api.post(`/broadcasts/${id}/suppress`, body); },
  replayBroadcast(id: number): Promise<Rec> { return api.post(`/broadcasts/${id}/replay`, {}); },
};
