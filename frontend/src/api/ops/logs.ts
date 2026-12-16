import { api, apiFetch } from '@/api/client';
import { downloadFile, uploadMultipart } from './download';
import type { Rec } from './ai';
type Params = Record<string, string | number | boolean | null | undefined>;

export const logsApi = {
  sources(params: Params = {}): Promise<Rec> { return api.get('/logs/sources', params); },
  source(id: number): Promise<Rec> { return api.get(`/logs/sources/${id}`); },
  createSource(body: Rec): Promise<Rec> { return api.post('/logs/sources', body); },
  updateSource(id: number, body: Rec): Promise<Rec> { return api.patch(`/logs/sources/${id}`, body); },
  deleteSource(id: number): Promise<void> { return api.delete(`/logs/sources/${id}`); },
  startSource(id: number): Promise<Rec> { return api.post(`/logs/sources/${id}/start`, {}); },
  stopSource(id: number): Promise<Rec> { return api.post(`/logs/sources/${id}/stop`, {}); },
  ingest(id: number, text: string): Promise<Rec> {
    return apiFetch<Rec>(`/logs/sources/${id}/ingest`, {
      method: 'POST',
      body: new Blob([text], { type: 'text/plain' }),
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },
  importFile(form: FormData): Promise<Rec> { return uploadMultipart<Rec>('/logs/import', form); },
  importDir(body: Rec): Promise<Rec> { return api.post('/logs/import/dir', body); },
  entries(params: Params = {}): Promise<Rec> { return api.get('/logs/entries', params); },
  entry(id: number): Promise<Rec> { return api.get(`/logs/entries/${id}`); },
  stats(): Promise<Rec> { return api.get('/logs/stats'); },
  export(params: Params = {}, fallbackName = 'logs-export.csv'): Promise<string> { return downloadFile('/logs/export', params, fallbackName); },
  preview(body: Rec): Promise<Rec> { return api.post('/logs/parse/preview', body); },
};
