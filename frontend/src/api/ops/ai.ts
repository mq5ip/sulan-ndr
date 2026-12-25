import { api, apiFetch, API_BASE } from '@/api/client';
import { tokenStore } from '@/api/session';
import { downloadFile } from './download';
import type { BatchDeleteResult } from '@/types/api';

export type Rec = Record<string, any>;
type Params = Record<string, string | number | boolean | null | undefined>;
export type ReportDownloadFormat = 'md' | 'json' | 'docx' | 'pdf';

export interface AiStreamDone {
  type: 'done';
  message_id?: number | null;
  conversation_id: number;
  provider?: string;
  model?: string | null;
  is_fallback?: boolean;
  usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
  truncated?: boolean;
}

/** 流式对话：SSE data:{type:'delta'|'done'|'error'}；401 不重试，失败抛出 Error。 */
export async function streamChatMessage(
  conversationId: number,
  content: string,
  handlers: { onDelta: (text: string) => void; signal?: AbortSignal },
): Promise<AiStreamDone> {
  const res = await fetch(`${API_BASE}/ai/conversations/${conversationId}/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenStore.getAccessToken() ?? ''}` },
    body: JSON.stringify({ content, stream: true }),
    signal: handlers.signal,
  });
  if (!res.ok) {
    let msg = `请求失败（HTTP ${res.status}）`;
    let code = `HTTP_${res.status}`;
    try {
      const data = (await res.json()) as { error?: { code?: string; message?: string } };
      if (data?.error?.message) msg = data.error.message;
      if (data?.error?.code) code = data.error.code;
    } catch { /* ignore */ }
    const err = new Error(msg) as Error & { code?: string; status?: number };
    err.code = code;
    err.status = res.status;
    throw err;
  }
  if (!res.body) throw new Error('浏览器不支持流式响应');
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buf = '';
  let done: AiStreamDone | null = null;
  const handleLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) return;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === '[DONE]') return;
    let frame: Rec;
    try { frame = JSON.parse(payload); } catch { return; }
    if (frame.type === 'delta' && typeof frame.content === 'string') handlers.onDelta(frame.content);
    else if (frame.type === 'done') done = frame as AiStreamDone;
    else if (frame.type === 'error') throw new Error(frame.message || 'AI 生成失败');
  };
  for (;;) {
    const { value, done: finished } = await reader.read();
    if (finished) break;
    buf += decoder.decode(value, { stream: true });
    const parts = buf.split(/\r?\n/);
    buf = parts.pop() ?? '';
    for (const line of parts) handleLine(line);
  }
  if (buf.trim()) handleLine(buf);
  if (!done) throw new Error('流式响应中断，未收到完成帧');
  return done;
}

export const aiApi = {
  status(): Promise<Rec> { return api.get('/ai/status'); },
  providers(params: Params = {}): Promise<Rec> { return api.get('/ai/providers', params); },
  createProvider(body: Rec): Promise<Rec> { return api.post('/ai/providers', body); },
  updateProvider(id: number, body: Rec): Promise<Rec> { return api.patch(`/ai/providers/${id}`, body); },
  deleteProvider(id: number): Promise<void> { return api.delete(`/ai/providers/${id}`); },
  batchDeleteProviders(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/ai/providers/batch-delete', { ids }); },
  testProvider(id: number): Promise<Rec> { return api.post(`/ai/providers/${id}/test`, {}); },
  setDefaultProvider(id: number): Promise<Rec> { return api.post(`/ai/providers/${id}/set-default`, {}); },

  conversations(params: Params = {}): Promise<Rec> { return api.get('/ai/conversations', params); },
  createConversation(body: Rec): Promise<Rec> { return api.post('/ai/conversations', body); },
  getConversation(id: number, withMessages = true): Promise<Rec> { return api.get(`/ai/conversations/${id}`, withMessages ? {} : { messages: 'false' }); },
  updateConversation(id: number, body: Rec): Promise<Rec> { return api.patch(`/ai/conversations/${id}`, body); },
  deleteConversation(id: number): Promise<void> { return api.delete(`/ai/conversations/${id}`); },
  sendMessage(id: number, content: string, stream = false): Promise<Rec> {
    return apiFetch<Rec>(`/ai/conversations/${id}/messages`, { method: 'POST', body: { content, stream } });
  },

  insights(params: Params = {}): Promise<Rec> { return api.get('/ai/insights', params); },
  createInsight(body: Rec): Promise<Rec> { return api.post('/ai/insights', body); },
  getInsight(id: number): Promise<Rec> { return api.get(`/ai/insights/${id}`); },
  deleteInsight(id: number): Promise<void> { return api.delete(`/ai/insights/${id}`); },
  batchDeleteInsights(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/ai/insights/batch-delete', { ids }); },

  reports(params: Params = {}): Promise<Rec> { return api.get('/ai/reports', params); },
  createReport(body: Rec): Promise<Rec> { return api.post('/ai/reports', body); },
  getReport(id: number): Promise<Rec> { return api.get(`/ai/reports/${id}`); },
  deleteReport(id: number): Promise<void> { return api.delete(`/ai/reports/${id}`); },
  batchDeleteReports(ids: number[]): Promise<BatchDeleteResult> { return api.post<BatchDeleteResult>('/ai/reports/batch-delete', { ids }); },
  downloadReport(id: number, format: ReportDownloadFormat, fallbackName?: string): Promise<string> {
    return downloadFile(`/ai/reports/${id}/download`, { format }, fallbackName ?? `report-${id}.${format}`);
  },
  usage(params: Params = {}): Promise<Rec> { return api.get('/ai/usage', params); },
};
