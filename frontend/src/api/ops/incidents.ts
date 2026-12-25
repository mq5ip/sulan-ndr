import { api } from '@/api/client';
import { asArray } from '@/lib/arrays';
import {
  normalizeAttackChainResponse,
  normalizeIncidentAlerts,
  normalizeIncidentComments,
  normalizeIncidentPage,
  normalizeIncidentRecord,
  normalizeIncidentTimeline,
} from '@/api/normalize';
import type { BatchDeleteResult, Page } from '@/types/api';
import type {
  AttackChainResponse,
  IncidentAlertsResponse,
  IncidentComment,
  IncidentCreatePayload,
  IncidentPatchPayload,
  IncidentRecord,
  IncidentTimelineItem,
  IncidentTimelineResponse,
  LinkAlertsResult,
} from '@/types/ops';

type Params = Record<string, string | number | boolean | null | undefined>;

export const incidentsApi = {
  list(params: Params = {}): Promise<Page<IncidentRecord>> {
    return api.get<Page<IncidentRecord>>('/incidents', { page: 1, page_size: 20, sort: '-last_seen', ...params }).then(normalizeIncidentPage);
  },
  create(body: IncidentCreatePayload): Promise<IncidentRecord> {
    return api.post<IncidentRecord>('/incidents', body).then(normalizeIncidentRecord);
  },
  get(id: number | string): Promise<IncidentRecord> {
    return api.get<IncidentRecord>(`/incidents/${id}`).then(normalizeIncidentRecord);
  },
  update(id: number | string, body: IncidentPatchPayload): Promise<IncidentRecord> {
    return api.patch<IncidentRecord>(`/incidents/${id}`, body).then(normalizeIncidentRecord);
  },
  remove(id: number | string): Promise<void> {
    return api.delete<void>(`/incidents/${id}`);
  },
  batchRemove(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/incidents/batch-delete', { ids });
  },

  // ---- 时间线 ----
  timeline(id: number | string): Promise<IncidentTimelineResponse> {
    return api.get<IncidentTimelineResponse>(`/incidents/${id}/timeline`).then(normalizeIncidentTimeline);
  },
  addTimelineNote(id: number | string, body: { title?: string; description?: string; detail?: Record<string, unknown> }): Promise<IncidentTimelineItem> {
    return api.post<IncidentTimelineItem>(`/incidents/${id}/timeline`, body);
  },

  // ---- 评论 ----
  comments(id: number | string): Promise<{ items: IncidentComment[]; total?: number }> {
    return api.get<{ items: IncidentComment[]; total?: number }>(`/incidents/${id}/comments`).then(normalizeIncidentComments);
  },
  addComment(id: number | string, content: string): Promise<IncidentComment> {
    return api.post<IncidentComment>(`/incidents/${id}/comments`, { content });
  },
  deleteComment(id: number | string, commentId: number): Promise<void> {
    return api.delete<void>(`/incidents/${id}/comments/${commentId}`);
  },

  // ---- 关联告警 ----
  alerts(id: number | string, params: Params = {}): Promise<IncidentAlertsResponse> {
    return api.get<IncidentAlertsResponse>(`/incidents/${id}/alerts`, params).then(normalizeIncidentAlerts);
  },
  linkAlerts(id: number | string, alertIds: number[]): Promise<LinkAlertsResult> {
    return api.post<LinkAlertsResult>(`/incidents/${id}/alerts`, { alert_ids: alertIds })
      .then((res) => ({ ...res, alerts: asArray(res?.alerts) }));
  },
  unlinkAlert(id: number | string, alertId: number): Promise<unknown> {
    return api.delete(`/incidents/${id}/alerts/${alertId}`);
  },

  // ---- 攻击链 ----
  attackChain(id: number | string): Promise<AttackChainResponse> {
    return api.get<AttackChainResponse>(`/incidents/${id}/attack-chain`).then(normalizeAttackChainResponse);
  },
  rebuildAttackChain(id: number | string, body: { algorithm?: string; force?: boolean } = {}): Promise<AttackChainResponse> {
    return api.post<AttackChainResponse>(`/incidents/${id}/attack-chain`, body).then(normalizeAttackChainResponse);
  },
};
