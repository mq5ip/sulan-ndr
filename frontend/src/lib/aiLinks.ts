// AI 研判深链：构建与解析 /ai?tab=insights&kind=...&ref_type=...&ref_id=...（纯函数，便于单测）
export const INSIGHT_REF_LABELS: Record<string, string> = {
  alert: '告警',
  incident: '事件',
  file: '样本文件',
  flow: '会话',
  pcap: 'PCAP',
  ioc: 'IOC',
};

export const INSIGHT_KIND_REFS: Record<string, { label: string; refTypes: string[] }> = {
  alert_triage: { label: '告警研判', refTypes: ['alert'] },
  incident_triage: { label: '事件研判', refTypes: ['incident'] },
  response_advice: { label: '响应建议', refTypes: ['incident', 'alert'] },
  payload_explain: { label: '载荷解释', refTypes: ['file', 'flow', 'pcap'] },
  ioc_explain: { label: 'IOC 解释', refTypes: ['ioc'] },
  summary: { label: '综合摘要', refTypes: ['incident', 'alert'] },
};

/** 构建告警/事件 AI 研判深链（refId 非法时抛错，避免生成无效链接） */
export function aiInsightPath(kind: string, refType: string, refId: number | string): string {
  const def = INSIGHT_KIND_REFS[kind];
  if (!def || !def.refTypes.includes(refType)) throw new Error(`不支持的 AI 研判类型：${kind}/${refType}`);
  const id = String(refId).trim();
  if (!/^[1-9]\d*$/.test(id)) throw new Error('关联对象 ID 必须为正整数');
  const p = new URLSearchParams();
  p.set('tab', 'insights');
  p.set('kind', kind);
  p.set('ref_type', refType);
  p.set('ref_id', id);
  return `/ai?${p.toString()}`;
}

export function alertTriagePath(alertId: number | string): string {
  return aiInsightPath('alert_triage', 'alert', alertId);
}
export function incidentTriagePath(incidentId: number | string): string {
  return aiInsightPath('incident_triage', 'incident', incidentId);
}

export const INSIGHT_PREFILL_PARAM_KEYS = ['kind', 'ref_type', 'ref_id'] as const;

export interface InsightPrefill {
  kind: string;
  ref_type: string;
  ref_id: string;
  /** 参数不完整/不匹配时的回退说明；正常深链为 null */
  notice: string | null;
  /** 输入参数是否来自可用的告警/事件深链（足够预填） */
  complete: boolean;
}

type ParamReader = Pick<URLSearchParams, 'get'>;

/**
 * 解析 AI 研判深链参数为表单预填值。
 * - 三个参数都不存在 → 返回 null（不打开弹窗，保持手动创建行为）。
 * - kind 未知/缺失 → 依据 ref_type 回退到 alert_triage / incident_triage，否则默认告警研判。
 * - ref_type 与 kind 不匹配 → 回退到该 kind 的首个关联类型并给出提示。
 * - ref_id 非正整数/缺失 → 留空并给出提示（不提交）。
 */
export function parseInsightPrefill(params: ParamReader): InsightPrefill | null {
  const kindRaw = (params.get('kind') ?? '').trim();
  const refTypeRaw = (params.get('ref_type') ?? '').trim();
  const refIdRaw = (params.get('ref_id') ?? '').trim();
  if (!kindRaw && !refTypeRaw && !refIdRaw) return null;

  const notices: string[] = [];
  let kind = Object.prototype.hasOwnProperty.call(INSIGHT_KIND_REFS, kindRaw) ? kindRaw : '';
  if (kindRaw && !kind) notices.push(`未知洞察类型「${kindRaw}」`);
  if (!kind) {
    if (refTypeRaw === 'incident') kind = 'incident_triage';
    else if (refTypeRaw === 'alert') kind = 'alert_triage';
    else {
      kind = 'alert_triage';
      if (refTypeRaw) notices.push(`不支持的关联对象类型「${refTypeRaw}」`);
    }
    if (kindRaw || refTypeRaw) notices.push('已自动回退为默认研判类型，请确认后再生成');
  }
  const def = INSIGHT_KIND_REFS[kind];
  let refType = def.refTypes[0];
  if (refTypeRaw) {
    if (def.refTypes.includes(refTypeRaw)) refType = refTypeRaw;
    else notices.push(`关联对象类型「${INSIGHT_REF_LABELS[refTypeRaw] ?? refTypeRaw}」与洞察类型「${def.label}」不匹配，已回退为「${INSIGHT_REF_LABELS[refType] ?? refType}」`);
  }
  let refId = '';
  if (refIdRaw) {
    if (/^[1-9]\d*$/.test(refIdRaw)) refId = refIdRaw;
    else notices.push(`关联对象 ID「${refIdRaw}」无效，请输入正整数`);
  } else {
    notices.push('缺少关联对象 ID，请手动填写');
  }
  return {
    kind,
    ref_type: refType,
    ref_id: refId,
    notice: notices.length ? notices.join('；') : null,
    complete: !notices.length && Boolean(refId),
  };
}
