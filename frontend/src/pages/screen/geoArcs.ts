import type { GeoArc } from '@/types/screen';
import { THREAT_META, normalizeThreatLevel, type ThreatTone } from './utils';

/** 弧线威胁等级排序值：恶意 > 可疑 > 正常（与后端 threat_level 优先级一致）。 */
export function arcThreatRank(a: Pick<GeoArc, 'threat_level'>): number {
  const t = normalizeThreatLevel(a.threat_level);
  return t === 'malicious' ? 3 : t === 'suspicious' ? 2 : 1;
}

export function arcTone(a: Pick<GeoArc, 'threat_level'>): ThreatTone {
  return normalizeThreatLevel(a.threat_level);
}

export function arcSeverityRank(sev?: string | null): number {
  const s = (sev ?? '').toLowerCase();
  return s === 'critical' ? 4 : s === 'high' ? 3 : s === 'medium' ? 2 : s === 'low' ? 1 : s ? 0.5 : 0;
}

/** 攻击/可疑弧线按威胁等级优先，其次严重级、会话数、字节数；正常流量仅作背景。 */
export function sortArcsByThreat<T extends { arc: GeoArc }>(items: T[]): T[] {
  return [...items].sort(
    (a, b) =>
      arcThreatRank(b.arc) - arcThreatRank(a.arc) ||
      arcSeverityRank(b.arc.severity) - arcSeverityRank(a.arc.severity) ||
      (b.arc.alert_count ?? 0) - (a.arc.alert_count ?? 0) ||
      b.arc.flows - a.arc.flows ||
      b.arc.bytes - a.arc.bytes,
  );
}

export function arcThreatColor(a: Pick<GeoArc, 'threat_level'>): string {
  return THREAT_META[arcTone(a)].color;
}
