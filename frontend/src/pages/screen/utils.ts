import { KILL_CHAIN_PHASES } from '@/components/domain/KillChainRibbon';
import { SEVERITY_HEX, normalizeSeverity } from '@/components/domain/SeverityBadge';

/** HTML 转义：ECharts tooltip 的 formatter 返回 HTML 字符串时使用，所有数据字段都必须经过它。 */
export function escapeHtml(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function truncateText(value: string | null | undefined, max: number): string {
  const s = value ?? '';
  if (s.length <= max) return s;
  return s.slice(0, Math.max(1, max - 1)) + '…';
}

export function severityHex(value: string | null | undefined): string {
  return SEVERITY_HEX[normalizeSeverity(value)];
}

export type ThreatTone = 'malicious' | 'suspicious' | 'normal';

export function normalizeThreatLevel(value: string | null | undefined): ThreatTone {
  const v = (value ?? '').toLowerCase();
  if (v === 'malicious' || v === 'high' || v === 'critical') return 'malicious';
  if (v === 'suspicious' || v === 'medium' || v === 'warn') return 'suspicious';
  return 'normal';
}

export const THREAT_META: Record<ThreatTone, { label: string; color: string }> = {
  malicious: { label: '恶意', color: 'var(--tj-cinnabar-500)' },
  suspicious: { label: '可疑', color: 'var(--tj-gold-500)' },
  normal: { label: '正常', color: 'var(--tj-cyan-500)' },
};

/** 杀伤链阶段顺序索引（未知阶段排最后） */
export function phaseOrder(phase: string | null | undefined): number {
  if (!phase) return KILL_CHAIN_PHASES.length;
  const direct = KILL_CHAIN_PHASES.findIndex((p) => p.key === phase);
  if (direct >= 0) return direct;
  const byLabel = KILL_CHAIN_PHASES.findIndex((p) => p.label === phase);
  return byLabel >= 0 ? byLabel : KILL_CHAIN_PHASES.length;
}

export function phaseLabel(key: string | null | undefined): string {
  const p = KILL_CHAIN_PHASES.find((x) => x.key === key || x.label === key);
  return p?.label ?? key ?? '未知';
}

export function phaseColor(key: string | null | undefined): string {
  const p = KILL_CHAIN_PHASES.find((x) => x.key === key || x.label === key);
  return p?.color ?? 'var(--tj-sev-info)';
}

/** 单位换算：字节 → bps（用于时间窗内平均速率） */
export function bytesToBitrate(bytes: number, seconds: number): number {
  if (!Number.isFinite(bytes) || !Number.isFinite(seconds) || seconds <= 0) return 0;
  return (bytes * 8) / seconds;
}

/** 解析 ISO 时间范围（start,end）为秒数；解析失败返回 0 */
export function windowSeconds(start?: string | null, end?: string | null): number {
  if (!start || !end) return 0;
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (!Number.isFinite(s) || !Number.isFinite(e) || e <= s) return 0;
  return (e - s) / 1000;
}

/** ECharts tooltip 行（带颜色的圆点 + 标签 + 值） */
export function tooltipRow(color: string, label: string, value: string): string {
  return (
    '<div style="display:flex;align-items:center;gap:8px;min-width:150px;justify-content:space-between;">' +
      '<span style="display:inline-flex;align-items:center;gap:6px;color:var(--tj-text-2);">' +
    '<span style="width:7px;height:7px;border-radius:50%;background:' + color + ';display:inline-block;"></span>' +
    escapeHtml(label) +
    '</span>' +
      '<span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--tj-text-1);">' + escapeHtml(value) + '</span>' +
    '</div>'
  );
}

/** tooltip 标题 */
export function tooltipTitle(text: string, sub?: string): string {
  return (
      '<div style="margin-bottom:6px;color:var(--tj-text-1);font-weight:600;font-size:12px;">' + escapeHtml(text) +
      (sub ? '<span style="margin-left:8px;color:var(--tj-text-3);font-weight:400;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">' + escapeHtml(sub) + '</span>' : '') +
    '</div>'
  );
}

/** 生成 tooltip 盒子的外层样式（配合 EChart 默认 tooltip） */
export const TOOLTIP_BOX_STYLE = 'min-width:0;';
