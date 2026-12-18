/** 攻击链节点的上下文下钻：只从已返回的 ref/evidence 派生，不推测缺失的关联。 */
import type { AttackChainNode } from '@/types/ops';

export interface AttackChainDrillLink {
  key: string;
  kind: 'alert' | 'incident' | 'asset' | 'ioc' | 'flow' | 'other';
  label: string;
  to: string;
}

export function isIpCandidate(value: string): boolean {
  const text = value.trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(text)) return text.split('.').every((part) => Number(part) >= 0 && Number(part) <= 255);
  return text.includes(':') && /^[0-9a-fA-F:]+$/.test(text) && text.split(':').length >= 3;
}

const REF_KIND: Record<string, AttackChainDrillLink['kind']> = { alert: 'alert', incident: 'incident', asset: 'asset', ioc: 'ioc' };

function idList(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(idList);
  if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? [String(value)] : [];
  if (typeof value === 'string' && /^[1-9]\d*$/.test(value.trim())) {
    const id = Number(value.trim());
    return Number.isSafeInteger(id) ? [String(id)] : [];
  }
  return [];
}

/** 返回顺序稳定的上下文链接；相同目标只保留第一次出现。 */
export function buildAttackChainDrillLinks(node: AttackChainNode | null | undefined): AttackChainDrillLink[] {
  if (!node) return [];
  const links: AttackChainDrillLink[] = [];
  const seen = new Set<string>();
  const add = (kind: AttackChainDrillLink['kind'], label: string, to: string) => {
    if (!to || seen.has(to)) return;
    seen.add(to);
    links.push({ key: kind + ':' + to, kind, label, to });
  };
  if (node.ref_type && node.ref_id != null && String(node.ref_id) !== '') {
    const id = String(node.ref_id);
    const kind = REF_KIND[node.ref_type] ?? 'other';
    if (node.ref_type === 'incident') add('incident', '事件 #' + id, '/events/' + id + '?tab=attack-chain');
    else if (node.ref_type === 'alert') add('alert', '告警 #' + id, '/alerts/' + id);
    else if (node.ref_type === 'asset') add('asset', '资产 #' + id, '/assets/' + id);
    else if (node.ref_type === 'ioc') add('ioc', 'IOC #' + id, '/intel?tab=iocs&q=' + encodeURIComponent(id));
    else add('other', node.ref_type + ' #' + id, '');
  }
  const evidence = node.evidence && typeof node.evidence === 'object' && !Array.isArray(node.evidence) ? node.evidence : {};
  for (const id of idList(evidence.incident_id ?? evidence.incident_ids)) {
    add('incident', '事件 #' + id + ' · 攻击链', '/events/' + id + '?tab=attack-chain');
  }
  for (const id of idList(evidence.alert_id ?? evidence.alert_ids)) add('alert', '告警 #' + id, '/alerts/' + id);
  for (const id of idList(evidence.asset_id ?? evidence.asset_ids)) add('asset', '资产 #' + id, '/assets/' + id);
  for (const ip of extractIpCandidates(node)) add('flow', '全流量检索 · ' + ip, '/search?q=' + encodeURIComponent('ip:' + ip));
  return links;
}

export const ATTACK_CHAIN_WORKBENCH_LINKS: ReadonlyArray<{ kind: 'alert' | 'incident' | 'asset' | 'flow'; label: string; to: string }> = [
  { kind: 'alert', label: '告警中心', to: '/alerts' },
  { kind: 'incident', label: '事件工作台', to: '/events' },
  { kind: 'asset', label: '资产中心', to: '/assets' },
  { kind: 'flow', label: '全流量检索', to: '/search?scope=flows' },
];

/** 仅从结构化的已知 IP 字段、节点标签中提取；不把任意字符串猜成 IP。 */
export function extractIpCandidates(node: AttackChainNode | null | undefined): string[] {
  if (!node) return [];
  const evidence = node.evidence && typeof node.evidence === 'object' && !Array.isArray(node.evidence) ? node.evidence : {};
  const keys = [
    'ip', 'src_ip', 'dst_ip', 'source_ip', 'destination_ip', 'client_ip', 'server_ip',
    'host_ip', 'asset_ip', 'remote_ip', 'local_ip', 'source_ip_address', 'destination_ip_address',
  ];
  const seen = new Set<string>();
  const out: string[] = [];
  const add = (value: unknown) => {
    if (typeof value !== 'string') return;
    const ip = value.trim();
    if (!isIpCandidate(ip) || seen.has(ip)) return;
    seen.add(ip);
    out.push(ip);
  };
  add(node.label);
  for (const key of keys) add(evidence[key]);
  return out;
}
