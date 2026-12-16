// 响应处置：动作类型 / 状态 / 模式等显示常量（与 backend/app/domains/response 契约一致）
import type { TagTone } from '@/components/ui';

export const RESPONSE_ACTION_TYPES = [
  'block_ip', 'unblock_ip', 'block_domain', 'unblock_domain', 'block_url', 'unblock_url',
  'block_session', 'isolate_host', 'restore_host',
] as const;
export type ResponseActionType = (typeof RESPONSE_ACTION_TYPES)[number];

export const ACTION_LABEL: Record<string, string> = {
  block_ip: '封禁 IP', unblock_ip: '解封 IP',
  block_domain: '封禁域名', unblock_domain: '解封域名',
  block_url: '封禁 URL', unblock_url: '解封 URL',
  block_session: '阻断会话', isolate_host: '隔离主机', restore_host: '恢复主机',
};

export const TARGET_TYPE_BY_ACTION: Record<string, string> = {
  block_ip: 'ip', unblock_ip: 'ip', block_domain: 'domain', unblock_domain: 'domain',
  block_url: 'url', unblock_url: 'url', block_session: 'session', isolate_host: 'host', restore_host: 'host',
};
export const TARGET_PLACEHOLDER: Record<string, string> = {
  ip: '例如 203.0.113.10', domain: '例如 evil.example.com', url: '例如 https://evil.example.com/a',
  session: '例如 10.20.30.15:443-198.51.100.20:443-tcp', host: '例如 10.20.30.15',
};
export const REVERSE_ACTIONS: Record<string, string | null> = {
  block_ip: 'unblock_ip', unblock_ip: 'block_ip', block_domain: 'unblock_domain', unblock_domain: 'block_domain',
  block_url: 'unblock_url', unblock_url: 'block_url', block_session: null, isolate_host: 'restore_host', restore_host: 'isolate_host',
};
export const HOST_ACTIONS = ['isolate_host', 'restore_host'];

export const ACTION_STATUSES = ['pending_approval', 'pending', 'running', 'success', 'failed', 'rolled_back', 'cancelled', 'rejected'] as const;
export const STATUS_LABEL: Record<string, string> = {
  pending_approval: '待审批', pending: '待执行', running: '执行中', success: '成功',
  failed: '失败', rolled_back: '已回滚', cancelled: '已取消', rejected: '已拒绝',
};
export const STATUS_TONE: Record<string, TagTone> = {
  pending_approval: 'gold', pending: 'cyan', running: 'cyan', success: 'ok',
  failed: 'cinnabar', rolled_back: 'neutral', cancelled: 'neutral', rejected: 'neutral',
};
export const APPROVAL_LABEL: Record<string, string> = {
  pending: '待审批', approved: '已通过', rejected: '已拒绝', not_required: '无需审批',
};
export const TERMINAL_STATUSES = ['success', 'failed', 'rolled_back', 'cancelled', 'rejected'];

export const POLICY_MODES = ['approval', 'auto', 'dry_run'] as const;
export const POLICY_MODE_LABEL: Record<string, string> = { approval: '审批后执行', auto: '自动执行', dry_run: '仅演练（dry-run）' };
export const POLICY_MODE_TONE: Record<string, TagTone> = { approval: 'gold', auto: 'cyan', dry_run: 'purple' };

export const ADAPTER_TYPES = ['mock', 'rest', 'webhook', 'ssh_cli', 'command_template'] as const;
export const ADAPTER_LABEL: Record<string, string> = {
  mock: 'Mock 模拟', rest: 'REST API', webhook: 'Webhook', ssh_cli: 'SSH CLI', command_template: '命令模板（HTTP）',
};
export const ADAPTER_TONE: Record<string, TagTone> = { mock: 'neutral', rest: 'cyan', webhook: 'cyan', ssh_cli: 'orange', command_template: 'blue' };

/** 六家重点国产防火墙厂商（展示时置顶，后端仍返回完整矩阵） */
export const REQUIRED_VENDORS = ['h3c', 'huawei_usg', 'dbappsecurity', 'hillstone', 'sangfor_af', 'qianxin'] as const;
export const REQUIRED_VENDOR_SET = new Set<string>(REQUIRED_VENDORS);

export const VENDOR_LABEL_FALLBACK: Record<string, string> = {
  huawei_usg: '华为 USG', sangfor_af: '深信服 NGAF/AF', qianxin: '奇安信网神', hillstone: '山石网科 Hillstone',
  topsec: '天融信', venustech: '启明星辰', nsfocus: '绿盟', h3c: '华三 H3C SecPath', dptech: '迪普科技',
  dbappsecurity: '安恒信息·明御防火墙', generic: '通用 REST/模板适配',
};

export const POLICY_FIELDS = [
  { value: 'severity', label: '严重级别（severity）' }, { value: 'alert_type', label: '告警类型（alert_type）' },
  { value: 'source', label: '告警来源（source）' }, { value: 'engine', label: '检测引擎（engine）' },
  { value: 'src_ip', label: '源 IP（src_ip）' }, { value: 'dst_ip', label: '目的 IP（dst_ip）' },
  { value: 'dst_port', label: '目的端口（dst_port）' }, { value: 'protocol', label: '协议（protocol）' },
  { value: 'kill_chain_phase', label: 'Kill Chain 阶段' }, { value: 'mitre_tactic', label: 'MITRE 战术' },
  { value: 'confidence', label: '置信度（confidence）' }, { value: 'ioc_id', label: 'IOC ID（ioc_id）' },
  { value: 'asset_id', label: '资产 ID（asset_id）' },
] as const;
export const POLICY_OPS = [
  { value: 'eq', label: '等于 (eq)' }, { value: 'ne', label: '不等于 (ne)' }, { value: 'in', label: '在列表中 (in)' },
  { value: 'not_in', label: '不在列表中 (not_in)' }, { value: 'contains', label: '包含 (contains)' },
  { value: 'startswith', label: '前缀 (startswith)' }, { value: 'endswith', label: '后缀 (endswith)' },
  { value: 'gte', label: '大于等于 (gte)' }, { value: 'lte', label: '小于等于 (lte)' },
  { value: 'exists', label: '字段存在 (exists)' },
] as const;
