// 采集取证页面共用：标签映射与表单辅助函数
import type { TagTone } from '@/components/ui/Tag';
import { ApiError } from '@/api/client';

export const TASK_STATUS_LABEL: Record<string, string> = {
  pending: '待启动',
  running: '采集中',
  paused: '已暂停',
  completed: '已完成',
  stopped: '已停止',
  failed: '失败',
};

export const TASK_STATUS_TONE: Record<string, TagTone> = {
  pending: 'neutral',
  running: 'cyan',
  paused: 'gold',
  completed: 'ok',
  stopped: 'neutral',
  failed: 'cinnabar',
};

export const TASK_MODE_LABEL: Record<string, string> = {
  live: '旁路实时采集',
  replay: 'PCAP 回放',
  demo: '演示模式',
};

export const PROTOCOL_FLAG_LABEL: Record<string, string> = {
  dns_tunneling: 'DNS 隧道',
  dga: 'DGA 域名',
  suspicious_tld: '可疑 TLD',
  long_query: '超长查询',
  nxdomain_flood: 'NXDOMAIN 洪水',
  high_entropy: '高熵域名',
};

export const AV_VERDICT_LABEL: Record<string, string> = {
  malicious: '恶意',
  suspicious: '可疑',
  clean: '安全',
  unknown: '未知',
  unscanned: '未扫描',
};

export const AV_VERDICT_TONE: Record<string, TagTone> = {
  malicious: 'cinnabar',
  suspicious: 'gold',
  clean: 'ok',
  unknown: 'neutral',
  unscanned: 'neutral',
};

export const FILE_RISK_FLAG_LABEL: Record<string, string> = {
  self_signed: '自签名证书',
  expired_cert: '证书已过期',
  weak_cipher: '弱加密套件',
  deprecated_tls: '旧版 TLS',
  suspicious_ja3: '可疑 JA3',
  no_sni: '缺少 SNI',
};

/** 最近 N 小时的时间范围（ISO UTC）；默认最近 7 天 */
export function recentRangeIso(hours = 24 * 7, now: Date = new Date()): { start: string; end: string } {
  const start = new Date(now.getTime() - hours * 3_600_000);
  return { start: start.toISOString(), end: now.toISOString() };
}

export function taskProgressText(task: { packets_captured?: number | null; bytes_captured?: number | null; packet_limit?: number | null }): string {
  const packets = Number(task.packets_captured ?? 0);
  const limit = task.packet_limit != null ? Number(task.packet_limit) : null;
  return limit && limit > 0 ? `${packets} / ${limit}` : String(packets);
}

export function shortSha(value: string | null | undefined, head = 12): string {
  if (!value) return '—';
  return value.length > head ? `${value.slice(0, head)}…` : value;
}

export function errorDetail(error: unknown, fallback = '操作失败'): string {
  if (error && typeof error === 'object' && 'message' in error) {
    const msg = (error as { message?: unknown }).message;
    if (typeof msg === 'string' && msg) return msg;
  }
  return fallback;
}

// ---------- 会话方向 / 应用协议显示标签（避免界面直接显示英文枚举或“未知”） ----------

export const FLOW_DIRECTION_LABEL: Record<string, string> = {
  outbound: '出站',
  inbound: '入站',
  internal: '内网',
  external: '外部',
  lateral: '横向',
  unknown: '未分类',
};

export function flowDirectionLabel(value: string | null | undefined): string {
  const key = String(value ?? '').trim().toLowerCase();
  if (!key) return '—';
  return FLOW_DIRECTION_LABEL[key] ?? key;
}

export function flowAppProtocolLabel(value: string | null | undefined): string {
  const raw = String(value ?? '').trim();
  if (!raw) return '—';
  if (raw.toLowerCase() === 'unknown') return '未识别';
  return raw;
}

// ---------- T47：采集任务重启策略 / 自动启动 / 422 字段错误 ----------

export type RestartPolicy = 'none' | 'on_boot';

export const RESTART_POLICY_LABEL: Record<string, string> = {
  none: '不自动恢复',
  on_boot: '随服务启动自动恢复',
};

export const RESTART_POLICY_TONE: Record<string, TagTone> = {
  none: 'neutral',
  on_boot: 'gold',
};

/** 后端重启策略只接受 none / on_boot；未知值按 none 处理（API 读取回退）。 */
export function normalizeRestartPolicy(value: unknown): RestartPolicy {
  return value === 'on_boot' ? 'on_boot' : 'none';
}

/** 列表/标签用短文案 */
export function restartPolicyShort(value: unknown): string {
  return normalizeRestartPolicy(value) === 'on_boot' ? '随服务恢复' : '不自动恢复';
}

/** 详情/表单用带枚举值文案 */
export function restartPolicyLabel(value: unknown): string {
  const p = normalizeRestartPolicy(value);
  return `${RESTART_POLICY_LABEL[p]}（${p}）`;
}

/**
 * 后端在创建任务时推导的默认重启策略（T47）：
 * live 且非模拟、auto_start 为真 → on_boot；其余 → none。
 * 前端创建表单的「默认」选项提示以此为准；模拟判定只有后端知道，因此仅作提示。
 */
export function defaultRestartPolicy(mode: string, autoStart: boolean): RestartPolicy {
  return mode === 'live' && autoStart ? 'on_boot' : 'none';
}

/** 活跃状态（pending/running/paused）下后端仅允许 PATCH restart_policy。 */
export function isTaskActiveStatus(status: unknown): boolean {
  return status === 'pending' || status === 'running' || status === 'paused';
}

/** 表单字段错误：统一从 ApiError.fieldErrors 或 details 数组读取。 */
export function extractTaskFieldErrors(error: unknown): Record<string, string> {
  if (error instanceof ApiError) return error.fieldErrors;
  if (error && typeof error === 'object' && 'fieldErrors' in error) {
    const fe = (error as { fieldErrors?: unknown }).fieldErrors;
    if (fe && typeof fe === 'object') {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(fe as Record<string, unknown>)) {
        if (typeof v === 'string' && v) out[k] = v;
      }
      return out;
    }
  }
  return {};
}
