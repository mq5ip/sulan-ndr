// T47：采集健康真实化 —— 仅消费 GET /health 的 components.capture；无流量/演示/权限不足只降级，不伪装正常。
import { useQuery } from '@tanstack/react-query';
import type { TagTone } from '@/components/ui/Tag';
import type { CaptureHealth, HealthStatus } from '@/types/api';
import { systemApi } from '@/api/system';

/** 采集健康轮询间隔（毫秒） */
export const CAPTURE_HEALTH_INTERVAL_MS = 15_000;
/** 与登录页演示提示共用的公开健康查询键 */
export const CAPTURE_HEALTH_QUERY_KEY = ['public', 'health'] as const;

export type CaptureHealthStatus = 'ready' | 'degraded' | 'unavailable' | 'unknown';

export const CAPTURE_HEALTH_STATUS_LABEL: Record<string, string> = {
  ready: '正常采集',
  degraded: '降级运行',
  unavailable: '不可用',
  unknown: '未知',
};

export const CAPTURE_HEALTH_STATUS_TONE: Record<string, TagTone> = {
  ready: 'ok',
  degraded: 'gold',
  unavailable: 'cinnabar',
  unknown: 'neutral',
};

export const CAPTURE_MODE_LABEL: Record<string, string> = {
  live: '旁路实时采集',
  replay: 'PCAP 回放',
  demo: '演示模式',
  idle: '空闲',
};

/** 页面隐藏时停止轮询，回到前台后按间隔继续（返回值供 React Query refetchInterval 使用）。 */
export function captureHealthRefetchInterval(): number | false {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return false;
  return CAPTURE_HEALTH_INTERVAL_MS;
}

/** 归一化未知/旧版 capture 健康结构：旧版字符串摘要不再当作可判定健康，返回 null。 */
export function normalizeCaptureHealth(raw: unknown): CaptureHealth | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.status !== 'string' || !obj.status) return null;
  const reasons = Array.isArray(obj.degraded_reasons)
    ? obj.degraded_reasons.filter((v): v is string => typeof v === 'string' && v.length > 0)
    : [];
  const capability = obj.capability && typeof obj.capability === 'object' && !Array.isArray(obj.capability)
    ? (obj.capability as CaptureHealth['capability'])
    : null;
  const activeTask = obj.active_task && typeof obj.active_task === 'object' && !Array.isArray(obj.active_task)
    ? (obj.active_task as CaptureHealth['active_task'])
    : null;
  const liveTasks = Array.isArray(obj.live_tasks)
    ? obj.live_tasks.filter((v): v is Record<string, unknown> => Boolean(v) && typeof v === 'object')
    : [];
  return {
    ...obj,
    status: obj.status,
    degraded_reasons: reasons,
    capability,
    active_task: activeTask,
    live_tasks: liveTasks as CaptureHealth['live_tasks'],
  } as CaptureHealth;
}

/**
 * 生效状态：只有 status=ready 且 ready===true 才视为正常；
 * ready 标记缺失或与 status 不一致时按 degraded 处理，避免把降级显示成正常。
 */
export function effectiveCaptureHealthStatus(health: CaptureHealth | null | undefined): CaptureHealthStatus {
  if (!health) return 'unknown';
  if (health.status === 'unavailable') return 'unavailable';
  if (health.status === 'ready') return health.ready === true ? 'ready' : 'degraded';
  if (health.status === 'degraded') return 'degraded';
  return 'unknown';
}

/** 汇总所有原因码（degraded_reasons、reason、capability.reason），保持顺序去重。 */
export function collectCaptureReasons(health: CaptureHealth | null | undefined): string[] {
  if (!health) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (v: unknown) => {
    if (typeof v !== 'string') return;
    const code = v.trim();
    if (!code || seen.has(code)) return;
    seen.add(code);
    out.push(code);
  };
  for (const r of health.degraded_reasons ?? []) push(r);
  push(health.reason);
  push(health.capability?.reason);
  return out;
}

export type CaptureGuideAction =
  | 'create_task'
  | 'check_permissions'
  | 'check_mirror'
  | 'disable_demo'
  | 'restart_task'
  | 'service_logs'
  | 'use_replay'
  | 'none';

export interface CaptureReasonGuide {
  code: string;
  label: string;
  advice: string;
  action: CaptureGuideAction;
}

/** T47 reason 码 → 中文含义与处置指引（未知码保留原码并提示查看日志）。 */
export const CAPTURE_REASON_GUIDE: Record<string, CaptureReasonGuide> = {
  no_live_task: {
    code: 'no_live_task',
    label: '未运行实时采集任务',
    advice: '创建并启动一个旁路实时（live）采集任务；如需解析验证也可使用 PCAP 回放或演示模式。',
    action: 'create_task',
  },
  live_task_not_running: {
    code: 'live_task_not_running',
    label: '实时采集任务未运行',
    advice: '启动待处理的实时任务，或恢复已暂停/停止的任务。',
    action: 'create_task',
  },
  live_task_paused: {
    code: 'live_task_paused',
    label: '实时采集任务已暂停',
    advice: '在采集任务中恢复或重新启动该任务。',
    action: 'create_task',
  },
  live_task_failed: {
    code: 'live_task_failed',
    label: '实时采集任务已失败',
    advice: '查看任务最后错误，修正网卡、BPF 过滤或抓包权限后重新启动。',
    action: 'create_task',
  },
  live_task_pending: {
    code: 'live_task_pending',
    label: '实时采集任务待启动',
    advice: '启动待处理的实时采集任务。',
    action: 'create_task',
  },
  live_task_stopped: {
    code: 'live_task_stopped',
    label: '实时采集任务已停止',
    advice: '重新启动实时采集任务。',
    action: 'create_task',
  },
  live_task_completed: {
    code: 'live_task_completed',
    label: '实时采集任务已结束',
    advice: '如需持续采集，请新建或重新启动实时任务。',
    action: 'create_task',
  },
  live_task_simulated: {
    code: 'live_task_simulated',
    label: '实时任务处于模拟执行',
    advice: '当前任务不执行真实抓包；请在具备抓包权限的 Linux 主机上创建真实实时采集任务。',
    action: 'create_task',
  },
  non_linux_platform: {
    code: 'non_linux_platform',
    label: '当前平台不支持 AF_PACKET 实时抓包',
    advice: '仅 Linux 支持旁路实时抓包；当前环境可使用 PCAP 回放或演示模式验证解析链路。',
    action: 'use_replay',
  },
  no_raw_socket_permission: {
    code: 'no_raw_socket_permission',
    label: '缺少原始套接字抓包权限',
    advice: '检查 systemd 服务权限：以具备 CAP_NET_RAW 能力的用户运行（如 AmbientCapabilities=CAP_NET_RAW 或 root），修改后重启服务。',
    action: 'check_permissions',
  },
  probe_error: {
    code: 'probe_error',
    label: '抓包能力探测失败',
    advice: '检查后端服务日志与网卡/权限状态后重试。',
    action: 'service_logs',
  },
  demo_mode: {
    code: 'demo_mode',
    label: '演示模式已启用',
    advice: '演示模式下不执行真实旁路抓包；如需真实采集，请关闭 NDR_DEMO_MODE 并重启服务。',
    action: 'disable_demo',
  },
  runner_not_running: {
    code: 'runner_not_running',
    label: '采集运行器未存活',
    advice: '停止后重新启动采集任务；若仍失败请检查后端采集服务日志。',
    action: 'restart_task',
  },
  awaiting_packets: {
    code: 'awaiting_packets',
    label: '尚未收到镜像流量包',
    advice: '检查镜像流量接线、交换机镜像口、网卡是否启用及混杂模式、BPF 过滤条件是否过窄。',
    action: 'check_mirror',
  },
  packets_stale: {
    code: 'packets_stale',
    label: '超过时间窗未收到新流量包',
    advice: '检查镜像流量是否中断、网卡链路状态、BPF 过滤与上游流量是否仍经过镜像口。',
    action: 'check_mirror',
  },
  health_error: {
    code: 'health_error',
    label: '采集健康检查异常',
    advice: '后端采集健康检查失败；请检查服务日志并刷新重试。',
    action: 'service_logs',
  },
  capability_unavailable: {
    code: 'capability_unavailable',
    label: '抓包能力不可用',
    advice: '检查网卡/原始套接字权限与平台支持情况；也可使用 PCAP 回放或演示模式。',
    action: 'check_permissions',
  },
};

export type CaptureUiEdition = 'release' | 'standard';

function applyCaptureEditionCopy(guide: CaptureReasonGuide, edition: CaptureUiEdition): CaptureReasonGuide {
  if (edition !== 'release') return guide;
  switch (guide.code) {
    case 'no_live_task':
      return { ...guide, advice: '创建并启动一个旁路实时（live）采集任务；如需解析验证也可使用 PCAP 回放。' };
    case 'non_linux_platform':
      return { ...guide, advice: '仅 Linux 支持旁路实时抓包；当前环境可使用 PCAP 回放验证解析链路。' };
    case 'capability_unavailable':
      return { ...guide, advice: '检查网卡/原始套接字权限与平台支持情况；也可使用 PCAP 回放。' };
    default:
      return guide;
  }
}

export function describeCaptureReason(code: string, edition: CaptureUiEdition = 'standard'): CaptureReasonGuide {
  const guide = CAPTURE_REASON_GUIDE[code];
  if (guide) return applyCaptureEditionCopy(guide, edition);
  return {
    code,
    label: code,
    advice: '请查看后端采集健康说明与采集服务日志，必要时刷新重试。',
    action: 'service_logs',
  };
}

/** 根据健康对象生成降级原因与处置指引（正常时返回空数组）。 */
export function captureHealthGuidance(health: CaptureHealth | null | undefined, edition: CaptureUiEdition = 'standard'): CaptureReasonGuide[] {
  if (!health) return [];
  const status = effectiveCaptureHealthStatus(health);
  if (status === 'ready') return [];
  const out: CaptureReasonGuide[] = [];
  const seen = new Set<string>();
  for (const code of collectCaptureReasons(health)) {
    if (seen.has(code)) continue;
    if (edition === 'release' && code === 'demo_mode') continue;
    seen.add(code);
    out.push(describeCaptureReason(code, edition));
  }
  if (health.capability && health.capability.available === false && !seen.has('capability_unavailable')) {
    const hasCapabilityReason = typeof health.capability.reason === 'string' && seen.has(health.capability.reason);
    if (!hasCapabilityReason) {
      out.push(describeCaptureReason('capability_unavailable', edition));
      seen.add('capability_unavailable');
    }
  }
  if (out.length === 0) {
    out.push({
      code: 'degraded',
      label: status === 'unavailable' ? '采集服务不可用' : '采集健康降级',
      advice: health.note || '请检查采集任务、网卡权限、镜像流量与后端日志。',
      action: 'check_mirror',
    });
  }
  return out;
}

/** 是否有创建任务类处置动作 */
export function guidanceHasAction(guides: CaptureReasonGuide[], action: CaptureGuideAction): boolean {
  return guides.some((g) => g.action === action);
}

/** 公开 /health 轮询：15 秒；页面隐藏暂停；保留上次成功快照（React Query data 不因失败清空）。 */
export function useCaptureHealth() {
  return useQuery<HealthStatus>({
    queryKey: CAPTURE_HEALTH_QUERY_KEY,
    queryFn: () => systemApi.health(),
    refetchInterval: captureHealthRefetchInterval,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    staleTime: 5_000,
    retry: 1,
  });
}

/** 从 /health 响应中提取并归一化 components.capture */
export function captureHealthFromStatus(status: HealthStatus | undefined): CaptureHealth | null {
  return normalizeCaptureHealth(status?.components?.capture);
}
