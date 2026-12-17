import type { CSSProperties } from 'react';
import { cn } from '@/lib/cn';

export type StatusTone = 'ok' | 'cyan' | 'warn' | 'danger' | 'neutral' | 'simulated';

const TONE_VAR: Record<StatusTone, string> = {
  ok: '--tj-ok',
  cyan: '--tj-cyan-500',
  warn: '--tj-warn',
  danger: '--tj-danger',
  neutral: '--tj-text-3',
  simulated: '--tj-simulated',
};

export const STATUS_TONE: Record<string, StatusTone> = {
  // 告警
  new: 'danger',
  acknowledged: 'cyan',
  investigating: 'cyan',
  resolved: 'ok',
  closed: 'neutral',
  false_positive: 'neutral',
  // 事件
  open: 'warn',
  contained: 'warn',
  // 通用
  pending: 'warn',
  pending_approval: 'warn',
  queued: 'cyan',
  spoken: 'ok',
  suppressed: 'simulated',
  expired: 'neutral',
  approved: 'ok',
  rejected: 'danger',
  running: 'cyan',
  executing: 'cyan',
  success: 'ok',
  succeeded: 'ok',
  failed: 'danger',
  error: 'danger',
  online: 'ok',
  offline: 'danger',
  degraded: 'warn',
  active: 'ok',
  inactive: 'neutral',
  enabled: 'ok',
  disabled: 'neutral',
  delivered: 'ok',
  sent: 'ok',
  simulated: 'simulated',
  dry_run: 'simulated',
  rolled_back: 'neutral',
  cancelled: 'neutral',
  completed: 'ok',
  stopped: 'neutral',
  merged: 'neutral',
  unknown: 'neutral',
  ignored: 'neutral',
  partial: 'warn',
};

export const STATUS_LABEL: Record<string, string> = {
  // 告警
  new: '新建',
  acknowledged: '已确认',
  investigating: '调查中',
  resolved: '已解决',
  closed: '已关闭',
  false_positive: '误报',
  // 事件
  open: '待处置',
  contained: '已遏制',
  // 通用
  pending: '待处理',
  pending_approval: '待审批',
  queued: '排队中',
  spoken: '已播报',
  suppressed: '已静默',
  expired: '已过期',
  approved: '已批准',
  rejected: '已拒绝',
  running: '运行中',
  executing: '执行中',
  success: '成功',
  succeeded: '成功',
  failed: '失败',
  error: '异常',
  online: '在线',
  offline: '离线',
  degraded: '降级',
  active: '活跃',
  inactive: '停用',
  enabled: '已启用',
  disabled: '已禁用',
  delivered: '已送达',
  sent: '已发送',
  simulated: '模拟执行',
  dry_run: '演练',
  rolled_back: '已回滚',
  cancelled: '已取消',
  completed: '已完成',
  stopped: '已停止',
  merged: '已合并',
  unknown: '未知',
  ignored: '已忽略',
  partial: '部分完成',
};

/** 入参声明为 unknown：后端状态字段类型漂移时回落「未知/neutral」，不让 .toLowerCase 抛错。 */
export function statusLabel(status: unknown): string {
  if (typeof status !== 'string' || !status) return '未知';
  return STATUS_LABEL[status.toLowerCase()] ?? status;
}

export function statusTone(status: unknown): StatusTone {
  if (typeof status !== 'string' || !status) return 'neutral';
  return STATUS_TONE[status.toLowerCase()] ?? 'neutral';
}

export interface StatusPillProps {
  status: string | null | undefined;
  /** 覆盖默认中文文案 */
  label?: string;
  /** 覆盖默认色调 */
  tone?: StatusTone;
  size?: 'sm' | 'md';
  withDot?: boolean;
  className?: string;
  /** 悬停提示（例如原始状态值） */
  title?: string;
}

/** StatusPill：告警/事件/动作/投递/探针状态统一小色点 + 文案 */
export function StatusPill({ status, label, tone, size = 'sm', withDot = true, className, title }: StatusPillProps) {
  const t = tone ?? statusTone(status);
  const text = label ?? statusLabel(status);
  return (
    <span
      title={title ?? `状态：${text}${typeof status === 'string' && status ? `（${status}）` : ''}`}
      style={{ '--st': `var(${TONE_VAR[t]})` } as CSSProperties}
      className={cn(
        'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap font-medium text-[color:var(--st)]',
        size === 'sm' ? 'text-small' : 'text-body',
        className,
      )}
    >
      {withDot ? (
        <span
          className={cn('h-1.5 w-1.5 shrink-0 rounded-full bg-[color:var(--st)]', t === 'warn' && 'animate-dot-pulse')}
          aria-hidden
        />
      ) : null}
      {text}
    </span>
  );
}
