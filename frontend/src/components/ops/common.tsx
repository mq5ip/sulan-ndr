// 运营控制台（t16）共用：角色权限门控 / 角色按钮 / 错误横幅
import { forwardRef, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { Banner, Button, Input, Tooltip, type ButtonProps } from '@/components/ui';
import { cn } from '@/lib/cn';
import { useAuthStore } from '@/stores/auth';
import { hasRole, requiredRoleLabel, roleLabel } from '@/lib/permissions';
import type { Role } from '@/types/api';
import { errorMessage } from '@/api/client';

export interface OpsRoleState {
  role: Role | null;
  username: string;
  /** analyst 及以上：可写（告警处置/规则编辑/情报入库/检索保存） */
  canWrite: boolean;
  /** admin：可做删除/特征包激活/情报源与引擎配置 */
  isAdmin: boolean;
}

/** 读取当前登录用户角色并给出常用授权判断（路由级仍由 RequireRole 兜底）。 */
export function useOpsRole(): OpsRoleState {
  const user = useAuthStore((s) => s.user);
  const role = (user?.role ?? null) as Role | null;
  return {
    role,
    username: user?.username ?? '',
    canWrite: hasRole(role, 'analyst'),
    isAdmin: hasRole(role, 'admin'),
  };
}

export function deniedTip(role: Role | null, minRole: Role, action?: string): string {
  return `当前角色 ${roleLabel(role)} 无${action ? `「${action}」` : '此操作'}权限，需要 ${requiredRoleLabel(minRole)} 及以上权限`;
}

export interface RoleButtonProps extends ButtonProps {
  /** 所需最低角色，默认 analyst */
  minRole?: Role;
  /** 无权限时的 tooltip 说明（默认自动生成） */
  deniedTip?: string;
  /** 有权限但被其他条件禁用时，用 Tooltip 展示原因 */
  disabledTip?: string;
  tooltip?: string;
}

/**
 * 带角色门控的 TjButton：无权限时禁用并用 Tooltip 说明所需角色（不隐藏按钮，便于用户理解权限模型）。
 * 仍会执行传入的 onClick，因此调用方无需重复判断权限。
 */
export const RoleButton = forwardRef<HTMLButtonElement, RoleButtonProps>(function RoleButton(
  { minRole = 'analyst', deniedTip: customDenied, disabledTip, tooltip, disabled, ...rest },
  ref,
) {
  const { role } = useOpsRole();
  const allowed = hasRole(role, minRole);
  const tip = !allowed ? customDenied ?? deniedTip(role, minRole) : tooltip;
  const button = <Button ref={ref} disabled={disabled || !allowed} {...rest} />;
  if (!tip) return button;
  return (
    <Tooltip content={tip}>
      <span className="inline-flex" tabIndex={-1}>
        {button}
      </span>
    </Tooltip>
  );
});

export interface OpsErrorBannerProps {
  error: unknown;
  fallback?: string;
  title?: string;
  onRetry?: () => void;
  action?: ReactNode;
}

/** 查询失败时的统一错误横幅（展示 error.code/message/request_id 中的 message + 重试）。 */
export function OpsErrorBanner({ error, fallback = '加载失败', title, onRetry, action }: OpsErrorBannerProps) {
  if (!error) return null;
  const detail = errorMessage(error, fallback);
  const code = (error as { code?: string } | null)?.code;
  return (
    <Banner
      tone="danger"
      action={
        <span className="inline-flex items-center gap-2">
          {action}
          {onRetry ? (
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={onRetry}>
              重试
            </Button>
          ) : null}
        </span>
      }
    >
      {title ? <span className="font-medium">{title}：</span> : null}
      {detail}
      {code ? <span className="ml-2 font-mono text-[11px] opacity-70">{code}</span> : null}
    </Banner>
  );
}

/** 空值占位符（"—"） */
export function Dash() {
  return <span className="text-ink-4">—</span>;
}

/** 数组标签渲染（最多 max 个 + 剩余计数） */
export function TagList({ values, max = 4 }: { values?: (string | null | undefined)[] | null; max?: number }) {
  const list = (values ?? []).filter((v): v is string => Boolean(v));
  if (list.length === 0) return <Dash />;
  const shown = list.slice(0, max);
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {shown.map((v) => (
        <span key={v} className="rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
          {v}
        </span>
      ))}
      {list.length > max ? <span className="text-[11px] text-ink-3">+{list.length - max}</span> : null}
    </span>
  );
}

/** 筛选栏搜索框：输入 350ms 防抖后同步到 URL 查询条件 */
export function FilterSearchInput({
  value,
  onChange,
  placeholder = '搜索…',
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
}) {
  const [text, setText] = useState(value);
  const changeRef = useRef(onChange);
  changeRef.current = onChange;
  useEffect(() => {
    setText(value);
  }, [value]);
  useEffect(() => {
    if (text === value) return;
    const timer = window.setTimeout(() => changeRef.current(text), 350);
    return () => window.clearTimeout(timer);
  }, [text, value]);
  return (
    <div className={cn('relative w-56 max-w-full', className)}>
      <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden />
      <Input
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={placeholder}
        className="pl-8"
        aria-label={placeholder}
        onKeyDown={(e) => {
          if (e.key === 'Enter') changeRef.current(text);
          if (e.key === 'Escape' && text) {
            setText('');
            changeRef.current('');
          }
        }}
      />
    </div>
  );
}
