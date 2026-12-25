// 列表批量操作栏：已选计数 + 批量删除按钮 + 取消选择（与 DataTable 多选配合）
import { Trash2, X } from 'lucide-react';
import { RoleButton } from './common';
import type { Role } from '@/types/api';

export interface BatchDeleteBarProps {
  count: number;
  entityLabel: string;
  onDelete: () => void;
  onClear: () => void;
  minRole?: Role;
  busy?: boolean;
  disabled?: boolean;
  deniedTip?: string;
}

export function BatchDeleteBar({
  count,
  entityLabel,
  onDelete,
  onClear,
  minRole = 'admin',
  busy = false,
  disabled = false,
  deniedTip,
}: BatchDeleteBarProps) {
  if (count <= 0) return null;
  return (
    <div
      className="flex flex-wrap items-center gap-2 border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-cyan-500)_7%,transparent)] px-3 py-2"
      data-testid="batch-delete-bar"
    >
      <span className="text-caption text-ink-2">
        已选 <span className="tj-nums font-mono text-cyan-400">{count}</span> 条{entityLabel}
      </span>
      <RoleButton
        minRole={minRole}
        variant="outline-danger"
        size="sm"
        icon={<Trash2 size={13} />}
        loading={busy}
        disabled={disabled}
        deniedTip={deniedTip ?? `批量删除${entityLabel}需要更高权限`}
        onClick={onDelete}
        data-testid="batch-delete-open"
      >
        批量删除
      </RoleButton>
      <button
        type="button"
        onClick={onClear}
        className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-caption text-ink-3 transition-colors hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
      >
        <X size={12} aria-hidden /> 取消选择
      </button>
    </div>
  );
}
