import type { ReactNode } from 'react';
import { TriangleAlert } from 'lucide-react';
import { cn } from '@/lib/cn';
import { Modal } from './Modal';
import { Button } from './Button';

export interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** 例："确认隔离主机？"（动宾结构，由调用方给出完整标题） */
  title: ReactNode;
  /** 操作对象（主机名 / 服务名 / 规则名） */
  target?: ReactNode;
  /** 影响说明条目（真实/模拟、目标、设备…） */
  impact?: ReactNode;
  children?: ReactNode;
  /** 确认按钮动词，如 "隔离主机"（不要写"确定"） */
  confirmLabel: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  loading?: boolean;
  error?: string | null;
  onConfirm: () => void;
}

/** TjConfirmDialog：危险操作二次确认，红色影响清单 + 动词按钮 */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  target,
  impact,
  children,
  confirmLabel,
  cancelLabel = '取消',
  tone = 'danger',
  loading = false,
  error,
  onConfirm,
}: ConfirmDialogProps) {
  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!loading) onOpenChange(next);
      }}
      title={title}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={loading}>
            {cancelLabel}
          </Button>
          <Button variant={tone === 'danger' ? 'danger' : 'primary'} loading={loading} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {target ? (
          <div className="rounded-md border border-line-1 bg-bg-2 px-3 py-2">
            <div className="text-caption text-ink-3">操作对象</div>
            <div className="mt-0.5 break-all font-mono text-body text-ink-1">{target}</div>
          </div>
        ) : null}
        {impact ? (
          Array.isArray(impact) ? (
            <ul className="flex flex-col gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_25%,transparent)] bg-cinnabar-soft px-3 py-2.5">
              {(impact as ReactNode[]).map((line, i) => (
                <li key={i} className="flex items-start gap-2 text-small text-cinnabar-400">
                  <TriangleAlert size={13} className="mt-0.5 shrink-0" aria-hidden />
                  <span className="min-w-0 break-words leading-5">{line}</span>
                </li>
              ))}
            </ul>
          ) : (
            <div className={cn('rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_25%,transparent)] bg-cinnabar-soft px-3 py-2.5 text-small text-cinnabar-400')}>{impact}</div>
          )
        ) : null}
        {children}
        {error ? (
          <p role="alert" className="rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-danger)_12%,transparent)] px-3 py-2 text-small text-cinnabar-400">
            {error}
          </p>
        ) : null}
      </div>
    </Modal>
  );
}
