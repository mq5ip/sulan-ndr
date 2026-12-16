import { useEffect } from 'react';
import { CheckCircle2, Info, TriangleAlert, X, XCircle } from 'lucide-react';
import { cn } from '@/lib/cn';
import { useToastStore, type ToastItem, type ToastKind } from '@/stores/toast';

const KIND_STYLE: Record<ToastKind, { border: string; icon: React.ReactNode; text: string }> = {
  success: { border: 'border-l-ok', icon: <CheckCircle2 size={16} className="text-ok" aria-hidden />, text: 'text-ink-1' },
  error: { border: 'border-l-cinnabar-500', icon: <XCircle size={16} className="text-cinnabar-500" aria-hidden />, text: 'text-ink-1' },
  info: { border: 'border-l-cyan-500', icon: <Info size={16} className="text-cyan-400" aria-hidden />, text: 'text-ink-1' },
  warning: { border: 'border-l-gold-500', icon: <TriangleAlert size={16} className="text-gold-500" aria-hidden />, text: 'text-ink-1' },
};

function ToastCard({ item }: { item: ToastItem }) {
  const dismiss = useToastStore((s) => s.dismiss);
  const meta = KIND_STYLE[item.kind];

  useEffect(() => {
    if (item.duration == null) return;
    const timer = setTimeout(() => dismiss(item.id), item.duration);
    return () => clearTimeout(timer);
  }, [item.id, item.duration, dismiss]);

  return (
    <div
      role={item.kind === 'error' || item.kind === 'warning' ? 'alert' : 'status'}
      className={cn(
        'tj-glass pointer-events-auto flex w-full items-start gap-2.5 rounded-md border-l-2 p-3 shadow-overlay animate-tj-fade-in-right',
        meta.border,
      )}
    >
      <span className="mt-0.5 shrink-0">{meta.icon}</span>
      <div className="min-w-0 flex-1">
        {item.title ? <div className={cn('text-body font-medium', meta.text)}>{item.title}</div> : null}
        <div className={cn('break-words text-small leading-5', item.title ? 'mt-0.5 text-ink-2' : meta.text)}>{item.message}</div>
      </div>
      <button
        type="button"
        aria-label="关闭通知"
        onClick={() => dismiss(item.id)}
        className="-mr-1 -mt-1 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1"
      >
        <X size={13} aria-hidden />
      </button>
    </div>
  );
}

/** TjToast 容器：右上角（顶栏下方），自动消失；错误常驻需手动关闭 */
export function Toaster() {
  const toasts = useToastStore((s) => s.toasts);
  return (
    <div
      aria-live="polite"
      aria-label="通知"
      className="pointer-events-none fixed right-4 top-16 z-toast flex w-[360px] max-w-[calc(100vw-32px)] flex-col gap-2"
    >
      {toasts.map((item) => (
        <ToastCard key={item.id} item={item} />
      ))}
    </div>
  );
}
