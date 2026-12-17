import { Link } from 'react-router-dom';
import { ArrowUpCircle, RefreshCw, X } from 'lucide-react';
import { useUpdateNotice } from '@/hooks/useUpdateNotice';
import { cn } from '@/lib/cn';

/** 控制台顶部的新版本提示条：仅在后端确认 update_available 时出现，不自动升级。 */
export function UpdateNoticeBanner() {
  const notice = useUpdateNotice(true);
  if (!notice.available || notice.dismissed || !notice.version) return null;
  return (
    <div
      role="status"
      data-testid="update-notice-banner"
      className="flex min-h-8 shrink-0 flex-wrap items-center justify-center gap-x-2 gap-y-1 border-b border-[color-mix(in_srgb,var(--tj-cyan-500)_28%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_10%,transparent)] px-3 py-1 text-caption text-ink-2"
    >
      <ArrowUpCircle size={13} className="shrink-0 text-cyan-400" aria-hidden />
      <span>
        发现新版本 <span className="font-mono font-semibold text-ink-1">v{notice.version}</span>
        {notice.build ? <span className="ml-1 text-ink-4">({notice.build})</span> : null}，可前往升级中心查看并启动在线升级。
      </span>
      <Link
        to="/system/upgrade"
        className="rounded-sm border border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] px-2 py-0.5 font-medium text-cyan-400 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_16%,transparent)] focus-visible:outline-none"
      >
        查看新版本
      </Link>
      <button
        type="button"
        onClick={() => notice.refresh()}
        className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-ink-3 hover:text-ink-1 focus-visible:outline-none"
        title="立即重新检查新版本"
        aria-label="立即重新检查新版本"
      >
        <RefreshCw size={12} className={cn(notice.refreshing && 'animate-spin')} aria-hidden />
      </button>
      <button
        type="button"
        onClick={notice.dismiss}
        className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-ink-3 hover:text-ink-1 focus-visible:outline-none"
        title={`忽略 v${notice.version} 的提示（版本再次更新时会重新提示）`}
        aria-label="关闭新版本提示"
      >
        <X size={13} aria-hidden />
      </button>
    </div>
  );
}

/** 态势大屏顶栏的新版本角标（不遮挡大屏内容）。 */
export function UpdateNoticeChip() {
  const notice = useUpdateNotice(true);
  if (!notice.available || notice.dismissed || !notice.version) return null;
  return (
    <Link
      to="/system/upgrade"
      data-testid="update-notice-chip"
      title={`发现新版本 v${notice.version}，前往升级中心`}
      className="tj-screen-update-chip inline-flex h-9 shrink-0 items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_50%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_14%,transparent)] px-2.5 text-[12px] font-medium text-cyan-400 transition-colors hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_22%,transparent)] focus-visible:outline-none"
    >
      <ArrowUpCircle size={16} aria-hidden />
      新版本 v{notice.version}
    </Link>
  );
}
