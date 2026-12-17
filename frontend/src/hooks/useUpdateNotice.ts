import { useCallback, useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { systemOpsApi } from '@/api/ops/system';
import type { OnlineUpgradeStatus } from '@/types/system';

/** 新版本提示的后台轮询间隔（后端另有定时自动检查刷新状态缓存）。 */
export const UPDATE_NOTICE_POLL_MS = 5 * 60_000;
export const UPDATE_NOTICE_DISMISS_KEY = 'sulan-ndr.update-notice.dismissed';

export interface UpdateNoticeInfo {
  available: boolean;
  version: string | null;
  build: string | null;
  notes: string | null;
  releaseUrl: string | null;
}

/** 从在线升级状态解析“是否有新版本需要提示”；无法确定或未检查时一律不提示。 */
export function resolveUpdateNotice(status: OnlineUpgradeStatus | null | undefined): UpdateNoticeInfo {
  const latest = status?.latest ?? null;
  const version = typeof latest?.version === 'string' && latest.version.trim() ? latest.version.trim() : null;
  const available = Boolean(status?.update_available === true && version);
  const notes = typeof latest?.release_notes === 'string' && latest.release_notes.trim()
    ? latest.release_notes.trim()
    : typeof latest?.body === 'string' && latest.body.trim()
      ? latest.body.trim()
      : null;
  return {
    available,
    version: available ? version : null,
    build: available && typeof latest?.build === 'string' ? latest.build : null,
    notes,
    releaseUrl: null,
  };
}

export function readDismissedVersion(): string | null {
  try {
    return window.localStorage.getItem(UPDATE_NOTICE_DISMISS_KEY);
  } catch {
    return null;
  }
}

export function writeDismissedVersion(version: string): void {
  try {
    window.localStorage.setItem(UPDATE_NOTICE_DISMISS_KEY, version);
  } catch {
    /* 存储不可用（隐私模式）时仅本次会话隐藏 */
  }
}

export interface UpdateNoticeState extends UpdateNoticeInfo {
  /** 同版本曾被用户关闭提示 */
  dismissed: boolean;
  dismiss: () => void;
  refresh: () => void;
  refreshing: boolean;
}

export function useUpdateNotice(enabled = true): UpdateNoticeState {
  const query = useQuery({
    queryKey: ['system', 'online-upgrade', 'notice'],
    queryFn: ({ signal }) => systemOpsApi.onlineUpgradeStatus({ signal }),
    enabled,
    staleTime: 60_000,
    refetchInterval: enabled ? UPDATE_NOTICE_POLL_MS : false,
    refetchOnWindowFocus: true,
    retry: 1,
  });
  const info = resolveUpdateNotice(query.data);
  const [dismissedVersion, setDismissedVersion] = useState<string | null>(() => readDismissedVersion());
  useEffect(() => {
    if (!info.available) return;
    const stored = readDismissedVersion();
    if (stored !== dismissedVersion) setDismissedVersion(stored);
  }, [info.available, dismissedVersion]);
  const dismiss = useCallback(() => {
    if (!info.version) return;
    writeDismissedVersion(info.version);
    setDismissedVersion(info.version);
  }, [info.version]);
  const refresh = useCallback(() => {
    void query.refetch();
  }, [query]);
  return {
    ...info,
    dismissed: Boolean(info.version && dismissedVersion === info.version),
    dismiss,
    refresh,
    refreshing: query.isFetching,
  };
}
