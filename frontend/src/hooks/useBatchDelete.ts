// 列表批量删除：勾选集合 + 二次确认对话框 + 删除结果汇总（缺失/跳过项提示）
import { useCallback, useMemo, useState } from 'react';
import type { BatchDeleteResult } from '@/types/api';
import { errorMessage } from '@/api/client';
import { toast } from '@/stores/toast';

export interface BatchDeleteOutcome {
  deleted: number;
  skipped: number;
  missing: number;
  deletedEntries?: number;
}

export function summarizeBatchDelete(res: BatchDeleteResult): BatchDeleteOutcome {
  return {
    deleted: Number(res?.deleted ?? 0),
    skipped: Array.isArray(res?.skipped) ? res.skipped.length : 0,
    missing: Array.isArray(res?.missing_ids) ? res.missing_ids.length : 0,
    deletedEntries: typeof res?.deleted_entries === 'number' ? res.deleted_entries : undefined,
  };
}

export interface UseBatchDeleteOptions {
  /** 执行后端批量删除（ids 为正整数数组） */
  remove: (ids: number[]) => Promise<BatchDeleteResult>;
  /** 删除成功后的刷新回调（通常 invalidate 查询） */
  onDeleted: () => void;
  /** 实体名称（用于提示文案，如“资产”“报告”） */
  entityLabel: string;
}

export function useBatchDelete({ remove, onDeleted, entityLabel }: UseBatchDeleteOptions) {
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ids = useMemo(
    () => [...selected].map((k) => Number(k)).filter((n) => Number.isInteger(n) && n > 0),
    [selected],
  );
  const count = ids.length;
  const clear = useCallback(() => setSelected(new Set()), []);
  const ask = useCallback(() => {
    if (ids.length === 0) {
      toast.info(`请先勾选需要删除的${entityLabel}`);
      return;
    }
    setError(null);
    setOpen(true);
  }, [ids.length, entityLabel]);
  const cancel = useCallback(() => {
    if (busy) return;
    setOpen(false);
    setError(null);
  }, [busy]);
  const confirm = useCallback(async () => {
    if (ids.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const res = await remove(ids);
      const s = summarizeBatchDelete(res);
      const extra: string[] = [];
      if (s.skipped > 0) extra.push(`跳过 ${s.skipped} 条（被引用或状态不允许）`);
      if (s.missing > 0) extra.push(`${s.missing} 条不存在`);
      if (s.deletedEntries) extra.push(`同时清理 ${s.deletedEntries} 条从属记录`);
      const suffix = extra.length ? `；${extra.join('，')}` : '';
      if (s.deleted > 0) toast.success(`已删除 ${s.deleted} 条${entityLabel}${suffix}`);
      else toast.warning(`未删除任何${entityLabel}${suffix}`);
      setOpen(false);
      clear();
      onDeleted();
    } catch (e) {
      const msg = errorMessage(e, `批量删除${entityLabel}失败`);
      setError(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  }, [ids, remove, onDeleted, entityLabel, clear]);
  return { selected, setSelected, ids, count, open, busy, error, ask, cancel, confirm, clear };
}
