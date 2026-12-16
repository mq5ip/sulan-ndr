// 列表页 URL 状态（t16 运营控制台共用）
// - 过滤条件、分页（page/page_size）、排序（sort）全部同步到 URL query（replace）
// - 非默认过滤条件写入 URL；过滤条件变更时自动回到第 1 页
// - query 字段可直接作为 API 查询参数（省略空值）
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { SortingState } from '@tanstack/react-table';

export const PAGE_SIZE_OPTIONS = [20, 50, 100, 200] as const;
const DEFAULT_PAGE_SIZE = 20;

export interface UseListQueryResult<T extends Record<string, string>> {
  filters: T;
  page: number;
  pageSize: number;
  sort: string;
  /** 非默认过滤条件数量（用于"重置筛选 (N)"） */
  activeCount: number;
  query: Record<string, string | number>;
  setFilter: (key: keyof T & string, value: string) => void;
  patchFilters: (patch: Partial<T>) => void;
  setPage: (page: number) => void;
  setPageSize: (size: number) => void;
  setSort: (sort: string) => void;
  reset: () => void;
  /** 把当前 sort 字符串映射为 TanStack SortingState */
  sorting: SortingState;
  /** 生成 DataTable onSortingChange 处理器：字段映射表 columnId → API sort 字段 */
  makeSortHandler: (sortFields: Record<string, string>) => (next: SortingState) => void;
}

function parsePositiveInt(raw: string | null, fallback: number, min = 1, max = Infinity): number {
  const n = Number.parseInt(raw ?? '', 10);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(max, n);
}

export function useListQuery<T extends Record<string, string>>(
  defaults: T,
  options: { defaultSort?: string; pageSize?: number; defaultPageSize?: number; sortFieldMap?: Record<string, string> } = {},
): UseListQueryResult<T> {
  const defaultSort = options.defaultSort ?? '';
  const defaultPageSize = options.defaultPageSize ?? options.pageSize ?? DEFAULT_PAGE_SIZE;
  const [params, setParams] = useSearchParams();

  const filters = useMemo(() => {
    const out = { ...defaults };
    for (const key of Object.keys(defaults) as (keyof T & string)[]) {
      const v = params.get(key);
      if (v !== null) out[key] = v as T[keyof T & string];
    }
    return out;
  }, [defaults, params]);

  const page = parsePositiveInt(params.get('page'), 1, 1, 100000);
  const pageSize = parsePositiveInt(params.get('page_size'), defaultPageSize, 1, 200);
  const sort = params.get('sort') ?? defaultSort;

  const activeCount = useMemo(() => {
    let n = 0;
    for (const key of Object.keys(defaults) as (keyof T & string)[]) {
      if (filters[key] !== defaults[key]) n += 1;
    }
    return n;
  }, [defaults, filters]);

  const query = useMemo(() => {
    const q: Record<string, string | number> = {};
    for (const key of Object.keys(filters) as (keyof T & string)[]) {
      const v = filters[key];
      if (v !== '') q[key] = v;
    }
    q.page = page;
    q.page_size = pageSize;
    if (sort) q.sort = sort;
    return q;
  }, [filters, page, pageSize, sort]);

  const mutate = useCallback(
    (fn: (p: URLSearchParams) => void, opts?: { keepPage?: boolean }) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          fn(p);
          if (!opts?.keepPage) p.delete('page');
          return p;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  const setFilter = useCallback(
    (key: keyof T & string, value: string) => {
      mutate((p) => {
        if (value === '' || value === (defaults[key] ?? '')) p.delete(key);
        else p.set(key, value);
      });
    },
    [defaults, mutate],
  );

  const patchFilters = useCallback(
    (patch: Partial<T>) => {
      mutate((p) => {
        for (const key of Object.keys(patch) as (keyof T & string)[]) {
          const value = patch[key];
          if (value === undefined) continue;
          if (value === '' || value === (defaults[key] ?? '')) p.delete(key);
          else p.set(key, String(value));
        }
      });
    },
    [defaults, mutate],
  );

  const setPage = useCallback(
    (next: number) => {
      mutate((p) => {
        if (next <= 1) p.delete('page');
        else p.set('page', String(Math.floor(next)));
      }, { keepPage: true });
    },
    [mutate],
  );

  const setPageSize = useCallback(
    (next: number) => {
      const size = Math.max(1, Math.min(200, Math.floor(next)));
      mutate((p) => {
        if (size === defaultPageSize) p.delete('page_size');
        else p.set('page_size', String(size));
      });
    },
    [defaultPageSize, mutate],
  );

  const setSort = useCallback(
    (next: string) => {
      mutate((p) => {
        if (!next || next === defaultSort) p.delete('sort');
        else p.set('sort', next);
      });
    },
    [defaultSort, mutate],
  );

  const reset = useCallback(() => {
    setParams(
      (prev) => {
        const p = new URLSearchParams(prev);
        for (const key of Object.keys(defaults)) p.delete(key);
        p.delete('page');
        return p;
      },
      { replace: true },
    );
  }, [defaults, setParams]);

  const sortFieldMap = options.sortFieldMap;
  const sorting = useMemo<SortingState>(() => {
    if (!sort || !sortFieldMap) return [];
    const desc = sort.startsWith('-');
    const field = desc ? sort.slice(1) : sort;
    const col = Object.entries(sortFieldMap).find(([, f]) => f === field)?.[0];
    return col ? [{ id: col, desc }] : [];
  }, [sort, sortFieldMap]);

  const makeSortHandler = useCallback(
    (map: Record<string, string>) => (next: SortingState) => {
      const first = next[0];
      if (!first || !map[first.id]) {
        setSort(defaultSort);
        return;
      }
      const field = map[first.id];
      setSort((first.desc ? '-' : '') + field);
    },
    [defaultSort, setSort],
  );

  return {
    filters,
    page,
    pageSize,
    sort,
    activeCount,
    query,
    setFilter,
    patchFilters,
    setPage,
    setPageSize,
    setSort,
    reset,
    sorting,
    makeSortHandler,
  };
}

/** 防抖值：输入类过滤条件用它延迟写入 URL / 触发查询 */
export function useDebouncedValue<T>(value: T, delay = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}
