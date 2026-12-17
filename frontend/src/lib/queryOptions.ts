import { keepPreviousData, type UseQueryOptions } from '@tanstack/react-query';

export type QueryParamValue = string | number | boolean | null | undefined;
export type QueryParams = Record<string, QueryParamValue>;

/** 列表页共享缓存窗口：30s（原默认 10s），返回/切换页时减少重复请求。 */
export const LIST_STALE_MS = 30_000;
/** 后台保留 5min，前进/后退与筛选往返可直接复用缓存。 */
export const LIST_GC_MS = 5 * 60_000;

/**
 * 去掉空值并按 key 排序，消除 now()/可选字段导致的键抖动。
 * 返回的是纯对象，React Query 对对象键按内容哈希，不依赖引用身份。
 */
export function normalizeQueryParams(params: QueryParams): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const key of Object.keys(params).sort()) {
    const value = params[key];
    if (value === undefined || value === null || value === '') continue;
    out[key] = value;
  }
  return out;
}

/**
 * 运营列表页统一查询选项：
 * - 稳定、可复用的 queryKey；
 * - 30s staleTime + 5min gcTime；
 * - 翻页时保留上一页数据，避免表格闪回骨架。
 */
export function listQueryOptions<TData>(
  options: Omit<UseQueryOptions<TData, Error, TData, readonly unknown[]>, 'queryKey'> & {
    queryKey: readonly unknown[];
    params: QueryParams;
  },
): UseQueryOptions<TData, Error, TData, readonly unknown[]> {
  const { queryKey, params, ...rest } = options;
  return {
    staleTime: LIST_STALE_MS,
    ...rest,
    queryKey: [...queryKey, normalizeQueryParams(params)],
    gcTime: LIST_GC_MS,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
  };
}
