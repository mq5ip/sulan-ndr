import { describe, expect, it } from 'vitest';
import { LIST_GC_MS, LIST_STALE_MS, listQueryOptions, normalizeQueryParams } from './queryOptions';

describe('列表查询缓存键归一化', () => {
  it('丢弃 undefined/null/空串并按 key 排序', () => {
    expect(normalizeQueryParams({ b: 2, q: '', a: 'x', empty: undefined, nil: null })).toEqual({ a: 'x', b: 2 });
  });

  it('字段顺序无关；真实值变化则键变化', () => {
    const a = normalizeQueryParams({ page: 2, q: 'c2', severity: 'high' });
    const b = normalizeQueryParams({ severity: 'high', page: 2, q: 'c2' });
    expect(a).toEqual(b);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(JSON.stringify(a)).not.toBe(JSON.stringify(normalizeQueryParams({ page: 3, q: 'c2', severity: 'high' })));
  });

  it('listQueryOptions 提供 30s staleTime / 5min gcTime 与稳定键', () => {
    const queryFn = () => Promise.resolve({ items: [] });
    const a = listQueryOptions({ queryKey: ['ops', 'alerts', 'list'], params: { page: 1, q: '' }, queryFn });
    const b = listQueryOptions({ queryKey: ['ops', 'alerts', 'list'], params: { q: undefined, page: 1 }, queryFn });
    expect(a.staleTime).toBe(LIST_STALE_MS);
    expect(a.gcTime).toBe(LIST_GC_MS);
    expect(a.refetchOnWindowFocus).toBe(false);
    expect(typeof a.placeholderData).toBe('function');
    expect(JSON.stringify(a.queryKey)).toBe(JSON.stringify(b.queryKey));
  });

  it('允许调用方覆盖 enabled/staleTime，且不影响归一化键', () => {
    const options = listQueryOptions({
      queryKey: ['ops', 'search', 'result'],
      params: { q: 'dns', page: 1 },
      queryFn: () => Promise.resolve([]),
      enabled: false,
      staleTime: 15_000,
    });
    expect(options.enabled).toBe(false);
    expect(options.staleTime).toBe(15_000);
    expect(JSON.stringify(options.queryKey)).toBe(JSON.stringify(['ops', 'search', 'result', { page: 1, q: 'dns' }]));
  });
});
