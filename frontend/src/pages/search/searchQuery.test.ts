import { describe, expect, it } from 'vitest';
import { hasSearchCriteria, searchResultQueryEnabled, type SearchCriteria } from './searchQuery';

function state(overrides: Partial<SearchCriteria> = {}): SearchCriteria {
  return {
    q: '',
    start: '2026-12-16T00:00:00Z',
    end: '2026-12-17T00:00:00Z',
    filters: {},
    ...overrides,
  };
}

describe('检索查询门控', () => {
  it('默认 24h 但无关键字/过滤条件时不启用检索（避免全量扫描）', () => {
    expect(hasSearchCriteria(state())).toBe(false);
    expect(searchResultQueryEnabled(state())).toBe(false);
  });

  it('关键字或任意过滤条件均可启用检索', () => {
    expect(searchResultQueryEnabled(state({ q: '  c2  ' }))).toBe(true);
    expect(searchResultQueryEnabled(state({ filters: { src_ip: '10.0.0.1', protocol: '' } }))).toBe(true);
  });

  it('时间范围无效/缺失时始终不启用', () => {
    expect(searchResultQueryEnabled(state({ start: '' }))).toBe(false);
    expect(searchResultQueryEnabled(state({ end: 'bad-date' }))).toBe(false);
    expect(searchResultQueryEnabled(state({ start: '2026-12-18T00:00:00Z', q: 'x' }))).toBe(false);
  });
});
