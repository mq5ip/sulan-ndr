/** 仅时间范围不构成检索条件：空条件不能触发前导通配符全表扫描（T81 §2.3）。 */
export interface SearchCriteria {
  q: string;
  start: string;
  end: string;
  filters: Record<string, string>;
}

export function hasSearchCriteria(state: SearchCriteria): boolean {
  if (state.q.trim()) return true;
  return Object.values(state.filters).some((value) => value.trim() !== '');
}

export function searchResultQueryEnabled(state: SearchCriteria): boolean {
  if (!state.start || !state.end) return false;
  const from = Date.parse(state.start);
  const to = Date.parse(state.end);
  if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to) return false;
  return hasSearchCriteria(state);
}
