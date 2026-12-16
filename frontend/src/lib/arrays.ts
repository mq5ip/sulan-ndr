/** 运行时数组归一：接口异常、缺字段、null/undefined 时返回空数组，避免 .length/.map 崩溃。 */
export function asArray<T = unknown>(value: T[] | null | undefined | unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

export type UnknownRecord = Record<string, unknown>;

export function asRecord(value: unknown): UnknownRecord {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as UnknownRecord) : {};
}

/** 文本归一：null/undefined 归为空串；对象/数字等转为可读字符串。 */
export function asText(value: unknown): string {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return '';
}

/** 字符串数组归一：过滤 null/undefined/非标量，标量转字符串。 */
export function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (item == null) continue;
    if (typeof item === 'string') { const s = item.trim(); if (s) out.push(s); continue; }
    if (typeof item === 'number' || typeof item === 'boolean' || typeof item === 'bigint') {
      const s = String(item).trim(); if (s) out.push(s);
    }
  }
  return out;
}

/** 数字归一：非有限数回退 fallback。 */
export function asNumber(value: unknown, fallback = 0): number {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}
