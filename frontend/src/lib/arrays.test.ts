import { describe, expect, it } from 'vitest';
import { asArray, asNumber, asRecord, asStringArray, asText } from '@/lib/arrays';

describe('lib/arrays 运行时归一', () => {
  it('asArray 对非数组返回空数组且不修改原数组', () => {
    expect(asArray(undefined)).toEqual([]);
    expect(asArray(null)).toEqual([]);
    expect(asArray({ length: 2 })).toEqual([]);
    expect(asArray('abc')).toEqual([]);
    expect(asArray([1, 2])).toEqual([1, 2]);
  });

  it('asRecord 仅接受普通对象，数组与标量回退空对象', () => {
    const src = { a: 1 };
    expect(asRecord(src)).toEqual(src);
    expect(asRecord([1, 2])).toEqual({});
    expect(asRecord(null)).toEqual({});
    expect(asRecord('x')).toEqual({});
  });

  it('asText 保留字符串、标量转文本、对象与空值归为空串', () => {
    expect(asText('  x ')).toBe('  x ');
    expect(asText(0)).toBe('0');
    expect(asText(false)).toBe('false');
    expect(asText(12n)).toBe('12');
    expect(asText(undefined)).toBe('');
    expect(asText(null)).toBe('');
    expect(asText({ a: 1 })).toBe('');
  });

  it('asStringArray 过滤 null/对象，标量转字符串并去空白', () => {
    expect(asStringArray([' a ', null, undefined, { x: 1 }, 42, '', '  ', true])).toEqual(['a', '42', 'true']);
    expect(asStringArray('block_ip')).toEqual([]);
    expect(asStringArray(undefined)).toEqual([]);
  });

  it('asNumber 解析有限数字并回退', () => {
    expect(asNumber('42', 0)).toBe(42);
    expect(asNumber(0, 5)).toBe(0);
    expect(asNumber(NaN, 7)).toBe(7);
    expect(asNumber(Infinity, 7)).toBe(7);
    expect(asNumber({}, 3)).toBe(3);
  });
});
