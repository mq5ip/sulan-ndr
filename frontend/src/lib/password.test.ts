import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PASSWORD_POLICY,
  charClassCount,
  parsePasswordPolicy,
  passwordChecks,
  passwordStrength,
  validatePassword,
} from './password';

describe('密码策略（默认 ≥8 位且 4 类字符至少 3 类）', () => {
  it('默认策略与 API 设置默认值一致', () => {
    expect(DEFAULT_PASSWORD_POLICY).toEqual({ minLength: 8, requireComplexity: true });
  });

  it('parsePasswordPolicy 读取 security.password.* 设置并容错', () => {
    expect(parsePasswordPolicy(null)).toEqual(DEFAULT_PASSWORD_POLICY);
    expect(parsePasswordPolicy(undefined)).toEqual(DEFAULT_PASSWORD_POLICY);
    expect(
      parsePasswordPolicy([
        { key: 'security.password.min_length', value: 12 },
        { key: 'security.password.require_complexity', value: false },
      ]),
    ).toEqual({ minLength: 12, requireComplexity: false });
    expect(parsePasswordPolicy([{ key: 'security.password.require_complexity', value: 'true' }])).toEqual({
      minLength: 8,
      requireComplexity: true,
    });
    expect(
      parsePasswordPolicy([
        { key: 'security.password.min_length', value: 'abc' },
        { key: 'security.password.require_complexity', value: 'yes' },
      ]),
    ).toEqual(DEFAULT_PASSWORD_POLICY);
  });

  it('字符类别计数（大写/小写/数字/符号）', () => {
    expect(charClassCount('Abc123!@')).toBe(4);
    expect(charClassCount('abcdefgh')).toBe(1);
    expect(charClassCount('abc12345')).toBe(2);
    expect(charClassCount('ABCD1234')).toBe(2);
    expect(charClassCount('ABCabc12')).toBe(3);
    expect(charClassCount('')).toBe(0);
  });

  it('passwordChecks 返回逐条规则', () => {
    expect(passwordChecks('short')).toEqual([
      { id: 'length', label: '长度不少于 8 个字符', ok: false },
      { id: 'classes', label: '大写字母、小写字母、数字、符号至少包含 3 类', ok: false },
    ]);
    expect(passwordChecks('Abcdef12').every((c) => c.ok)).toBe(true);
    expect(passwordChecks('abcdefgh', { minLength: 4, requireComplexity: false }).map((c) => c.id)).toEqual(['length']);
  });

  it('validatePassword 返回第一条未满足规则', () => {
    expect(validatePassword('')).toBe('请输入新密码');
    expect(validatePassword('short')).toBe('长度不少于 8 个字符');
    expect(validatePassword('abcdefgh')).toBe('大写字母、小写字母、数字、符号至少包含 3 类');
    expect(validatePassword('Abcdef12')).toBeNull();
    expect(validatePassword('abcdefgh', { minLength: 4, requireComplexity: false })).toBeNull();
  });

  it('passwordStrength 分档', () => {
    expect(passwordStrength('')).toEqual({ score: 0, label: '未输入' });
    expect(passwordStrength('abc').label).toBe('很弱');
    expect(passwordStrength('Abcdef12').label).toBe('一般');
    expect(passwordStrength('abcdefghijkl').label).toBe('一般');
    const strong = passwordStrength('Abcdef123456!@');
    expect(strong.score).toBe(4);
    expect(strong.label).toBe('强');
  });
});
