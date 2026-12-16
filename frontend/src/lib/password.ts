import type { SettingItem } from '@/types/api';

// 密码策略：默认值来自 API §21.2（security.password.min_length=8, require_complexity=true）。
// 复杂度 = 大写字母、小写字母、数字、符号 4 类中至少 3 类。
export interface PasswordPolicy {
  minLength: number;
  requireComplexity: boolean;
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  minLength: 8,
  requireComplexity: true,
};

export function parsePasswordPolicy(settings: Pick<SettingItem, 'key' | 'value'>[] | undefined | null): PasswordPolicy {
  let minLength = DEFAULT_PASSWORD_POLICY.minLength;
  let requireComplexity = DEFAULT_PASSWORD_POLICY.requireComplexity;
  for (const s of settings ?? []) {
    if (s.key === 'security.password.min_length') {
      const n = Number(s.value);
      if (Number.isFinite(n) && n >= 1) minLength = Math.trunc(n);
    } else if (s.key === 'security.password.require_complexity') {
      const v = s.value;
      if (v === true || v === 'true' || v === 1) requireComplexity = true;
      else if (v === false || v === 'false' || v === 0) requireComplexity = false;
    }
  }
  return { minLength, requireComplexity };
}

const CLASS_PATTERNS: RegExp[] = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/];

export function charClassCount(password: string): number {
  return CLASS_PATTERNS.filter((re) => re.test(password)).length;
}

export interface PasswordCheck {
  id: string;
  label: string;
  ok: boolean;
}

export function passwordChecks(password: string, policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY): PasswordCheck[] {
  const checks: PasswordCheck[] = [
    {
      id: 'length',
      label: `长度不少于 ${policy.minLength} 个字符`,
      ok: password.length >= policy.minLength,
    },
  ];
  if (policy.requireComplexity) {
    checks.push({
      id: 'classes',
      label: '大写字母、小写字母、数字、符号至少包含 3 类',
      ok: charClassCount(password) >= 3,
    });
  }
  return checks;
}

/** 返回第一条未满足的规则说明；通过返回 null */
export function validatePassword(password: string, policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY): string | null {
  if (!password) return '请输入新密码';
  for (const c of passwordChecks(password, policy)) {
    if (!c.ok) return c.label;
  }
  return null;
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
}

export function passwordStrength(password: string, policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY): PasswordStrength {
  if (!password) return { score: 0, label: '未输入' };
  let score = 0;
  if (password.length >= policy.minLength) score += 1;
  if (password.length >= 12) score += 1;
  if (charClassCount(password) >= 3) score += 1;
  if (charClassCount(password) === 4 && password.length >= 10) score += 1;
  if (score > 4) score = 4;
  const labels = ['很弱', '弱', '一般', '较强', '强'];
  return { score: score as 0 | 1 | 2 | 3 | 4, label: labels[score] };
}
