import type { Role } from '@/types/api';

// 角色权限：viewer < analyst < admin。路由/导航权限按「最低角色」声明。
export const ROLE_ORDER: Role[] = ['viewer', 'analyst', 'admin'];

export const ROLE_RANK: Record<Role, number> = {
  viewer: 1,
  analyst: 2,
  admin: 3,
};

export const ROLE_LABEL: Record<Role, string> = {
  admin: '管理员',
  analyst: '分析员',
  viewer: '只读用户',
};

export function isRole(value: unknown): value is Role {
  return value === 'admin' || value === 'analyst' || value === 'viewer';
}

/** 当前角色是否满足「最低角色」要求；未登录一律 false。 */
export function hasRole(role: Role | null | undefined, required: Role = 'viewer'): boolean {
  if (!role || !isRole(role)) return false;
  return ROLE_RANK[role] >= ROLE_RANK[required];
}

export function roleLabel(role: Role | string | null | undefined): string {
  if (role && isRole(role)) return ROLE_LABEL[role];
  return role ? String(role) : '未登录';
}

export function requiredRoleLabel(required: Role = 'viewer'): string {
  return ROLE_LABEL[required] ?? required;
}
