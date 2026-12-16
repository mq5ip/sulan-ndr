import { describe, expect, it } from 'vitest';
import { ROLE_LABEL, ROLE_ORDER, ROLE_RANK, hasRole, isRole, requiredRoleLabel, roleLabel } from './permissions';

describe('权限模型（viewer < analyst < admin）', () => {
  it('角色顺序与等级', () => {
    expect(ROLE_ORDER).toEqual(['viewer', 'analyst', 'admin']);
    expect(ROLE_RANK.viewer).toBeLessThan(ROLE_RANK.analyst);
    expect(ROLE_RANK.analyst).toBeLessThan(ROLE_RANK.admin);
    expect(ROLE_LABEL).toEqual({ admin: '管理员', analyst: '分析员', viewer: '只读用户' });
  });

  it('isRole 校验', () => {
    expect(isRole('admin')).toBe(true);
    expect(isRole('analyst')).toBe(true);
    expect(isRole('viewer')).toBe(true);
    expect(isRole('root')).toBe(false);
    expect(isRole(null)).toBe(false);
    expect(isRole(undefined)).toBe(false);
    expect(isRole(1)).toBe(false);
  });

  it('hasRole：最低角色模型', () => {
    expect(hasRole('viewer', 'viewer')).toBe(true);
    expect(hasRole('viewer', 'analyst')).toBe(false);
    expect(hasRole('analyst', 'analyst')).toBe(true);
    expect(hasRole('analyst', 'admin')).toBe(false);
    expect(hasRole('admin', 'admin')).toBe(true);
    expect(hasRole('admin', 'viewer')).toBe(true);
    expect(hasRole(null, 'viewer')).toBe(false);
    expect(hasRole(undefined)).toBe(false);
    expect(hasRole('viewer')).toBe(true);
  });

  it('角色中文名', () => {
    expect(roleLabel('admin')).toBe('管理员');
    expect(roleLabel('analyst')).toBe('分析员');
    expect(roleLabel('viewer')).toBe('只读用户');
    expect(roleLabel(null)).toBe('未登录');
    expect(requiredRoleLabel('admin')).toBe('管理员');
    expect(requiredRoleLabel()).toBe('只读用户');
  });
});
