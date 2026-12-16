import { describe, expect, it } from 'vitest';
import {
  NAV_GROUPS,
  allRoutes,
  consoleNavRoutes,
  findRoute,
  getRouteByPath,
  navRoutes,
  navRoutesByGroup,
  resolveActiveNav,
  screenNavRoutes,
} from './routes';

const EXPECTED_PATHS = [
  '/screen/overview',
  '/screen/topology',
  '/screen/geo',
  '/screen/attack-chain',
  '/dashboard',
  '/capture',
  '/detection',
  '/events',
  '/events/:id',
  '/alerts',
  '/alerts/:id',
  '/search',
  '/assets',
  '/assets/:id',
  '/intel',
  '/ai',
  '/reports',
  '/response',
  '/notifications',
  '/logs',
  '/distributed',
  '/network',
  '/system/host',
  '/system',
  '/system/upgrade',
  '/system/users',
  '/system/audit',
  '/about',
  '/account/security',
  '/account/appearance',
];

describe('路由表（src/app/routes.tsx）', () => {
  it('覆盖全部 4 个大屏 + 25 个控制台页面（含 3 个详情 + 账户安全 + 外观与风格）且无重复', () => {
    const paths = allRoutes.map((r) => r.path);
    expect(new Set(paths).size).toBe(paths.length);
    expect(new Set(paths)).toEqual(new Set(EXPECTED_PATHS));
    expect(screenNavRoutes).toHaveLength(4);
    expect(consoleNavRoutes).toHaveLength(21);
    expect(allRoutes.filter((r) => r.hidden)).toHaveLength(5);
    expect(consoleNavRoutes.length + allRoutes.filter((r) => r.hidden).length).toBe(26);
    expect(allRoutes).toHaveLength(30);
  });

  it('每个路由有标题、描述与元素', () => {
    for (const r of allRoutes) {
      expect(r.title.length).toBeGreaterThan(0);
      expect(r.description.length).toBeGreaterThan(0);
      expect(r.element).toBeTruthy();
    }
  });

  it('权限：仅 用户与令牌/审计日志 需要 admin；系统设置可读(写操作由页面按角色控制)；其余最低 viewer', () => {
    expect(allRoutes.filter((r) => r.minRole === 'admin').map((r) => r.path).sort()).toEqual([
      '/system/audit',
      '/system/users',
    ]);
    expect(getRouteByPath('/system')?.minRole).toBe('viewer');
    for (const r of allRoutes) {
      if (r.minRole !== 'admin') expect(r.minRole).toBe('viewer');
    }
  });

  it('大屏路由均带 screen 标记', () => {
    for (const r of screenNavRoutes) expect(r.screen).toBe(true);
  });

  it('findRoute 匹配动态详情路由并忽略末尾斜杠，未知路径返回 undefined', () => {
    expect(findRoute('/alerts/123')?.path).toBe('/alerts/:id');
    expect(findRoute('/events/42/')?.title).toBe('事件详情');
    expect(findRoute('/assets/asset-01')?.path).toBe('/assets/:id');
    expect(findRoute('/not-exist')).toBeUndefined();
    expect(findRoute('/system/users')).toBe(getRouteByPath('/system/users'));
  });

  it('详情页高亮回落到父列表，系统子页保持自身', () => {
    expect(resolveActiveNav('/alerts/123')?.path).toBe('/alerts');
    expect(resolveActiveNav('/events/9')?.path).toBe('/events');
    expect(resolveActiveNav('/assets/a1')?.path).toBe('/assets');
    expect(resolveActiveNav('/system/users')?.path).toBe('/system/users');
    expect(resolveActiveNav('/screen/overview')?.path).toBe('/screen/overview');
  });

  it('隐藏路由不进入侧栏；侧栏顺序与路由表一致并按分组排列', () => {
    expect(navRoutes.some((r) => r.hidden)).toBe(false);
    expect(navRoutes.map((r) => r.path)).toEqual(allRoutes.filter((r) => !r.hidden).map((r) => r.path));
    const byGroup = navRoutesByGroup();
    const expectedGroups = NAV_GROUPS.map((g) => g.id).filter((id) => navRoutes.some((r) => r.group === id));
    expect(byGroup.map((g) => g.group.id)).toEqual(expectedGroups);
    expect(byGroup.flatMap((g) => g.items.map((i) => i.path))).toEqual(navRoutes.map((r) => r.path));
  });

  it('四屏切换路由固定在导航最前', () => {
    expect(navRoutes.slice(0, 4).map((r) => r.path)).toEqual([
      '/screen/overview',
      '/screen/topology',
      '/screen/geo',
      '/screen/attack-chain',
    ]);
  });
});
