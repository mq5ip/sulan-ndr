import { Component, lazy, type ReactElement, type ReactNode } from 'react';
import { act, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { allRoutes, type RouteDef } from '@/app/routes';
import { useAuthStore } from '@/stores/auth';
import type { Role, UserOut } from '@/types/api';
import { GatedRoute, routes } from './router';

function makeUser(role: Role): UserOut {
  return {
    id: 1,
    username: 'tester',
    role,
    is_active: true,
    must_change_password: false,
    failed_login_count: 0,
    locked_until: null,
    last_login_at: null,
    last_login_ip: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function probeRoute(overrides: Partial<RouteDef>): RouteDef {
  return { path: '/lazy-probe', title: '探针', description: '测试', minRole: 'viewer', ...overrides } as RouteDef;
}

class OuterBoundary extends Component<{ children: ReactNode }, { message: string | null }> {
  state: { message: string | null } = { message: null };
  static getDerivedStateFromError(error: unknown) {
    return { message: error instanceof Error ? error.message : String(error) };
  }
  render() {
    return this.state.message ? <div data-testid="outer-error">{this.state.message}</div> : this.props.children;
  }
}

describe('路由级懒加载：分包契约与加载兜底', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    useAuthStore.setState({ status: 'authenticated', user: makeUser('viewer'), bootError: null });
  });
  afterEach(() => vi.restoreAllMocks());

  it('30 个页面路由仍全部存在，且元素均为 React.lazy（页面级代码分割）', () => {
    expect(allRoutes).toHaveLength(30);
    for (const r of allRoutes) {
      const type = (r.element as ReactElement).type as { $$typeof?: symbol };
      expect(type.$$typeof, r.path).toBe(Symbol.for('react.lazy'));
    }
  });

  it('router 表仍通过 GatedRoute 包住全部 30 个页面与 4 个大屏路由', () => {
    const gated = routes.flatMap((r) => r.children ?? []).filter((c) => {
      const type = (c.element as ReactElement | undefined)?.type;
      return type === GatedRoute;
    });
    expect(gated).toHaveLength(30);
    const paths = new Set(gated.map((c) => c.path));
    for (const r of allRoutes) expect(paths.has(r.path), r.path).toBe(true);
    for (const c of gated) {
      const el = c.element as ReactElement<{ route: RouteDef }>;
      expect(el.props.route.path).toBe(c.path);
      expect(el.props.route.minRole).toBe(allRoutes.find((r) => r.path === c.path)?.minRole);
    }
  });

  it('懒加载挂起时渲染 RouteLoading，resolve 后显示页面内容', async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const LazyProbe = lazy(async () => {
      await gate;
      return { default: () => <div>延迟加载的页面内容</div> };
    });
    render(
      <MemoryRouter initialEntries={['/lazy-probe']}>
        <Routes>
          <Route path="/lazy-probe" element={<GatedRoute route={probeRoute({ element: <LazyProbe /> })} />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('route-loading')).toBeTruthy();
    expect(screen.queryByText('延迟加载的页面内容')).toBeNull();
    await act(async () => {
      release();
      await gate;
    });
    expect(await screen.findByText('延迟加载的页面内容')).toBeTruthy();
    expect(screen.queryByTestId('route-loading')).toBeNull();
  });

  it('chunk 下载失败（dynamic import reject）落到可恢复的资源失败兜底', async () => {
    const BrokenLazy = lazy(() =>
      Promise.reject(new Error('Failed to fetch dynamically imported module: /assets/OverviewPage-old.js')),
    );
    render(
      <MemoryRouter initialEntries={['/lazy-probe']}>
        <Routes>
          <Route path="/lazy-probe" element={<GatedRoute route={probeRoute({ element: <BrokenLazy /> })} />} />
        </Routes>
      </MemoryRouter>,
    );
    const fallback = await screen.findByTestId('route-chunk-error');
    expect(fallback.textContent).toContain('页面资源加载失败');
    expect(screen.getByRole('button', { name: /重新加载/ })).toBeTruthy();
  });

  it('懒加载模块内部的非资源错误不被 chunk 兜底吞掉，继续抛给上层错误边界', async () => {
    const BadLazy = lazy(() => Promise.reject(new Error('懒加载模块初始化异常')));
    render(
      <OuterBoundary>
        <MemoryRouter initialEntries={['/lazy-probe']}>
          <Routes>
            <Route path="/lazy-probe" element={<GatedRoute route={probeRoute({ element: <BadLazy /> })} />} />
          </Routes>
        </MemoryRouter>
      </OuterBoundary>,
    );
    expect((await screen.findByTestId('outer-error')).textContent).toBe('懒加载模块初始化异常');
    expect(screen.queryByTestId('route-chunk-error')).toBeNull();
  });
});