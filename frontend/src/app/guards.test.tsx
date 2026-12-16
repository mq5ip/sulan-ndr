import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it } from 'vitest';
import { AuthGate, PublicOnly, RequireRole } from './guards';
import { useAuthStore } from '@/stores/auth';
import type { Role, UserOut } from '@/types/api';

function makeUser(role: Role, extra: Partial<UserOut> = {}): UserOut {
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
    ...extra,
  };
}

function Probe({ testId = 'probe' }: { testId?: string }) {
  const location = useLocation();
  return <div data-testid={testId}>{location.pathname + location.search}</div>;
}

beforeEach(() => {
  useAuthStore.setState({ status: 'anonymous', user: null, bootError: null });
});

describe('RequireRole 权限守卫', () => {
  it('viewer 访问 admin 页面时原地显示 403 说明（不重定向）', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('viewer') });
    render(
      <MemoryRouter initialEntries={['/system/users']}>
        <Routes>
          <Route
            path="/system/users"
            element={
              <RequireRole minRole="admin">
                <div>机密内容</div>
              </RequireRole>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('forbidden-page')).toBeTruthy();
    expect(screen.queryByText('机密内容')).toBeNull();
    const text = document.body.textContent ?? '';
    expect(text).toContain('当前角色');
    expect(text).toContain('只读用户');
    expect(text).toContain('管理员');
    expect(text).toContain('无权访问该页面');
  });

  it('admin 可访问 admin 页面', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('admin') });
    render(
      <MemoryRouter initialEntries={['/system/users']}>
        <Routes>
          <Route
            path="/system/users"
            element={
              <RequireRole minRole="admin">
                <div>机密内容</div>
              </RequireRole>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByText('机密内容')).toBeTruthy();
    expect(screen.queryByTestId('forbidden-page')).toBeNull();
  });

  it('analyst 可访问 viewer 页面但不能访问 admin 页面', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('analyst') });
    const { unmount } = render(
      <MemoryRouter initialEntries={['/alerts']}>
        <Routes>
          <Route
            path="/alerts"
            element={
              <RequireRole minRole="viewer">
                <div>告警列表</div>
              </RequireRole>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByText('告警列表')).toBeTruthy();
    unmount();

    render(
      <MemoryRouter initialEntries={['/system']}>
        <Routes>
          <Route
            path="/system"
            element={
              <RequireRole minRole="admin">
                <div>系统设置</div>
              </RequireRole>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('forbidden-page')).toBeTruthy();
    expect((document.body.textContent ?? '').includes('分析员')).toBe(true);
  });
});

describe('AuthGate 登录守卫', () => {
  it('未登录访问受保护页面跳转 /login 并携带 next', () => {
    render(
      <MemoryRouter initialEntries={['/alerts?severity=high']}>
        <Routes>
          <Route
            path="/alerts"
            element={
              <AuthGate>
                <div>告警</div>
              </AuthGate>
            }
          />
          <Route path="/login" element={<Probe testId="login-probe" />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('login-probe').textContent).toBe('/login?next=%2Falerts%3Fseverity%3Dhigh');
  });

  it('must_change_password 用户被强制送到 /change-password', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('admin', { must_change_password: true }) });
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <Routes>
          <Route
            path="/dashboard"
            element={
              <AuthGate>
                <div>总览</div>
              </AuthGate>
            }
          />
          <Route path="/change-password" element={<Probe testId="cp-probe" />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('cp-probe').textContent).toBe('/change-password');
    expect(screen.queryByText('总览')).toBeNull();
  });

  it('allowPasswordChange 时改密页可停留', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('admin', { must_change_password: true }) });
    render(
      <MemoryRouter initialEntries={['/change-password']}>
        <Routes>
          <Route
            path="/change-password"
            element={
              <AuthGate allowPasswordChange>
                <div>修改密码表单</div>
              </AuthGate>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByText('修改密码表单')).toBeTruthy();
  });

  it('已登录正常用户可通过', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('viewer') });
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <Routes>
          <Route
            path="/dashboard"
            element={
              <AuthGate>
                <div>总览</div>
              </AuthGate>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByText('总览')).toBeTruthy();
  });
});

describe('PublicOnly 公开页守卫', () => {
  it('已登录访问 /login 回到合法 next', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('viewer') });
    render(
      <MemoryRouter initialEntries={['/login?next=%2Falerts%3Fpage%3D2']}>
        <Routes>
          <Route
            path="/login"
            element={
              <PublicOnly>
                <div>登录表单</div>
              </PublicOnly>
            }
          />
          <Route path="/alerts" element={<Probe testId="alerts-probe" />} />
          <Route path="/dashboard" element={<Probe testId="dash-probe" />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('alerts-probe').textContent).toBe('/alerts?page=2');
    expect(screen.queryByText('登录表单')).toBeNull();
  });

  it('非法 next（外站 URL）回退到 /dashboard', () => {
    useAuthStore.setState({ status: 'authenticated', user: makeUser('viewer') });
    render(
      <MemoryRouter initialEntries={['/login?next=%2F%2Fevil.example.com']}>
        <Routes>
          <Route
            path="/login"
            element={
              <PublicOnly>
                <div>登录表单</div>
              </PublicOnly>
            }
          />
          <Route path="/dashboard" element={<Probe testId="dash-probe" />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('dash-probe').textContent).toBe('/dashboard');
  });

  it('未登录正常显示登录页', () => {
    render(
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route
            path="/login"
            element={
              <PublicOnly>
                <div>登录表单</div>
              </PublicOnly>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByText('登录表单')).toBeTruthy();
  });
});
