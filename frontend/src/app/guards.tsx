import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { hasRole, isRole, requiredRoleLabel } from '@/lib/permissions';
import { sanitizeNext } from '@/lib/search';
import { useAuthStore, selectRole } from '@/stores/auth';
import { BootErrorScreen, BootSplash } from '@/pages/errors/BootSplash';
import { ForbiddenPage } from '@/pages/errors/ForbiddenPage';
import type { Role } from '@/types/api';

export interface AuthGateProps {
  children: ReactNode;
  /** 允许 must_change_password 用户停留（/change-password 自身） */
  allowPasswordChange?: boolean;
}

/**
 * 登录守卫：
 *  loading      → 启动引导页
 *  anonymous    → /login?next=<原路径>
 *  error        → 后端不可达提示（重试 / 退出登录）
 *  must_change_password 且当前路由不是改密页 → 强制 /change-password
 */
export function AuthGate({ children, allowPasswordChange = false }: AuthGateProps) {
  const status = useAuthStore((s) => s.status);
  const user = useAuthStore((s) => s.user);
  const location = useLocation();

  if (status === 'loading') return <BootSplash />;
  if (status === 'error') return <BootErrorScreen />;
  if (status === 'anonymous') {
    const next = location.pathname + location.search;
    return <Navigate to={`/login?next=${encodeURIComponent(next)}`} replace />;
  }
  if (!user) return <BootSplash />;
  if (user.must_change_password && !allowPasswordChange) {
    return <Navigate to="/change-password" replace />;
  }
  return <>{children}</>;
}

/**
 * 仅未登录可见（/login）：
 * 已登录访问 → 回到 next（清洗后）或 /dashboard；必须改密 → /change-password。
 */
export function PublicOnly({ children }: { children: ReactNode }) {
  const status = useAuthStore((s) => s.status);
  const user = useAuthStore((s) => s.user);
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const nextRaw = params.get('next');

  if (status === 'loading') return <BootSplash />;
  if (status === 'error') return <BootErrorScreen />;
  if (status === 'authenticated' && user) {
    if (user.must_change_password) {
      const q = nextRaw ? `?next=${encodeURIComponent(nextRaw)}` : '';
      return <Navigate to={`/change-password${q}`} replace />;
    }
    return <Navigate to={sanitizeNext(nextRaw)} replace />;
  }
  return <>{children}</>;
}

/**
 * 角色守卫（最低角色模型 viewer < analyst < admin）：
 * 权限不足时原地渲染 ForbiddenPage，不跳转、不清空导航。
 */
export function RequireRole({ minRole = 'viewer', children }: { minRole?: Role; children: ReactNode }) {
  const role = useAuthStore(selectRole);
  const normalized = isRole(role) ? role : null;
  if (!normalized || !hasRole(normalized, minRole)) {
    return <ForbiddenPage required={minRole} />;
  }
  return <>{children}</>;
}

export { requiredRoleLabel };
