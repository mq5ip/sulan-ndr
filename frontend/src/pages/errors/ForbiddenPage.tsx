import { useNavigate } from 'react-router-dom';
import { LockKeyhole, LayoutDashboard, LogOut } from 'lucide-react';
import { Button } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { hasRole, requiredRoleLabel, roleLabel, isRole } from '@/lib/permissions';
import { useAuthStore } from '@/stores/auth';
import type { Role } from '@/types/api';

export interface ForbiddenPageProps {
  /** 访问该页面所需的最低角色；缺省按 admin 展示 */
  required?: Role;
}

/**
 * 权限不足页（原地渲染，不跳转）：
 * "当前角色 {role} 无权访问该页面，需要 {required}"
 * 导航项保留但置灰 + 锁图标；页面内容替换为本组件。
 */
export function ForbiddenPage({ required = 'admin' }: ForbiddenPageProps) {
  useDocumentTitle('权限不足');
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const role = user && isRole(user.role) ? user.role : null;
  const allowed = hasRole(role, required);

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="animate-tj-fade-in" data-testid="forbidden-page">
      <PageHeader
        title="权限不足"
        description="该页面已保留在导航中，但当前账号的角色不足以查看或操作其内容。"
        breadcrumb={[{ label: '控制台', to: '/dashboard' }, { label: '权限不足' }]}
      />
      <div className="mt-5 flex justify-center">
        <div className="tj-corners relative w-full max-w-[560px] overflow-hidden rounded-lg border border-line-1 bg-bg-2 px-8 py-10 text-center">
          <span className="tj-corner-tr" aria-hidden="true" />
          <span className="tj-corner-bl" aria-hidden="true" />
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-gold-soft text-gold-500">
            <LockKeyhole size={24} aria-hidden />
          </div>
          <p className="mt-5 font-mono text-caption tracking-[0.28em] text-ink-4">403 · FORBIDDEN</p>
          <h2 className="mt-2 font-display text-[24px] leading-8 text-ink-1">此门不对当前角色开启</h2>
          <p className="mt-4 text-body text-ink-1" role="alert">
            当前角色 <span className="font-medium text-cyan-400">{role ? roleLabel(role) : '未登录'}</span>
            {role ? <span className="text-ink-3">（{role}）</span> : null} 无权访问该页面，需要{' '}
            <span className="font-medium text-gold-500">{requiredRoleLabel(required)}</span>
            <span className="text-ink-3">（{required}）</span> 及以上权限。
          </p>
          <p className="mt-2 text-small text-ink-3">
            {allowed
              ? '权限状态可能刚刚变更，请刷新页面重试。'
              : '如需访问，请联系管理员调整您的角色；所有授权变更都会写入审计日志。'}
          </p>
          <div className="mt-7 flex items-center justify-center gap-2">
            <Button variant="primary" icon={<LayoutDashboard size={14} />} onClick={() => navigate('/dashboard')}>
              返回总览
            </Button>
            <Button variant="ghost" icon={<LogOut size={14} />} onClick={handleLogout}>
              切换账号
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default ForbiddenPage;
