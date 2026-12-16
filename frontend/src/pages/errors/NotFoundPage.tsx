import { Link, useLocation } from 'react-router-dom';
import { ArrowLeft, Radar, LayoutDashboard, LogIn } from 'lucide-react';
import { Button } from '@/components/ui';
import { CompassMark } from '@/components/BrandMark';
import { APP_NAME } from '@/lib/version';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuthStore } from '@/stores/auth';
import { AuthLayout } from '@/layouts/AuthLayout';
import { useNavigate } from 'react-router-dom';

/** 404：公开页面（未登录也可访问），路径不存在 */
export function NotFoundPage() {
  useDocumentTitle('路径不存在');
  const navigate = useNavigate();
  const location = useLocation();
  const status = useAuthStore((s) => s.status);
  const authenticated = status === 'authenticated';

  return (
    <AuthLayout>
      <div className="flex w-full max-w-[560px] flex-col items-center px-5 py-14 text-center">
        <CompassMark size={52} />
        <p className="mt-7 font-mono text-caption tracking-[0.34em] text-ink-4">404 · PATH NOT FOUND</p>
        <div className="mt-2 flex items-baseline gap-3">
        <span className="font-display text-[84px] leading-none text-cyan-400" style={{ textShadow: '0 0 32px color-mix(in srgb, var(--tj-cyan-500) 35%, transparent)' }}>
            404
          </span>
          <span className="h-12 w-px bg-line-2" aria-hidden="true" />
          <span className="font-display text-[30px] leading-tight text-ink-1">路径不存在</span>
        </div>
        <p className="mt-5 text-body text-ink-2">
          这枚星图上没有您要找的坐标。页面可能已被移动、删除，或链接输入有误。
        </p>
        <p className="mt-2 max-w-full truncate rounded-md border border-line-1 bg-bg-2 px-3 py-1.5 font-mono text-small text-ink-3" title={location.pathname}>
          {location.pathname}
        </p>
        <div className="mt-8 flex flex-wrap items-center justify-center gap-2">
          {authenticated ? (
            <>
              <Button variant="primary" icon={<LayoutDashboard size={14} />} onClick={() => navigate('/dashboard')}>
                返回控制台
              </Button>
              <Button variant="secondary" icon={<Radar size={14} />} onClick={() => navigate('/screen/overview')}>
                进入态势大屏
              </Button>
            </>
          ) : (
            <Button variant="primary" icon={<LogIn size={14} />} onClick={() => navigate('/login')}>
              前往登录
            </Button>
          )}
        </div>
        <div className="mt-10 flex items-center gap-2 text-caption text-ink-4">
          <span>{APP_NAME}</span>
          <span className="h-3 w-px bg-line-2" aria-hidden="true" />
          <Link to="/dashboard" className="inline-flex items-center gap-1 text-ink-3 hover:text-cyan-400">
            <ArrowLeft size={12} aria-hidden /> 以镜观流，以鉴断链
          </Link>
        </div>
      </div>
    </AuthLayout>
  );
}

export default NotFoundPage;
