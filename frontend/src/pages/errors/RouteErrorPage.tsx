import { useNavigate, useRouteError, isRouteErrorResponse } from 'react-router-dom';
import { RotateCcw, TriangleAlert, LayoutDashboard } from 'lucide-react';
import { Button } from '@/components/ui';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { AuthLayout } from '@/layouts/AuthLayout';

function describeRouteError(error: unknown): { title: string; detail: string } {
  if (isRouteErrorResponse(error)) {
    return { title: `路由错误 ${error.status}`, detail: typeof error.data === 'string' ? error.data : error.statusText || '请求的页面无法加载' };
  }
  if (error instanceof Error) {
    return { title: '页面运行出错', detail: error.message || error.name };
  }
  if (error == null) return { title: '页面运行出错', detail: '未知错误' };
  return { title: '页面运行出错', detail: String(error) };
}

/** 路由级错误边界（根 errorElement）：渲染异常 / 懒加载失败时兜底 */
export function RouteErrorPage() {
  useDocumentTitle('页面出错');
  const error = useRouteError();
  const navigate = useNavigate();
  const { title, detail } = describeRouteError(error);

  return (
    <AuthLayout>
      <div className="w-full max-w-[560px] px-5 py-14">
        <div className="tj-glass rounded-lg border border-line-1 p-8 shadow-overlay">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_40%,transparent)] bg-cinnabar-soft text-cinnabar-400">
              <TriangleAlert size={20} aria-hidden />
            </div>
            <div>
              <p className="font-mono text-caption tracking-[0.22em] text-ink-4">RUNTIME FAULT</p>
              <h1 className="font-display text-[24px] text-ink-1">{title}</h1>
            </div>
          </div>
          <p className="mt-4 text-body text-ink-2">
            页面在渲染过程中遇到未预期的问题，壳层已拦截该错误，未影响后端数据。您可以刷新重试，或返回控制台。
          </p>
          <pre className="tj-scroll mt-4 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line-1 bg-bg-0 px-3 py-2 font-mono text-small text-ink-3">
            {detail}
          </pre>
          <div className="mt-6 flex flex-wrap items-center gap-2">
            <Button variant="primary" icon={<RotateCcw size={14} />} onClick={() => window.location.reload()}>
              重新加载
            </Button>
            <Button variant="secondary" icon={<LayoutDashboard size={14} />} onClick={() => navigate('/dashboard')}>
              返回总览
            </Button>
            <Button variant="ghost" onClick={() => navigate('/login')}>
              登录页
            </Button>
          </div>
        </div>
      </div>
    </AuthLayout>
  );
}

export default RouteErrorPage;
