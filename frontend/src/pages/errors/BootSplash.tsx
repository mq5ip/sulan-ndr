import { useState } from 'react';
import { CircleAlert, LogOut, RefreshCw } from 'lucide-react';
import { CompassMark } from '@/components/BrandMark';
import { Button, Spinner } from '@/components/ui';
import { APP_NAME } from '@/lib/version';
import { useAuthStore } from '@/stores/auth';
import { CelestialBackdrop } from '@/layouts/AuthLayout';

/** 启动引导：校验本地令牌 / /auth/me 进行中 */
export function BootSplash() {
  return (
    <div className="relative flex h-dvh w-full items-center justify-center overflow-hidden bg-bg-0">
      <CelestialBackdrop grid={false} />
      <div className="relative z-10 flex flex-col items-center gap-5">
        <div className="relative">
          <CompassMark size={64} className="animate-spin-slow" />
          <span className="absolute inset-0 -z-10 rounded-full bg-[color-mix(in_srgb,var(--tj-cyan-500)_20%,transparent)] blur-2xl" />
        </div>
        <div className="text-center">
          <div className="font-display text-[22px] tracking-[0.18em] text-ink-1">{APP_NAME}</div>
          <div className="mt-2 flex items-center justify-center gap-2 text-small text-ink-3">
            <Spinner size={13} />
            <span>正在验证会话…</span>
          </div>
        </div>
      </div>
    </div>
  );
}

/** 启动失败：后端不可达 / 5xx。保留令牌，可重试或退出登录。 */
export function BootErrorScreen() {
  const bootError = useAuthStore((s) => s.bootError);
  const retryBootstrap = useAuthStore((s) => s.retryBootstrap);
  const clearSession = useAuthStore((s) => s.clearSession);
  const [retrying, setRetrying] = useState(false);

  const handleRetry = async () => {
    setRetrying(true);
    try {
      await retryBootstrap();
    } finally {
      setRetrying(false);
    }
  };

  return (
    <div className="relative flex h-dvh w-full items-center justify-center overflow-hidden bg-bg-0 px-4">
      <CelestialBackdrop grid={false} />
      <div className="tj-glass relative z-10 w-full max-w-[480px] rounded-lg border border-line-1 p-8 shadow-overlay">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_40%,transparent)] bg-cinnabar-soft text-cinnabar-400">
            <CircleAlert size={20} aria-hidden />
          </div>
          <div>
            <p className="font-mono text-caption tracking-[0.22em] text-ink-4">BOOT FAILED</p>
            <h1 className="font-display text-[22px] text-ink-1">无法连接后端服务</h1>
          </div>
        </div>
        <p className="mt-4 text-body text-ink-2">
          溯澜 NDR 前端未能完成后端会话校验。请确认后端服务已启动（默认 <code className="font-mono text-ink-1">127.0.0.1:8000</code>）后重试。
        </p>
        {bootError ? (
          <p className="mt-3 rounded-md border border-line-1 bg-bg-0 px-3 py-2 font-mono text-small text-ink-3">{bootError}</p>
        ) : null}
        <div className="mt-6 flex items-center gap-2">
          <Button variant="primary" icon={<RefreshCw size={14} />} loading={retrying} onClick={handleRetry}>
            重试连接
          </Button>
          <Button variant="ghost" icon={<LogOut size={14} />} onClick={clearSession}>
            退出登录
          </Button>
        </div>
        <p className="mt-5 text-caption text-ink-4">本地会话令牌已保留，后端恢复后可继续使用，无需重新登录。</p>
      </div>
    </div>
  );
}
