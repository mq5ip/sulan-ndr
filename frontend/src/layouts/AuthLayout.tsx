import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

/**
 * 玄青星空背景：登录 / 改密 / 404 / 错误页共用。
 * 控制台不启用此背景（DESIGN_SYSTEM §4 全局纹理仅用于大屏与品牌页）。
 */
export function CelestialBackdrop({ grid = true, className }: { grid?: boolean; className?: string }) {
  return (
    <div aria-hidden="true" className={cn('pointer-events-none absolute inset-0 overflow-hidden', className)}>
      {grid ? (
        <div
          className="tj-grid-bg absolute inset-0 opacity-70"
          style={{
            maskImage: 'radial-gradient(ellipse 70% 60% at 50% 38%, #000 0%, transparent 78%)',
            WebkitMaskImage: 'radial-gradient(ellipse 70% 60% at 50% 38%, #000 0%, transparent 78%)',
          }}
        />
      ) : null}
      <div
        className="absolute -left-40 -top-48 h-[560px] w-[560px] rounded-full blur-2xl"
        style={{ background: 'radial-gradient(closest-side, color-mix(in srgb, var(--tj-cyan-500) 22%, transparent), transparent)' }}
      />
      <div
        className="absolute -bottom-56 right-[-140px] h-[620px] w-[620px] rounded-full blur-2xl"
        style={{ background: 'radial-gradient(closest-side, color-mix(in srgb, var(--tj-gold-500) 14%, transparent), transparent)' }}
      />
      <div
        className="absolute -right-24 top-[-160px] h-[460px] w-[460px] rounded-full opacity-60 blur-2xl"
        style={{ background: 'radial-gradient(closest-side, color-mix(in srgb, var(--tj-cinnabar-500) 10%, transparent), transparent)' }}
      />
      <div className="absolute left-0 right-0 top-[62%] h-px bg-[linear-gradient(90deg,transparent,color-mix(in_srgb,var(--tj-cyan-500)_28%,transparent),transparent)]" />
      <div className="absolute inset-x-0 bottom-0 h-40 bg-[linear-gradient(180deg,transparent,color-mix(in_srgb,var(--tj-bg-0)_70%,transparent))]" />
    </div>
  );
}

/** 全屏品牌页外壳（登录、改密、404、启动失败） */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="tj-scroll relative h-dvh w-full overflow-y-auto overflow-x-hidden bg-bg-0 text-ink-2">
      <CelestialBackdrop />
      <div className="relative z-10 flex min-h-full w-full items-center justify-center">{children}</div>
    </div>
  );
}
