import { Radar } from 'lucide-react';
import { Tag } from '@/components/ui';

export interface PlaceholderScreenProps {
  code: string;
  title: string;
  description?: string;
  note?: string;
}

/** T3 大屏路由占位（由前端工程师在 T15 原位替换） */
export function PlaceholderScreen({ code, title, description, note }: PlaceholderScreenProps) {
  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="placeholder-screen">
      <div className="flex shrink-0 items-end justify-between gap-6 border-b border-line-1 pb-5">
        <div className="min-w-0">
          <p className="font-mono text-screen-small tracking-[0.32em] text-gold-500">SCREEN · {code}</p>
          <h1 className="mt-2 font-display text-screen-display tracking-[0.06em] text-ink-1">{title}</h1>
          <p className="mt-2 text-screen-body text-ink-3">{description}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          <Tag tone="outline">大屏占位</Tag>
          <Tag tone="cyan">1920 × 1080</Tag>
        </div>
      </div>
      <div className="mt-6 grid min-h-0 flex-1 grid-cols-12 gap-4">
        <div className="relative col-span-8 flex flex-col items-center justify-center overflow-hidden rounded-lg border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_78%,transparent)]">
      <div className="pointer-events-none absolute inset-0" style={{ background: 'radial-gradient(ellipse 60% 50% at 50% 40%, color-mix(in srgb, var(--tj-cyan-500) 12%, transparent), transparent 70%)' }} aria-hidden="true" />
          <Radar size={72} strokeWidth={1} className="animate-spin-slow text-cyan-400 opacity-80" aria-hidden="true" />
          <p className="mt-6 font-display text-screen-h2 text-ink-1">{title} · 主视觉区</p>
          <p className="mt-2 max-w-[560px] text-center text-screen-small text-ink-3">
            {note ?? '主视觉与核心指标将由前端工程师在后续任务中接入本区域；此处保持 1920×1080 画布网格与四角鎏金描边规范。'}
          </p>
          <div className="mt-8 flex items-center gap-6 font-mono text-screen-small text-ink-4">
            <span className="h-px w-16 bg-line-2" aria-hidden="true" />
            <span>SULAN NDR · {code}</span>
            <span className="h-px w-16 bg-line-2" aria-hidden="true" />
          </div>
        </div>
        <div className="col-span-4 grid min-h-0 grid-rows-2 gap-4">
          {['次要面板 A', '次要面板 B'].map((label) => (
            <div key={label} className="relative flex flex-col justify-between overflow-hidden rounded-lg border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_78%,transparent)] p-5">
              <div className="flex items-center justify-between">
                <span className="text-screen-h2 text-ink-2">{label}</span>
                <span className="h-1.5 w-1.5 rounded-full bg-gold-500 opacity-70" aria-hidden="true" />
              </div>
              <div className="space-y-2.5" aria-hidden="true">
                <div className="h-2 w-4/5 rounded-sm bg-[color-mix(in_srgb,var(--tj-text-4)_28%,transparent)]" />
                <div className="h-2 w-3/5 rounded-sm bg-[color-mix(in_srgb,var(--tj-text-4)_20%,transparent)]" />
                <div className="h-2 w-2/3 rounded-sm bg-[color-mix(in_srgb,var(--tj-text-4)_14%,transparent)]" />
              </div>
              <span className="font-mono text-caption tracking-[0.2em] text-ink-4">PANEL RESERVED</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default PlaceholderScreen;
