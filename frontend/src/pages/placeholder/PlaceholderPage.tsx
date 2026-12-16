import type { ReactNode } from 'react';
import { Blocks, Route } from 'lucide-react';
import { PageHeader, SectionCard } from '@/components/domain';
import { Banner, Tag } from '@/components/ui';

export interface PlaceholderPageProps {
  title: string;
  description?: string;
  /** 计划接入的后端接口（仅展示，不发请求） */
  endpoints?: string[];
  /** 备注（例如页面将由哪个任务交付） */
  note?: ReactNode;
  meta?: string;
}

const REUSE = [
  'DataTable · 服务端分页 / 排序 / 列显隐',
  'FilterBar + useUrlParam · URL 状态同步',
  'Drawer / Modal / ConfirmDialog · 右侧详情与二次确认',
  'ChartCard / TrendChart / SeverityDonut · ECharts 主题',
  'SeverityBadge / StatusPill / EvidencePanel · 证据呈现',
];

/**
 * T3 路由占位页：路由、权限、壳层与导航均已生效；
 * 业务页面由前端工程师后续在本文件原位替换（保持默认导出）。
 */
export function PlaceholderPage({ title, description, endpoints, note, meta }: PlaceholderPageProps) {
  return (
    <div className="animate-tj-fade-in" data-testid="placeholder-page">
      <PageHeader
        title={title}
        description={description}
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone="outline">占位页面</Tag>
            <Tag tone="cyan">骨架已接入</Tag>
            {meta ? <span className="font-mono text-caption text-ink-4">{meta}</span> : null}
          </div>
        }
      />
      <div className="mt-5">
        <Banner tone="info" inline>
          本页的路由、权限与壳层已就绪，业务视图待接入——直接替换本文件内容即可，无需改动导航与路由配置。
        </Banner>
      </div>
      <SectionCard
        className="mt-4"
        tone="gold"
        title="交付边界"
        description="T3 仅提供可构建的占位，页面能力由对应前端页面任务交付。"
      >
        <div className="grid gap-6 md:grid-cols-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-small font-medium text-ink-1">
              <Route size={14} className="text-cyan-400" aria-hidden /> 计划接入接口
            </div>
            {endpoints && endpoints.length > 0 ? (
              <ul className="mt-3 space-y-1.5">
                {endpoints.map((ep) => (
                  <li key={ep} className="flex items-start gap-2 text-small text-ink-2">
                    <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-cyan-500" aria-hidden />
                    <code className="break-all font-mono text-ink-2">{ep}</code>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-small text-ink-3">详见 docs/API.md 对应章节。</p>
            )}
            {note ? <div className="mt-4 text-small text-ink-3">{note}</div> : null}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-small font-medium text-ink-1">
              <Blocks size={14} className="text-gold-500" aria-hidden /> 可复用组件
            </div>
            <ul className="mt-3 space-y-1.5">
              {REUSE.map((item) => (
                <li key={item} className="flex items-start gap-2 text-small text-ink-2">
                  <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-gold-500" aria-hidden />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </SectionCard>
    </div>
  );
}

export default PlaceholderPage;
