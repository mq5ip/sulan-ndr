import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { DescriptionList, type DescriptionItem } from '../ui/DescriptionList';
import { SectionCard } from './SectionCard';

export interface EvidenceSection {
  id: string;
  title: ReactNode;
  /** 标题右侧操作（复制、跳转） */
  actions?: ReactNode;
  content: ReactNode;
}

export interface EvidencePanelProps {
  title?: ReactNode;
  description?: ReactNode;
  /** 顶部键值对证据（IP、规则、签名等） */
  fields?: DescriptionItem[];
  fieldColumns?: 1 | 2 | 3 | 4;
  /** 附加证据分区（流摘要、IOC 命中、AI 研判…） */
  sections?: EvidenceSection[];
  /** 右上角操作（跳转告警/事件/PCAP） */
  actions?: ReactNode;
  footer?: ReactNode;
  className?: string;
}

/** EvidencePanel：告警/事件证据面板（IP、规则、签名、流摘要、IOC 命中等） */
export function EvidencePanel({
  title = '证据',
  description,
  fields,
  fieldColumns = 2,
  sections,
  actions,
  footer,
  className,
}: EvidencePanelProps) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-3', className)}>
      {fields && fields.length > 0 ? (
        <SectionCard title={title} description={description} actions={actions} padding="sm">
          <DescriptionList items={fields} columns={fieldColumns} />
        </SectionCard>
      ) : null}
      {sections?.map((s) => (
        <SectionCard key={s.id} title={s.title} actions={s.actions} padding="sm">
          {s.content}
        </SectionCard>
      ))}
      {footer ? <div className="flex flex-wrap items-center gap-2">{footer}</div> : null}
    </div>
  );
}
