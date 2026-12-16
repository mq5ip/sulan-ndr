// 威胁情报 / IOC / 沙箱
import { useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import { FlaskConical, Globe2, History, Radar, RefreshCw, Rss, ShieldAlert } from 'lucide-react';
import { Badge, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useTabParam } from '@/hooks/useUrlParam';
import { IocTab } from './IocTab';
import { IocFeedsTab } from './IocFeedsTab';
import { LookupTab } from './LookupTab';
import { QueriesTab } from './QueriesTab';
import { ProvidersTab } from './ProvidersTab';
import { SandboxTab } from './SandboxTab';

const TABS = [
  { value: 'iocs', label: 'IOC 库', icon: ShieldAlert },
  { value: 'feeds', label: 'IOC 情报源', icon: Rss },
  { value: 'lookup', label: '情报查询', icon: Radar },
  { value: 'queries', label: '查询记录', icon: History },
  { value: 'providers', label: '情报源配置', icon: Globe2 },
  { value: 'sandbox', label: '沙箱分析', icon: FlaskConical },
] as const;
type TabValue = (typeof TABS)[number]['value'];

function normalizeTab(v: string): TabValue {
  return (TABS as readonly { value: string }[]).some((t) => t.value === v) ? (v as TabValue) : 'iocs';
}

export default function IntelPage() {
  useDocumentTitle('威胁情报');
  const [tabParam, setTabParam] = useTabParam('iocs');
  const tab = normalizeTab(tabParam);
  const [searchParams] = useSearchParams();
  const qFromUrl = searchParams.get('q') ?? '';

  const setTab = (v: string) => {
    setTabParam(normalizeTab(v));
  };

  const meta = useMemo(
    () => (
      <>
        <span className="font-mono text-caption text-ink-3">GET /api/v1/intel</span>
        <span className="text-caption text-ink-4">·</span>
        <span className="text-caption text-ink-3">本地 IOC 优先 · 外部源降级显式标注</span>
        <span className="text-caption text-ink-4">·</span>
        <span className="text-caption text-ink-3">沙箱仅静态/模拟分析，不执行样本</span>
        {qFromUrl ? (
          <>
            <span className="text-caption text-ink-4">·</span>
            <span className="text-caption text-ink-3">当前检索词：<span className="font-mono text-ink-1">{qFromUrl}</span></span>
          </>
        ) : null}
      </>
    ),
    [qFromUrl],
  );

  return (
    <div className="animate-tj-fade-in" data-testid="intel-page">
      <PageHeader
        icon={<Radar size={18} />}
        title="威胁情报"
        description="本地 IOC 库、批量订阅的 IOC 情报源、情报查询与查询留痕、外部情报源配置，以及不执行样本的沙箱静态分析。情报命中的查询词可从其它页面通过「?tab=iocs&q=…」带入。"
        meta={meta}
        breadcrumb={[{ label: '分析与智能' }, { label: '威胁情报' }]}
        actions={
          <button
            type="button"
            className="inline-flex h-8 items-center gap-1.5 rounded-sm border border-line-1 bg-bg-2 px-3 text-small text-ink-2 hover:border-line-2 hover:text-ink-1"
            onClick={() => window.location.reload()}
          >
            <RefreshCw size={13} />
            刷新页面
          </button>
        }
      />
      <Tabs
        value={tab}
        onValueChange={setTab}
        className="mt-4"
      >
        <TabsList className="flex-wrap">
          {TABS.map((t) => {
            const Icon = t.icon;
            return (
              <TabsTrigger key={t.value} value={t.value} className="gap-1.5">
                <Icon size={14} />
                {t.label}
                {t.value === 'iocs' && qFromUrl ? <Badge tone="cyan" dot /> : null}
              </TabsTrigger>
            );
          })}
        </TabsList>
        <TabsContent value="iocs" className="mt-4">
          <IocTab />
        </TabsContent>
        <TabsContent value="feeds" className="mt-4">
          <IocFeedsTab />
        </TabsContent>
        <TabsContent value="lookup" className="mt-4">
          <LookupTab />
        </TabsContent>
        <TabsContent value="queries" className="mt-4">
          <QueriesTab />
        </TabsContent>
        <TabsContent value="providers" className="mt-4">
          <ProvidersTab />
        </TabsContent>
        <TabsContent value="sandbox" className="mt-4">
          <SandboxTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}