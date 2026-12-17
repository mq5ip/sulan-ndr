// 检测中心：检测概览 / IDS 规则 / AV 特征 / 应用特征 / 特征库升级 / 检测引擎
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  DatabaseZap,
  FileSearch,
  Network,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Upload,
  Zap,
} from 'lucide-react';
import {
  Badge,
  Button,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tag,
} from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useTabParam } from '@/hooks/useUrlParam';
import { formatDateTime } from '@/lib/format';
import { errorMessage } from '@/api/client';
import { detectionApi } from '@/api/ops/detection';
import { OpsErrorBanner, useOpsRole } from '@/components/ops/common';
import { IdsRulesTab } from './IdsRulesTab';
import { AvSignaturesTab } from './AvSignaturesTab';
import { AppSignaturesTab } from './AppSignaturesTab';
import { SignatureUpgradeTab } from './SignatureUpgradeTab';
import { EnginesTab } from './EnginesTab';

const TABS = ['overview', 'ids', 'av', 'app', 'upgrade', 'engines'] as const;
type DetectionTab = (typeof TABS)[number];

function normalizeTab(raw: string): DetectionTab {
  return (TABS as readonly string[]).includes(raw) ? (raw as DetectionTab) : 'overview';
}

export default function DetectionPage() {
  useDocumentTitle('检测引擎与规则');
  const [rawTab, setTab] = useTabParam('overview');
  const tab = normalizeTab(rawTab);
  const navigate = useNavigate();
  const { isAdmin } = useOpsRole();

  const summaryQuery = useQuery({
    queryKey: ['ops', 'detection', 'summary'],
    queryFn: () => detectionApi.summary(),
    refetchInterval: 30_000,
  });

  const summary = summaryQuery.data;
  const ids = summary?.ids_rules;
  const av = summary?.av_signatures;
  const app = summary?.app_signatures;
  const files = summary?.files;
  const engines = useMemo(() => (Array.isArray(summary?.engines) ? summary.engines : []), [summary]);
  const enabledEngines = engines.filter((e) => e.enabled).length;
  const sig = summary?.signature_version;

  const goTab = (next: DetectionTab) => setTab(next === 'overview' ? 'overview' : next);

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="detection-page">
      <PageHeader
        title="检测引擎与规则"
        icon={<ShieldCheck size={20} />}
        description="多引擎威胁检测管线：IDS 规则、AV 特征、应用特征、特征库版本与检测引擎的统一管理。"
        meta={
          <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
            <Tag tone="outline">GET /api/v1/detection</Tag>
            <Tag tone="outline">特征库离线可用</Tag>
            {sig ? (
              <>
                <Tag tone="cyan">IPS 特征库 {sig.ids ?? '—'}</Tag>
                <Tag tone="gold">AV 特征库 {sig.av ?? '—'}</Tag>
                <Tag tone="ok">应用特征库 {sig.app ?? '—'}</Tag>
              </>
            ) : null}
          </div>
        }
        actions={
          <>
            <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={summaryQuery.isFetching} onClick={() => void summaryQuery.refetch()}>
              刷新
            </Button>
            {tab === 'upgrade' ? (
              <>
                <Button variant="secondary" size="sm" icon={<Upload size={13} />} onClick={() => navigate('?tab=upgrade&action=import', { replace: true })} disabled={!isAdmin}>
                  离线导入
                </Button>
                <Button variant="primary" size="sm" icon={<Zap size={13} />} onClick={() => navigate('?tab=upgrade&action=run-upgrade', { replace: true })} disabled={!isAdmin}>
                  立即升级
                </Button>
              </>
            ) : null}
          </>
        }
      />

      {summaryQuery.isError ? (
        <OpsErrorBanner error={summaryQuery.error} fallback="检测概览加载失败" onRetry={() => void summaryQuery.refetch()} />
      ) : null}

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-5">
        <StatCard
          label="IDS 规则"
          value={ids?.total ?? '—'}
          unit="条"
          icon={<ShieldCheck size={16} />}
          tone="cyan"
          loading={summaryQuery.isLoading}
          hint={ids ? `已启用 ${ids.enabled ?? 0} · 内置 ${ids.builtin ?? 0} · 自定义 ${ids.custom ?? 0}` : undefined}
          onClick={() => goTab('ids')}
        />
        <StatCard
          label="AV 特征"
          value={av?.total ?? '—'}
          unit="条"
          icon={<FileSearch size={16} />}
          tone="gold"
          loading={summaryQuery.isLoading}
          hint={av ? `已启用 ${av.enabled ?? 0} · 内置 ${av.builtin ?? 0} · 自定义 ${av.custom ?? 0}` : undefined}
          onClick={() => goTab('av')}
        />
        <StatCard
          label="应用特征"
          value={app?.total ?? '—'}
          unit="条"
          icon={<Network size={16} />}
          tone="ok"
          loading={summaryQuery.isLoading}
          hint={app ? `已启用 ${app.enabled ?? 0} · 内置 ${app.builtin ?? 0} · 自定义 ${app.custom ?? 0}` : undefined}
          onClick={() => goTab('app')}
        />
        <StatCard
          label="已扫描文件"
          value={files?.scanned ?? '—'}
          unit={files ? `/ ${files.total ?? 0}` : undefined}
          icon={<DatabaseZap size={16} />}
          tone="ok"
          loading={summaryQuery.isLoading}
          hint={files ? `恶意 ${files.malicious ?? 0} · 可疑 ${files.suspicious ?? 0} · 未扫描 ${files.unscanned ?? 0}` : undefined}
        />
        <StatCard
          label="启用引擎"
          value={engines.length > 0 ? enabledEngines : '—'}
          unit={engines.length > 0 ? `/ ${engines.length}` : undefined}
          icon={<Activity size={16} />}
          tone="simulated"
          loading={summaryQuery.isLoading}
          hint={engines.length > 0 ? engines.filter((e) => e.enabled).map((e) => e.display_name).join('、') : '引擎信息不可用'}
          onClick={() => goTab('engines')}
        />
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v)}
      >
        <TabsList aria-label="检测中心分区">
          <TabsTrigger value="overview">检测概览</TabsTrigger>
          <TabsTrigger value="ids">
            IDS 规则
            {ids ? <Badge count={ids.total} tone="cyan" /> : null}
          </TabsTrigger>
          <TabsTrigger value="av">
            AV 特征
            {av ? <Badge count={av.total} tone="gold" /> : null}
          </TabsTrigger>
          <TabsTrigger value="app">
            应用特征
            {app ? <Badge count={app.total} tone="ok" /> : null}
          </TabsTrigger>
          <TabsTrigger value="upgrade">
            特征库升级
          </TabsTrigger>
          <TabsTrigger value="engines">检测引擎</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-4">
          <div className="grid gap-4 lg:grid-cols-3">
            <SectionCard
              title="检测能力分布"
              description="规则特征启用情况与文件判定统计"
              tone="gold"
              className="lg:col-span-2"
              actions={
                <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={summaryQuery.isFetching} onClick={() => void summaryQuery.refetch()}>
                  刷新
                </Button>
              }
            >
              {summaryQuery.isLoading ? (
                <div className="space-y-3">
                  <Skeleton className="h-5 w-full" />
                  <Skeleton className="h-5 w-4/5" />
                  <Skeleton className="h-5 w-3/5" />
                </div>
              ) : summaryQuery.isError ? (
                <OpsErrorBanner error={summaryQuery.error} fallback="检测概览加载失败" onRetry={() => void summaryQuery.refetch()} />
              ) : summary ? (
                <div className="space-y-4">
                  <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                    <div className="rounded-md border border-line-1 bg-bg-1 p-3">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="flex items-center gap-1.5 text-small font-medium text-ink-1">
                          <ShieldCheck size={14} className="text-cyan-400" /> IDS 规则
                        </span>
                        <Button variant="ghost" size="sm" onClick={() => goTab('ids')}>
                          管理
                        </Button>
                      </div>
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-caption text-ink-2">
                        <span>总数 <span className="font-mono text-ink-1">{ids?.total ?? 0}</span></span>
                        <span>已启用 <span className="font-mono text-ok">{ids?.enabled ?? 0}</span></span>
                        <span>内置 <span className="font-mono text-ink-1">{ids?.builtin ?? 0}</span></span>
                        <span>自定义 <span className="font-mono text-cyan-400">{ids?.custom ?? 0}</span></span>
                      </div>
                    </div>
                    <div className="rounded-md border border-line-1 bg-bg-1 p-3">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="flex items-center gap-1.5 text-small font-medium text-ink-1">
                          <Network size={14} className="text-ok" /> 应用特征
                        </span>
                        <Button variant="ghost" size="sm" onClick={() => goTab('app')}>
                          管理
                        </Button>
                      </div>
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-caption text-ink-2">
                        <span>总数 <span className="font-mono text-ink-1">{app?.total ?? 0}</span></span>
                        <span>已启用 <span className="font-mono text-ok">{app?.enabled ?? 0}</span></span>
                        <span>内置 <span className="font-mono text-ink-1">{app?.builtin ?? 0}</span></span>
                        <span>自定义 <span className="font-mono text-cyan-400">{app?.custom ?? 0}</span></span>
                      </div>
                      <div className="mt-2 text-caption text-ink-3">
                        当前版本 <span className="font-mono text-ink-2">{sig?.app ?? '—'}</span>
                      </div>
                    </div>
                    <div className="rounded-md border border-line-1 bg-bg-1 p-3">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="flex items-center gap-1.5 text-small font-medium text-ink-1">
                          <FileSearch size={14} className="text-gold-500" /> AV 特征
                        </span>
                        <Button variant="ghost" size="sm" onClick={() => goTab('av')}>
                          管理
                        </Button>
                      </div>
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-caption text-ink-2">
                        <span>总数 <span className="font-mono text-ink-1">{av?.total ?? 0}</span></span>
                        <span>已启用 <span className="font-mono text-ok">{av?.enabled ?? 0}</span></span>
                        <span>内置 <span className="font-mono text-ink-1">{av?.builtin ?? 0}</span></span>
                        <span>自定义 <span className="font-mono text-gold-500">{av?.custom ?? 0}</span></span>
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="mb-2 text-small font-medium text-ink-1">文件扫描判定</div>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      {[
                        { label: '恶意', verdict: 'malicious', value: files?.malicious ?? 0, cls: 'text-sev-critical' },
                        { label: '可疑', verdict: 'suspicious', value: files?.suspicious ?? 0, cls: 'text-sev-high' },
                        { label: '安全', verdict: 'clean', value: files?.clean ?? 0, cls: 'text-ok' },
                        { label: '未扫描', verdict: 'unscanned', value: files?.unscanned ?? 0, cls: 'text-ink-2' },
                      ].map((item) => (
                        <button
                          key={item.label}
                          type="button"
                          aria-label={`查看文件扫描判定：${item.label}`}
                          onClick={() => navigate(`/capture?tab=files&av_verdict=${item.verdict}`)}
                          className="w-full cursor-pointer rounded-md border border-line-1 bg-bg-1 px-3 py-2 text-left transition-colors hover:border-cyan-400/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/60"
                        >
                          <div className="text-caption text-ink-3">{item.label}</div>
                          <div className={`tj-nums font-mono text-h2 font-semibold ${item.cls}`}>{item.value}</div>
                        </button>
                      ))}
                    </div>
                    <div className="mt-2 text-caption text-ink-3">
                      文件总数 <span className="font-mono text-ink-1">{files?.total ?? 0}</span> · 最近扫描 {summary.last_scan_at ? formatDateTime(summary.last_scan_at) : '—'}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-small text-ink-3">暂无检测概览数据</div>
              )}
            </SectionCard>

            <SectionCard title="快捷操作" description="常用检测运维入口" padding="md">
              <div className="flex flex-col gap-2">
                <Button variant="secondary" icon={<ShieldCheck size={14} />} onClick={() => goTab('ids')}>
                  管理 IDS 规则
                </Button>
                <Button variant="secondary" icon={<FileSearch size={14} />} onClick={() => goTab('av')}>
                  管理 AV 特征
                </Button>
                <Button variant="secondary" icon={<Network size={14} />} onClick={() => goTab('app')}>
                  管理应用特征
                </Button>
                <Button variant="secondary" icon={<DatabaseZap size={14} />} onClick={() => goTab('upgrade')}>
                  查看特征库版本与升级
                </Button>
                <Button variant="secondary" icon={<Sparkles size={14} />} onClick={() => goTab('engines')}>
                  查看检测引擎与重扫
                </Button>
                <div className="mt-1 rounded-md border border-line-1 bg-bg-1 p-3 text-caption text-ink-3">
                  <div className="mb-1 flex items-center gap-1.5 text-ink-2">
                    <Zap size={12} className="text-gold-500" /> 离线与安全边界
                  </div>
                  特征库支持离线导入 / 导出 / 激活 / 回滚；AV 扫描与沙箱仅做本地静态分析，不执行样本。
                </div>
              </div>
            </SectionCard>
          </div>
        </TabsContent>

        <TabsContent value="ids" className="mt-4">
          <IdsRulesTab />
        </TabsContent>
        <TabsContent value="av" className="mt-4">
          <AvSignaturesTab />
        </TabsContent>
        <TabsContent value="app" className="mt-4">
          <AppSignaturesTab />
        </TabsContent>
        <TabsContent value="upgrade" className="mt-4">
          <SignatureUpgradeTab initialAction={tab === 'upgrade' ? initialActionFromSearch() : null} />
        </TabsContent>
        <TabsContent value="engines" className="mt-4">
          <EnginesTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function initialActionFromSearch(): 'run-upgrade' | 'import' | null {
  if (typeof window === 'undefined') return null;
  const action = new URLSearchParams(window.location.search).get('action');
  if (action === 'run-upgrade' || action === 'import') return action;
  return null;
}
