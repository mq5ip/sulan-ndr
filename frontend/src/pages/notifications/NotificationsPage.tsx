// 通知与播报：渠道、路由、投递记录、语音播报
import { useQuery } from '@tanstack/react-query';
import { BellRing, CheckCircle2, Send, XCircle } from 'lucide-react';
import { PageHeader } from '@/components/domain';
import { Stat, Tabs, TabsContent, TabsList, TabsTrigger, Tag } from '@/components/ui';
import { useTabParam } from '@/hooks/useUrlParam';
import { notificationsApi } from '@/api/ops/notifications';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ChannelsTab } from './ChannelsTab';
import { RoutesTab } from './RoutesTab';
import { DeliveriesTab } from './DeliveriesTab';
import { BroadcastsTab } from './BroadcastsTab';

const TABS = ['channels', 'routes', 'deliveries', 'broadcasts'] as const;

export default function NotificationsPage() {
  const [tab, setTab] = useTabParam('channels');
  const active = (TABS as readonly string[]).includes(tab) ? tab : 'channels';
  const statsQuery = useQuery({ queryKey: ['ops', 'notifications', 'stats'], queryFn: () => notificationsApi.stats(), refetchInterval: 30_000 });
  const queueQuery = useQuery({ queryKey: ['ops', 'notifications', 'queue'], queryFn: () => notificationsApi.broadcastQueue(), refetchInterval: 15_000 });
  const stats: Record<string, any> = statsQuery.data ?? {};
  const last24 = (stats.last_24h ?? {}) as Record<string, number>;
  const queueCount = Number(queueQuery.data?.total ?? 0);

  return (
    <div className="space-y-4">
      <PageHeader
        title="通知与播报"
        description="告警与事件的多渠道推送（企业微信 / 飞书 / 钉钉 / Webhook / 邮件）、路由规则与浏览器语音播报队列。"
        icon={<BellRing size={18} />}
        actions={<div className="flex items-center gap-2 text-caption text-ink-3"><span>最近成功投递：</span><span className="font-mono text-ink-2">{stats.last_sent_at ? formatRelativeTime(stats.last_sent_at) : '暂无'}</span>{stats.last_sent_at ? <span className="text-[11px] text-ink-3" title={formatDateTime(stats.last_sent_at)}>({formatDateTime(stats.last_sent_at)})</span> : null}</div>}
      />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="累计投递" value={statsQuery.isLoading ? '—' : String(stats.total ?? 0)} unit="条" icon={<Send size={15} />} tone="cyan" hint="全部通知投递记录" loading={statsQuery.isLoading} />
        <Stat label="近 24h 成功" value={statsQuery.isLoading ? '—' : String(last24.sent ?? 0)} unit="条" icon={<CheckCircle2 size={15} />} tone="ok" hint="成功送达渠道的投递" loading={statsQuery.isLoading} />
        <Stat label="近 24h 失败 / 抑制" value={statsQuery.isLoading ? '—' : `${last24.failed ?? 0} / ${last24.suppressed ?? 0}`} unit="条" icon={<XCircle size={15} />} tone={(last24.failed ?? 0) > 0 ? 'cinnabar' : 'warn'} hint="失败可尝试重试；抑制多为静默/限流/去重" loading={statsQuery.isLoading} />
        <Stat label="待播报队列" value={queueQuery.isLoading ? '—' : String(queueCount)} unit="条" icon={<BellRing size={15} />} tone={queueCount > 0 ? 'gold' : 'neutral'} hint="等待浏览器朗读或确认的播报" loading={queueQuery.isLoading} />
      </div>
      <Tabs value={active} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="channels">通知渠道</TabsTrigger>
          <TabsTrigger value="routes">通知路由</TabsTrigger>
          <TabsTrigger value="deliveries">投递记录</TabsTrigger>
          <TabsTrigger value="broadcasts">语音播报</TabsTrigger>
        </TabsList>
        <TabsContent value="channels"><ChannelsTab /></TabsContent>
        <TabsContent value="routes"><RoutesTab /></TabsContent>
        <TabsContent value="deliveries"><DeliveriesTab /></TabsContent>
        <TabsContent value="broadcasts"><BroadcastsTab /></TabsContent>
      </Tabs>
      <div className="flex items-center gap-2 text-[11px] text-ink-3"><Tag tone="outline">离线可用</Tag><span>通知渠道与播报均为站内/浏览器能力；外部 Webhook 不可达时投递会记录失败原因并支持重试。</span></div>
    </div>
  );
}
