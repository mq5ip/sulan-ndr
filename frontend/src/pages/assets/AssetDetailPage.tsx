// 资产画像：身份、风险构成、告警/事件、流量趋势与对端、服务、IOC、时间线
import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Boxes,
  Crosshair,
  FileWarning,
  Globe,
  Pencil,
  RefreshCw,
  Search,
  ShieldAlert,
  Siren,
  Waypoints,
} from 'lucide-react';
import {
  Banner,
  Button,
  DataTable,
  DescriptionList,
  EmptyState,
  Skeleton,
  Tag,
  type DataTableColumn,
  type DescriptionItem,
} from '@/components/ui';
import {
  ChartCard,
  EvidencePanel,
  MitreBadge,
  PageHeader,
  RiskScore,
  SectionCard,
  SeverityBadge,
  StatCard,
  StatusPill,
  Timeline,
  type TimelineItem,
} from '@/components/domain';
import { TrendChart, TopBarList, CHART_CYAN, CHART_GOLD } from '@/charts';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { formatBytes, formatCompactNumber, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { assetsApi } from '@/api/ops/assets';
import { toast } from '@/stores/toast';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { AssetFormModal } from './AssetsPage';
import type { AlertRecord, AssetRecord, AssetService, IncidentRecord, RecoveredFileItem } from '@/types/ops';

const DEVICE_TYPE_LABEL: Record<string, string> = {
  server: '服务器',
  workstation: '工作站',
  network_device: '网络设备',
  security_device: '安全设备',
  iot: '物联网设备',
  printer: '打印设备',
  unknown: '未知',
};
const ASSET_STATUS_LABEL: Record<string, string> = { discovered: '已发现', confirmed: '已确认', ignored: '已忽略', merged: '已合并' };
const IMPORTANCE_TONE: Record<string, 'cinnabar' | 'orange' | 'gold' | 'neutral'> = {
  critical: 'cinnabar',
  high: 'orange',
  medium: 'gold',
  low: 'neutral',
};

function deviceTypeLabel(t?: string | null): string {
  if (!t) return '—';
  return DEVICE_TYPE_LABEL[t] ?? t;
}

function alertLink(a: { id: number }): string {
  return `/alerts/${a.id}`;
}

function TimelineKindDot({ kind }: { kind?: string }) {
  const map: Record<string, string> = {
    alert: 'bg-cinnabar-500',
    incident: 'bg-gold-500',
    flow: 'bg-cyan-500',
    dns: 'bg-cyan-400',
    tls: 'bg-simulated',
    log: 'bg-ink-3',
    asset: 'bg-ok',
  };
  return <span className={`inline-block h-2 w-2 rounded-full ${map[kind ?? ''] ?? 'bg-ink-3'}`} />;
}

export default function AssetDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { canWrite } = useOpsRole();
  const [editOpen, setEditOpen] = useState(false);

  const profileQuery = useQuery({
    queryKey: ['ops', 'assets', 'detail', String(id)],
    queryFn: () => assetsApi.profile(id as string),
    enabled: Boolean(id),
    retry: 0,
  });
  const assetQuery = useQuery({
    queryKey: ['ops', 'assets', 'asset', String(id)],
    queryFn: () => assetsApi.get(id as string),
    enabled: Boolean(id),
    retry: 0,
  });

  const profile = profileQuery.data;
  const asset: AssetRecord | undefined = assetQuery.data ?? profile?.asset;
  useDocumentTitle(asset ? `资产画像 · ${asset.ip}` : '资产画像');

  const risk = profile?.risk;
  const flows = profile?.flows;
  const alertsInfo = profile?.alerts;
  const incidentsInfo = profile?.incidents;

  const riskFactors = risk?.factors ?? [];
  const maxWeight = Math.max(1, ...riskFactors.map((f) => f.weight ?? 0));

  const series = useMemo(() => {
    return (flows?.series ?? [])
      .filter((p) => p && p.time)
      .map((p) => ({ time: p.time, bytes: p.bytes ?? 0, flows: p.flows ?? 0, packets: p.packets ?? 0 }));
  }, [flows?.series]);

  const peerItems = useMemo(() => {
    return (flows?.top_peers ?? []).map((p) => ({
      key: p.ip,
      label: p.ip,
      title: p.ip,
      value: p.bytes ?? 0,
      sub: p.count != null ? `${p.count} 次通信` : undefined,
    }));
  }, [flows?.top_peers]);

  const timelineItems: TimelineItem[] = useMemo(() => {
    return (profile?.timeline ?? []).map((t, i) => ({
      id: `${t.kind ?? 'evt'}-${t.ref_id ?? i}-${i}`,
      time: t.time,
      title: t.title,
      description: t.ref_type && t.ref_id != null ? `${t.ref_type} #${t.ref_id}` : undefined,
      tone: t.kind === 'alert' ? 'danger' : t.kind === 'incident' ? 'gold' : t.kind === 'flow' || t.kind === 'dns' ? 'cyan' : 'default',
      icon: <TimelineKindDot kind={t.kind} />,
      tags: t.kind ? [t.kind] : undefined,
    }));
  }, [profile?.timeline]);

  const identityItems: DescriptionItem[] = asset
    ? [
        { label: 'IP 地址', value: <span className="font-mono text-ink-1">{asset.ip}</span>, mono: false, copyable: true, span: 1 },
        { label: 'MAC 地址', value: asset.mac ? <span className="font-mono">{asset.mac}</span> : '—', copyable: Boolean(asset.mac) },
        { label: '主机名', value: asset.hostname || '—' },
        { label: '设备类型', value: deviceTypeLabel(asset.device_type) },
        { label: '操作系统（推断）', value: asset.os_guess || '—' },
        { label: '厂商 / 型号', value: [asset.vendor, asset.model].filter(Boolean).join(' · ') || '—' },
        { label: '重要性', value: asset.importance ? <Tag tone={IMPORTANCE_TONE[asset.importance] ?? 'neutral'}>{asset.importance}</Tag> : '—' },
        { label: '台账状态', value: asset.status ? ASSET_STATUS_LABEL[asset.status] ?? asset.status : '—' },
        { label: '内 / 外网', value: <Tag tone={asset.is_internal === false ? 'orange' : 'neutral'}>{asset.is_internal === false ? '外网' : '内网'}</Tag> },
        { label: '负责人', value: asset.owner || '—' },
        { label: '部门', value: asset.department || '—' },
        { label: '业务分组', value: asset.group_name || '—' },
        { label: '标签', value: asset.tags && asset.tags.length > 0 ? <span className="flex flex-wrap gap-1">{asset.tags.map((t) => <Tag key={t} tone="outline">{t}</Tag>)}</span> : '—', span: 'full' },
        { label: '发现来源', value: asset.discovery_sources && asset.discovery_sources.length > 0 ? asset.discovery_sources.join(' / ') : '—', span: 1 },
        { label: '首次发现', value: formatDateTime(asset.first_seen) },
        { label: '最近发现', value: formatDateTime(asset.last_seen) },
        { label: '最近告警', value: asset.last_alert_at ? formatDateTime(asset.last_alert_at) : '—' },
        { label: '创建 / 更新', value: `${formatDateTime(asset.created_at)} / ${formatDateTime(asset.updated_at)}`, span: 'full' },
        { label: '备注', value: asset.notes || '—', span: 'full' },
      ]
    : [];

  const serviceColumns: DataTableColumn<AssetService>[] = [
    { id: 'port', header: '端口', width: '76px', cell: (r) => <span className="font-mono text-ink-1">{r.port ?? '—'}</span> },
    { id: 'protocol', header: '协议', width: '70px', cell: (r) => (r.protocol ? <Tag tone="outline">{r.protocol}</Tag> : <Dash />) },
    { id: 'service', header: '服务', width: '110px', cell: (r) => r.service || r.name || (r.product ? r.product : <Dash />) },
    {
      id: 'product',
      header: '产品 / 版本',
      cell: (r) => {
        const text = [r.product, r.version].filter(Boolean).join(' ') || (r.name && r.name !== r.service ? r.name : '');
        return text ? <span className="text-small text-ink-2">{text}</span> : <Dash />;
      },
    },
    { id: 'last_seen', header: '最近活跃', width: '120px', cell: (r) => (r.last_seen ? <span className="text-caption text-ink-2" title={formatDateTime(r.last_seen)}>{formatRelativeTime(r.last_seen)}</span> : <Dash />) },
  ];

  const recentAlerts: AlertRecord[] = alertsInfo?.recent ?? [];
  const recentIncidents: IncidentRecord[] = incidentsInfo?.recent ?? [];
  const files: RecoveredFileItem[] = (profile?.files ?? []) as RecoveredFileItem[];
  const iocs = profile?.iocs ?? [];
  const logsInfo = profile?.logs;

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'assets'] });
  };

  if (profileQuery.isError && !profile) {
    return (
      <div className="animate-tj-fade-in space-y-4" data-testid="asset-detail-page">
        <PageHeader title={`资产画像 #${id ?? '—'}`} breadcrumb={[{ label: '资产中心', to: '/assets' }, { label: `#${id ?? '—'}` }]} actions={<Button variant="ghost" size="sm" icon={<ArrowLeft size={13} />} onClick={() => navigate('/assets')}>返回资产中心</Button>} />
        <OpsErrorBanner error={profileQuery.error} fallback="资产画像加载失败（接口可能尚未就绪）" onRetry={() => void profileQuery.refetch()} />
        <AssetLookupFallback id={id} />
      </div>
    );
  }

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="asset-detail-page">
      <PageHeader
        icon={<Boxes size={20} />}
        title={
          asset ? (
            <span className="inline-flex flex-wrap items-center gap-2">
              <span className="font-mono">{asset.ip}</span>
              {asset.hostname ? <span className="text-h2 font-normal text-ink-2">{asset.hostname}</span> : null}
            </span>
          ) : (
            `资产画像 #${id ?? '—'}`
          )
        }
        description="资产身份信息、风险评分构成、关联告警与事件、最近 24 小时流量趋势与通信对端、开放服务及历史时间线。"
        breadcrumb={[{ label: '资产中心', to: '/assets' }, { label: asset?.ip ?? `#${id ?? '—'}` }]}
        meta={
          asset ? (
            <div className="flex flex-wrap items-center gap-2">
              <Tag tone={asset.status === 'confirmed' ? 'ok' : asset.status === 'discovered' ? 'cyan' : 'neutral'}>{asset.status ? ASSET_STATUS_LABEL[asset.status] ?? asset.status : '—'}</Tag>
              {asset.importance ? <Tag tone={IMPORTANCE_TONE[asset.importance] ?? 'neutral'}>{asset.importance}</Tag> : null}
              <Tag tone={asset.is_internal === false ? 'orange' : 'neutral'}>{asset.is_internal === false ? '外网资产' : '内网资产'}</Tag>
              <Tag tone="outline">{deviceTypeLabel(asset.device_type)}</Tag>
              {asset.risk_score != null ? <RiskScore score={asset.risk_score} size="sm" /> : null}
            </div>
          ) : null
        }
        actions={
          <>
            <Button variant="ghost" size="sm" icon={<ArrowLeft size={13} />} onClick={() => navigate('/assets')}>
              返回资产中心
            </Button>
            <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={profileQuery.isFetching} onClick={refresh}>
              刷新
            </Button>
            <Link to={`/search?q=${encodeURIComponent(asset ? `ip:${asset.ip}` : '')}&scope=all`}>
              <Button variant="secondary" size="sm" icon={<Search size={13} />}>
                全流量检索该资产
              </Button>
            </Link>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Pencil size={13} />} onClick={() => setEditOpen(true)} disabled={!asset}>
              编辑资产
            </RoleButton>
          </>
        }
      />

      {asset?.status === 'merged' && asset.merged_into_id ? (
        <Banner tone="info" inline>
          该资产已被合并到 <Link to={`/assets/${asset.merged_into_id}`} className="text-cyan-400 hover:underline">资产 #{asset.merged_into_id}</Link>，此处画像可能为历史快照。
        </Banner>
      ) : null}

      {profileQuery.isFetching && !profile ? (
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-[92px]" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <StatCard label="风险评分" value={risk?.risk_score ?? asset?.risk_score ?? '—'} icon={<ShieldAlert size={15} />} tone="cinnabar" loading={profileQuery.isLoading && !profile} hint={risk?.risk_level ? `风险等级 ${risk.risk_level}` : undefined} />
          <StatCard label="关联告警" value={alertsInfo?.total ?? asset?.alert_count ?? '—'} icon={<Siren size={15} />} tone="gold" loading={profileQuery.isLoading && !profile} hint={alertsInfo ? `未处置 ${alertsInfo.open ?? 0}` : undefined} />
          <StatCard label="关联事件" value={incidentsInfo?.total ?? asset?.incident_count ?? '—'} icon={<Crosshair size={15} />} tone="cyan" loading={profileQuery.isLoading && !profile} hint={incidentsInfo?.recent ? `最近 ${incidentsInfo.recent.length} 条` : undefined} />
          <StatCard
            label="近 24h 流量"
            value={flows?.total_24h != null ? formatCompactNumber(flows.total_24h) : '—'}
            unit="会话"
            icon={<Waypoints size={15} />}
            tone="ok"
            loading={profileQuery.isLoading && !profile}
            hint={flows ? `入 ${formatBytes(flows.bytes_in_24h ?? 0)} · 出 ${formatBytes(flows.bytes_out_24h ?? 0)}` : undefined}
          />
        </div>
      )}

      {profileQuery.isError ? <OpsErrorBanner error={profileQuery.error} fallback="资产画像加载失败" onRetry={() => void profileQuery.refetch()} /> : null}

      <div className="grid grid-cols-12 gap-4">
        <div className="col-span-12 space-y-4 xl:col-span-8">
          <SectionCard
            title="风险评分构成"
            description="基于告警、事件、情报命中、暴露面与重要性等因素加权计算；分数越高处置优先级越高。"
            tone="gold"
            actions={
              risk?.risk_level ? (
                <Tag tone="cinnabar">等级 {risk.risk_level}</Tag>
              ) : undefined
            }
          >
            {profileQuery.isLoading && !profile ? (
              <Skeleton className="h-28" />
            ) : riskFactors.length === 0 ? (
              <EmptyState compact title="暂无风险因子" description="风险因子会在关联告警、事件或情报命中后自动生成。" />
            ) : (
              <div className="space-y-3">
                {riskFactors.map((f) => {
                  const w = f.weight ?? 0;
                  return (
                    <div key={f.factor} className="space-y-1">
                      <div className="flex items-center justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="tj-truncate text-body text-ink-1">{f.factor}</span>
                          {f.detail ? <span className="tj-truncate text-caption text-ink-3">{f.detail}</span> : null}
                        </div>
                        <span className="tj-nums shrink-0 font-mono text-caption text-ink-2">{typeof w === 'number' ? w.toFixed(w % 1 === 0 ? 0 : 1) : '—'}</span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-sm bg-bg-3">
                        <div
                          className="h-full rounded-sm"
                          style={{ width: `${Math.max(2, Math.min(100, (Math.abs(w) / maxWeight) * 100))}%`, background: 'linear-gradient(90deg, var(--tj-cinnabar-600), var(--tj-cinnabar-500))' }}
                        />
                      </div>
                    </div>
                  );
                })}
                <p className="pt-1 text-caption text-ink-3">因子权重反映各项因素对风险总分的贡献；负向因子表示降低风险（例如低重要性/无暴露）。</p>
              </div>
            )}
          </SectionCard>

          <ChartCard
            title="近 24 小时流量趋势"
            description="按时间桶汇总该资产的会话数与字节数（来自最近 24 小时流量）"
            height={240}
            loading={profileQuery.isLoading && !profile}
            empty={series.length === 0}
            emptyTitle="暂无流量趋势数据"
            emptyDescription="该资产在最近 24 小时内没有可用的流量聚合数据。"
          >
            <TrendChart
              data={series}
              series={[
                { key: 'bytes', name: '字节数', type: 'bar', color: CHART_CYAN },
                { key: 'flows', name: '会话数', type: 'line', color: CHART_GOLD },
              ]}
              height={240}
              valueFormatter={(v) => (v >= 1024 ? formatBytes(v) : formatNumber(v))}
            />
          </ChartCard>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionCard title="通信对端 Top" description="最近 24 小时按字节数排序的通信对端" padding="sm">
              <TopBarList
                items={peerItems}
                max={8}
                loading={profileQuery.isLoading && !profile}
                empty={peerItems.length === 0}
                emptyText="暂无通信对端"
                valueFormatter={(v) => formatBytes(v)}
              />
            </SectionCard>
            <SectionCard title="最近告警" description={alertsInfo ? `共 ${alertsInfo.total} 条关联告警，未处置 ${alertsInfo.open ?? 0} 条` : '关联告警'} padding="sm">
              {profileQuery.isLoading && !profile ? (
                <Skeleton className="h-32" />
              ) : recentAlerts.length === 0 ? (
                <EmptyState compact title="暂无关联告警" description="该资产目前没有命中的检测告警。" />
              ) : (
                <ul className="tj-scroll max-h-[260px] space-y-1 overflow-y-auto pr-1">
                  {recentAlerts.map((a) => (
                    <li key={a.id} className="rounded-sm px-2 py-1.5 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]">
                      <Link to={alertLink(a)} className="flex items-start gap-2">
                        <SeverityBadge severity={a.severity} size="sm" className="mt-0.5 shrink-0" />
                        <div className="min-w-0 flex-1">
                          <div className="tj-truncate text-small text-ink-1 hover:text-cyan-400">{a.title}</div>
                          <div className="flex items-center gap-2 text-caption text-ink-3">
                            <StatusPill status={a.status} size="sm" />
                            <span className="tj-truncate font-mono">{a.alert_uid}</span>
                            <span className="ml-auto shrink-0">{a.last_seen ? formatRelativeTime(a.last_seen) : ''}</span>
                          </div>
                        </div>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>
          </div>

          <SectionCard
            title="关联事件"
            description={incidentsInfo ? `共 ${incidentsInfo.total} 个关联安全事件` : '关联安全事件'}
            padding="sm"
            actions={
              <Link to={`/events?q=${encodeURIComponent(asset?.ip ?? '')}`} className="text-caption text-cyan-400 hover:underline">
                在事件中心查看
              </Link>
            }
          >
            {recentIncidents.length === 0 ? (
              <EmptyState compact title="暂无关联事件" description="告警升级为事件并关联到该资产后会出现在这里。" />
            ) : (
              <ul className="space-y-1">
                {recentIncidents.map((inc) => (
                  <li key={inc.id}>
                    <Link to={`/events/${inc.id}`} className="flex items-center gap-2 rounded-sm px-2 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]">
                      <SeverityBadge severity={inc.severity} size="sm" />
                      <span className="tj-truncate flex-1 text-small text-ink-1">{inc.title}</span>
                      {inc.kill_chain_phases && inc.kill_chain_phases.length > 0 ? <span className="hidden shrink-0 lg:inline"><KillPhases phases={inc.kill_chain_phases} /></span> : null}
                      <StatusPill status={inc.status} size="sm" />
                      <span className="shrink-0 text-caption text-ink-3">{inc.last_seen ? formatRelativeTime(inc.last_seen) : ''}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="历史时间线" description="告警、事件、流量与情报命中等关键节点的时序汇总" padding="sm">
            <Timeline items={timelineItems} emptyTitle="暂无时间线记录" emptyDescription="该资产尚未产生可展示的历史事件。" />
          </SectionCard>
        </div>

        <div className="col-span-12 space-y-4 xl:col-span-4">
          {profileQuery.isLoading && !profile ? (
            <SectionCard title="资产身份">
              <Skeleton className="h-64" />
            </SectionCard>
          ) : asset ? (
            <EvidencePanel title="资产身份" description="台账基础属性（可在「编辑资产」中维护）" fields={identityItems} fieldColumns={1} />
          ) : null}

          <SectionCard title="开放服务与端口" description="由流量与日志被动识别" padding="sm">
            {profileQuery.isLoading && !profile ? (
              <Skeleton className="h-24" />
            ) : (
              <DataTable<AssetService>
                columns={serviceColumns}
                data={asset?.services ?? []}
                rowKey={(r, i) => `${r.port ?? 'x'}-${r.protocol ?? 'x'}-${i}`}
                bare
                stickyFirstColumn={false}
                defaultPageSize={10}
                pageSizes={[10, 20, 50]}
                emptyTitle="暂无服务信息"
                emptyDescription="当流量中识别到该资产暴露端口或服务指纹后将自动补充。"
              />
            )}
          </SectionCard>

          <SectionCard title="情报命中" description={iocs.length > 0 ? `${iocs.length} 条关联 IOC` : '关联威胁情报'} padding="sm">
            {iocs.length === 0 ? (
              <EmptyState compact title="暂无情报命中" description="该资产的 IP / 域名 / 文件哈希命中威胁情报后会显示在这里。" />
            ) : (
              <ul className="space-y-1">
                {iocs.map((raw, i) => {
                  const it = raw as Record<string, unknown>;
                  return (
                    <li key={String(it.id ?? i)} className="flex items-center gap-2 rounded-sm px-1.5 py-1.5 text-small">
                      <Tag tone="cinnabar">{String(it.ioc_type ?? 'ioc')}</Tag>
                      <span className="tj-truncate flex-1 font-mono text-ink-1" title={String(it.value ?? '')}>{String(it.value ?? '—')}</span>
                      {it.threat_level ? <Tag tone="outline">{String(it.threat_level)}</Tag> : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="最近样本文件" description={files.length > 0 ? `${files.length} 个从流量中还原的文件` : '流量还原文件'} padding="sm">
            {files.length === 0 ? (
              <EmptyState compact title="暂无样本文件" description="该资产通信中还原出的文件样本会列在这里。" />
            ) : (
              <ul className="space-y-1">
                {files.map((f) => (
                  <li key={f.id} className="flex items-center gap-2 rounded-sm px-1.5 py-1.5">
                    <FileWarning size={13} className="shrink-0 text-ink-3" />
                    <div className="min-w-0 flex-1">
                      <div className="tj-truncate text-small text-ink-1" title={f.filename ?? ''}>{f.filename || `文件 #${f.id}`}</div>
                      <div className="tj-truncate font-mono text-caption text-ink-3">{f.sha256 ? f.sha256.slice(0, 16) + '…' : '—'} · {f.size_bytes != null ? formatBytes(f.size_bytes) : '—'}</div>
                    </div>
                    {f.av_verdict ? (
                      <Tag tone={f.av_verdict === 'malicious' ? 'cinnabar' : f.av_verdict === 'suspicious' ? 'warn' : f.av_verdict === 'clean' ? 'ok' : 'neutral'}>{f.av_verdict}</Tag>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="日志关联" description="来自日志接入的该资产主机日志" padding="sm">
            {logsInfo && (logsInfo.recent?.length ?? 0) > 0 ? (
              <ul className="tj-scroll max-h-[220px] space-y-1 overflow-y-auto">
                {(logsInfo.recent ?? []).map((l, i) => {
                  const it = l as Record<string, unknown>;
                  return (
                    <li key={i} className="rounded-sm border border-line-1 bg-bg-1 px-2 py-1.5">
                      <div className="flex items-center gap-2 text-caption text-ink-3">
                        <Tag tone="outline">{String(it.log_type ?? it.source ?? 'log')}</Tag>
                        <span>{it.event_time ? formatDateTime(String(it.event_time)) : ''}</span>
                      </div>
                      <div className="tj-clamp-2 mt-1 break-all text-small text-ink-2">{String(it.message ?? it.title ?? it.raw ?? JSON.stringify(it))}</div>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <EmptyState compact title="暂无关联日志" description={logsInfo ? `近 24 小时共 ${logsInfo.total_24h ?? 0} 条日志，暂无最近明细。` : '尚未接入该资产主机的日志，或接口暂未返回日志明细。'} />
            )}
          </SectionCard>

          <SectionCard padding="sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-caption text-ink-3">
                {profile?.generated_at ? `画像生成于 ${formatDateTime(profile.generated_at)}` : '画像由服务端实时聚合'}
              </span>
              <span className="inline-flex items-center gap-1 text-caption text-ink-3">
                <Globe size={12} /> {canWrite ? '可编辑' : '只读视图'}
              </span>
            </div>
          </SectionCard>
        </div>
      </div>

      <AssetFormModal
        open={editOpen}
        onOpenChange={setEditOpen}
        asset={asset ?? null}
        onSaved={() => {
          refresh();
        }}
      />
    </div>
  );
}

/** 仅在 profile 接口失败时尝试展示基础台账信息 */
function AssetLookupFallback({ id }: { id?: string }) {
  const q = useQuery({
    queryKey: ['ops', 'assets', 'asset', String(id)],
    queryFn: () => assetsApi.get(id as string),
    enabled: Boolean(id),
    retry: 0,
  });
  const a = q.data;
  if (q.isLoading) return <Skeleton className="h-32" />;
  if (!a) return null;
  return (
    <SectionCard title="基础台账信息" description="画像接口暂不可用，以下为资产台账中的基础字段">
      <DescriptionList
        columns={3}
        items={[
          { label: 'IP 地址', value: a.ip, mono: true },
          { label: '主机名', value: a.hostname || '—' },
          { label: '设备类型', value: deviceTypeLabel(a.device_type) },
          { label: '重要性', value: a.importance || '—' },
          { label: '负责人', value: a.owner || '—' },
          { label: '最近发现', value: formatDateTime(a.last_seen) },
        ]}
      />
    </SectionCard>
  );
}

function KillPhases({ phases }: { phases: string[] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {phases.slice(0, 3).map((p) => (
        <Tag key={p} tone="outline">
          {p}
        </Tag>
      ))}
    </span>
  );
}
