// 事件详情 /events/:id：概览、关联告警（合并/拆分）、攻击链、时间线、评论、状态流转
import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  GitBranch,
  Link2,
  MessageSquare,
  MonitorPlay,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
  Unlink,
  Workflow,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import {
  AssetChip,
  EvidencePanel,
  KillChainRibbon,
  MitreBadge,
  PageHeader,
  RiskScore,
  SectionCard,
  SeverityBadge,
  StatusPill,
  Timeline,
  killChainLabel,
  type TimelineItem,
} from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { incidentTriagePath } from '@/lib/aiLinks';
import { useTabParam } from '@/hooks/useUrlParam';
import { useDebouncedValue } from '@/hooks/useListQuery';
import { formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { incidentsApi } from '@/api/ops/incidents';
import { alertsOpsApi } from '@/api/ops/alerts';
import { useAuthStore } from '@/stores/auth';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, TagList, useOpsRole } from '@/components/ops/common';
import { FlowDetailDrawer } from '@/components/ops/FlowDetailDrawer';
import type { AlertRecord, AttackChainNode, IncidentRecord, IncidentTimelineItem } from '@/types/ops';

const TABS = ['overview', 'alerts', 'attack-chain', 'timeline', 'comments'] as const;
type EventTab = (typeof TABS)[number];
function normalizeTab(raw: string): EventTab {
  return (TABS as readonly string[]).includes(raw) ? (raw as EventTab) : 'overview';
}

const STATUS_ORDER = ['open', 'investigating', 'contained', 'resolved', 'closed'];
const STATUS_LABEL: Record<string, string> = {
  open: '待处置',
  investigating: '调查中',
  contained: '已遏制',
  resolved: '已解决',
  closed: '已关闭',
};

interface TransitionDef {
  to: string;
  label: string;
  variant: 'primary' | 'secondary' | 'ghost' | 'outline-danger' | 'danger';
  tip: string;
}
const TRANSITIONS: Record<string, TransitionDef[]> = {
  open: [{ to: 'investigating', label: '开始调查', variant: 'primary', tip: '状态 open → investigating' }],
  investigating: [
    { to: 'contained', label: '标记已遏制', variant: 'primary', tip: '状态 investigating → contained' },
    { to: 'resolved', label: '标记已解决', variant: 'secondary', tip: '状态 investigating → resolved' },
  ],
  contained: [
    { to: 'resolved', label: '标记已解决', variant: 'primary', tip: '状态 contained → resolved' },
    { to: 'closed', label: '关闭事件', variant: 'outline-danger', tip: '状态 contained → closed' },
  ],
  resolved: [
    { to: 'closed', label: '关闭事件', variant: 'primary', tip: '状态 resolved → closed' },
    { to: 'investigating', label: '重新调查', variant: 'ghost', tip: '状态 resolved → investigating（唯一允许的回退）' },
  ],
  closed: [],
};

function timelineTone(eventType?: string): TimelineItem['tone'] {
  const t = (eventType ?? '').toLowerCase();
  if (t.includes('alert')) return 'danger';
  if (t.includes('status') || t.includes('resolve') || t.includes('close')) return 'gold';
  if (t.includes('comment') || t.includes('note')) return 'cyan';
  if (t.includes('chain') || t.includes('attack')) return 'simulated';
  if (t.includes('create')) return 'ok';
  return 'default';
}

function validateIp(v: string): boolean {
  if (!/^(\d{1,3})(\.\d{1,3}){3}$/.test(v)) return false;
  return v.split('.').every((p) => Number(p) >= 0 && Number(p) <= 255);
}

function nodeRefLink(node: AttackChainNode): { to?: string; label?: string } {
  const id = node.ref_id;
  if (!node.ref_type || id == null || String(id) === '') return {};
  switch (node.ref_type) {
    case 'alert':
      return { to: `/alerts/${id}`, label: `告警 #${id}` };
    case 'incident':
      return { to: `/events/${id}`, label: `事件 #${id}` };
    case 'asset':
      return { to: `/assets/${id}`, label: `资产 #${id}` };
    case 'ioc':
      return { to: `/intel?tab=iocs&q=${encodeURIComponent(String(id))}`, label: `IOC #${id}` };
    default:
      return { label: `${node.ref_type} #${id}` };
  }
}

export default function EventDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { canWrite, isAdmin, username } = useOpsRole();
  const currentUser = useAuthStore((s) => s.user);
  const eventId = id ?? '';
  useDocumentTitle(eventId ? `事件 #${eventId}` : '事件详情');
  const [rawTab, setTab] = useTabParam('overview');
  const tab = normalizeTab(rawTab);

  const [transitioning, setTransitioning] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // 关联告警
  const [linkOpen, setLinkOpen] = useState(false);
  const [linkQueryText, setLinkQueryText] = useState('');
  const linkQ = useDebouncedValue(linkQueryText, 350);
  const [linkSelected, setLinkSelected] = useState<Set<string>>(new Set());
  const [linking, setLinking] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [unlinkTarget, setUnlinkTarget] = useState<AlertRecord | null>(null);
  const [unlinking, setUnlinking] = useState(false);
  const [unlinkError, setUnlinkError] = useState<string | null>(null);

  // 攻击链
  const [rebuilding, setRebuilding] = useState(false);
  const [chainError, setChainError] = useState<string | null>(null);
  const [flowId, setFlowId] = useState<number | null>(null);

  // 时间线备注
  const [noteTitle, setNoteTitle] = useState('');
  const [noteDesc, setNoteDesc] = useState('');
  const [noteError, setNoteError] = useState<string | null>(null);
  const [noteSaving, setNoteSaving] = useState(false);

  // 评论
  const [commentText, setCommentText] = useState('');
  const [commentError, setCommentError] = useState<string | null>(null);
  const [commentSaving, setCommentSaving] = useState(false);

  const detailQuery = useQuery({
    queryKey: ['ops', 'incidents', 'detail', eventId],
    queryFn: () => incidentsApi.get(eventId),
    enabled: Boolean(eventId),
  });
  const incident: IncidentRecord | undefined = detailQuery.data;

  const alertsQuery = useQuery({
    queryKey: ['ops', 'incidents', 'alerts', eventId],
    queryFn: () => incidentsApi.alerts(eventId),
    enabled: Boolean(eventId) && (tab === 'alerts' || tab === 'overview'),
  });

  const chainQuery = useQuery({
    queryKey: ['ops', 'incidents', 'chain', eventId],
    queryFn: () => incidentsApi.attackChain(eventId),
    enabled: Boolean(eventId) && (tab === 'attack-chain' || tab === 'overview'),
  });

  const timelineQuery = useQuery({
    queryKey: ['ops', 'incidents', 'timeline', eventId],
    queryFn: () => incidentsApi.timeline(eventId),
    enabled: Boolean(eventId) && tab === 'timeline',
  });

  const commentsQuery = useQuery({
    queryKey: ['ops', 'incidents', 'comments', eventId],
    queryFn: () => incidentsApi.comments(eventId),
    enabled: Boolean(eventId) && tab === 'comments',
  });

  const linkCandidatesQuery = useQuery({
    queryKey: ['ops', 'incidents', 'link-candidates', eventId, linkQ],
    queryFn: () => alertsOpsApi.list({ q: linkQ || undefined, page: 1, page_size: 20, sort: '-last_seen', has_incident: 'false' }),
    enabled: linkOpen && Boolean(eventId),
    placeholderData: (prev) => prev,
  });

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'incidents'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'alerts'] });
    void qc.invalidateQueries({ queryKey: ['alerts', 'center'] });
  };

  const transition = async (to: string, label: string) => {
    setTransitioning(to);
    setActionError(null);
    try {
      await incidentsApi.update(eventId, { status: to });
      toast.success(`事件状态已更新为「${STATUS_LABEL[to] ?? to}」`, { title: label });
      invalidateAll();
    } catch (err) {
      setActionError(errorMessage(err, '状态更新失败'));
    } finally {
      setTransitioning(null);
    }
  };

  const confirmDelete = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await incidentsApi.remove(eventId);
      toast.success('事件已删除', { title: '删除成功' });
      setDeleteOpen(false);
      invalidateAll();
      navigate('/events', { replace: true });
    } catch (err) {
      setDeleteError(errorMessage(err, '删除事件失败'));
    } finally {
      setDeleting(false);
    }
  };

  const submitLink = async () => {
    const ids = Array.from(linkSelected)
      .map((s) => Number(s))
      .filter((n) => Number.isFinite(n));
    if (ids.length === 0) {
      setLinkError('请先勾选要关联的告警');
      return;
    }
    setLinking(true);
    setLinkError(null);
    try {
      const res = await incidentsApi.linkAlerts(eventId, ids);
      toast.success(`已关联 ${res.linked ?? ids.length} 条告警${res.skipped ? `，跳过 ${res.skipped} 条` : ''}`, { title: '合并告警' });
      setLinkOpen(false);
      setLinkSelected(new Set());
      invalidateAll();
    } catch (err) {
      setLinkError(errorMessage(err, '关联告警失败'));
    } finally {
      setLinking(false);
    }
  };

  const confirmUnlink = async () => {
    if (!unlinkTarget) return;
    setUnlinking(true);
    setUnlinkError(null);
    try {
      await incidentsApi.unlinkAlert(eventId, unlinkTarget.id);
      toast.success(`已将告警 #${unlinkTarget.id} 从事件中移除`, { title: '拆分告警' });
      setUnlinkTarget(null);
      invalidateAll();
    } catch (err) {
      setUnlinkError(errorMessage(err, '移除告警失败'));
    } finally {
      setUnlinking(false);
    }
  };

  const rebuildChain = async () => {
    setRebuilding(true);
    setChainError(null);
    try {
      await incidentsApi.rebuildAttackChain(eventId, { force: true });
      toast.success('攻击链已重新生成', { title: '重建完成' });
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'chain', eventId] });
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'detail', eventId] });
    } catch (err) {
      setChainError(errorMessage(err, '重建攻击链失败'));
    } finally {
      setRebuilding(false);
    }
  };

  const submitNote = async () => {
    if (!noteTitle.trim() && !noteDesc.trim()) {
      setNoteError('请填写备注标题或内容');
      return;
    }
    setNoteSaving(true);
    setNoteError(null);
    try {
      await incidentsApi.addTimelineNote(eventId, {
        title: noteTitle.trim() || '调查备注',
        description: noteDesc.trim() || undefined,
      });
      toast.success('备注已加入事件时间线');
      setNoteTitle('');
      setNoteDesc('');
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'timeline', eventId] });
    } catch (err) {
      setNoteError(errorMessage(err, '添加备注失败'));
    } finally {
      setNoteSaving(false);
    }
  };

  const submitComment = async () => {
    const content = commentText.trim();
    if (!content) {
      setCommentError('评论内容不能为空');
      return;
    }
    setCommentSaving(true);
    setCommentError(null);
    try {
      await incidentsApi.addComment(eventId, content);
      toast.success('评论已发布');
      setCommentText('');
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'comments', eventId] });
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'detail', eventId] });
    } catch (err) {
      setCommentError(errorMessage(err, '发布评论失败'));
    } finally {
      setCommentSaving(false);
    }
  };

  const removeComment = async (commentId: number) => {
    try {
      await incidentsApi.deleteComment(eventId, commentId);
      toast.success('评论已删除');
      void qc.invalidateQueries({ queryKey: ['ops', 'incidents', 'comments', eventId] });
    } catch (err) {
      toast.error(errorMessage(err, '删除评论失败'));
    }
  };

  const chain = chainQuery.data;
  const nodes = chain?.nodes ?? [];
  const edges = chain?.edges ?? [];
  const phases = useMemo(() => {
    if (chain?.chain?.phases && chain.chain.phases.length > 0) return chain.chain.phases;
    const set = new Set<string>();
    for (const n of nodes) if (n.phase) set.add(n.phase);
    return Array.from(set);
  }, [chain, nodes]);

  const nodesByPhase = useMemo(() => {
    const map = new Map<string, AttackChainNode[]>();
    for (const n of nodes) {
      const key = n.phase || 'unknown';
      const list = map.get(key) ?? [];
      list.push(n);
      map.set(key, list);
    }
    for (const list of map.values()) {
      list.sort((a, b) => (a.order_index ?? 0) - (b.order_index ?? 0));
    }
    // 先按 phases 顺序，再补上其余阶段
    const ordered: { phase: string; nodes: AttackChainNode[] }[] = [];
    const seen = new Set<string>();
    for (const p of [...phases, ...Array.from(map.keys())]) {
      if (seen.has(p) || !map.has(p)) continue;
      seen.add(p);
      ordered.push({ phase: p, nodes: map.get(p) ?? [] });
    }
    return ordered;
  }, [nodes, phases]);

  const timelineItems: TimelineItem[] = useMemo(() => {
    const list = timelineQuery.data?.items ?? [];
    return list.map((t: IncidentTimelineItem) => ({
      id: String(t.id),
      time: t.event_time ?? t.created_at ?? new Date().toISOString(),
      title: t.title || t.event_type || '事件记录',
      description: t.description ?? undefined,
      tone: timelineTone(t.event_type),
      actor: t.actor ?? undefined,
      tags: t.event_type ? [t.event_type] : undefined,
    }));
  }, [timelineQuery.data]);

  const alertColumns: DataTableColumn<AlertRecord>[] = [
    { id: 'severity', header: '严重级', width: '84px', cell: (r) => <SeverityBadge severity={r.severity} size="sm" /> },
    {
      id: 'title',
      header: '告警',
      cell: (r) => (
        <div className="min-w-0">
          <Link to={`/alerts/${r.id}`} className="tj-truncate block max-w-[380px] font-medium text-ink-1 hover:text-cyan-400" title={r.title}>
            {r.title}
          </Link>
          <div className="font-mono text-caption text-ink-3">{r.alert_uid}</div>
        </div>
      ),
    },
    {
      id: 'endpoints',
      header: '源 / 目的',
      width: '190px',
      cell: (r) => (
        <div className="space-y-0.5 font-mono text-caption">
          <div className="tj-truncate text-ink-1">{r.src_ip ?? '—'}</div>
          <div className="tj-truncate text-ink-3">{r.dst_ip ? `→ ${r.dst_ip}` : '→ —'}</div>
        </div>
      ),
    },
    { id: 'status', header: '状态', width: '96px', cell: (r) => <StatusPill status={r.status} size="sm" /> },
    { id: 'last_seen', header: '最近发生', width: '130px', cell: (r) => (r.last_seen ? <span className="font-mono text-caption text-ink-2">{formatDateTime(r.last_seen)}</span> : <Dash />) },
    {
      id: 'mitre',
      header: 'MITRE ATT&CK',
      width: '190px',
      cell: (r) =>
        r.mitre_technique || r.mitre_tactic ? (
          <MitreBadge technique={r.mitre_technique} tactic={r.mitre_tactic} />
        ) : (
          <Dash />
        ),
    },
    {
      id: 'actions',
      header: '拆分',
      width: '92px',
      cell: (r) => (
        <RoleButton
          minRole="analyst"
          size="sm"
          variant="ghost"
          icon={<Unlink size={12} />}
          onClick={(e) => {
            e.stopPropagation();
            setUnlinkError(null);
            setUnlinkTarget(r);
          }}
        >
          移除
        </RoleButton>
      ),
    },
  ];

  if (!eventId) {
    return (
      <div className="p-6 text-small text-ink-3">
        缺少事件 ID，<Link to="/events" className="text-cyan-400 hover:underline">返回事件工作台</Link>。
      </div>
    );
  }

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="event-detail-page">
      <PageHeader
        title={incident ? incident.title : `事件 #${eventId}`}
        icon={<GitBranch size={20} />}
        breadcrumb={[{ label: '事件工作台', to: '/events' }, { label: incident?.incident_uid ?? `#${eventId}` }]}
        description={incident?.summary || '关联告警、还原攻击链、推进事件状态并记录调查过程。'}
        meta={
          incident ? (
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={incident.severity} size="sm" />
              <StatusPill status={incident.status} size="sm" />
              {incident.priority ? <Tag tone="orange">优先级 {incident.priority}</Tag> : null}
              {incident.attack_type ? <Tag tone="outline">{incident.attack_type}</Tag> : null}
              <span className="font-mono text-caption text-ink-3">{incident.incident_uid}</span>
            </div>
          ) : undefined
        }
        actions={
          <>
            <Button variant="ghost" size="sm" icon={<ArrowLeft size={13} />} onClick={() => navigate('/events')}>
              返回列表
            </Button>
            <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={detailQuery.isFetching} onClick={() => void detailQuery.refetch()}>
              刷新
            </Button>
            <RoleButton
              minRole="analyst"
              variant="secondary"
              size="sm"
              icon={<Sparkles size={13} />}
              onClick={() => navigate(incidentTriagePath(eventId))}
              data-testid="event-ai-triage"
            >
              AI 研判
            </RoleButton>
            <RoleButton minRole="analyst" variant="outline-danger" size="sm" icon={<Trash2 size={13} />} onClick={() => { setDeleteError(null); setDeleteOpen(true); }} disabled={!incident}>
              删除事件
            </RoleButton>
          </>
        }
      />

      {detailQuery.isLoading ? (
        <div className="space-y-3">
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-48 w-full" />
        </div>
      ) : detailQuery.isError ? (
        <OpsErrorBanner error={detailQuery.error} fallback="事件详情加载失败" onRetry={() => void detailQuery.refetch()} />
      ) : incident ? (
        <>
          <SectionCard tone="gold" padding="sm">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                {STATUS_ORDER.map((s, idx) => {
                  const active = s === incident.status;
                  const passed = STATUS_ORDER.indexOf(incident.status) > idx && incident.status !== 'closed';
                  return (
                    <div key={s} className="flex items-center gap-2">
                      <span
                        className={`inline-flex h-6 items-center rounded-sm border px-2 text-caption ${
                          active
                            ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] bg-cyan-soft font-medium text-cyan-400'
                            : passed
                              ? 'border-line-2 bg-bg-3 text-ink-2'
                              : 'border-line-1 bg-bg-1 text-ink-4'
                        }`}
                      >
                        {STATUS_LABEL[s]}
                      </span>
                      {idx < STATUS_ORDER.length - 1 ? <ArrowRight size={12} className={passed ? 'text-cyan-400' : 'text-ink-4'} /> : null}
                    </div>
                  );
                })}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(TRANSITIONS[incident.status] ?? []).length === 0 ? (
                  <span className="text-caption text-ink-3">事件已关闭，无可用状态流转；可在详情中查看历史与证据。</span>
                ) : (
                  (TRANSITIONS[incident.status] ?? []).map((t) => (
                    <RoleButton
                      key={t.to}
                      minRole="analyst"
                      size="sm"
                      variant={t.variant}
                      loading={transitioning === t.to}
                      disabled={transitioning != null && transitioning !== t.to}
                      tooltip={t.tip}
                      onClick={() => void transition(t.to, t.label)}
                    >
                      {t.label}
                    </RoleButton>
                  ))
                )}
              </div>
            </div>
            {actionError ? (
              <Banner tone="danger" className="mt-3">
                {actionError}
              </Banner>
            ) : null}
          </SectionCard>

          <Tabs value={tab} onValueChange={(v) => setTab(v)}>
            <TabsList aria-label="事件详情分区">
              <TabsTrigger value="overview">概览</TabsTrigger>
              <TabsTrigger value="alerts">
                关联告警
                <span className="ml-1 rounded-sm bg-bg-3 px-1.5 font-mono text-[11px] text-ink-2">{alertsQuery.data?.total ?? incident.alert_count ?? 0}</span>
              </TabsTrigger>
              <TabsTrigger value="attack-chain">攻击链</TabsTrigger>
              <TabsTrigger value="timeline">时间线</TabsTrigger>
              <TabsTrigger value="comments">
                评论
                <span className="ml-1 rounded-sm bg-bg-3 px-1.5 font-mono text-[11px] text-ink-2">{commentsQuery.data?.total ?? incident.comments_count ?? 0}</span>
              </TabsTrigger>
            </TabsList>

            <TabsContent value="overview" className="mt-4 space-y-4">
              <div className="grid gap-4 lg:grid-cols-3">
                <div className="lg:col-span-2">
                  <EvidencePanel
                    title="事件概览"
                    description="事件基本信息、网络指标与攻击面"
                    fieldColumns={3}
                    fields={[
                      { label: '事件编号', value: incident.incident_uid, mono: true, copyable: true },
                      { label: '严重级', value: <SeverityBadge severity={incident.severity} size="sm" /> },
                      { label: '当前状态', value: <StatusPill status={incident.status} size="sm" /> },
                      { label: '风险分', value: incident.risk_score != null ? <RiskScore score={incident.risk_score} size="sm" showLabel /> : <Dash /> },
                      { label: '置信度', value: incident.confidence != null ? `${Math.round(incident.confidence * 100)}%` : <Dash />, mono: true },
                      { label: '优先级', value: incident.priority ? <Tag tone="orange">{incident.priority}</Tag> : <Dash /> },
                      { label: '攻击类型', value: incident.attack_type || <Dash /> },
                      { label: '攻击阶段', value: incident.attack_stage || <Dash /> },
                      { label: '首次发现', value: incident.first_seen ? formatDateTime(incident.first_seen) : <Dash />, mono: true },
                      { label: '最近活动', value: incident.last_seen ? `${formatDateTime(incident.last_seen)}（${formatRelativeTime(incident.last_seen)}）` : <Dash />, span: 2 },
                      { label: '源 IP', value: incident.src_ip ? <span className="font-mono">{incident.src_ip}</span> : <Dash /> },
                      { label: '目的 IP', value: incident.dst_ip ? <span className="font-mono">{incident.dst_ip}</span> : <Dash /> },
                      { label: '标签', value: <TagList values={incident.tags ?? []} max={6} />, span: 'full' },
                      { label: '摘要', value: incident.summary || <Dash />, span: 'full' },
                      { label: '创建时间', value: incident.created_at ? formatDateTime(incident.created_at) : <Dash />, mono: true },
                      { label: '更新时间', value: incident.updated_at ? formatDateTime(incident.updated_at) : <Dash />, mono: true },
                      { label: '解决时间', value: incident.resolved_at ? formatDateTime(incident.resolved_at) : <Dash />, mono: true },
                      { label: '关闭时间', value: incident.closed_at ? formatDateTime(incident.closed_at) : <Dash />, mono: true },
                    ]}
                  />
                </div>
                <div className="space-y-4">
                  <SectionCard title="攻击阶段（Kill Chain）" padding="sm">
                    {incident.kill_chain_phases && incident.kill_chain_phases.length > 0 ? (
                      <KillChainRibbon phases={incident.kill_chain_phases} />
                    ) : (
                      <EmptyState compact title="尚未识别攻击阶段" description="告警关联或重建攻击链后自动补齐阶段。" />
                    )}
                  </SectionCard>
                  <SectionCard title="MITRE ATT&CK 战术" padding="sm">
                    {incident.mitre_tactics && incident.mitre_tactics.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5" data-testid="incident-mitre-tactics">
                        {incident.mitre_tactics.map((t) => (
                          <MitreBadge key={t} tactic={t} />
                        ))}
                      </div>
                    ) : (
                      <div className="text-caption text-ink-3">
                        事件及关联告警均未命中确定性 ATT&CK 映射（缺少已知告警类型、攻击阶段或规则线索）。
                      </div>
                    )}
                  </SectionCard>
                  <SectionCard title="受影响资产" padding="sm">
                    {incident.affected_asset_ids && incident.affected_asset_ids.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {incident.affected_asset_ids.map((aid) => (
                          <AssetChip key={String(aid)} ip={`#${aid}`} to={`/assets/${aid}`} title={`查看资产 #${aid} 画像`} />
                        ))}
                      </div>
                    ) : (
                      <div className="text-caption text-ink-3">暂无关联资产</div>
                    )}
                  </SectionCard>
                </div>
              </div>
            </TabsContent>

            <TabsContent value="alerts" className="mt-4 space-y-4">
              <SectionCard
                title="关联告警"
                description="事件由这些告警聚合而成；可将其他告警合并进本事件，或将误关联的告警移出（拆分）"
                padding="sm"
                actions={
                  <>
                    <RoleButton
                      minRole="analyst"
                      size="sm"
                      variant="primary"
                      icon={<Link2 size={13} />}
                      onClick={() => {
                        setLinkError(null);
                        setLinkQueryText('');
                        setLinkSelected(new Set());
                        setLinkOpen(true);
                      }}
                    >
                      关联告警
                    </RoleButton>
                    <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={alertsQuery.isFetching} onClick={() => void alertsQuery.refetch()}>
                      刷新
                    </Button>
                  </>
                }
              >
                {alertsQuery.isError ? (
                  <OpsErrorBanner error={alertsQuery.error} fallback="关联告警加载失败" onRetry={() => void alertsQuery.refetch()} />
                ) : (
                  <DataTable<AlertRecord>
                    columns={alertColumns}
                    data={alertsQuery.data?.items ?? []}
                    rowKey={(r) => String(r.id)}
                    loading={alertsQuery.isLoading}
                    emptyTitle="本事件暂无关联告警"
                    emptyDescription="点击「关联告警」从未关联的告警中勾选合并进本事件。"
                    bare
                    stickyFirstColumn={false}
                    defaultPageSize={20}
                  />
                )}
              </SectionCard>
            </TabsContent>

            <TabsContent value="attack-chain" className="mt-4 space-y-4">
              {chainError ? <Banner tone="danger">{chainError}</Banner> : null}
              {chainQuery.isError ? (
                <OpsErrorBanner error={chainQuery.error} fallback="攻击链加载失败" onRetry={() => void chainQuery.refetch()} />
              ) : chainQuery.isLoading ? (
                <Skeleton className="h-64 w-full" />
              ) : !chain?.chain && nodes.length === 0 ? (
                <SectionCard>
                  <EmptyState
                    icon={<Workflow size={22} />}
                    title="尚未生成攻击链"
                    description="事件需要至少一条关联告警才能重建攻击链。"
                    action={
                      <div className="flex flex-wrap items-center justify-center gap-2">
                        <Button variant="secondary" size="sm" icon={<MonitorPlay size={13} />} onClick={() => navigate('/screen/attack-chain?incident=' + eventId)}>
                          在大屏查看攻击链
                        </Button>
                        <RoleButton minRole="analyst" variant="primary" size="sm" icon={<RefreshCw size={13} />} loading={rebuilding} onClick={() => void rebuildChain()}>
                          重建攻击链
                        </RoleButton>
                      </div>
                    }
                  />
                </SectionCard>
              ) : (
                <>
                  <SectionCard
                    tone="gold"
                    title={chain?.chain?.title || '事件攻击链'}
                    description={chain?.chain?.summary || '按阶段还原攻击者从初始访问到影响的关键节点与依赖关系'}
                    actions={
                      <>
                        <Button variant="secondary" size="sm" icon={<MonitorPlay size={13} />} onClick={() => navigate('/screen/attack-chain?incident=' + eventId)}>
                          态势大屏
                        </Button>
                        <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={chainQuery.isFetching} onClick={() => void chainQuery.refetch()}>
                          刷新
                        </Button>
                        <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Activity size={13} />} loading={rebuilding} onClick={() => void rebuildChain()}>
                          重建攻击链
                        </RoleButton>
                      </>
                    }
                    padding="sm"
                  >
                    <div className="mb-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-caption text-ink-3">
                      <span>节点 <span className="font-mono text-ink-1">{nodes.length}</span> · 边 <span className="font-mono text-ink-1">{edges.length}</span></span>
                      <span>算法 <span className="font-mono text-ink-1">{chain?.chain?.algorithm ?? '—'}</span></span>
                      <span>置信度 <span className="font-mono text-ink-1">{chain?.chain?.confidence != null ? `${Math.round(chain.chain.confidence * 100)}%` : '—'}</span></span>
                      <span>生成时间 <span className="font-mono text-ink-1">{chain?.chain?.generated_at ? formatDateTime(chain.chain.generated_at) : '—'}</span></span>
                    </div>
                    {phases.length > 0 ? <KillChainRibbon phases={phases} counts={nodes.reduce<Record<string, number>>((acc, n) => { const k = n.phase || 'unknown'; acc[k] = (acc[k] ?? 0) + 1; return acc; }, {})} /> : null}
                  </SectionCard>

                  <div className="grid gap-4 xl:grid-cols-3">
                    <div className="min-w-0 space-y-4 xl:col-span-2">
                      {nodesByPhase.map(({ phase, nodes: list }) => (
                        <SectionCard key={phase} title={killChainLabel(phase)} description={`${list.length} 个节点`} padding="sm">
                          <ol className="space-y-2">
                            {list.map((n) => {
                              const ref = nodeRefLink(n);
                              const flowRef = n.ref_type === 'flow' && n.ref_id != null && /^\d+$/.test(String(n.ref_id)) ? Number(n.ref_id) : null;
                              return (
                                <li key={n.node_key || n.id || n.label} className="flex items-start gap-3 rounded-md border border-line-1 bg-bg-1 p-2.5">
                                  <span className="mt-0.5 inline-flex h-5 min-w-[26px] items-center justify-center rounded-sm bg-bg-3 px-1 font-mono text-[11px] text-ink-2">{(n.order_index ?? 0) + 1}</span>
                                  <div className="min-w-0 flex-1">
                                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                                      <span className="min-w-0 break-all font-medium text-ink-1">{n.label || n.node_key}</span>
                                      {n.kind ? <Tag tone="outline">{n.kind}</Tag> : null}
                                      {n.is_inferred ? <Tag tone="purple">推断</Tag> : null}
                                      {n.confidence != null ? <span className="font-mono text-[11px] text-ink-3">置信度 {Math.round(n.confidence * 100)}%</span> : null}
                                    </div>
                                    <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-ink-3">
                                      {n.timestamp ? <span className="font-mono">{formatDateTime(n.timestamp)}</span> : null}
                                      {ref.to ? (
                                        <Link to={ref.to} className="min-w-0 break-all font-mono text-cyan-400 hover:underline">
                                          {ref.label}
                                        </Link>
                                      ) : ref.label ? (
                                        <span className="min-w-0 break-all font-mono">{ref.label}</span>
                                      ) : null}
                                      {flowRef != null ? (
                                        <button type="button" className="font-mono text-cyan-400 hover:underline" onClick={() => setFlowId(flowRef)}>
                                          查看流 #{flowRef}
                                        </button>
                                      ) : n.ref_type === 'flow' && n.ref_id != null ? (
                                        <span className="font-mono">流 #{String(n.ref_id)}</span>
                                      ) : null}
                                      {n.mitre_technique || n.mitre_tactic ? (
                                        <MitreBadge technique={n.mitre_technique} tactic={n.mitre_tactic} />
                                      ) : null}
                                    </div>
                                    {n.evidence != null ? (
                                      <div className="mt-1 min-w-0 whitespace-pre-wrap break-all text-caption text-ink-2">
                                        {typeof n.evidence === 'string' ? n.evidence : JSON.stringify(n.evidence)}
                                      </div>
                                    ) : null}
                                  </div>
                                </li>
                              );
                            })}
                          </ol>
                        </SectionCard>
                      ))}
                    </div>
                    <div className="min-w-0">
                      <SectionCard title="节点关系（边）" padding="sm" description="攻击链中节点间的依赖 / 流转关系">
                        {edges.length === 0 ? (
                          <div className="text-caption text-ink-3">暂无关系边</div>
                        ) : (
                          <ul className="space-y-2">
                            {edges.map((e, idx) => (
                              <li key={e.id ?? `${e.src_node_key}-${e.dst_node_key}-${idx}`} className="rounded-md border border-line-1 bg-bg-1 p-2 text-caption">
                                <div className="flex min-w-0 flex-wrap items-center gap-1.5 font-mono text-ink-2">
                                  <span className="min-w-0 break-all text-ink-1">{e.src_node_key}</span>
                                  <ArrowRight size={11} className="shrink-0 text-cyan-400" />
                                  <span className="min-w-0 break-all text-ink-1">{e.dst_node_key}</span>
                                </div>
                                <div className="mt-1 flex flex-wrap items-center gap-2 text-ink-3">
                                  {e.relation || e.label ? <Tag tone="cyan">{e.relation || e.label}</Tag> : null}
                                  {e.confidence != null ? <span>置信度 {Math.round(e.confidence * 100)}%</span> : null}
                                </div>
                                {e.evidence != null ? <div className="mt-1 min-w-0 whitespace-pre-wrap break-all text-ink-3">{typeof e.evidence === 'string' ? e.evidence : JSON.stringify(e.evidence)}</div> : null}
                              </li>
                            ))}
                          </ul>
                        )}
                      </SectionCard>
                    </div>
                  </div>
                </>
              )}
            </TabsContent>

            <TabsContent value="timeline" className="mt-4 space-y-4">
              <SectionCard
                title="事件时间线"
                description="告警聚合、状态变更、攻击链更新与人工备注按时间排序（最多返回最近 500 条）"
                padding="sm"
                actions={
                  <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={timelineQuery.isFetching} onClick={() => void timelineQuery.refetch()}>
                    刷新
                  </Button>
                }
              >
                {timelineQuery.isError ? (
                  <OpsErrorBanner error={timelineQuery.error} fallback="时间线加载失败" onRetry={() => void timelineQuery.refetch()} />
                ) : timelineQuery.isLoading ? (
                  <Skeleton className="h-40 w-full" />
                ) : (
                  <>
                    {timelineQuery.data?.truncated ? <Banner tone="info" inline className="mb-3">时间线记录超过 500 条，仅显示最近的部分记录。</Banner> : null}
                    <Timeline items={timelineItems} emptyTitle="暂无时间线记录" emptyDescription="事件的状态流转、告警变更与人工备注会记录在此。" />
                  </>
                )}
              </SectionCard>
              <SectionCard title="添加调查备注" description="记录研判结论、处置动作或交接信息，写入时间线" padding="md">
                {noteError ? <Banner tone="danger" className="mb-3">{noteError}</Banner> : null}
                <div className="grid gap-3 lg:grid-cols-2">
                  <Field label="备注标题" htmlFor="ev-note-title">
                    <Input id="ev-note-title" value={noteTitle} onChange={(e) => setNoteTitle(e.target.value)} placeholder="例如：已确认为 C2 外联，正在封禁目的地址" maxLength={200} />
                  </Field>
                  <Field label="备注内容" htmlFor="ev-note-desc" className="lg:col-span-2">
                    <Textarea id="ev-note-desc" rows={3} value={noteDesc} onChange={(e) => setNoteDesc(e.target.value)} placeholder="补充详细说明…" />
                  </Field>
                </div>
                <div className="mt-3 flex justify-end">
                  <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Plus size={13} />} loading={noteSaving} onClick={() => void submitNote()}>
                    添加备注
                  </RoleButton>
                </div>
              </SectionCard>
            </TabsContent>

            <TabsContent value="comments" className="mt-4 space-y-4">
              <SectionCard title="事件评论" description="团队成员围绕事件展开协作讨论" padding="sm">
                {commentsQuery.isError ? (
                  <OpsErrorBanner error={commentsQuery.error} fallback="评论加载失败" onRetry={() => void commentsQuery.refetch()} />
                ) : commentsQuery.isLoading ? (
                  <Skeleton className="h-24 w-full" />
                ) : (commentsQuery.data?.items ?? []).length === 0 ? (
                  <EmptyState icon={<MessageSquare size={22} />} title="暂无评论" description="在下方输入框发布第一条评论。" compact />
                ) : (
                  <ul className="space-y-2">
                    {(commentsQuery.data?.items ?? []).map((c) => {
                      const canDelete = isAdmin || (username != null && c.author === username) || (currentUser != null && c.user_id === currentUser.id);
                      return (
                        <li key={c.id} className="rounded-md border border-line-1 bg-bg-1 p-3">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 text-caption">
                              <span className="font-medium text-ink-1">{c.author || `用户 #${c.user_id ?? '—'}`}</span>
                              <span className="font-mono text-ink-3">{c.created_at ? formatDateTime(c.created_at) : ''}</span>
                            </div>
                            {canDelete ? (
                              <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Trash2 size={12} />} onClick={() => void removeComment(c.id)}>
                                删除
                              </RoleButton>
                            ) : null}
                          </div>
                          <div className="mt-1.5 whitespace-pre-wrap text-body text-ink-2">{c.content}</div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </SectionCard>
              <SectionCard title="发布评论" padding="md">
                {commentError ? <Banner tone="danger" className="mb-3">{commentError}</Banner> : null}
                <Field label="评论内容" htmlFor="ev-comment">
                  <Textarea id="ev-comment" rows={3} value={commentText} onChange={(e) => setCommentText(e.target.value)} placeholder="例如：已与业务确认该主机为测试机，准备隔离并重置口令…" maxLength={2000} />
                </Field>
                <div className="mt-3 flex items-center justify-between gap-2">
                  <span className="text-caption text-ink-3">{canWrite ? '评论将记录作者与时间，删除仅限作者本人或管理员。' : '只读角色仅可查看评论。'}</span>
                  <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Send size={13} />} loading={commentSaving} onClick={() => void submitComment()}>
                    发布评论
                  </RoleButton>
                </div>
              </SectionCard>
            </TabsContent>
          </Tabs>
        </>
      ) : null}

      {/* 关联告警（合并入口） */}
      <Modal
        open={linkOpen}
        onOpenChange={(o) => {
          if (!o && !linking) setLinkOpen(false);
        }}
        title="关联告警（合并进本事件）"
        description="从未关联事件的告警中勾选；关联后告警的 incident_id 指向本事件，并计入事件告警数量。"
        size="lg"
        footer={
          <>
            <Button variant="ghost" size="md" onClick={() => setLinkOpen(false)} disabled={linking}>
              取消
            </Button>
            <Button variant="primary" size="md" icon={<Link2 size={13} />} loading={linking} disabled={linkSelected.size === 0} onClick={() => void submitLink()}>
              关联所选（{linkSelected.size}）
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {linkError ? <Banner tone="danger">{linkError}</Banner> : null}
          <FilterSearchInput value={linkQueryText} onChange={setLinkQueryText} placeholder="搜索告警标题 / alert_uid / IP…" className="w-full" />
          {linkCandidatesQuery.isError ? (
            <OpsErrorBanner error={linkCandidatesQuery.error} fallback="候选告警加载失败" onRetry={() => void linkCandidatesQuery.refetch()} />
          ) : linkCandidatesQuery.isLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
            </div>
          ) : (linkCandidatesQuery.data?.items ?? []).length === 0 ? (
            <EmptyState compact title="没有可关联的告警" description="所有告警均已关联事件，或当前关键词无匹配。" />
          ) : (
            <ul className="tj-scroll max-h-[360px] space-y-2 overflow-y-auto pr-1">
              {(linkCandidatesQuery.data?.items ?? []).map((a) => {
                const key = String(a.id);
                const checked = linkSelected.has(key);
                return (
                  <li key={key} className="rounded-md border border-line-1 bg-bg-1">
                    <label className="flex cursor-pointer items-start gap-2.5 p-2.5">
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(v) => {
                          setLinkSelected((prev) => {
                            const next = new Set(prev);
                            if (v === true) next.add(key);
                            else next.delete(key);
                            return next;
                          });
                        }}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={a.severity} size="sm" />
                          <span className="font-medium text-ink-1">{a.title}</span>
                          <StatusPill status={a.status} size="sm" />
                        </span>
                        <span className="mt-1 block font-mono text-caption text-ink-3">
                          {a.alert_uid} · {(a.src_ip ?? '—') + ' → ' + (a.dst_ip ?? '—')} · {a.last_seen ? formatRelativeTime(a.last_seen) : '—'}
                        </span>
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
          {(linkCandidatesQuery.data?.total ?? 0) > (linkCandidatesQuery.data?.items?.length ?? 0) ? (
            <div className="text-caption text-ink-3">
              仅显示前 {linkCandidatesQuery.data?.items?.length ?? 0} 条（共 {linkCandidatesQuery.data?.total ?? 0} 条），可通过搜索缩小范围。
            </div>
          ) : null}
        </div>
      </Modal>

      <ConfirmDialog
        open={unlinkTarget != null}
        onOpenChange={(o) => {
          if (!o && !unlinking) setUnlinkTarget(null);
        }}
        title="从事件中移除该告警？"
        target={unlinkTarget ? `告警 #${unlinkTarget.id} · ${unlinkTarget.alert_uid}` : undefined}
        confirmLabel="移除告警"
        tone="danger"
        loading={unlinking}
        error={unlinkError}
        onConfirm={() => void confirmUnlink()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>该告警将解除与本事件的关联（incident_id 置空），事件告警计数同步减少。</li>
            <li>告警本身不会被删除，仍可在告警中心查看与重新关联。</li>
            <li>此变更会写入事件时间线与审计日志。</li>
          </ul>
        }
      >
        <p className="text-body text-ink-2">若该告警属于误关联或实际属于另一起事件，请将其移除后再到目标事件中重新关联（拆分）。</p>
      </ConfirmDialog>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(o) => {
          if (!o && !deleting) setDeleteOpen(false);
        }}
        title="删除该安全事件？"
        target={incident ? `${incident.incident_uid} · ${incident.title}` : undefined}
        confirmLabel="删除事件"
        tone="danger"
        loading={deleting}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>事件本身连同其时间线、评论、攻击链一并删除，且不可恢复。</li>
            <li>关联的告警不会被删除，但会解除与该事件的关联。</li>
            <li>仅管理员可执行删除，操作写入审计日志。</li>
          </ul>
        }
      />

      <FlowDetailDrawer flowId={flowId} open={flowId != null} onOpenChange={(o) => { if (!o) setFlowId(null); }} />
    </div>
  );
}
