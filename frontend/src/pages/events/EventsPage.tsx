// 事件中心：列表 / 看板视图、筛选、新建事件、状态流转入口
import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Columns3, GitBranch, List, Plus, RefreshCw, ShieldAlert, Siren, Target, Timer } from 'lucide-react';
import {
  Banner,
  Button,
  ConfirmDialog,
  DataTable,
  Field,
  FilterBar,
  Input,
  Modal,
  Select,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, RiskScore, SectionCard, SeverityBadge, StatCard, StatusPill } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useUrlParam } from '@/hooks/useUrlParam';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime, quickRangeToIso, type QuickRangeKey } from '@/lib/format';
import { listQueryOptions } from '@/lib/queryOptions';
import { ApiError, errorMessage } from '@/api/client';
import { incidentsApi } from '@/api/ops/incidents';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import type { IncidentCreatePayload, IncidentRecord } from '@/types/ops';

const EVENT_DEFAULTS = { q: '', severity: '', status: '', priority: '', attack_type: '', range: '' };

const EVENT_SORT_MAP: Record<string, string> = {
  last_seen: 'last_seen',
  first_seen: 'first_seen',
  risk_score: 'risk_score',
  severity: 'severity',
  alert_count: 'alert_count',
};

const KANBAN_COLUMNS: { status: string; label: string }[] = [
  { status: 'open', label: '待处置' },
  { status: 'investigating', label: '调查中' },
  { status: 'contained', label: '已遏制' },
  { status: 'resolved', label: '已解决' },
  { status: 'closed', label: '已关闭' },
];

const RANGE_OPTIONS = [
  { value: '', label: '全部时间' },
  { value: '24h', label: '最近 24 小时' },
  { value: '7d', label: '最近 7 天' },
  { value: '30d', label: '最近 30 天' },
  { value: '90d', label: '最近 90 天' },
];

const ATTACK_TYPES = ['', 'intrusion', 'malware', 'c2', 'exfiltration', 'lateral_movement', 'scanning', 'brute_force', 'web_attack', 'other'];

function buildEventParams(filters: typeof EVENT_DEFAULTS, q: string): Record<string, string | number | boolean | null | undefined> {
  const p: Record<string, string | number | boolean | null | undefined> = {};
  if (q) p.q = q;
  if (filters.severity) p.severity = filters.severity;
  if (filters.status) p.status = filters.status;
  if (filters.priority) p.priority = filters.priority;
  if (filters.attack_type) p.attack_type = filters.attack_type;
  if (filters.range) {
    const { start, end } = quickRangeToIso(filters.range as QuickRangeKey);
    p.start = start;
    p.end = end;
  }
  return p;
}

interface CreateForm {
  title: string;
  summary: string;
  severity: string;
  priority: string;
  attack_type: string;
  attack_stage: string;
  src_ip: string;
  dst_ip: string;
  tags: string;
}

const CREATE_EMPTY: CreateForm = {
  title: '',
  summary: '',
  severity: 'high',
  priority: 'high',
  attack_type: 'intrusion',
  attack_stage: '',
  src_ip: '',
  dst_ip: '',
  tags: '',
};

const IPV4_RE = /^(\d{1,3})(\.\d{1,3}){3}$/;
function isValidIp(v: string): boolean {
  if (!IPV4_RE.test(v)) return false;
  return v.split('.').every((part) => Number(part) >= 0 && Number(part) <= 255);
}

export default function EventsPage() {
  useDocumentTitle('事件工作台');
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [view, setView] = useUrlParam('view', 'list');
  const isKanban = view === 'kanban';
  const LQ = useListQuery(EVENT_DEFAULTS, { defaultSort: '-last_seen', sortFieldMap: EVENT_SORT_MAP });
  const qDebounced = useDebouncedValue(LQ.filters.q, 350);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateForm>(CREATE_EMPTY);
  const [createError, setCreateError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [creating, setCreating] = useState(false);
  const batch = useBatchDelete({
    remove: (ids) => incidentsApi.batchRemove(ids),
    onDeleted: () => void qc.invalidateQueries({ queryKey: ['ops', 'incidents'] }),
    entityLabel: '事件',
  });

  const listParams = useMemo(() => {
    const base = buildEventParams(LQ.filters, qDebounced);
    if (isKanban) return { ...base, page: 1, page_size: 100, sort: '-last_seen' };
    return { ...LQ.query, ...base };
  }, [LQ.query, LQ.filters, qDebounced, isKanban]);

  const listQuery = useQuery(
    listQueryOptions({
      queryKey: ['ops', 'incidents', 'list'],
      params: listParams,
      queryFn: () => incidentsApi.list(listParams),
    }),
  );

  const statsQuery = useQuery({
    queryKey: ['ops', 'incidents', 'stats-probe'],
    queryFn: () => incidentsApi.list({ page: 1, page_size: 5, sort: '-last_seen' }),
    enabled: false,
  });
  void statsQuery;

  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;

  const summary = useMemo(() => {
    const crit = items.filter((i) => i.severity === 'critical').length;
    const open = items.filter((i) => i.status === 'open' || i.status === 'investigating').length;
    const contained = items.filter((i) => i.status === 'contained').length;
    const alerts = items.reduce((acc, i) => acc + (i.alert_count ?? 0), 0);
    return { crit, open, contained, alerts };
  }, [items]);

  const grouped = useMemo(() => {
    const map: Record<string, IncidentRecord[]> = {};
    for (const col of KANBAN_COLUMNS) map[col.status] = [];
    for (const it of items) {
      if (!map[it.status]) map[it.status] = [];
      map[it.status].push(it);
    }
    return map;
  }, [items]);

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'incidents'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'events'] });
  };

  const openCreate = () => {
    setCreateForm(CREATE_EMPTY);
    setCreateError(null);
    setFieldErrors({});
    setCreateOpen(true);
  };

  const submitCreate = async () => {
    const fe: Record<string, string> = {};
    const title = createForm.title.trim();
    if (!title) fe.title = '请输入事件标题';
    else if (title.length > 200) fe.title = '标题不能超过 200 个字符';
    const src = createForm.src_ip.trim();
    const dst = createForm.dst_ip.trim();
    if (src && !isValidIp(src)) fe.src_ip = '请输入合法的 IPv4 地址';
    if (dst && !isValidIp(dst)) fe.dst_ip = '请输入合法的 IPv4 地址';
    setFieldErrors(fe);
    if (Object.keys(fe).length > 0) return;

    const payload: IncidentCreatePayload = {
      title,
      severity: createForm.severity as IncidentCreatePayload['severity'],
      summary: createForm.summary.trim() || undefined,
      priority: createForm.priority ? (createForm.priority as IncidentCreatePayload['priority']) : undefined,
      attack_type: createForm.attack_type.trim() || undefined,
      attack_stage: createForm.attack_stage.trim() || undefined,
      src_ip: src || undefined,
      dst_ip: dst || undefined,
      tags: createForm.tags
        .split(/[,，]/)
        .map((s) => s.trim())
        .filter(Boolean),
    };
    setCreating(true);
    setCreateError(null);
    try {
      const created = await incidentsApi.create(payload);
      toast.success(`事件「${created.title}」已创建`, { title: '创建成功' });
      setCreateOpen(false);
      invalidate();
      if (created?.id != null) navigate(`/events/${created.id}`);
    } catch (err) {
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length > 0) setFieldErrors(err.fieldErrors);
      setCreateError(errorMessage(err, '创建事件失败'));
    } finally {
      setCreating(false);
    }
  };

  const columns: DataTableColumn<IncidentRecord>[] = [
    {
      id: 'severity',
      header: '严重级',
      width: '84px',
      accessor: 'severity',
      sortable: true,
      cell: (r) => <SeverityBadge severity={r.severity} size="sm" />,
    },
    {
      id: 'title',
      header: '事件',
      cell: (r) => (
        <div className="min-w-0">
          <Link
            to={`/events/${r.id}`}
            onClick={(e) => e.stopPropagation()}
            className="tj-truncate block max-w-[420px] font-medium text-ink-1 hover:text-cyan-400"
            title={r.title}
          >
            {r.title}
          </Link>
          <div className="flex flex-wrap items-center gap-x-2 text-caption text-ink-3">
            <span className="font-mono">{r.incident_uid}</span>
            {r.attack_type ? <span>· {r.attack_type}</span> : null}
            {r.attack_stage ? <span>· {r.attack_stage}</span> : null}
          </div>
        </div>
      ),
    },
    {
      id: 'status',
      header: '状态',
      width: '92px',
      cell: (r) => <StatusPill status={r.status} size="sm" />,
    },
    {
      id: 'priority',
      header: '优先级',
      width: '84px',
      cell: (r) => (r.priority ? <Tag tone={r.priority === 'critical' ? 'cinnabar' : r.priority === 'high' ? 'orange' : 'neutral'}>{r.priority}</Tag> : <Dash />),
    },
    {
      id: 'risk_score',
      header: '风险分',
      width: '104px',
      accessor: 'risk_score',
      sortable: true,
      cell: (r) => (r.risk_score != null ? <RiskScore score={r.risk_score} size="sm" /> : <Dash />),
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
    {
      id: 'alert_count',
      header: '告警',
      width: '68px',
      align: 'right',
      accessor: 'alert_count',
      sortable: true,
      cell: (r) => <span className="tj-nums font-mono text-ink-2">{r.alert_count ?? 0}</span>,
    },
    {
      id: 'last_seen',
      header: '最近活动',
      width: '130px',
      accessor: 'last_seen',
      sortable: true,
      cell: (r) => (
        <div>
          <div className="text-caption text-ink-1">{r.last_seen ? formatRelativeTime(r.last_seen) : '—'}</div>
          <div className="font-mono text-[11px] text-ink-3">{r.last_seen ? formatDateTime(r.last_seen) : ''}</div>
        </div>
      ),
    },
  ];

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="events-page">
      <PageHeader
        title="事件工作台"
        icon={<GitBranch size={20} />}
        description="多源告警关联聚合为安全事件，沿攻击链还原入侵过程；支持列表与看板双视图、合并告警与状态流转。"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone="outline">GET /api/v1/incidents</Tag>
            <Tag tone="outline">WS incident.* 实时刷新</Tag>
          </div>
        }
        actions={
          <>
            <Button
              variant="ghost"
              size="sm"
              icon={<RefreshCw size={13} />}
              loading={listQuery.isFetching}
              onClick={() => void listQuery.refetch()}
            >
              刷新
            </Button>
            <div className="inline-flex overflow-hidden rounded-md border border-line-2" role="group" aria-label="视图切换">
              <button
                type="button"
                onClick={() => setView('list')}
                aria-pressed={!isKanban}
                className={`inline-flex h-8 items-center gap-1.5 px-2.5 text-small transition-colors ${
                  !isKanban ? 'bg-cyan-soft text-cyan-400' : 'text-ink-3 hover:text-ink-1'
                }`}
              >
                <List size={13} /> 列表
              </button>
              <button
                type="button"
                onClick={() => setView('kanban')}
                aria-pressed={isKanban}
                className={`inline-flex h-8 items-center gap-1.5 border-l border-line-2 px-2.5 text-small transition-colors ${
                  isKanban ? 'bg-cyan-soft text-cyan-400' : 'text-ink-3 hover:text-ink-1'
                }`}
              >
                <Columns3 size={13} /> 看板
              </button>
            </div>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Plus size={13} />} onClick={openCreate}>
              新建事件
            </RoleButton>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard label="事件总数" value={total} unit="起" icon={<ShieldAlert size={15} />} tone="cyan" loading={listQuery.isLoading} hint={LQ.activeCount > 0 ? '已应用筛选条件' : '全部事件'} />
        <StatCard label="待处置 / 调查中" value={summary.open} icon={<Siren size={15} />} tone="cinnabar" loading={listQuery.isLoading} hint="当前结果内统计" />
        <StatCard label="严重级事件" value={summary.crit} icon={<Target size={15} />} tone="cinnabar" loading={listQuery.isLoading} hint="当前结果内统计" />
        <StatCard label="关联告警" value={summary.alerts} icon={<Timer size={15} />} tone="gold" loading={listQuery.isLoading} hint="当前结果内合计" />
      </div>

      {listQuery.isError ? (
        <OpsErrorBanner error={listQuery.error} fallback="事件列表加载失败" onRetry={() => void listQuery.refetch()} />
      ) : null}

      <SectionCard padding="none">
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => void listQuery.refetch()}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 起事件
            </span>
          }
        >
          <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索事件标题 / UID / IP / 标签…" />
          <Select aria-label="严重级" selectSize="sm" value={LQ.filters.severity} onChange={(e) => LQ.setFilter('severity', e.target.value)} wrapperClassName="w-[112px]">
            <option value="">全部严重级</option>
            <option value="critical">严重</option>
            <option value="high">高</option>
            <option value="medium">中</option>
            <option value="low">低</option>
          </Select>
          <Select aria-label="状态" selectSize="sm" value={LQ.filters.status} onChange={(e) => LQ.setFilter('status', e.target.value)} wrapperClassName="w-[108px]">
            <option value="">全部状态</option>
            {KANBAN_COLUMNS.map((c) => (
              <option key={c.status} value={c.status}>
                {c.label}
              </option>
            ))}
          </Select>
          <Select aria-label="优先级" selectSize="sm" value={LQ.filters.priority} onChange={(e) => LQ.setFilter('priority', e.target.value)} wrapperClassName="w-[108px]">
            <option value="">全部优先级</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </Select>
          <Select aria-label="攻击类型" selectSize="sm" value={LQ.filters.attack_type} onChange={(e) => LQ.setFilter('attack_type', e.target.value)} wrapperClassName="w-[128px]">
            {ATTACK_TYPES.map((t) => (
              <option key={t} value={t}>
                {t === '' ? '全部攻击类型' : t}
              </option>
            ))}
          </Select>
          <Select aria-label="时间范围" selectSize="sm" value={LQ.filters.range} onChange={(e) => LQ.setFilter('range', e.target.value)} wrapperClassName="w-[126px]">
            {RANGE_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          {LQ.activeCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>

        {!isKanban ? (
          <BatchDeleteBar
            count={batch.count}
            entityLabel="事件"
            minRole="admin"
            busy={batch.busy}
            deniedTip="批量删除事件需要管理员权限"
            onDelete={batch.ask}
            onClear={batch.clear}
          />
        ) : null}

        {isKanban ? (
          <div className="space-y-3 p-3">
            {isKanban && total > 100 ? (
              <Banner tone="info" inline>
                看板视图展示最近 100 起事件（共 {total} 起）。切换列表视图可按条件分页查看全部。
              </Banner>
            ) : null}
            {listQuery.isLoading ? (
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                {KANBAN_COLUMNS.map((c) => (
                  <div key={c.status} className="h-48 animate-shimmer rounded-md border border-line-1 bg-bg-1" />
                ))}
              </div>
            ) : (
              <div className="tj-scroll grid grid-cols-2 gap-3 overflow-x-auto pb-1 lg:grid-cols-5">
                {KANBAN_COLUMNS.map((col) => {
                  const list = grouped[col.status] ?? [];
                  return (
                    <div key={col.status} className="flex min-w-[200px] flex-col rounded-md border border-line-1 bg-bg-1">
                      <div className="flex items-center justify-between border-b border-line-1 px-3 py-2">
                        <StatusPill status={col.status} label={col.label} size="sm" />
                        <span className="tj-nums font-mono text-caption text-ink-3">{list.length}</span>
                      </div>
                      <div className="tj-scroll flex max-h-[560px] min-h-[160px] flex-col gap-2 overflow-y-auto p-2">
                        {list.length === 0 ? (
                          <div className="flex h-24 items-center justify-center text-caption text-ink-4">暂无事件</div>
                        ) : (
                          list.map((ev) => (
                            <Link
                              key={ev.id}
                              to={`/events/${ev.id}`}
                              className="tj-panel-hover block rounded-md border border-line-1 bg-bg-2 p-2.5"
                            >
                              <div className="mb-1 flex items-center justify-between gap-2">
                                <SeverityBadge severity={ev.severity} size="sm" />
                                {ev.risk_score != null ? <span className="font-mono text-[11px] text-ink-3">风险 {ev.risk_score}</span> : null}
                              </div>
                              <div className="tj-clamp-2 text-small font-medium text-ink-1" title={ev.title}>
                                {ev.title}
                              </div>
                              <div className="mt-1 font-mono text-[11px] text-ink-3">{ev.incident_uid}</div>
                              <div className="mt-1.5 flex items-center justify-between text-caption text-ink-3">
                                <span>{ev.alert_count ?? 0} 条告警{ev.attack_type ? ` · ${ev.attack_type}` : ''}</span>
                                <span>{ev.last_seen ? formatRelativeTime(ev.last_seen) : ''}</span>
                              </div>
                            </Link>
                          ))
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ) : (
          <DataTable<IncidentRecord>
            columns={columns}
            data={items}
            rowKey={(r) => String(r.id)}
            loading={listQuery.isLoading}
            error={listQuery.isError ? errorMessage(listQuery.error, '事件列表加载失败') : null}
            onRetry={() => void listQuery.refetch()}
            initialVisibleRows={10}
            bare
            selectedKeys={batch.selected}
            onSelectionChange={batch.setSelected}
            onRowClick={(r) => navigate(`/events/${r.id}`)}
            sorting={LQ.sorting}
            onSortingChange={LQ.makeSortHandler(EVENT_SORT_MAP)}
            serverPagination={{
              page: LQ.page,
              pageSize: LQ.pageSize,
              total,
              onPageChange: LQ.setPage,
              onPageSizeChange: LQ.setPageSize,
            }}
            emptyTitle={LQ.activeCount > 0 ? '没有匹配筛选条件的事件' : '暂无安全事件'}
            emptyDescription={
              LQ.activeCount > 0
                ? '尝试放宽严重级、状态或时间范围，或重置筛选条件。'
                : '关联引擎将多个告警聚合为事件后会自动出现在这里；也可以由分析员手动新建事件并关联告警。'
            }
            emptyAction={
              LQ.activeCount > 0 ? (
                <Button size="sm" variant="secondary" onClick={() => LQ.reset()}>
                  重置筛选
                </Button>
              ) : null
            }
          />
        )}
      </SectionCard>

      <Modal
        open={createOpen}
        onOpenChange={(o) => {
          if (!o && !creating) setCreateOpen(false);
        }}
        title="新建安全事件"
        description="手工创建一个安全事件；创建后可在详情页关联告警、评论与推进状态。"
        size="lg"
        footer={
          <>
            <Button variant="ghost" size="md" onClick={() => setCreateOpen(false)} disabled={creating}>
              取消
            </Button>
            <Button variant="primary" size="md" loading={creating} onClick={() => void submitCreate()}>
              创建事件
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {createError ? <Banner tone="danger">{createError}</Banner> : null}
          <Field label="事件标题" htmlFor="ev-title" required error={fieldErrors.title}>
            <Input id="ev-title" value={createForm.title} onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })} placeholder="例如：内网主机 10.20.1.15 疑似 C2 外联" maxLength={200} invalid={Boolean(fieldErrors.title)} />
          </Field>
          <Field label="事件摘要" htmlFor="ev-summary" hint="可选，用于值班交接与报告引用">
            <Textarea id="ev-summary" rows={3} value={createForm.summary} onChange={(e) => setCreateForm({ ...createForm, summary: e.target.value })} placeholder="简要描述攻击起点、影响范围与当前判断…" />
          </Field>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="严重级" htmlFor="ev-severity" required>
              <Select id="ev-severity" value={createForm.severity} onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}>
                <option value="critical">严重（critical）</option>
                <option value="high">高（high）</option>
                <option value="medium">中（medium）</option>
                <option value="low">低（low）</option>
              </Select>
            </Field>
            <Field label="优先级" htmlFor="ev-priority">
              <Select id="ev-priority" value={createForm.priority} onChange={(e) => setCreateForm({ ...createForm, priority: e.target.value })}>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </Select>
            </Field>
            <Field label="攻击类型" htmlFor="ev-attack-type">
              <Select id="ev-attack-type" value={createForm.attack_type} onChange={(e) => setCreateForm({ ...createForm, attack_type: e.target.value })}>
                {ATTACK_TYPES.filter(Boolean).map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="源 IP" htmlFor="ev-src" error={fieldErrors.src_ip}>
              <Input id="ev-src" value={createForm.src_ip} onChange={(e) => setCreateForm({ ...createForm, src_ip: e.target.value })} placeholder="10.20.1.15" invalid={Boolean(fieldErrors.src_ip)} />
            </Field>
            <Field label="目的 IP" htmlFor="ev-dst" error={fieldErrors.dst_ip}>
              <Input id="ev-dst" value={createForm.dst_ip} onChange={(e) => setCreateForm({ ...createForm, dst_ip: e.target.value })} placeholder="203.0.113.10" invalid={Boolean(fieldErrors.dst_ip)} />
            </Field>
            <Field label="攻击阶段" htmlFor="ev-stage" hint="可选，如 reconnaissance / exploitation / c2">
              <Input id="ev-stage" value={createForm.attack_stage} onChange={(e) => setCreateForm({ ...createForm, attack_stage: e.target.value })} />
            </Field>
          </div>
          <Field label="标签" htmlFor="ev-tags" hint="逗号分隔，例如 c2, 外联, 办公网">
            <Input id="ev-tags" value={createForm.tags} onChange={(e) => setCreateForm({ ...createForm, tags: e.target.value })} placeholder="c2, 外联" />
          </Field>
          <p className="text-caption text-ink-3">事件创建后可在详情页通过「关联告警」合并已有告警，或从事件中移除误关联的告警（拆分）；所有变更写入事件时间线与审计日志。</p>
        </div>
      </Modal>

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除事件（${batch.count} 起）？`}
        target={batch.ids.length > 0 ? `事件 ID：${batch.ids.slice(0, 12).join('、')}${batch.ids.length > 12 ? ` 等 ${batch.ids.length} 起` : ''}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">
          删除后不可恢复；所选事件关联的告警会解除关联（告警本身保留），攻击链、评论与时间线会一并清理。该操作写入审计日志（incident.batch_delete），需要管理员权限。
        </p>
      </ConfirmDialog>
    </div>
  );
}
