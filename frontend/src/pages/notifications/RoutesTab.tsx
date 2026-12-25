// 通知路由：事件匹配规则 → 渠道绑定、静默时段、限流去重
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  Banner, Button, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { notificationsApi } from '@/api/ops/notifications';
import { errorMessage } from '@/api/client';
import { toast } from '@/stores/toast';
import { QUIET_TIMEZONES, QUIET_PRIORITY_OPTIONS, QUIET_TIME_RE, priorityToSelect, selectToPriority } from '@/lib/quietHours';
import { CHANNEL_TYPE_LABEL } from './ChannelsTab';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' };
const EVENT_FIELDS = ['title', 'summary', 'severity', 'source', 'engine', 'alert_type', 'src_ip', 'dst_ip', 'incident_uid', 'link', 'ref_type', 'ref_id', 'event_type', 'status'];
const MATCH_OPS = ['eq', 'ne', 'in', 'not_in', 'contains', 'startswith', 'endswith', 'gte', 'lte', 'exists'];
const OP_LABEL: Record<string, string> = { eq: '等于', ne: '不等于', in: '属于(数组)', not_in: '不属于(数组)', contains: '包含', startswith: '前缀', endswith: '后缀', gte: '大于等于', lte: '小于等于', exists: '存在(布尔)' };
const CHANNEL_EVENTS = ['alert.created', 'alert.updated', 'incident.created', 'incident.updated', 'incident.escalated', 'response.action.success', 'response.action.failed', 'response.action.pending_approval', 'log_source.error', 'probe.offline', 'broadcast.created'];
const TEMPLATE_VARS = ['title', 'severity', 'summary', 'src_ip', 'dst_ip', 'alert_type', 'incident_uid', 'link'];

interface CondRow { field: string; op: string; value: string }
interface RouteForm {
  name: string; channel_id: string; enabled: boolean; priority: string; rate_limit_per_minute: string; dedup_window_seconds: string;
  events: string; severities: string[]; sources: string; engines: string; min_severity: string; conditions: CondRow[];
  quiet_enabled: boolean; quiet_start: string; quiet_end: string; quiet_timezone: string; quiet_allow_priority: string;
  template: string;
}
const EMPTY: RouteForm = {
  name: '', channel_id: '', enabled: true, priority: '100', rate_limit_per_minute: '10', dedup_window_seconds: '0',
  events: '', severities: [], sources: '', engines: '', min_severity: '', conditions: [],
  quiet_enabled: false, quiet_start: '22:00', quiet_end: '07:00', quiet_timezone: 'Asia/Shanghai', quiet_allow_priority: 'urgent', template: '',
};

function splitList(v: string): string[] { return v.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean); }
function parseCondValue(op: string, raw: string): unknown {
  if (op === 'in' || op === 'not_in') return splitList(raw);
  if (op === 'exists') return raw.trim().toLowerCase() === 'true';
  if (op === 'gte' || op === 'lte') { const n = Number(raw); return raw.trim() !== '' && Number.isFinite(n) ? n : raw; }
  return raw;
}
function formatCondValue(op: string, value: unknown): string {
  if (op === 'in' || op === 'not_in') return Array.isArray(value) ? value.join(', ') : '';
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
function matchSummary(match: Record<string, any> | null | undefined): string {
  if (!match || typeof match !== 'object') return '匹配全部事件';
  const parts: string[] = [];
  if (Array.isArray(match.events) && match.events.length) parts.push(`事件: ${match.events.join(', ')}`);
  if (Array.isArray(match.severities) && match.severities.length) parts.push(`级别: ${match.severities.map((s: string) => SEV_LABEL[s] ?? s).join('/')}`);
  if (match.min_severity) parts.push(`≥ ${SEV_LABEL[match.min_severity] ?? match.min_severity}`);
  if (Array.isArray(match.sources) && match.sources.length) parts.push(`来源: ${match.sources.join(', ')}`);
  if (Array.isArray(match.engines) && match.engines.length) parts.push(`引擎: ${match.engines.join(', ')}`);
  if (Array.isArray(match.conditions) && match.conditions.length) parts.push(`${match.conditions.length} 条自定义条件`);
  return parts.length ? parts.join('；') : '匹配全部事件';
}

export function RoutesTab() {
  const qc = useQueryClient();
  const [q, setQ] = useState('');
  const [enabled, setEnabled] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useMemo(() => { const p: Record<string, any> = { page, page_size: pageSize }; if (q.trim()) p.q = q.trim(); if (enabled) p.enabled = enabled === 'true'; return p; }, [q, enabled, page, pageSize]);
  const listQuery = useQuery({ queryKey: ['ops', 'notifications', 'routes', query], queryFn: () => notificationsApi.routes(query) });
  const channelsQuery = useQuery({ queryKey: ['ops', 'notifications', 'channels', 'options'], queryFn: () => notificationsApi.channels({ page: 1, page_size: 100 }) });
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const total: number = listQuery.data?.total ?? 0;
  const channels: Record<string, any>[] = Array.isArray(channelsQuery.data?.items) ? channelsQuery.data.items : [];
  const channelName = (id: unknown) => { const c = channels.find((x) => Number(x.id) === Number(id)); return c ? String(c.name) : `渠道 #${String(id ?? '—')}`; };

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: Record<string, any> } | null>(null);
  const [form, setForm] = useState<RouteForm>(EMPTY);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Record<string, any> | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => notificationsApi.batchDeleteRoutes(ids),
    onDeleted: () => { void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    entityLabel: '通知路由',
  });
  const setF = (patch: Partial<RouteForm>) => setForm((f) => ({ ...f, ...patch }));

  const openCreate = () => { setForm({ ...EMPTY, channel_id: channels.length ? String(channels[0].id) : '' }); setFormError(null); setModal({ mode: 'create' }); };
  const openEdit = (row: Record<string, any>) => {
    const m = (row.match ?? {}) as Record<string, any>;
    const qh = (row.quiet_hours ?? null) as Record<string, any> | null;
    setForm({
      name: String(row.name ?? ''), channel_id: row.channel_id != null ? String(row.channel_id) : '', enabled: row.enabled !== false,
      priority: String(row.priority ?? 100), rate_limit_per_minute: String(row.rate_limit_per_minute ?? 10), dedup_window_seconds: String(row.dedup_window_seconds ?? 0),
      events: Array.isArray(m.events) ? m.events.join(', ') : '', severities: Array.isArray(m.severities) ? m.severities.map(String) : [],
      sources: Array.isArray(m.sources) ? m.sources.join(', ') : '', engines: Array.isArray(m.engines) ? m.engines.join(', ') : '',
      min_severity: String(m.min_severity ?? ''),
      conditions: Array.isArray(m.conditions) ? m.conditions.map((c: any) => ({ field: String(c.field ?? 'title'), op: String(c.op ?? 'eq'), value: formatCondValue(String(c.op ?? 'eq'), c.value) })) : [],
      quiet_enabled: Boolean(qh && qh.enabled !== false), quiet_start: String(qh?.start ?? '22:00'), quiet_end: String(qh?.end ?? '07:00'),
      quiet_timezone: String(qh?.timezone ?? 'Asia/Shanghai'), quiet_allow_priority: priorityToSelect((qh?.allow_priority === 'urgent' || qh?.allow_priority === 'high' ? qh.allow_priority : null) as 'urgent' | 'high' | null),
      template: String(row.template ?? ''),
    });
    setFormError(null); setModal({ mode: 'edit', row });
  };

  const saveMut = useMutation({
    mutationFn: () => {
      if (!modal) throw new Error('无表单');
      if (!form.name.trim()) throw new Error('请填写路由名称');
      if (!form.channel_id) throw new Error('请选择通知渠道');
      const priority = Number(form.priority);
      if (!Number.isInteger(priority) || priority < 0 || priority > 1000) throw new Error('优先级必须为 0–1000 的整数');
      const rate = Number(form.rate_limit_per_minute);
      if (!Number.isInteger(rate) || rate < 0 || rate > 600) throw new Error('限流必须为 0（不限）或 1–600');
      const dedup = Number(form.dedup_window_seconds);
      if (!Number.isInteger(dedup) || dedup < 0 || dedup > 86400) throw new Error('去重窗口必须为 0–86400 秒');
      const match: Record<string, unknown> = {};
      const events = splitList(form.events); if (events.length) match.events = events;
      if (form.severities.length) match.severities = form.severities;
      const sources = splitList(form.sources); if (sources.length) match.sources = sources;
      const engines = splitList(form.engines); if (engines.length) match.engines = engines;
      if (form.min_severity) match.min_severity = form.min_severity;
      const conds = form.conditions.filter((c) => c.field && c.op).map((c) => ({ field: c.field, op: c.op, value: parseCondValue(c.op, c.value) }));
      if (conds.length) match.conditions = conds;
      if (form.quiet_enabled) {
        if (!QUIET_TIME_RE.test(form.quiet_start) || !QUIET_TIME_RE.test(form.quiet_end)) throw new Error('静默时段开始/结束时间必须为 HH:MM（24 小时制）');
        if (form.quiet_start === form.quiet_end) throw new Error('静默时段开始与结束时间不能相同');
        if (!form.quiet_timezone.trim()) throw new Error('请选择或填写 IANA 时区');
        if (form.quiet_timezone.trim().length > 64) throw new Error('时区名称不能超过 64 个字符');
      }
      const quiet_hours = form.quiet_enabled
        ? { enabled: true, start: form.quiet_start, end: form.quiet_end, timezone: form.quiet_timezone.trim(), allow_priority: selectToPriority(form.quiet_allow_priority) }
        : null;
      const body = { name: form.name.trim(), channel_id: Number(form.channel_id), enabled: form.enabled, priority, match, quiet_hours, rate_limit_per_minute: rate, dedup_window_seconds: dedup, template: form.template.trim() || null };
      return modal.mode === 'edit' ? notificationsApi.updateRoute(Number(modal.row.id), body) : notificationsApi.createRoute(body);
    },
    onSuccess: () => { toast.success(modal?.mode === 'edit' ? '通知路由已更新' : '通知路由已创建'); setModal(null); void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    onError: (e) => setFormError(errorMessage(e, '保存失败')),
  });

  const deleteMut = useMutation({
    mutationFn: (row: Record<string, any>) => notificationsApi.deleteRoute(Number(row.id)),
    onSuccess: () => { toast.success('通知路由已删除'); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'name', header: '路由', cell: (r) => (<div className="min-w-0"><div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{r.name}</span><Tag tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? '启用' : '停用'}</Tag></div><div className="text-[11px] text-ink-3">优先级 {r.priority ?? 100} · #{r.id}</div></div>) },
    { id: 'channel', header: '目标渠道', width: 200, cell: (r) => { const c = channels.find((x) => Number(x.id) === Number(r.channel_id)); return (<div className="min-w-0"><div className="truncate text-ink-1">{r.channel_name || channelName(r.channel_id)}</div>{c ? <div className="truncate text-[11px] text-ink-3">{CHANNEL_TYPE_LABEL[c.type] ?? c.type}</div> : null}</div>); } },
    { id: 'match', header: '匹配条件', cell: (r) => <div className="line-clamp-2 text-[12px] text-ink-2" title={matchSummary(r.match)}>{matchSummary(r.match)}</div> },
    { id: 'quiet', header: '静默时段', width: 170, cell: (r) => { const qh = r.quiet_hours; if (!qh || qh.enabled === false) return <span className="text-ink-3">未启用</span>; return (<div className="text-[12px] text-ink-2"><div className="font-mono">{qh.start} – {qh.end}</div><div className="text-[11px] text-ink-3">{qh.timezone}{qh.allow_priority ? ` · 放行 ${qh.allow_priority}` : ''}</div></div>); } },
    { id: 'limits', header: '限流 / 去重', width: 130, cell: (r) => (<div className="text-[12px] text-ink-2"><div>{Number(r.rate_limit_per_minute) > 0 ? `${r.rate_limit_per_minute} 条/分` : '不限流'}</div><div className="text-[11px] text-ink-3">{Number(r.dedup_window_seconds) > 0 ? `去重 ${r.dedup_window_seconds}s` : '不去重'}</div></div>) },
    { id: 'actions', header: '操作', align: 'right', width: 170, cell: (r) => (
      <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
        <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)}>编辑</RoleButton>
        <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
      </div>
    ) },
  ], [channels]);

  const toggleSev = (s: string) => setForm((f) => ({ ...f, severities: f.severities.includes(s) ? f.severities.filter((x) => x !== s) : [...f.severities, s] }));
  const updateCond = (idx: number, patch: Partial<CondRow>) => setForm((f) => ({ ...f, conditions: f.conditions.map((c, i) => (i === idx ? { ...c, ...patch } : c)) }));
  const isEdit = modal?.mode === 'edit';

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="通知路由加载失败" /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索路由名称 / 渠道…" />
          <Select aria-label="启用状态" className="w-32" value={enabled} onChange={(e) => { setEnabled(e.target.value); setPage(1); }}><option value="">全部状态</option><option value="true">启用</option><option value="false">停用</option></Select>
          {(q || enabled) ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setEnabled(''); setPage(1); }}>重置筛选</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条路由</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate} disabled={channels.length === 0 && !channelsQuery.isLoading} deniedTip="需要管理员权限管理通知路由">新建路由</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="通知路由" minRole="admin" busy={batch.busy} deniedTip="批量删除通知路由需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          emptyTitle="尚未配置通知路由" emptyDescription={channels.length === 0 ? '请先在「通知渠道」中添加渠道，再创建路由把事件路由到渠道。' : '创建路由把告警/事件匹配到通知渠道，并按需配置静默时段、限流与去重。'}
          emptyAction={<RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate} disabled={channels.length === 0}>新建路由</RoleButton>}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
        />
      </SectionCard>

      <Modal open={modal !== null} onOpenChange={(o) => { if (!o) { setModal(null); setFormError(null); } }}
        title={isEdit ? `编辑路由 · ${modal?.row.name ?? ''}` : '新建通知路由'} description="路由按优先级升序评估；命中的事件将投递到绑定渠道，并受静默时段/限流/去重约束。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setModal(null)}>取消</Button><Button variant="primary" loading={saveMut.isPending} onClick={() => { setFormError(null); saveMut.mutate(); }}>{isEdit ? '保存修改' : '创建路由'}</Button></>}>
        <div className="space-y-4">
          {formError ? <div className="rounded-md border border-cinnabar/40 bg-cinnabar/10 px-3 py-2 text-body text-cinnabar-400">{formError}</div> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="路由名称" required><Input value={form.name} onChange={(e) => setF({ name: e.target.value })} placeholder="例如 高危告警→值守群" maxLength={128} /></Field>
            <Field label="目标渠道" required>
              <Select value={form.channel_id} onChange={(e) => setF({ channel_id: e.target.value })}>{channels.length === 0 ? <option value="">暂无可用渠道</option> : null}{channels.map((c) => <option key={c.id} value={String(c.id)}>{c.name}（{CHANNEL_TYPE_LABEL[c.type] ?? c.type}）</option>)}</Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="优先级" hint="0–1000，越小越优先"><Input type="number" value={form.priority} onChange={(e) => setF({ priority: e.target.value })} /></Field>
            <Field label="限流（条/分）" hint="0 表示不限"><Input type="number" value={form.rate_limit_per_minute} onChange={(e) => setF({ rate_limit_per_minute: e.target.value })} /></Field>
            <Field label="去重窗口（秒）" hint="0–86400"><Input type="number" value={form.dedup_window_seconds} onChange={(e) => setF({ dedup_window_seconds: e.target.value })} /></Field>
            <Field label="启用"><Select value={form.enabled ? 'true' : 'false'} onChange={(e) => setF({ enabled: e.target.value === 'true' })}><option value="true">启用</option><option value="false">停用</option></Select></Field>
          </div>

          <div className="rounded-md border border-line-1 bg-bg-0/40 p-3">
            <div className="mb-2 text-[12px] font-medium tracking-wide text-ink-1">事件匹配</div>
            <div className="space-y-3">
              <Field label="事件类型" hint="逗号分隔；留空表示全部事件">
                <Input value={form.events} onChange={(e) => setF({ events: e.target.value })} placeholder="alert.created, incident.created" />
                <div className="mt-1.5 flex flex-wrap gap-1">{CHANNEL_EVENTS.map((ev) => (<button key={ev} type="button" onClick={() => { const cur = splitList(form.events); if (cur.includes(ev)) return; setF({ events: [...cur, ev].join(', ') }); }} className="rounded-sm border border-line-2 bg-bg-1 px-1.5 py-0.5 font-mono text-[10px] text-ink-3 transition-colors hover:border-accent-cyan hover:text-cyan-400">+ {ev}</button>))}</div>
              </Field>
              <Field label="严重级别"><div className="flex flex-wrap gap-1.5">{SEVERITIES.map((s) => (<button key={s} type="button" onClick={() => toggleSev(s)} aria-pressed={form.severities.includes(s)} className={`rounded-sm border px-2 py-1 text-[12px] transition-colors ${form.severities.includes(s) ? 'border-accent-cyan bg-cyan-500/15 text-cyan-400' : 'border-line-2 bg-bg-1 text-ink-3 hover:text-ink-1'}`}>{SEV_LABEL[s]}</button>))}</div></Field>
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label="最低级别"><Select value={form.min_severity} onChange={(e) => setF({ min_severity: e.target.value })}><option value="">不限</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}</Select></Field>
                <Field label="来源（sources）" hint="逗号分隔"><Input value={form.sources} onChange={(e) => setF({ sources: e.target.value })} placeholder="manual, probe" /></Field>
                <Field label="引擎（engines）" hint="逗号分隔"><Input value={form.engines} onChange={(e) => setF({ engines: e.target.value })} placeholder="ids, av" /></Field>
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between"><span className="text-[12px] text-ink-2">自定义条件（全部满足）</span><Button size="sm" variant="ghost" icon={<Plus size={13} />} onClick={() => setF({ conditions: [...form.conditions, { field: 'src_ip', op: 'eq', value: '' }] })}>添加条件</Button></div>
                {form.conditions.length === 0 ? <div className="text-[12px] text-ink-3">未设置自定义条件</div> : (
                  <div className="space-y-2">{form.conditions.map((c, i) => (
                    <div key={i} className="grid grid-cols-[1fr_1fr_1.3fr_auto] items-center gap-2">
                      <Select aria-label="条件字段" value={c.field} onChange={(e) => updateCond(i, { field: e.target.value })}>{EVENT_FIELDS.map((f) => <option key={f} value={f}>{f}</option>)}</Select>
                      <Select aria-label="条件操作符" value={c.op} onChange={(e) => updateCond(i, { op: e.target.value, value: '' })}>{MATCH_OPS.map((o) => <option key={o} value={o}>{OP_LABEL[o] ?? o} ({o})</option>)}</Select>
                      <Input aria-label="条件值" value={c.value} onChange={(e) => updateCond(i, { value: e.target.value })} placeholder={c.op === 'in' || c.op === 'not_in' ? '多个值用逗号分隔' : c.op === 'exists' ? 'true / false' : '值'} />
                      <Button size="sm" variant="ghost" onClick={() => setF({ conditions: form.conditions.filter((_, x) => x !== i) })}>移除</Button>
                    </div>
                  ))}</div>
                )}
              </div>
            </div>
          </div>

          <div className="rounded-md border border-line-1 bg-bg-0/40 p-3">
            <div className="mb-2 flex items-center justify-between"><div className="text-[12px] font-medium tracking-wide text-ink-1">静默时段</div><Select aria-label="启用静默时段" className="w-28" value={form.quiet_enabled ? 'true' : 'false'} onChange={(e) => setF({ quiet_enabled: e.target.value === 'true' })}><option value="false">未启用</option><option value="true">启用</option></Select></div>
            {form.quiet_enabled ? (
              <div className="space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="开始时间（24 小时制）"><Input type="time" step={60} aria-label="静默开始时间" value={form.quiet_start} onChange={(e) => setF({ quiet_start: e.target.value })} placeholder="22:00" /></Field>
                  <Field label="结束时间（24 小时制）" hint="结束早于开始时视为跨越午夜"><Input type="time" step={60} aria-label="静默结束时间" value={form.quiet_end} onChange={(e) => setF({ quiet_end: e.target.value })} placeholder="07:00" /></Field>
                  <Field label="时区（IANA）" hint="常用时区下拉，或直接输入自定义 IANA 时区">
                    <Select aria-label="常用时区" value={QUIET_TIMEZONES.some((z) => z.value === form.quiet_timezone) ? form.quiet_timezone : ''} onChange={(e) => { if (e.target.value) setF({ quiet_timezone: e.target.value }); }}>
                      {!QUIET_TIMEZONES.some((z) => z.value === form.quiet_timezone) ? <option value="">自定义：{form.quiet_timezone || '（未设置）'}</option> : null}
                      {QUIET_TIMEZONES.map((z) => <option key={z.value} value={z.value}>{z.label}</option>)}
                    </Select>
                    <Input className="mt-1.5" aria-label="自定义时区（IANA）" value={form.quiet_timezone} onChange={(e) => setF({ quiet_timezone: e.target.value })} placeholder="Asia/Shanghai" maxLength={64} />
                  </Field>
                  <Field label="放行优先级" hint={QUIET_PRIORITY_OPTIONS.find((o) => o.value === form.quiet_allow_priority)?.hint}>
                    <Select aria-label="静默期放行优先级" value={form.quiet_allow_priority} onChange={(e) => setF({ quiet_allow_priority: e.target.value })}>
                      {QUIET_PRIORITY_OPTIONS.map((o) => <option key={o.value || 'none'} value={o.value}>{o.label}</option>)}
                    </Select>
                  </Field>
                </div>
                <div className="text-[12px] text-ink-3">静默时段内命中的通知将被抑制；若开始晚于结束（如 22:00–07:00）则跨越午夜。放行优先级仅对该路由的静默判定生效。</div>
              </div>
            ) : <div className="text-[12px] text-ink-3">未启用静默时段：命中路由的投递不受时间限制。</div>}
          </div>

          <Field label="通知标题模板（可选）" hint="支持变量：{{title}} {{severity}} {{summary}} {{src_ip}} {{dst_ip}} {{alert_type}} {{incident_uid}} {{link}}；留空使用默认格式">
            <Textarea rows={2} value={form.template} onChange={(e) => setF({ template: e.target.value })} placeholder="【{{severity}}】{{title}} — {{summary}}" className="font-mono text-[12px]" maxLength={2000} />
            <div className="mt-1.5 flex flex-wrap gap-1">{TEMPLATE_VARS.map((v) => (<span key={v} className="rounded-sm border border-line-2 bg-bg-1 px-1.5 py-0.5 font-mono text-[10px] text-ink-3">{`{{${v}}}`}</span>))}</div>
          </Field>
        </div>
      </Modal>

      <Modal open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }} title="删除通知路由" description="删除后命中该路由的事件将不再投递到对应渠道，历史投递记录保留。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setDeleteTarget(null)}>取消</Button><Button variant="danger" loading={deleteMut.isPending} onClick={() => deleteTarget && deleteMut.mutate(deleteTarget)}>确认删除</Button></>}>
        {deleteTarget ? <p className="text-body text-ink-2">确定删除路由 <span className="font-medium text-ink-1">{String(deleteTarget.name)}</span> 吗？</p> : null}
      </Modal>
      <Modal open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }} title={`批量删除 ${batch.count} 条通知路由？`} description="删除后命中这些路由的事件将不再投递到对应渠道，历史投递记录保留。" size="sm"
        footer={<><Button variant="ghost" onClick={batch.cancel} disabled={batch.busy}>取消</Button><Button variant="danger" loading={batch.busy} onClick={() => void batch.confirm()}>确认删除 {batch.count} 条</Button></>}>
        {batch.error ? <Banner tone="danger">{batch.error}</Banner> : null}
        <p className="text-body text-ink-2">已选 <span className="font-mono font-medium text-ink-1">{batch.count}</span> 条通知路由。</p>
      </Modal>
    </div>
  );
}