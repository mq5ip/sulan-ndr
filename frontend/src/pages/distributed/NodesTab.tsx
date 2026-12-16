// 分布式探针 · 节点管理：列表、筛选、详情抽屉、编辑与命令下发
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Cpu, Edit3, ListTree, Plus, RefreshCw, Send, Server, Trash2, Wifi, WifiOff } from 'lucide-react';
import {
  Banner, Button, Checkbox, ConfirmDialog, DataTable, DescriptionList, Drawer, Field, Input, Modal, Select, Tag, Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard, StatCard, Timeline } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, deniedTip } from '@/components/ops/common';
import { distributedApi } from '@/api/ops/distributed';
import { errorMessage } from '@/api/client';
import { useListQuery } from '@/hooks/useListQuery';
import { useOpsRole } from '@/components/ops/common';
import { formatBytes, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { useIsReleaseEdition } from '@/lib/edition';

const NODE_STATUS: Record<string, { label: string; tone: 'ok' | 'neutral' | 'gold' | 'cinnabar'; color: string }> = {
  online: { label: '在线', tone: 'ok', color: 'var(--tj-ok, #3FBF8F)' },
  offline: { label: '离线', tone: 'neutral', color: 'var(--tj-ink-3)' },
  degraded: { label: '降级', tone: 'gold', color: 'var(--tj-gold)' },
  disabled: { label: '已禁用', tone: 'neutral', color: 'var(--tj-ink-3)' },
};

export const COMMAND_LABEL: Record<string, string> = {
  reload_config: '重载配置', restart_capture: '重启采集', start_capture: '启动采集', stop_capture: '停止采集',
  sync_now: '立即同步', upgrade: '升级探针', ping: '连通性探测',
};
export const COMMAND_STATUS: Record<string, { label: string; tone: 'neutral' | 'cyan' | 'ok' | 'cinnabar' | 'gold' }> = {
  pending: { label: '待下发', tone: 'gold' },
  delivered: { label: '已下发', tone: 'cyan' },
  success: { label: '成功', tone: 'ok' },
  failed: { label: '失败', tone: 'cinnabar' },
  expired: { label: '已过期', tone: 'neutral' },
  cancelled: { label: '已取消', tone: 'neutral' },
};
export const DATA_TYPE_LABEL: Record<string, string> = { flows: '流量', dns: 'DNS', tls: 'TLS', files: '文件', alerts: '告警', logs: '日志' };
export const BATCH_STATUS: Record<string, { label: string; tone: 'neutral' | 'cyan' | 'ok' | 'cinnabar' | 'gold' }> = {
  received: { label: '已接收', tone: 'cyan' },
  processing: { label: '处理中', tone: 'cyan' },
  applied: { label: '已入库', tone: 'ok' },
  duplicate: { label: '重复跳过', tone: 'neutral' },
  partial: { label: '部分成功', tone: 'gold' },
  failed: { label: '失败', tone: 'cinnabar' },
};

const FILTER_DEFAULTS = { q: '', status: '', enabled: '', platform: '', is_demo: '' };
const SORT_MAP = { name: 'name', status: 'status', last_heartbeat_at: 'last_heartbeat_at', created_at: 'created_at', config_version: 'config_version' };

function healthColor(v: unknown): string {
  const n = Number(v);
  if (!Number.isFinite(n)) return 'var(--tj-ink-3)';
  if (n >= 90) return 'var(--tj-cinnabar, #E0503C)';
  if (n >= 70) return 'var(--tj-gold)';
  return 'var(--tj-ink-2)';
}

export default function NodesTab({ onOpenCommands }: { onOpenCommands?: (nodeId?: string) => void }) {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const isReleaseEdition = useIsReleaseEdition();
  const list = useListQuery(FILTER_DEFAULTS, { defaultSort: 'name' });
  const listParams = useMemo(() => {
    const p = { ...list.query };
    if (isReleaseEdition) delete (p as Record<string, unknown>).is_demo;
    return p;
  }, [list.query, isReleaseEdition]);
  const query = useQuery({ queryKey: ['ops', 'distributed', 'nodes', listParams], queryFn: () => distributedApi.nodes(listParams), refetchInterval: 30_000 });
  const items: Record<string, any>[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total = Number(query.data?.total ?? items.length);

  const [detailId, setDetailId] = useState<string | null>(null);
  const detailQ = useQuery({ queryKey: ['ops', 'distributed', 'node', detailId], queryFn: () => distributedApi.node(detailId as string), enabled: detailId != null });
  const [editTarget, setEditTarget] = useState<Record<string, any> | null>(null);
  const [form, setForm] = useState({ name: '', group_name: '', description: '', enabled: true, capture_interface: '', bpf_filter: '', sampling_rate: '1', tags: '', config_text: '{}' });
  const [formError, setFormError] = useState<string | null>(null);
  const [cmdTarget, setCmdTarget] = useState<Record<string, any> | null>(null);
  const [cmdForm, setCmdForm] = useState({ command: 'sync_now', payload: '{}', expires_in_seconds: '300' });
  const [cmdError, setCmdError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Record<string, any> | null>(null);

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'distributed'] });
  };

  const openEdit = (row: Record<string, any>) => {
    setEditTarget(row);
    setForm({
      name: String(row.name ?? ''), group_name: String(row.group_name ?? ''), description: String(row.description ?? ''),
      enabled: row.enabled !== false, capture_interface: String(row.capture_interface ?? ''), bpf_filter: String(row.bpf_filter ?? ''),
      sampling_rate: String(row.sampling_rate ?? 1), tags: Array.isArray(row.tags) ? row.tags.join(', ') : '',
      config_text: row.config && typeof row.config === 'object' && Object.keys(row.config).length ? JSON.stringify(row.config, null, 2) : '{}',
    });
    setFormError(null);
  };

  const saveMut = useMutation({
    mutationFn: () => {
      if (!editTarget) throw new Error('未选择节点');
      if (!form.name.trim()) throw new Error('节点名称不能为空');
      const rate = Number(form.sampling_rate);
      if (!Number.isFinite(rate) || rate < 0.01 || rate > 1) throw new Error('采样率需在 0.01–1.0 之间');
      let cfg: Record<string, any> = {};
      try { const p = JSON.parse(form.config_text.trim() || '{}'); if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error('x'); cfg = p; } catch { throw new Error('扩展配置必须是合法的 JSON 对象'); }
      return distributedApi.updateNode(String(editTarget.node_id), {
        name: form.name.trim(), group_name: form.group_name.trim(), description: form.description.trim(), enabled: form.enabled,
        capture_interface: form.capture_interface.trim(), bpf_filter: form.bpf_filter.trim(), sampling_rate: rate,
        tags: form.tags.split(',').map((t) => t.trim()).filter(Boolean), config: cfg,
      });
    },
    onSuccess: () => { toast.success('节点配置已保存' + (editTarget?.enabled !== form.enabled ? (form.enabled ? '，节点已启用' : '，节点已禁用') : '')); setEditTarget(null); invalidate(); },
    onError: (e) => setFormError(errorMessage(e, '保存节点失败')),
  });

  const toggleMut = useMutation({
    mutationFn: (row: Record<string, any>) => distributedApi.updateNode(String(row.node_id), { enabled: row.enabled === false }),
    onSuccess: (_d, row) => { toast.success(row.enabled === false ? `已启用节点 ${String(row.name ?? '')}` : `已禁用节点 ${String(row.name ?? '')}，将下发停止采集命令`); invalidate(); },
    onError: (e) => toast.error(errorMessage(e, '更新节点状态失败')),
  });

  const deleteMut = useMutation({
    mutationFn: (row: Record<string, any>) => distributedApi.deleteNode(String(row.node_id)),
    onSuccess: () => { toast.success('节点已删除'); setDeleteTarget(null); invalidate(); },
    onError: (e) => { toast.error(errorMessage(e, '删除节点失败')); setDeleteTarget(null); },
  });

  const cmdMut = useMutation({
    mutationFn: () => {
      if (!cmdTarget) throw new Error('未选择节点');
      let payload: Record<string, any> = {};
      try { const p = JSON.parse(cmdForm.payload.trim() || '{}'); if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error('x'); payload = p; } catch { throw new Error('命令参数必须是合法的 JSON 对象'); }
      const exp = Number(cmdForm.expires_in_seconds);
      if (!Number.isFinite(exp) || exp < 30 || exp > 3600) throw new Error('有效期需在 30–3600 秒之间');
      return distributedApi.createCommand(String(cmdTarget.node_id), { command: cmdForm.command, payload, expires_in_seconds: Math.round(exp) });
    },
    onSuccess: (res) => { toast.success(`命令「${COMMAND_LABEL[cmdForm.command] ?? cmdForm.command}」已入队（#${String(res?.id ?? '')}）`); setCmdTarget(null); invalidate(); },
    onError: (e) => setCmdError(errorMessage(e, '命令下发失败')),
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    {
      id: 'name', header: '节点', accessor: 'name',
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-medium text-ink-1">{String(r.name ?? '—')}</span>
            {!isReleaseEdition && r.is_demo ? <Tag tone="gold">演示</Tag> : null}
            {r.enabled === false ? <Tag tone="neutral">已禁用</Tag> : null}
          </div>
          <div className="mt-0.5 truncate font-mono text-[11px] text-ink-3">{String(r.node_id ?? '')}</div>
        </div>
      ),
    },
    {
      id: 'status', header: '状态', accessor: 'status',
      cell: (r) => { const m = NODE_STATUS[String(r.status ?? '')] ?? { label: String(r.status ?? '未知'), tone: 'neutral' as const, color: 'var(--tj-ink-3)' }; return <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full" style={{ background: m.color }} /><Tag tone={m.tone}>{m.label}</Tag></span>; },
    },
    {
      id: 'where', header: '主机 / 地址', accessor: (r) => r.hostname,
      cell: (r) => (<div className="min-w-0"><div className="truncate text-small text-ink-2">{r.hostname ? String(r.hostname) : <Dash />}</div><div className="truncate font-mono text-[11px] text-ink-3">{r.ip_address ? String(r.ip_address) : '—'}</div></div>),
    },
    { id: 'group', header: '分组 / 平台', accessor: 'group_name', cell: (r) => (<div className="min-w-0"><div className="truncate text-small text-ink-2">{r.group_name ? String(r.group_name) : <Dash />}</div><div className="truncate text-[11px] text-ink-3">{r.platform ? String(r.platform) : '—'} · v{String(r.version ?? '—')}</div></div>) },
    {
      id: 'last_heartbeat_at', header: '最近心跳', accessor: 'last_heartbeat_at',
      cell: (r) => r.last_heartbeat_at ? (<div className="min-w-0"><div className="text-small text-ink-2">{formatRelativeTime(r.last_heartbeat_at)}</div><div className="font-mono text-[11px] text-ink-3">{formatDateTime(r.last_heartbeat_at)}</div></div>) : <span className="text-ink-4">从未上报</span>,
    },
    {
      id: 'backlog', header: '积压 / 丢弃',
      cell: (r) => {
        const backlog = Number(r.backlog_count ?? 0);
        const dropped = Number(r.dropped_count ?? 0);
        return (<div className="min-w-0"><div className="font-mono text-small" style={{ color: backlog > 0 ? 'var(--tj-gold)' : undefined }}>{formatNumber(backlog)} <span className="font-sans text-[11px] text-ink-3">条</span></div><div className="font-mono text-[11px] text-ink-3">丢弃 {formatNumber(dropped)} · 已发送 {formatNumber(Number(r.sent_count ?? 0))}</div></div>);
      },
    },
    {
      id: 'load', header: '资源',
      cell: (r) => {
        const cpu = r.cpu_usage; const mem = r.memory_usage;
        if (cpu == null && mem == null) return <Dash />;
        return (<div className="min-w-0 space-y-0.5"><div className="flex items-center gap-1 font-mono text-[11px]" title="CPU 使用率"><Cpu size={11} /> <span style={{ color: healthColor(cpu) }}>{cpu != null ? `${Number(cpu).toFixed(0)}%` : '—'}</span><span className="text-ink-4">CPU</span></div><div className="font-mono text-[11px] text-ink-3" title="内存使用率">内存 {mem != null ? `${Number(mem).toFixed(0)}%` : '—'}</div></div>);
      },
    },
    {
      id: 'actions', header: '操作', align: 'right', width: 250,
      cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Activity size={13} />} onClick={() => setDetailId(String(r.node_id))}>详情</Button>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Send size={13} />} onClick={() => { setCmdTarget(r); setCmdForm({ command: 'sync_now', payload: '{}', expires_in_seconds: '300' }); setCmdError(null); }}>命令</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Edit3 size={13} />} disabled={toggleMut.isPending} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [toggleMut.isPending, isAdmin, isReleaseEdition]);

  const detail = detailQ.data;
  const online = items.filter((n) => n.status === 'online').length;
  const offline = items.filter((n) => n.status === 'offline' || n.status === 'disabled').length;
  const backlog = items.reduce((s, n) => s + Number(n.backlog_count ?? 0), 0);

  return (
    <div className="space-y-4" data-testid="distributed-nodes-tab">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="节点总数" value={total} unit="个" icon={<Server size={16} />} hint={`在线 ${online} · 离线/禁用 ${offline}`} tone="cyan" loading={query.isLoading} />
        <StatCard label="在线节点" value={online} unit="个" icon={<Wifi size={16} />} hint="30 秒内上报心跳" tone={online ? 'ok' : 'neutral'} loading={query.isLoading} />
        <StatCard label="离线 / 禁用" value={offline} unit="个" icon={<WifiOff size={16} />} hint="超过离线阈值未上报或被管理员禁用" tone={offline ? 'gold' : 'neutral'} loading={query.isLoading} />
        <StatCard label="积压队列" value={formatNumber(backlog)} unit="条" icon={<ListTree size={16} />} hint="全部探针未上报的离线缓存" tone={backlog > 0 ? 'gold' : 'neutral'} loading={query.isLoading} />
      </div>
      {query.error ? <OpsErrorBanner error={query.error} title="节点列表加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索名称 / Node ID / 主机名 / IP…" className="w-56" />
          <Select aria-label="状态筛选" className="w-28" value={list.filters.status} onChange={(e) => list.setFilter('status', e.target.value)}><option value="">全部状态</option>{Object.entries(NODE_STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</Select>
          <Select aria-label="启用筛选" className="w-28" value={list.filters.enabled} onChange={(e) => list.setFilter('enabled', e.target.value)}><option value="">全部启用</option><option value="true">已启用</option><option value="false">已禁用</option></Select>
          {!isReleaseEdition ? (
            <Select aria-label="演示节点筛选" className="w-28" value={list.filters.is_demo} onChange={(e) => list.setFilter('is_demo', e.target.value)}><option value="">真实+演示</option><option value="false">仅真实节点</option><option value="true">仅演示节点</option></Select>
          ) : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 个节点</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
            <Button size="sm" variant="secondary" icon={<ListTree size={13} />} onClick={() => onOpenCommands?.()}>全部命令</Button>
          </div>
        </div>
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.node_id)}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          sorting={list.sorting} onSortingChange={list.makeSortHandler(SORT_MAP)}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          onRowClick={(r) => setDetailId(String(r.node_id))}
          emptyTitle="尚未接入分布式探针" emptyDescription="在「注册令牌」页签生成令牌，并在探针端使用该令牌注册；注册成功后节点会在此显示心跳与积压状态。"
        />
      </SectionCard>

      {/* 节点详情抽屉 */}
      <Drawer open={detailId != null} onOpenChange={(o) => { if (!o) setDetailId(null); }} size="xl" title={detail ? `节点详情 · ${String(detail.name ?? '')}` : '节点详情'} description={detail ? `Node ID：${String(detail.node_id)}` : detailId ?? ''}
        footer={<div className="flex w-full items-center justify-between gap-2"><span className="text-[11px] text-ink-3">心跳每 30 秒自动刷新；离线阈值由系统设置 probe.offline_timeout_seconds 控制。</span><div className="flex gap-2">{detail && isAdmin ? <Button size="sm" variant="secondary" icon={<Send size={13} />} onClick={() => { setCmdTarget(detail); setCmdForm({ command: 'sync_now', payload: '{}', expires_in_seconds: '300' }); setCmdError(null); }}>下发命令</Button> : null}<Button size="sm" variant="secondary" onClick={() => void detailQ.refetch()} loading={detailQ.isFetching}>刷新</Button></div></div>}
      >
        {detailQ.error ? <OpsErrorBanner error={detailQ.error} title="节点详情加载失败" onRetry={() => void detailQ.refetch()} /> : null}
        {detailQ.isLoading ? <div className="py-10 text-center text-ink-3">正在加载节点详情…</div> : detail ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              {(() => { const m = NODE_STATUS[String(detail.status ?? '')] ?? { label: String(detail.status ?? '未知'), tone: 'neutral' as const }; return <Tag tone={m.tone}>{m.label}</Tag>; })()}
              {!isReleaseEdition && detail.is_demo ? <Tag tone="gold">演示数据</Tag> : null}
              {detail.enabled === false ? <Tag tone="neutral">已禁用</Tag> : <Tag tone="ok">已启用</Tag>}
              <span className="text-caption text-ink-3">最近心跳 {detail.last_heartbeat_at ? formatRelativeTime(detail.last_heartbeat_at) : '从未'}</span>
              {detail.last_error ? <Tag tone="cinnabar">存在错误</Tag> : null}
            </div>
            {detail.last_error ? <Banner tone="danger"><strong>探针最近上报错误：</strong>{String(detail.last_error)}</Banner> : null}
            <DescriptionList columns={2} items={[
              { label: '主机名', value: detail.hostname || '—', mono: true },
              { label: 'IP 地址', value: detail.ip_address || '—', mono: true },
              { label: '平台 / 版本', value: `${detail.platform || '—'} · v${detail.version || '—'}`, mono: true },
              { label: '分组', value: detail.group_name || '—' },
              { label: '采集网卡', value: detail.capture_interface || '—', mono: true },
              { label: 'BPF 过滤', value: detail.bpf_filter || '—', mono: true },
              { label: '采样率', value: detail.sampling_rate != null ? `${(Number(detail.sampling_rate) * 100).toFixed(0)}%` : '—' },
              { label: '配置版本', value: `v${String(detail.config_version ?? 1)}`, mono: true },
              { label: '积压 / 字节', value: `${formatNumber(Number(detail.backlog_count ?? 0))} 条 / ${formatBytes(Number(detail.backlog_bytes ?? 0))}` },
              { label: '丢弃 / 已发送', value: `${formatNumber(Number(detail.dropped_count ?? 0))} / ${formatNumber(Number(detail.sent_count ?? 0))}` },
              { label: '采集包 / 字节', value: `${formatNumber(Number(detail.capture_packets ?? 0))} / ${formatBytes(Number(detail.capture_bytes ?? 0))}` },
              { label: '时钟偏移', value: detail.clock_offset_ms != null ? `${Number(detail.clock_offset_ms)} ms` : '—', mono: true },
              { label: '注册时间', value: formatDateTime(detail.registered_at) },
              { label: '最近心跳', value: formatDateTime(detail.last_heartbeat_at) },
              { label: '描述', value: detail.description || '—', span: 2 },
              { label: '标签', value: Array.isArray(detail.tags) && detail.tags.length ? detail.tags.join('、') : '—', span: 2 },
            ]} />
            <SectionCard title="同步游标" description="每个数据类型最近一次成功同步的序号与批次" padding="sm">
              {Array.isArray(detail.sync_states) && detail.sync_states.length ? (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {detail.sync_states.map((s: Record<string, any>) => (
                    <div key={String(s.data_type)} className="flex items-center justify-between rounded-md border border-line-2 bg-bg-inset px-3 py-2">
                      <div><div className="text-small text-ink-1">{DATA_TYPE_LABEL[String(s.data_type)] ?? String(s.data_type)}</div><div className="font-mono text-[11px] text-ink-3">seq {String(s.last_seq ?? 0)} · {s.last_sync_at ? formatRelativeTime(s.last_sync_at) : '未同步'}</div></div>
                      <Tag tone="cyan">{String(s.data_type)}</Tag>
                    </div>
                  ))}
                </div>
              ) : <div className="text-small text-ink-3">该节点暂无同步记录。</div>}
            </SectionCard>
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <SectionCard title="最近命令" description="最近 10 条下发给该节点的命令" padding="sm" actions={<Button size="sm" variant="ghost" onClick={() => onOpenCommands?.(String(detail.node_id))}>查看全部</Button>}>
                {Array.isArray(detail.recent_commands) && detail.recent_commands.length ? (
                  <Timeline items={detail.recent_commands.slice(0, 6).map((c: Record<string, any>) => ({ id: String(c.id), time: String(c.issued_at ?? c.created_at ?? ''), title: `${COMMAND_LABEL[String(c.command)] ?? String(c.command)} · #${String(c.id)}`, tone: c.status === 'failed' ? 'danger' : c.status === 'success' ? 'ok' : c.status === 'expired' ? 'default' : 'cyan', description: c.error ? String(c.error) : (COMMAND_STATUS[String(c.status)]?.label ?? String(c.status)) }))} />
                ) : <div className="text-small text-ink-3">尚未下发过命令。</div>}
              </SectionCard>
              <SectionCard title="最近入库批次" description="最近 10 个接收到的数据批次" padding="sm" actions={<Button size="sm" variant="ghost" onClick={() => onOpenCommands?.(String(detail.node_id))}>批次页签</Button>}>
                {Array.isArray(detail.recent_batches) && detail.recent_batches.length ? (
                  <div className="space-y-2">
                    {detail.recent_batches.slice(0, 6).map((b: Record<string, any>) => (
                      <div key={String(b.id)} className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-inset px-3 py-2">
                        <div className="min-w-0"><div className="truncate font-mono text-[12px] text-ink-2">{String(b.batch_id)}</div><div className="text-[11px] text-ink-3">{DATA_TYPE_LABEL[String(b.data_type)] ?? String(b.data_type)} · {formatNumber(Number(b.record_count ?? 0))} 条 · {formatBytes(Number(b.byte_size ?? 0))} · {b.received_at ? formatRelativeTime(b.received_at) : ''}</div></div>
                        <Tag tone={BATCH_STATUS[String(b.status)]?.tone ?? 'neutral'}>{BATCH_STATUS[String(b.status)]?.label ?? String(b.status)}</Tag>
                      </div>
                    ))}
                  </div>
                ) : <div className="text-small text-ink-3">该节点暂无入库批次。</div>}
              </SectionCard>
            </div>
          </div>
        ) : null}
      </Drawer>

      {/* 编辑节点 */}
      <Modal open={editTarget != null} onOpenChange={(o) => { if (!o && !saveMut.isPending) setEditTarget(null); }} size="lg" title="编辑探针节点" description={editTarget ? `Node ID：${String(editTarget.node_id)}。修改采集参数会将配置版本 +1 并自动下发重载命令。` : ''}
        footer={<><Button variant="secondary" onClick={() => setEditTarget(null)} disabled={saveMut.isPending}>取消</Button><Button loading={saveMut.isPending} onClick={() => saveMut.mutate()}>保存配置</Button></>}>
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid grid-cols-2 gap-3">
            <Field label="节点名称" required><Input value={form.name} maxLength={128} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} /></Field>
            <Field label="分组"><Input value={form.group_name} maxLength={128} placeholder="例如：华东机房 / 边界探针" onChange={(e) => setForm((f) => ({ ...f, group_name: e.target.value }))} /></Field>
          </div>
          <Field label="描述"><Textarea rows={2} value={form.description} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} placeholder="节点位置、覆盖网段或维护说明" /></Field>
          <div className="grid grid-cols-3 gap-3">
            <Field label="采集网卡"><Input value={form.capture_interface} maxLength={64} placeholder="eth0 / ens33" onChange={(e) => setForm((f) => ({ ...f, capture_interface: e.target.value }))} /></Field>
            <Field label="采样率" hint="0.01–1.0，1 表示全量"><Input type="number" min={0.01} max={1} step={0.01} value={form.sampling_rate} onChange={(e) => setForm((f) => ({ ...f, sampling_rate: e.target.value }))} /></Field>
            <Field label="标签" hint="逗号分隔"><Input value={form.tags} placeholder="prod, edge" onChange={(e) => setForm((f) => ({ ...f, tags: e.target.value }))} /></Field>
          </div>
          <Field label="BPF 过滤表达式" hint="留空表示采集全部流量；语法由 libpcap 决定"><Input value={form.bpf_filter} maxLength={512} className="font-mono" placeholder="tcp or udp or icmp" onChange={(e) => setForm((f) => ({ ...f, bpf_filter: e.target.value }))} /></Field>
          <Field label="扩展配置 (JSON)" hint="与现有 config 合并；仅允许 JSON 对象"><Textarea rows={3} className="font-mono text-small" value={form.config_text} onChange={(e) => setForm((f) => ({ ...f, config_text: e.target.value }))} /></Field>
          <label className="flex cursor-pointer items-center gap-2 text-small text-ink-2"><Checkbox checked={form.enabled} onCheckedChange={(v) => setForm((f) => ({ ...f, enabled: v === true }))} aria-label="启用节点" />启用该节点（禁用时会自动下发停止采集命令）</label>
        </div>
      </Modal>

      {/* 下发命令 */}
      <Modal open={cmdTarget != null} onOpenChange={(o) => { if (!o && !cmdMut.isPending) setCmdTarget(null); }} size="md" title="下发探针命令" description={cmdTarget ? `目标节点：${String(cmdTarget.name ?? '')}（${String(cmdTarget.node_id)}）。命令在探针下次拉取时送达并回执。` : ''}
        footer={<><Button variant="secondary" onClick={() => setCmdTarget(null)} disabled={cmdMut.isPending}>取消</Button><Button icon={<Send size={14} />} loading={cmdMut.isPending} onClick={() => cmdMut.mutate()}>下发命令</Button></>}>
        <div className="space-y-3">
          {cmdError ? <Banner tone="danger">{cmdError}</Banner> : null}
          <Field label="命令类型" required><Select value={cmdForm.command} onChange={(e) => setCmdForm((f) => ({ ...f, command: e.target.value }))}>{Object.entries(COMMAND_LABEL).map(([k, v]) => <option key={k} value={k}>{v}（{k}）</option>)}</Select></Field>
          <Field label="命令参数 (JSON)" hint={'可选；例如 {"reason":"manual sync"}'}><Textarea rows={3} className="font-mono text-small" value={cmdForm.payload} onChange={(e) => setCmdForm((f) => ({ ...f, payload: e.target.value }))} /></Field>
          <Field label="有效期（秒）" hint="30–3600；超时未回执的命令会自动过期"><Input type="number" min={30} max={3600} value={cmdForm.expires_in_seconds} onChange={(e) => setCmdForm((f) => ({ ...f, expires_in_seconds: e.target.value }))} /></Field>
          {cmdTarget?.status !== 'online' ? <Banner tone="warn">目标节点当前非在线状态（{NODE_STATUS[String(cmdTarget?.status ?? '')]?.label ?? String(cmdTarget?.status ?? '未知')}），命令会在有效期内等待探针上线后送达，超时自动过期。</Banner> : null}
        </div>
      </Modal>

      <ConfirmDialog open={deleteTarget != null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }} tone="danger" title="确认删除该探针节点？" target={deleteTarget ? `${String(deleteTarget.name ?? '')}（${String(deleteTarget.node_id ?? '')}）` : undefined}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>删除后该节点无法再使用原凭证上报数据，需重新注册</li><li>节点已入库的历史批次、命令与流量数据保留</li><li>若节点仍在运行采集，需在探针侧停止进程</li></ul>}
        confirmLabel="删除节点" loading={deleteMut.isPending} onConfirm={() => { if (deleteTarget) deleteMut.mutate(deleteTarget); }} />
    </div>
  );
}
