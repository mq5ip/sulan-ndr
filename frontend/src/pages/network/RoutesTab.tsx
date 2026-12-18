// 静态路由：列表 / 新建 / 编辑 / 删除 + 演练预览 + 应用（428 确认令牌，非 Linux 模拟）
import { useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { Banner, Button, Checkbox, CodeViewer, ConfirmDialog, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn } from '@/components/ui';
import { OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { useListQuery } from '@/hooks/useListQuery';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { networkApi } from '@/api/ops/network';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { toast } from '@/stores/toast';

type Rec = Record<string, any>;

const DEFAULTS: { enabled: string; interface: string; include_system: string } = { enabled: '', interface: '', include_system: 'false' };

interface RouteForm {
  destination: string;
  prefix_len: string;
  gateway: string;
  interface: string;
  metric: string;
  enabled: boolean;
  description: string;
}

const EMPTY_FORM: RouteForm = { destination: '', prefix_len: '24', gateway: '', interface: '', metric: '100', enabled: true, description: '' };

function cidr(r: Rec): string {
  if (!r || r.destination == null) return '—';
  return `${String(r.destination)}/${r.prefix_len ?? '?'}`;
}

export function RoutesTab() {
  const qc = useQueryClient();
  const list = useListQuery(DEFAULTS, { defaultSort: '' });
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [formOpen, setFormOpen] = useState(false);
  const [editId, setEditId] = useState<number | null>(null);
  const [form, setForm] = useState<RouteForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Rec | null>(null);
  const [preview, setPreview] = useState<Rec | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);

  const listQuery = useQuery({
    queryKey: ['ops', 'network', 'routes', list.query],
    queryFn: () => networkApi.routes(list.query as Rec),
  });
  const interfacesQuery = useQuery({ queryKey: ['ops', 'network', 'interfaces'], queryFn: () => networkApi.interfaces() });
  const ifaceNames = useMemo<string[]>(() => {
    const raw = interfacesQuery.data?.items;
    return Array.isArray(raw) ? raw.map((i: Rec) => String(i.name)).filter(Boolean) : [];
  }, [interfacesQuery.data]);

  const rows: Rec[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const systemRoutes: Rec[] = Array.isArray(listQuery.data?.system_routes) ? listQuery.data.system_routes : [];
  const total: number = listQuery.data?.total ?? 0;

  const selectedIds = useMemo<number[]>(() => [...selected].map((k) => Number(k)).filter((n) => Number.isFinite(n)), [selected]);
  const hasSelection = selectedIds.length > 0;

  const set = (patch: Partial<RouteForm>) => setForm((prev) => ({ ...prev, ...patch }));
  const openCreate = () => { setEditId(null); setForm(EMPTY_FORM); setFormError(null); setFormOpen(true); };
  const openEdit = (row: Rec) => {
    setEditId(Number(row.id));
    setForm({
      destination: String(row.destination ?? ''),
      prefix_len: row.prefix_len != null ? String(row.prefix_len) : '24',
      gateway: String(row.gateway ?? ''),
      interface: String(row.interface ?? ''),
      metric: row.metric != null ? String(row.metric) : '100',
      enabled: Boolean(row.enabled),
      description: String(row.description ?? ''),
    });
    setFormError(null);
    setFormOpen(true);
  };

  const buildBody = (): { body: Rec | null; error: string | null } => {
    const destination = form.destination.trim();
    if (!destination) return { body: null, error: '必须填写目标网段（IPv4）' };
    const prefix = Number(form.prefix_len);
    if (form.prefix_len.trim() === '' || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return { body: null, error: '前缀长度必须为 0-32 的整数' };
    const metric = Number(form.metric);
    if (form.metric.trim() === '' || !Number.isInteger(metric) || metric < 0 || metric > 65535) return { body: null, error: '跃点数必须为 0-65535 的整数' };
    const body: Rec = {
      destination,
      prefix_len: prefix,
      gateway: form.gateway.trim() || null,
      interface: form.interface.trim(),
      metric,
      enabled: form.enabled,
      description: form.description.trim(),
    };
    return { body, error: null };
  };

  const saveMut = useMutation({
    mutationFn: (args: { id: number | null; body: Rec }) => (args.id != null ? networkApi.updateRoute(args.id, args.body) : networkApi.createRoute(args.body)),
    onSuccess: (_res, args) => {
      toast.success(args.id != null ? '静态路由已更新（仅保存，尚未应用）' : '静态路由已创建（仅保存，尚未应用）');
      setFormOpen(false);
      void qc.invalidateQueries({ queryKey: ['ops', 'network', 'routes'] });
    },
    onError: (e) => setFormError(errorMessage(e, '保存静态路由失败')),
  });

  const deleteMut = useMutation({
    mutationFn: (id: number) => networkApi.deleteRoute(id),
    onSuccess: () => {
      toast.success('静态路由已删除');
      setDeleteTarget(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'network', 'routes'] });
    },
    onError: (e) => toast.error(errorMessage(e, '删除静态路由失败')),
  });

  const handleSave = () => {
    const { body, error } = buildBody();
    if (error || !body) { setFormError(error); return; }
    setFormError(null);
    saveMut.mutate({ id: editId, body });
  };

  const previewMut = useMutation({
    mutationFn: (routeIds: number[] | undefined) => networkApi.previewRoutes(routeIds ? { route_ids: routeIds } : {}),
    onSuccess: (res) => { setPreview(res); setPreviewOpen(true); },
    onError: (e) => toast.error(errorMessage(e, '生成路由演练失败')),
  });

  const pendingIdsRef = useRef<number[] | undefined>(undefined);
  const confirmed = useConfirmedAction<[number[] | undefined], Rec>({
    action: 'network.apply',
    target: 'routes',
    purpose: 'ui:network.apply:routes',
    execute: (args, token) => networkApi.applyRoutes(args[0] ? { route_ids: args[0] } : {}, token),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ops', 'network', 'routes'] });
      setSelected(new Set());
    },
  });

  const handleApplyClick = () => {
    const ids = hasSelection ? selectedIds : undefined;
    pendingIdsRef.current = ids;
    void confirmed.run(ids);
  };

  const previewCommands: string[] = useMemo(() => {
    const raw = preview?.commands;
    if (!Array.isArray(raw)) return [];
    return raw.map((c) => (Array.isArray(c) ? c.join(' ') : String(c)));
  }, [preview]);

  const lastResult: Rec | null = confirmed.lastResult;
  const appliedIds: number[] = Array.isArray(lastResult?.applied_route_ids) ? lastResult!.applied_route_ids : [];

  const columns = useMemo<DataTableColumn<Rec>[]>(() => [
    { id: 'destination', header: '目标网段', width: 190, cell: (r) => <span className="font-mono text-[12px] text-ink-1">{cidr(r)}</span> },
    { id: 'gateway', header: '网关', width: 150, cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.gateway || '—'}</span> },
    { id: 'interface', header: '接口', width: 110, cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.interface || '—'}</span> },
    { id: 'metric', header: '跃点', width: 80, cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.metric ?? '—'}</span> },
    { id: 'enabled', header: '状态', width: 90, cell: (r) => <Tag tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? '已启用' : '已停用'}</Tag> },
    { id: 'description', header: '描述', cell: (r) => <span className="block max-w-[260px] truncate text-[12px] text-ink-3" title={String(r.description ?? '')}>{r.description || '—'}</span> },
    { id: 'updated_at', header: '更新时间', width: 165, cell: (r) => <span className="font-mono text-[11px] text-ink-3">{formatDateTime(r.updated_at ?? r.created_at)}</span> },
    {
      id: 'ops',
      header: '操作',
      width: 150,
      hideable: false,
      cell: (r) => (
        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" variant="ghost" size="sm" icon={<Pencil size={12} aria-hidden />} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" variant="outline-danger" size="sm" icon={<Trash2 size={12} aria-hidden />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], []);

  const systemColumns = useMemo<DataTableColumn<Rec>[]>(() => [
    { id: 'destination', header: '目标网段', cell: (r) => <span className="font-mono text-[12px] text-ink-1">{cidr(r)}</span> },
    { id: 'gateway', header: '网关', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.gateway || '—'}</span> },
    { id: 'interface', header: '接口', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.interface || '—'}</span> },
    { id: 'metric', header: '跃点', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.metric ?? '—'}</span> },
    { id: 'protocol', header: '协议', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{r.protocol || '—'}</span> },
    { id: 'flags', header: '标记', cell: (r) => (Array.isArray(r.flags) && r.flags.length ? <span className="font-mono text-[11px] text-ink-3">{r.flags.join(', ')}</span> : <span className="text-ink-4">—</span>) },
  ], []);

  return (
    <div className="space-y-4" data-testid="network-routes-tab">
      {lastResult ? (
        <Banner tone={lastResult.simulated ? 'warn' : 'info'} onClose={() => confirmed.reset()}>
          <span data-testid="network-routes-result">
            {String(lastResult.message ?? '操作完成')}
            <span className="ml-2 font-mono text-[11px] text-ink-3">simulated:{String(Boolean(lastResult.simulated))} · executed:{String(Boolean(lastResult.executed))}{appliedIds.length ? ` · 已应用路由 ${appliedIds.join(', ')}` : ''}</span>
          </span>
        </Banner>
      ) : null}

      {listQuery.error ? <OpsErrorBanner error={listQuery.error} title="静态路由加载失败" onRetry={() => void listQuery.refetch()} /> : null}

      <Banner tone="info">
        新建/编辑只保存路由条目（不立即生效）；勾选条目后「预览」「应用」作用于所选条目，未勾选时作用于全部已启用路由。非 Linux 环境应用为模拟执行。
      </Banner>

      <div className="flex flex-wrap items-center gap-2">
        <Select aria-label="启用状态筛选" className="w-32" value={list.filters.enabled} onChange={(e) => list.setFilter('enabled', e.target.value)}>
          <option value="">全部状态</option>
          <option value="true">已启用</option>
          <option value="false">已停用</option>
        </Select>
        <Select aria-label="接口筛选" className="w-36" value={list.filters.interface} onChange={(e) => list.setFilter('interface', e.target.value)}>
          <option value="">全部接口</option>
          {ifaceNames.map((n) => <option key={n} value={n}>{n}</option>)}
        </Select>
        <label className="inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
          <Checkbox checked={list.filters.include_system === 'true'} onCheckedChange={(v) => list.setFilter('include_system', v === true ? 'true' : 'false')} aria-label="显示系统路由表" />显示系统路由表
        </label>
        <span className="ml-auto text-small text-ink-3">共 <span className="font-mono text-ink-1">{total}</span> 条{hasSelection ? <> · 已选 <span className="font-mono text-cyan-400">{selectedIds.length}</span> 条</> : null}</span>
        <Button variant="ghost" size="sm" icon={<RefreshCw size={13} aria-hidden />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
        <Button variant="secondary" size="sm" icon={<Eye size={13} aria-hidden />} loading={previewMut.isPending} onClick={() => previewMut.mutate(hasSelection ? selectedIds : undefined)}>预览</Button>
        <RoleButton minRole="admin" variant="secondary" size="sm" icon={<Play size={13} aria-hidden />} loading={confirmed.running} onClick={handleApplyClick}>{hasSelection ? '应用所选' : '应用全部启用'}</RoleButton>
        <RoleButton minRole="admin" variant="primary" size="sm" icon={<Plus size={14} aria-hidden />} onClick={openCreate}>新建路由</RoleButton>
      </div>

      <DataTable
        columns={columns}
        data={rows}
        rowKey={(r) => String(r.id)}
        loading={listQuery.isLoading}
        selectedKeys={selected}
        onSelectionChange={setSelected}
        emptyTitle="暂无静态路由"
        emptyDescription="点击「新建路由」添加一条持久化静态路由；应用前可先预览将执行的命令。"
        emptyAction={<RoleButton minRole="admin" variant="primary" size="sm" icon={<Plus size={14} aria-hidden />} onClick={openCreate}>新建路由</RoleButton>}
        serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
      />

      {list.filters.include_system === 'true' ? (
        <div className="space-y-2" data-testid="network-system-routes">
          <div className="flex items-center gap-2">
            <span className="text-small font-medium text-cyan-400">系统路由表</span>
            <span className="text-[11px] text-ink-3">来自主机内核（仅 Linux 可读取；非 Linux 为空）</span>
          </div>
          <DataTable
            columns={systemColumns}
            data={systemRoutes}
            rowKey={(r, i) => `${cidr(r)}|${r.interface ?? ''}|${r.metric ?? ''}|${i}`}
            loading={listQuery.isLoading}
            emptyTitle="系统路由表为空"
            emptyDescription="非 Linux 主机或当前环境无权限读取系统路由表。"
            defaultPageSize={10}
            pageSizes={[10, 20, 50]}
            bare
          />
        </div>
      ) : null}

      <Modal
        open={formOpen}
        onOpenChange={(o) => { if (!o && !saveMut.isPending) setFormOpen(false); }}
        title={editId != null ? `编辑静态路由 #${editId}` : '新建静态路由'}
        description="保存后仅写入数据库，需要在本页执行「预览 / 应用」才会下发到主机。"
        size="md"
        footer={
          <>
            <Button variant="ghost" onClick={() => setFormOpen(false)} disabled={saveMut.isPending}>取消</Button>
            <Button variant="primary" onClick={handleSave} loading={saveMut.isPending}>保存路由</Button>
          </>
        }
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="目标网段（IPv4）" htmlFor="rt-dest" required><Input id="rt-dest" className="font-mono" value={form.destination} onChange={(e) => set({ destination: e.target.value })} placeholder="10.20.30.0" /></Field>
            <Field label="前缀长度" htmlFor="rt-prefix" required hint="0-32（0 表示默认路由）"><Input id="rt-prefix" className="font-mono" type="number" min={0} max={32} value={form.prefix_len} onChange={(e) => set({ prefix_len: e.target.value })} /></Field>
            <Field label="下一跳网关" htmlFor="rt-gw" hint="可留空（直连路由）"><Input id="rt-gw" className="font-mono" value={form.gateway} onChange={(e) => set({ gateway: e.target.value })} placeholder="192.168.10.1" /></Field>
            <Field label="出接口" htmlFor="rt-if" hint="如 eth0 / eth1">
              <Input id="rt-if" list="rt-if-list" className="font-mono" value={form.interface} onChange={(e) => set({ interface: e.target.value })} placeholder="eth0" />
              <datalist id="rt-if-list">{ifaceNames.map((n) => <option key={n} value={n} />)}</datalist>
            </Field>
            <Field label="跃点数（metric）" htmlFor="rt-metric" required hint="0-65535，默认 100"><Input id="rt-metric" className="font-mono" type="number" min={0} max={65535} value={form.metric} onChange={(e) => set({ metric: e.target.value })} /></Field>
            <div className="flex items-end pb-2">
              <label className="inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
                <Checkbox checked={form.enabled} onCheckedChange={(v) => set({ enabled: v === true })} aria-label="启用此路由" />启用此路由
              </label>
            </div>
          </div>
          <Field label="描述" htmlFor="rt-desc"><Textarea id="rt-desc" rows={2} value={form.description} maxLength={1000} onChange={(e) => set({ description: e.target.value })} placeholder="用途说明（可选）" /></Field>
        </div>
      </Modal>

      <Modal
        open={previewOpen}
        onOpenChange={setPreviewOpen}
        title="路由应用演练预览"
        description="仅生成计划命令，不校验确认令牌、不执行任何系统命令。"
        size="lg"
        footer={<Button variant="secondary" onClick={() => setPreviewOpen(false)}>关闭</Button>}
      >
        {preview ? (
          <div className="space-y-3" data-testid="network-routes-preview">
            <div className="flex flex-wrap items-center gap-2">
              <Tag tone="neutral">dry_run</Tag>
              <Tag tone={preview.simulated ? 'gold' : 'cyan'}>{preview.simulated ? '模拟环境' : 'Linux 将真实执行'}</Tag>
              <Tag tone="neutral">executed:{String(Boolean(preview.executed))}</Tag>
              <span className="text-small text-ink-3">涉及路由 {(Array.isArray(preview.route_ids) ? preview.route_ids : []).length} 条</span>
            </div>
            <Banner tone="info" inline>{String(preview.message ?? '演练完成')}</Banner>
            {previewCommands.length ? (
              <CodeViewer code={previewCommands.join('\n')} language="bash" maxHeight={280} />
            ) : (
              <div className="rounded-md border border-line-1 bg-bg-2 px-3 py-4 text-small text-ink-3">没有可应用的路由（未选择任何条目，或没有已启用的路由）。</div>
            )}
          </div>
        ) : null}
      </Modal>

      <ConfirmDialog
        open={deleteTarget != null}
        onOpenChange={(o) => { if (!o && !deleteMut.isPending) setDeleteTarget(null); }}
        title="确认删除静态路由？"
        target={deleteTarget ? cidr(deleteTarget) : undefined}
        confirmLabel="删除路由"
        tone="danger"
        loading={deleteMut.isPending}
        onConfirm={() => { if (deleteTarget) deleteMut.mutate(Number(deleteTarget.id)); }}
        impact={
          <>
            <div>将删除路由条目 <span className="font-mono text-ink-1">{deleteTarget ? cidr(deleteTarget) : '—'}</span> 的持久化配置。</div>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-small">
              <li>仅删除数据库记录，不会自动撤销已下发到主机内核的路由</li>
              <li>如需撤销内核路由，请在删除后重新执行「应用」以同步路由表</li>
            </ul>
          </>
        }
      />

      <ConfirmDialog
        open={confirmed.open}
        onOpenChange={(o) => { if (!o) confirmed.cancel(); }}
        title="确认应用静态路由？"
        target={hasSelection ? `所选 ${selectedIds.length} 条路由` : '全部已启用路由'}
        confirmLabel="应用路由"
        tone="danger"
        loading={confirmed.confirming}
        error={confirmed.error}
        onConfirm={() => void confirmed.confirm()}
        impact={
          <>
            <div>将执行路由应用计划：</div>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-small">
              <li>Linux 主机将真实修改系统路由表，可能导致网络中断</li>
              <li>非 Linux 主机只返回模拟结果（simulated:true / executed:false）</li>
              <li>真实请求需携带一次性确认令牌，有效期约 {Math.max(0, confirmed.remainingSeconds)} 秒</li>
            </ul>
          </>
        }
      >
        {confirmed.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2 text-small">
            <span className="text-cinnabar-400">确认令牌已过期</span>
            <Button size="sm" variant="secondary" loading={confirmed.issuing} onClick={() => void confirmed.reissue()}>重新获取令牌</Button>
          </div>
        ) : confirmed.issuing ? (
          <div className="text-small text-ink-3">正在申请确认令牌…</div>
        ) : (
          <div className="text-small text-ink-3">确认令牌剩余有效期约 {confirmed.remainingSeconds} 秒。</div>
        )}
      </ConfirmDialog>
    </div>
  );
}
