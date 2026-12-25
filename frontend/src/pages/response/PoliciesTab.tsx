// 响应处置 · 响应策略：告警条件 → 联动动作（审批 / 自动 / 演练）
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  Banner, Button, Checkbox, ConfirmDialog, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { Dash, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { useListQuery } from '@/hooks/useListQuery';
import { responseApi } from '@/api/ops/response';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import {
  EnvGateGuidePanel,
  extractEnvGateError,
  hostOpsEffective,
  liveResponseEffective,
  useEnvGates,
  type EnvGateGuideState,
} from '@/pages/system/EnvGateGuide';
import {
  ACTION_LABEL, ADAPTER_LABEL, POLICY_FIELDS, POLICY_MODES, POLICY_MODE_LABEL, POLICY_MODE_TONE, POLICY_OPS, RESPONSE_ACTION_TYPES,
} from './constants';

interface ConditionRow { field: string; op: string; value: string }
interface PolicyForm {
  name: string; description: string; enabled: boolean; mode: string; action_type: string;
  device_id: string; dry_run: boolean; priority: string; operator: string; items: ConditionRow[];
}
const EMPTY: PolicyForm = {
  name: '', description: '', enabled: false, mode: 'approval', action_type: 'block_ip',
  device_id: '', dry_run: false, priority: '100', operator: 'and', items: [],
};
const NUMERIC_GTE_FIELDS = ['dst_port', 'confidence', 'ioc_id', 'asset_id'];
const FIELD_LABEL: Record<string, string> = Object.fromEntries(POLICY_FIELDS.map((f) => [f.value, f.label]));
const OP_LABEL: Record<string, string> = Object.fromEntries(POLICY_OPS.map((o) => [o.value, o.label]));

function valueToText(v: unknown): string {
  if (Array.isArray(v)) return v.map((x) => String(x)).join(', ');
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  return v == null ? '' : String(v);
}

function formFromPolicy(p: Record<string, any>): PolicyForm {
  const cond = (p.conditions ?? {}) as Record<string, any>;
  const items: ConditionRow[] = Array.isArray(cond.items)
    ? cond.items.map((it: Record<string, any>) => ({ field: String(it.field ?? 'severity'), op: String(it.op ?? 'eq'), value: valueToText(it.value) }))
    : [];
  return {
    name: String(p.name ?? ''), description: String(p.description ?? ''), enabled: Boolean(p.enabled),
    mode: String(p.mode ?? 'approval'), action_type: String(p.action_type ?? 'block_ip'),
    device_id: p.device_id != null ? String(p.device_id) : '', dry_run: p.dry_run !== false,
    priority: String(p.priority ?? 100), operator: cond.operator === 'or' ? 'or' : 'and', items,
  };
}

function buildConditions(f: PolicyForm): { operator: string; items: { field: string; op: string; value: unknown }[] } {
  const items = f.items.map((it, idx) => {
    const n = idx + 1;
    if (!it.field) throw new Error(`第 ${n} 条条件缺少字段`);
    if (!it.op) throw new Error(`第 ${n} 条条件缺少操作符`);
    let value: unknown;
    if (it.op === 'exists') {
      if (it.value !== 'true' && it.value !== 'false') throw new Error(`第 ${n} 条条件 exists 的值必须为 true/false`);
      value = it.value === 'true';
    } else if (it.op === 'in' || it.op === 'not_in') {
      const list = it.value.split(/[,，]+/).map((s) => s.trim()).filter(Boolean);
      if (list.length === 0) throw new Error(`第 ${n} 条条件（${OP_LABEL[it.op]}）至少填写一个值，逗号分隔`);
      value = NUMERIC_GTE_FIELDS.includes(it.field) ? list.map((x) => Number(x)).map((x) => (Number.isFinite(x) ? x : NaN)) : list;
      if (Array.isArray(value) && value.some((x) => typeof x === 'number' && Number.isNaN(x))) throw new Error(`第 ${n} 条条件的数值格式非法`);
    } else if (it.op === 'gte' || it.op === 'lte') {
      if (!it.value.trim()) throw new Error(`第 ${n} 条条件的比较值不能为空`);
      if (NUMERIC_GTE_FIELDS.includes(it.field)) {
        const num = Number(it.value);
        if (!Number.isFinite(num)) throw new Error(`第 ${n} 条条件的值必须为数字`);
        value = num;
      } else value = it.value.trim();
    } else {
      if (!it.value.trim() && it.op !== 'eq' && it.op !== 'ne') throw new Error(`第 ${n} 条条件的值不能为空`);
      value = it.value.trim();
    }
    return { field: it.field, op: it.op, value };
  });
  return { operator: f.operator === 'or' ? 'or' : 'and', items };
}

export function PoliciesTab() {
  const qc = useQueryClient();
  const { gates, query: gatesQuery, refetch: refetchGates } = useEnvGates();
  const liveReady = liveResponseEffective(gates);
  const hostReady = hostOpsEffective(gates);
  const refreshGates = () => {
    void refetchGates();
    void qc.invalidateQueries({ queryKey: ['ops', 'system'] });
  };
  const list = useListQuery({ enabled: '', mode: '', action_type: '', device_id: '' });
  const listQuery = useQuery({ queryKey: ['ops', 'response', 'policies', list.query], queryFn: () => responseApi.policies(list.query) });
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data!.items : [];
  const total: number = listQuery.data?.total ?? 0;
  const devicesQuery = useQuery({ queryKey: ['ops', 'response', 'firewalls', 'all'], queryFn: () => responseApi.firewalls({ page: 1, page_size: 200 }), staleTime: 60_000 });
  const devices: Record<string, any>[] = Array.isArray(devicesQuery.data?.items) ? devicesQuery.data!.items : [];
  const deviceName = useMemo(() => {
    const map: Record<string, string> = {};
    for (const d of devices) map[String(d.id)] = String(d.name);
    return map;
  }, [devices]);
  const enabledDevices = devices.filter((d) => d.enabled);

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: Record<string, any> } | null>(null);
  const [form, setForm] = useState<PolicyForm>(EMPTY);
  const [formError, setFormError] = useState<string | null>(null);
  const [gateError, setGateError] = useState<EnvGateGuideState | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Record<string, any> | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => responseApi.batchDeletePolicies(ids),
    onDeleted: () => { setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); },
    entityLabel: '响应策略',
  });

  const isEdit = modal?.mode === 'edit';
  const setF = (patch: Partial<PolicyForm>) => setForm((f) => ({ ...f, ...patch }));
  const setItem = (idx: number, patch: Partial<ConditionRow>) => setForm((f) => ({ ...f, items: f.items.map((it, i) => (i === idx ? { ...it, ...patch } : it)) }));
  const addItem = () => setForm((f) => ({ ...f, items: [...f.items, { field: 'severity', op: 'gte', value: 'high' }] }));
  const removeItem = (idx: number) => setForm((f) => ({ ...f, items: f.items.filter((_, i) => i !== idx) }));

  const openCreate = () => {
    const preferred = enabledDevices.find((d) => liveReady || d.mode !== 'live') ?? enabledDevices[0];
    setForm({ ...EMPTY, device_id: preferred ? String(preferred.id) : '' });
    setFormError(null); setGateError(null); setModal({ mode: 'create' });
  };
  const openEdit = (row: Record<string, any>) => { setForm(formFromPolicy(row)); setFormError(null); setGateError(null); setModal({ mode: 'edit', row }); };

  const saveMut = useMutation({
    mutationFn: () => {
      if (!modal) throw new Error('无表单');
      if (!form.name.trim()) throw new Error('请填写策略名称');
      if (!form.device_id) throw new Error('请选择绑定的响应设备（没有可用设备时请先新建并启用设备）');
      const priority = Number(form.priority);
      if (!Number.isInteger(priority) || priority < 0 || priority > 1000) throw new Error('优先级必须为 0–1000 的整数');
      const conditions = buildConditions(form);
      const dryRun = form.mode === 'dry_run' ? true : form.dry_run;
      const body: Record<string, unknown> = {
        name: form.name.trim(), description: form.description.trim() || null, enabled: form.enabled, mode: form.mode,
        action_type: form.action_type, device_id: Number(form.device_id), dry_run: dryRun, priority, conditions,
      };
      return isEdit ? responseApi.updatePolicy(Number(modal.row.id), body) : responseApi.createPolicy(body);
    },
    onSuccess: () => {
      toast.success(isEdit ? '响应策略已更新' : '响应策略已创建');
      setGateError(null); setFormError(null); setModal(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'response', 'policies'] });
      void qc.invalidateQueries({ queryKey: ['ops', 'system', 'info'] });
    },
    onError: (e) => {
      const ge = extractEnvGateError(e, gates);
      if (ge) {
        setGateError(ge); setFormError(null);
        toast.error(ge.message || '需要先启用对应环境变量与设置项双重门控');
        refreshGates();
        return;
      }
      setFormError(errorMessage(e, '保存失败'));
    },
  });

  const deleteMut = useMutation({
    mutationFn: (row: Record<string, any>) => responseApi.deletePolicy(Number(row.id)),
    onSuccess: () => { toast.success('响应策略已删除'); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    {
      id: 'name', header: '策略', cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{r.name}</span><Tag tone={POLICY_MODE_TONE[String(r.mode)] ?? 'neutral'}>{POLICY_MODE_LABEL[String(r.mode)] ?? r.mode}</Tag>{r.dry_run ? <Tag tone="purple">演练</Tag> : null}</div>
          <div className="truncate text-[11px] text-ink-3">#{r.id}{r.description ? ` · ${r.description}` : ''}</div>
        </div>
      ),
    },
    {
      id: 'action', header: '联动动作', width: 130, cell: (r) => (
        <div className="min-w-0"><Tag tone="cyan">{ACTION_LABEL[String(r.action_type)] ?? r.action_type}</Tag><div className="mt-0.5 font-mono text-[10px] text-ink-4">{r.action_type}</div></div>
      ),
    },
    {
      id: 'conditions', header: '匹配条件', cell: (r) => {
        const cond = (r.conditions ?? {}) as Record<string, any>;
        const items: Record<string, any>[] = Array.isArray(cond.items) ? cond.items : [];
        if (items.length === 0) return <span className="text-ink-3">无条件（匹配全部告警）</span>;
        return (
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-1"><Tag tone="outline">{cond.operator === 'or' ? '任一满足 OR' : '全部满足 AND'}</Tag><span className="text-[11px] text-ink-3">共 {items.length} 条</span></div>
            <div className="flex flex-wrap gap-1">
              {items.slice(0, 2).map((it, i) => (
                <span key={i} className="max-w-[220px] truncate rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[10px] text-ink-2" title={`${it.field} ${it.op} ${valueToText(it.value)}`}>
                  {it.field} {it.op} {valueToText(it.value)}
                </span>
              ))}
              {items.length > 2 ? <span className="text-[10px] text-ink-3">+{items.length - 2}</span> : null}
            </div>
          </div>
        );
      },
    },
    {
      id: 'device', header: '绑定设备', width: 170, cell: (r) => (
        <div className="min-w-0"><div className="truncate text-ink-1">{deviceName[String(r.device_id)] ?? (r.device_id != null ? `#${r.device_id}` : '—')}</div><div className="text-[11px] text-ink-3">优先级 {r.priority ?? 100}</div></div>
      ),
    },
    {
      id: 'enabled', header: '启用', width: 76, cell: (r) => <Tag tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? '启用' : '停用'}</Tag>,
    },
    {
      id: 'updated', header: '更新时间', width: 150, cell: (r) => (<div className="text-[12px] text-ink-2" title={formatDateTime(r.updated_at)}>{formatDateTime(r.updated_at)}</div>),
    },
    {
      id: 'actions', header: '操作', align: 'right', width: 170, hideable: false, cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [deviceName]);

  const selectedDevice = devices.find((d) => String(d.id) === form.device_id);
  const selectedLive = selectedDevice?.mode === 'live';
  const isHostAction = form.action_type === 'isolate_host' || form.action_type === 'restore_host';
  const effectiveDryRun = form.mode === 'dry_run' || form.dry_run;
  const hostBlocked = isHostAction && !hostReady;
  const liveBlocked = Boolean(selectedLive && !liveReady && !effectiveDryRun);

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="响应策略加载失败" /> : null}
      <Banner tone="info">策略模式：审批后执行（approval）/ 自动执行（auto）/ 仅演练（dry_run）。dry-run 与模拟设备不会触碰真实防火墙；真实联动受环境变量、设置项与审批约束。</Banner>
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <Select aria-label="启用状态" className="w-32" value={list.filters.enabled} onChange={(e) => list.setFilter('enabled', e.target.value)}>
            <option value="">全部状态</option><option value="true">启用</option><option value="false">停用</option>
          </Select>
          <Select aria-label="执行模式" className="w-40" value={list.filters.mode} onChange={(e) => list.setFilter('mode', e.target.value)}>
            <option value="">全部模式</option>{POLICY_MODES.map((m) => <option key={m} value={m}>{POLICY_MODE_LABEL[m]}</option>)}
          </Select>
          <Select aria-label="动作类型" className="w-36" value={list.filters.action_type} onChange={(e) => list.setFilter('action_type', e.target.value)}>
            <option value="">全部动作</option>{RESPONSE_ACTION_TYPES.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
          </Select>
          <Select aria-label="绑定设备" className="w-44" value={list.filters.device_id} onChange={(e) => list.setFilter('device_id', e.target.value)}>
            <option value="">全部设备</option>{devices.map((d) => <option key={d.id} value={String(d.id)}>{d.name}</option>)}
          </Select>
          {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条策略</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建策略</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="响应策略" minRole="admin" busy={batch.busy} deniedTip="批量删除响应策略需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()}
          emptyTitle="尚未配置响应策略" emptyDescription="将告警条件与联动动作绑定：命中条件时按策略模式进入审批、自动执行或演练。"
          emptyAction={<RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建策略</RoleButton>}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
        />
      </SectionCard>

      <Modal
        open={modal !== null} onOpenChange={(o) => { if (!o) { setModal(null); setFormError(null); setGateError(null); } }}
        title={isEdit ? `编辑响应策略 · ${modal?.row.name ?? ''}` : '新建响应策略'}
        description="条件字段与操作符受后端白名单校验（POLICY_FIELDS / OPS）；优先级越小越先匹配。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setModal(null)}>取消</Button><Button variant="primary" loading={saveMut.isPending} disabled={liveBlocked || hostBlocked} onClick={() => { setFormError(null); saveMut.mutate(); }}>{isEdit ? '保存修改' : '创建策略'}</Button></>}
      >
        <div className="space-y-4">
          {gateError ? (
            <EnvGateGuidePanel
              gateKey={gateError.gate ?? (isHostAction ? 'host_ops_enabled' : 'response_live_enabled')}
              gates={gates}
              code={gateError.code}
              message={gateError.message}
              details={gateError.details}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="policies-env-gate-409"
            />
          ) : null}
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          {!liveReady ? (
            <EnvGateGuidePanel
              gateKey="response_live_enabled"
              gates={gates}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="policies-live-gate-guide"
              compact
            />
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="策略名称" required><Input value={form.name} onChange={(e) => setF({ name: e.target.value })} placeholder="例如 高危告警自动封禁源 IP" maxLength={128} /></Field>
            <Field label="绑定响应设备" required hint={enabledDevices.length === 0 ? '暂无启用设备，请先在「防火墙设备」页签中创建' : !liveReady ? '实时设备选项已禁用（真实响应双门控未生效）；模拟设备与演练模式仍可用' : '仅启用状态的设备可绑定'}>
              <Select value={form.device_id} onChange={(e) => setF({ device_id: e.target.value })}>
                <option value="">请选择设备</option>
                {devices.map((d) => {
                  const dLive = d.mode === 'live';
                  const dLiveBlocked = dLive && !liveReady;
                  return (
                    <option key={d.id} value={String(d.id)} disabled={!d.enabled || dLiveBlocked}>
                      {d.name}（{ADAPTER_LABEL[String(d.adapter_type)] ?? d.adapter_type} · {dLive ? (liveReady ? '实时' : '实时 · 双门控未生效，已禁用') : '模拟'}{d.enabled ? '' : ' · 已停用'}）
                    </option>
                  );
                })}
              </Select>
            </Field>
          </div>
          <Field label="描述" hint="可选，最长 2000 字符"><Textarea rows={2} value={form.description} onChange={(e) => setF({ description: e.target.value })} placeholder="说明策略用途、适用范围与审批要求…" /></Field>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="联动动作" required hint={isHostAction && !hostReady ? '主机运维双门控未生效：主机隔离 / 恢复选项已禁用' : undefined}>
              <Select value={form.action_type} onChange={(e) => setF({ action_type: e.target.value })}>
                {RESPONSE_ACTION_TYPES.map((a) => {
                  const hostOpt = a === 'isolate_host' || a === 'restore_host';
                  return <option key={a} value={a} disabled={hostOpt && !hostReady}>{ACTION_LABEL[a]}（{a}）{hostOpt && !hostReady ? ' · 需启用主机运维双门控' : ''}</option>;
                })}
              </Select>
            </Field>
            <Field label="策略模式" required hint={form.mode === 'dry_run' ? '仅演练，强制 dry_run' : selectedLive && !liveReady ? '绑定实时设备且非演练：需先启用真实响应双门控' : undefined}><Select value={form.mode} onChange={(e) => setF({ mode: e.target.value, dry_run: e.target.value === 'dry_run' ? true : form.dry_run })}>{POLICY_MODES.map((m) => <option key={m} value={m}>{POLICY_MODE_LABEL[m]}</option>)}</Select></Field>
            <Field label="优先级" required hint="0–1000，越小越优先"><Input type="number" min={0} max={1000} value={form.priority} onChange={(e) => setF({ priority: e.target.value })} /></Field>
            <Field label="状态"><Select value={form.enabled ? 'true' : 'false'} onChange={(e) => setF({ enabled: e.target.value === 'true' })}><option value="false">停用</option><option value="true">启用</option></Select></Field>
          </div>
          <Checkbox checked={form.dry_run} disabled={form.mode === 'dry_run'} onCheckedChange={(v) => setF({ dry_run: v === true })} label="演练模式（dry_run）：记录动作与结果，但不产生真实影响" />
          {form.action_type === 'isolate_host' || form.action_type === 'restore_host' ? (
            !hostReady ? (
              <EnvGateGuidePanel
                gateKey="host_ops_enabled"
                gates={gates}
                onRefresh={refreshGates}
                refreshing={gatesQuery.isFetching}
                showSettingsLink
                testId="policies-host-gate-guide"
                compact
              />
            ) : (
              <Banner tone="warn">主机隔离 / 恢复属于主机运维动作，双门控已生效（NDR_HOST_OPS_ENABLED=true 且 host.ops_enabled=true）；非 Linux 环境仅返回 simulated:true / executed:false，且执行时需管理员二次确认令牌。</Banner>
            )
          ) : null}
          {liveBlocked ? <p className="text-caption text-warn" data-testid="policy-live-blocked-note">策略绑定实时设备且未启用演练：真实响应双门控未生效时无法保存。可改为模拟设备、勾选演练模式 / 仅演练策略，或先按上方步骤启用双门控。</p> : null}
          {hostBlocked ? <p className="text-caption text-warn" data-testid="policy-host-blocked-note">联动动作为主机隔离 / 恢复，但主机运维双门控未生效：请改用其他动作或先启用环境变量与设置项。</p> : null}
          <div className="rounded-md border border-line-1 bg-bg-0/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-small font-medium text-ink-2">匹配条件<span className="ml-2 text-caption text-ink-3">留空表示匹配全部告警</span></div>
              <div className="flex items-center gap-2">
                <Select aria-label="条件组合方式" className="w-32" value={form.operator} onChange={(e) => setF({ operator: e.target.value })}><option value="and">全部满足 AND</option><option value="or">任一满足 OR</option></Select>
                <Button size="sm" variant="secondary" icon={<Plus size={13} />} onClick={addItem}>添加条件</Button>
              </div>
            </div>
            {form.items.length === 0 ? (
              <p className="mt-3 text-small text-ink-3">当前没有条件项。点击「添加条件」可为策略增加字段 / 操作符 / 值三元组（最多 50 条）。</p>
            ) : (
              <div className="mt-3 space-y-2">
                {form.items.map((it, idx) => {
                  const needArray = it.op === 'in' || it.op === 'not_in';
                  const isExists = it.op === 'exists';
                  return (
                    <div key={idx} className="grid gap-2 sm:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1.4fr)_auto] sm:items-start">
                      <Select aria-label={`条件 ${idx + 1} 字段`} value={it.field} onChange={(e) => setItem(idx, { field: e.target.value })}>{POLICY_FIELDS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}</Select>
                      <Select aria-label={`条件 ${idx + 1} 操作符`} value={it.op} onChange={(e) => { const op = e.target.value; setItem(idx, { op, value: op === 'exists' ? 'true' : (op === 'in' || op === 'not_in') ? it.value.replace(/^true$|^false$/, '') : it.value }); }}>{POLICY_OPS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</Select>
                      {isExists ? (
                        <Select aria-label={`条件 ${idx + 1} 值`} value={it.value === 'false' ? 'false' : 'true'} onChange={(e) => setItem(idx, { value: e.target.value })}><option value="true">true（字段存在）</option><option value="false">false（字段不存在）</option></Select>
                      ) : (
                        <Input aria-label={`条件 ${idx + 1} 值`} value={it.value} onChange={(e) => setItem(idx, { value: e.target.value })} placeholder={needArray ? '多个值用逗号分隔，例如 critical, high' : it.op === 'gte' || it.op === 'lte' ? (it.field === 'severity' ? 'critical / high / medium…' : '数字，例如 80') : '例如 block_ip 的补集：high'} />
                      )}
                      <Button size="sm" variant="ghost" aria-label={`删除条件 ${idx + 1}`} onClick={() => removeItem(idx)}><Trash2 size={14} /></Button>
                    </div>
                  );
                })}
            </div>
            )}
            <p className="mt-3 text-caption text-ink-3">字段：severity、alert_type、source、engine、src_ip、dst_ip、dst_port、protocol、kill_chain_phase、mitre_tactic、confidence、ioc_id、asset_id；in / not_in 的值用逗号分隔；severity 的 gte / lte 支持 critical、high、medium、low、info。</p>
          </div>
          {devicesQuery.error ? <Banner tone="danger">设备列表加载失败：{errorMessage(devicesQuery.error, '无法获取响应设备')}</Banner> : null}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}
        title="删除响应策略" target={deleteTarget ? String(deleteTarget.name) : undefined}
        impact={<span>存在未终态的响应动作时后端会拒绝删除（409）；已结束动作与策略的关联会被解除，历史动作记录保留。</span>}
        confirmLabel={deleteMut.isPending ? '删除中…' : '删除策略'} loading={deleteMut.isPending} onConfirm={() => deleteTarget && deleteMut.mutate(deleteTarget)}
      >
        {deleteTarget ? <p className="text-body text-ink-2">确定删除策略 <span className="font-medium text-ink-1">{String(deleteTarget.name)}</span>（{ACTION_LABEL[String(deleteTarget.action_type)] ?? deleteTarget.action_type}）吗？</p> : null}
      </ConfirmDialog>
      <ConfirmDialog
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 条响应策略？`} target={`已选 ${batch.count} 条策略`}
        impact={<span>存在未终态响应动作的策略会被跳过并保留；其余策略删除后已结束动作与策略的关联会被解除，历史动作记录保留。</span>}
        confirmLabel="批量删除策略" loading={batch.busy} error={batch.error} onConfirm={() => void batch.confirm()}
      />
      {devices.length === 0 && !devicesQuery.isLoading ? <p className="flex items-center gap-1 text-caption text-ink-3"><Dash /> 尚未配置响应设备，新建策略前请先到「防火墙设备」页签新建设备。</p> : null}
    </div>
  );
}
