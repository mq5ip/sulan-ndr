// 响应处置 · 防火墙设备：国产防火墙联动设备管理（默认 simulated，live 受双门控约束）
import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2, XCircle, Zap } from 'lucide-react';
import {
  Banner, Button, Checkbox, ConfirmDialog, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { useListQuery } from '@/hooks/useListQuery';
import { responseApi } from '@/api/ops/response';
import { errorMessage } from '@/api/client';
import { formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import {
  EnvGateGuidePanel,
  extractEnvGateError,
  liveResponseEffective,
  useEnvGates,
  type EnvGateGuideState,
} from '@/pages/system/EnvGateGuide';
import {
  ACTION_LABEL, ADAPTER_LABEL, ADAPTER_TONE, ADAPTER_TYPES, REQUIRED_VENDOR_SET, RESPONSE_ACTION_TYPES, VENDOR_LABEL_FALLBACK,
} from './constants';
import {
  asRec, fieldName, responseCheckText, sortVendorPresets,
} from './vendorUtils';

interface FirewallForm {
  name: string; vendor: string; model: string; adapter_type: string; mode: string;
  base_url: string; host: string; port: string; username: string; password: string; api_key: string;
  verify_tls: boolean; timeout_seconds: string; device_group: string; enabled: boolean;
  field_mapping: string; command_templates: string;
}
const EMPTY: FirewallForm = {
  name: '', vendor: 'huawei_usg', model: '', adapter_type: 'rest', mode: 'simulated',
  base_url: '', host: '', port: '', username: '', password: '', api_key: '',
  verify_tls: true, timeout_seconds: '10', device_group: '', enabled: true,
  field_mapping: '', command_templates: '',
};

function formFromDevice(d: Record<string, any>): FirewallForm {
  const mapping = asRec(d.field_mapping);
  const templates = asRec(d.command_templates);
  return {
    ...EMPTY,
    name: String(d.name ?? ''), vendor: String(d.vendor ?? 'generic'), model: String(d.model ?? ''),
    adapter_type: String(d.adapter_type ?? 'rest'), mode: String(d.mode ?? 'simulated'),
    base_url: String(d.base_url ?? ''), host: String(d.host ?? ''), port: d.port != null ? String(d.port) : '',
    username: String(d.username ?? ''), password: '', api_key: '',
    verify_tls: d.verify_tls !== false, timeout_seconds: String(d.timeout_seconds ?? 10),
    device_group: String(d.device_group ?? ''), enabled: Boolean(d.enabled),
    field_mapping: Object.keys(mapping).length ? JSON.stringify(mapping, null, 2) : '',
    command_templates: Object.keys(templates).length ? JSON.stringify(templates, null, 2) : '',
  };
}

function parseJsonObject(text: string, label: string): Record<string, unknown> | undefined {
  if (!text.trim()) return undefined;
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { throw new Error(label + ' 不是合法 JSON'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(label + ' 必须是 JSON 对象');
  return parsed as Record<string, unknown>;
}

export function FirewallsTab({ presetVendor, onPresetConsumed }: { presetVendor?: string | null; onPresetConsumed?: () => void }) {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const { gates, query: gatesQuery, refetch: refetchGates } = useEnvGates();
  const liveReady = liveResponseEffective(gates);
  const list = useListQuery({ vendor: '', mode: '', enabled: '', q: '' });
  const vendorsQuery = useQuery({ queryKey: ['ops', 'response', 'vendors'], queryFn: () => responseApi.vendors(), staleTime: 300_000 });
  const vendors: Record<string, any>[] = useMemo(() => {
    const list = Array.isArray(vendorsQuery.data?.items) ? (vendorsQuery.data!.items as Record<string, any>[]) : [];
    return sortVendorPresets(list);
  }, [vendorsQuery.data]);
  const vendorName = useMemo(() => {
    const map: Record<string, string> = { ...VENDOR_LABEL_FALLBACK };
    for (const v of vendors) map[String(v.vendor)] = String(v.display_name ?? v.vendor);
    return map;
  }, [vendors]);
  const vendorByKey = useMemo(() => {
    const map: Record<string, Record<string, any>> = {};
    for (const v of vendors) map[String(v.vendor)] = v;
    return map;
  }, [vendors]);

  const listQuery = useQuery({ queryKey: ['ops', 'response', 'firewalls', list.query], queryFn: () => responseApi.firewalls(list.query) });
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data!.items : [];
  const total: number = listQuery.data?.total ?? 0;

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: Record<string, any> } | null>(null);
  const [form, setForm] = useState<FirewallForm>(EMPTY);
  const [formError, setFormError] = useState<string | null>(null);
  const [initialJson, setInitialJson] = useState<{ mapping: string; templates: string }>({ mapping: '', templates: '' });
  const [deleteTarget, setDeleteTarget] = useState<Record<string, any> | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => responseApi.batchDeleteFirewalls(ids),
    onDeleted: () => { setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); },
    entityLabel: '响应设备',
  });
  const [testResult, setTestResult] = useState<{ name: string; data: Record<string, any> } | null>(null);
  const [gateError, setGateError] = useState<EnvGateGuideState | null>(null);

  const refreshGates = () => {
    void refetchGates();
    void qc.invalidateQueries({ queryKey: ['ops', 'system'] });
  };

  const setF = (patch: Partial<FirewallForm>) => setForm((f) => ({ ...f, ...patch }));
  const openCreate = (vendor?: string) => {
    const v = vendor || (vendors[0]?.vendor as string) || 'huawei_usg';
    const p = vendorByKey[v];
    setForm({
      ...EMPTY,
      vendor: v,
      adapter_type: String(p?.adapter_type ?? 'rest'),
      port: p?.default_port != null ? String(p.default_port) : '',
    });
    setFormError(null); setGateError(null); setInitialJson({ mapping: '', templates: '' }); setModal({ mode: 'create' });
  };
  const openEdit = (row: Record<string, any>) => {
    const f = formFromDevice(row);
    setForm(f); setFormError(null); setGateError(null); setInitialJson({ mapping: f.field_mapping, templates: f.command_templates }); setModal({ mode: 'edit', row });
  };

  useEffect(() => {
    if (!presetVendor) return;
    openCreate(presetVendor);
    onPresetConsumed?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [presetVendor]);

  const isEdit = modal?.mode === 'edit';
  const selectedVendorPreset = vendorByKey[form.vendor];
  const liveBlocked = form.mode === 'live' && !liveReady;

  const saveMut = useMutation({
    mutationFn: () => {
      if (!modal) throw new Error('无表单');
      if (!form.name.trim()) throw new Error('请填写设备名称');
      const timeout = Number(form.timeout_seconds);
      if (!Number.isFinite(timeout) || timeout < 1 || timeout > 60) throw new Error('超时时间必须在 1–60 秒之间');
      const port = form.port.trim() === '' ? null : Number(form.port);
      if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error('端口必须为 1–65535 的整数');
      const body: Record<string, unknown> = {
        name: form.name.trim(), model: form.model.trim() || null, adapter_type: form.adapter_type, mode: form.mode,
        base_url: form.base_url.trim() || null, host: form.host.trim() || null, port,
        username: form.username.trim() || null, verify_tls: form.verify_tls, timeout_seconds: timeout,
        device_group: form.device_group.trim() || null, enabled: form.enabled,
      };
      if (!isEdit) body.vendor = form.vendor;
      if (form.password) body.password = form.password;
      if (form.api_key) body.api_key = form.api_key;
      if (!isEdit || form.field_mapping !== initialJson.mapping) {
        const m = parseJsonObject(form.field_mapping, '字段映射');
        if (m !== undefined) body.field_mapping = m;
      }
      if (!isEdit || form.command_templates !== initialJson.templates) {
        const t = parseJsonObject(form.command_templates, '命令模板');
        if (t !== undefined) body.command_templates = t;
      }
      return isEdit ? responseApi.updateFirewall(Number(modal.row.id), body) : responseApi.createFirewall(body);
    },
    onSuccess: (data) => {
      toast[data?.is_simulated ? 'info' : 'success'](`设备「${data?.name ?? form.name}」已${isEdit ? '更新' : '创建'}${data?.is_simulated ? '（模拟模式，不连接真实设备）' : ''}`);
      setModal(null);
      setGateError(null);
      setFormError(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'response', 'firewalls'] });
      void qc.invalidateQueries({ queryKey: ['ops', 'system', 'info'] });
    },
    onError: (e) => {
      const gateErr = extractEnvGateError(e, gates);
      if (gateErr) {
        setGateError(gateErr);
        setFormError(null);
        toast.error(gateErr.message || '需要先启用环境变量与设置项双重门控');
        refreshGates();
        return;
      }
      setFormError(errorMessage(e, '保存失败'));
    },
  });

  const deleteMut = useMutation({
    mutationFn: (row: Record<string, any>) => responseApi.deleteFirewall(Number(row.id)),
    onSuccess: () => { toast.success('响应设备已删除'); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); },
    onError: (e) => { toast.error(errorMessage(e, '删除失败')); },
  });

  const testMut = useMutation({
    mutationFn: async (row: Record<string, any>) => ({ row, data: await responseApi.testFirewall(Number(row.id)) }),
    onSuccess: ({ row, data }) => {
      setTestResult({ name: String(row.name), data });
      const ok = data.ok === true || data.status === 'ok';
      if (ok && data.simulated) toast.info(`设备「${row.name}」模拟测试通过（模拟模式，未向真实设备发送请求）`);
      else if (ok) toast.success(`设备「${row.name}」实时连通测试通过${data.latency_ms != null ? `（${data.latency_ms} ms）` : ''}`);
      else toast.error(`设备「${row.name}」${data.mode === 'live' || !data.simulated ? '实时' : '模拟'}测试未通过：${data.message || data.status || '未知原因'}`);
      void qc.invalidateQueries({ queryKey: ['ops', 'response', 'firewalls'] });
    },
    onError: (e) => {
      const gateErr = extractEnvGateError(e, gates);
      if (gateErr) {
        setGateError(gateErr);
        toast.error(gateErr.message || '需要先启用环境变量与设置项双重门控');
        refreshGates();
        return;
      }
      toast.error(errorMessage(e, '测试请求失败'));
    },
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    {
      id: 'name', header: '设备', cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{r.name}</span>{r.mode === 'live' ? <Tag tone="cinnabar">实时</Tag> : <Tag tone="purple">模拟</Tag>}{!r.enabled ? <Tag tone="neutral">停用</Tag> : null}</div>
          <div className="truncate text-[11px] text-ink-3">#{r.id}{r.device_group ? ` · ${r.device_group}` : ''}{r.model ? ` · ${r.model}` : ''}</div>
        </div>
      ),
    },
    {
      id: 'vendor', header: '厂商 / 适配器', width: 210, cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate text-ink-1">{vendorName[String(r.vendor)] ?? r.vendor}</span><span className="font-mono text-[10px] text-ink-4">{r.vendor}</span></div>
          <div className="mt-0.5 flex items-center gap-1"><Tag tone={ADAPTER_TONE[String(r.adapter_type)] ?? 'neutral'}>{ADAPTER_LABEL[String(r.adapter_type)] ?? r.adapter_type}</Tag><span className="truncate font-mono text-[11px] text-ink-3" title={r.base_url || r.host || ''}>{r.base_url || r.host || '未配置地址'}</span></div>
        </div>
      ),
    },
    {
      id: 'auth', header: '凭据 / TLS', width: 150, cell: (r) => (
        <div className="space-y-0.5 text-[12px]">
          <div className="text-ink-2">{r.has_password ? '已配置密码' : '未配置密码'} · {r.has_api_key ? '已配置 API Key' : '未配置 API Key'}</div>
          <div className="text-[11px] text-ink-3">TLS 校验：{r.verify_tls ? '开启' : '关闭'} · 超时 {r.timeout_seconds ?? 10}s</div>
        </div>
      ),
    },
    {
      id: 'last_test', header: '最近测试', width: 190, cell: (r) => r.last_test_at ? (
        <div className="min-w-0">
          <div className="flex items-center gap-1"><Tag tone={r.last_test_status === 'ok' ? 'ok' : r.last_test_status === 'failed' ? 'cinnabar' : 'neutral'}>{r.last_test_status === 'ok' ? '通过' : r.last_test_status === 'failed' ? '失败' : r.last_test_status || '—'}</Tag><span className="text-[11px] text-ink-3">{formatRelativeTime(r.last_test_at)}</span></div>
          {r.last_test_message ? <div className="truncate text-[11px] text-ink-3" title={String(r.last_test_message)}>{String(r.last_test_message)}</div> : null}
        </div>
      ) : <span className="text-ink-3">尚未测试</span>,
    },
    {
      id: 'actions', header: '操作', align: 'right', width: 230, hideable: false, cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Zap size={13} />} loading={testMut.isPending && Number(testMut.variables?.id) === Number(r.id)} onClick={() => testMut.mutate(r)}>测试</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [testMut.isPending, testMut.variables, vendorName]);

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="响应设备加载失败" /> : null}
      {testResult ? (() => {
        const d = testResult.data;
        const ok = d.ok === true || d.status === 'ok';
        const simulated = d.simulated === true;
        const modeLabel = simulated ? '模拟模式 · 未向真实设备发送请求' : (ok ? '实时模式 · 已连接真实设备' : '实时模式');
        return (
          <Banner tone={ok ? 'info' : 'danger'} icon={ok ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />} onClose={() => setTestResult(null)}>
            <div data-testid="firewall-test-banner">
              <span className="font-medium">设备「{testResult.name}」{ok ? (simulated ? '模拟测试通过' : '实时连通测试通过') : '测试未通过'}</span>
              <span>（{modeLabel} · {d.status || '—'}{d.latency_ms != null ? ` · ${d.latency_ms} ms` : ''}）</span>
              {d.message ? <div className="mt-0.5 break-words text-caption">{d.message}</div> : null}
            </div>
          </Banner>
        );
      })() : null}
      {!liveReady ? (
        <EnvGateGuidePanel
          gateKey="response_live_enabled"
          gates={gates}
          onRefresh={refreshGates}
          refreshing={gatesQuery.isFetching}
          showSettingsLink
          testId="firewalls-env-gate-guide"
          compact
        />
      ) : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索设备名称 / 地址…" />
          <Select aria-label="厂商" className="w-40" value={list.filters.vendor} onChange={(e) => list.setFilter('vendor', e.target.value)}>
            <option value="">全部厂商</option>
            {vendors.length > 0 ? vendors.map((v) => <option key={v.vendor} value={v.vendor}>{v.display_name}</option>) : Object.entries(VENDOR_LABEL_FALLBACK).map(([k, n]) => <option key={k} value={k}>{REQUIRED_VENDOR_SET.has(k) ? '★ ' : ''}{n}</option>)}
          </Select>
          <Select aria-label="执行模式" className="w-32" value={list.filters.mode} onChange={(e) => list.setFilter('mode', e.target.value)}>
            <option value="">全部模式</option><option value="simulated">模拟</option><option value="live">实时</option>
          </Select>
          <Select aria-label="启用状态" className="w-32" value={list.filters.enabled} onChange={(e) => list.setFilter('enabled', e.target.value)}>
            <option value="">全部状态</option><option value="true">启用</option><option value="false">停用</option>
          </Select>
          {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 台设备</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={() => openCreate()}>新建设备</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="响应设备" minRole="admin" busy={batch.busy} deniedTip="批量删除响应设备需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()}
          emptyTitle="尚未配置响应设备" emptyDescription="添加国产防火墙或通用联动设备（默认模拟模式，不连接真实设备）。"
          emptyAction={<RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={() => openCreate()}>新建设备</RoleButton>}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
        />
      </SectionCard>

      <Modal
        open={modal !== null} onOpenChange={(o) => { if (!o) { setModal(null); setFormError(null); setGateError(null); } }}
        title={isEdit ? `编辑响应设备 · ${modal?.row.name ?? ''}` : '新建响应设备'}
        description="密码与 API Key 仅写不读：编辑时留空表示保持现有值。设备默认模拟模式，实时模式受环境变量与设置双门控约束。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setModal(null)}>取消</Button><Button variant="primary" loading={saveMut.isPending} disabled={liveBlocked} onClick={() => { setFormError(null); saveMut.mutate(); }}>{isEdit ? '保存修改' : '创建设备'}</Button></>}
      >
        <div className="space-y-4">
          {gateError ? (
            <EnvGateGuidePanel
              gateKey={gateError.gate ?? 'response_live_enabled'}
              gates={gates}
              code={gateError.code}
              message={gateError.message}
              details={gateError.details}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="firewalls-env-gate-409"
            />
          ) : null}
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          {form.mode === 'live' ? (
            !liveReady ? (
              <EnvGateGuidePanel
                gateKey="response_live_enabled"
                gates={gates}
                onRefresh={refreshGates}
                refreshing={gatesQuery.isFetching}
                showSettingsLink
                testId="firewalls-modal-env-gate-guide"
              />
            ) : (
              <Banner tone="warn">实时模式（live）双门控已生效：保存后的测试与执行会连接真实防火墙并下发联动指令，请确认目标地址与凭据。目标地址受 SSRF 校验约束。</Banner>
            )
          ) : (
            <Banner tone="info">当前为模拟模式：设备配置会被保存，但测试与执行仅生成本地模拟结果，不会连接真实防火墙。</Banner>
          )}
          {liveBlocked ? (
            <p className="text-caption text-warn" data-testid="firewall-live-blocked-note">
              当前设备为实时模式，但双门控未生效：实时选项已禁用且无法保存；可改用模拟模式，或先按上方步骤启用环境变量与设置项。
            </p>
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="设备名称" required><Input value={form.name} onChange={(e) => setF({ name: e.target.value })} placeholder="例如 边界华为 USG-01" maxLength={128} /></Field>
            <Field label="厂商" required hint={isEdit ? '创建设备后不可更换厂商' : (selectedVendorPreset?.notes ?? undefined)}>
              <Select value={form.vendor} disabled={isEdit} onChange={(e) => {
                const v = e.target.value; const p = vendorByKey[v];
                setF({
                  vendor: v,
                  adapter_type: String(p?.adapter_type ?? form.adapter_type),
                  port: p?.default_port != null ? String(p.default_port) : form.port,
                  ...(isEdit ? {} : { field_mapping: '', command_templates: '' }),
                });
              }}>
                {vendors.length > 0 ? vendors.map((v) => <option key={v.vendor} value={v.vendor}>{REQUIRED_VENDOR_SET.has(String(v.vendor)) ? '★ ' : ''}{v.display_name}（{v.vendor}）</option>) : Object.entries(VENDOR_LABEL_FALLBACK).map(([k, n]) => <option key={k} value={k}>{REQUIRED_VENDOR_SET.has(k) ? '★ ' : ''}{n}（{k}）</option>)}
              </Select>
            </Field>
          </div>
          {selectedVendorPreset ? (() => {
            const p = selectedVendorPreset;
            const caps = asRec(p.capabilities);
            const adapterType = String(p.adapter_type ?? caps.adapter_type ?? form.adapter_type);
            const liveSupported = p.live_supported === true || caps.live_supported === true;
            const rawSupported: unknown = p.supported_actions ?? caps.supported_actions;
            const supported: string[] = Array.isArray(rawSupported) ? rawSupported.map((x) => String(x)) : [];
            const rawUnsupported: unknown = p.unsupported_actions ?? caps.unsupported_actions;
            const unsupported: Record<string, any>[] = Array.isArray(rawUnsupported) ? rawUnsupported.map((x) => asRec(x)) : [];
            const configFields = Array.isArray(p.config_fields) ? p.config_fields : [];
            const verified = p.verified_on_device === true || caps.verified_on_device === true;
            const presetVersion = String(p.preset_version ?? caps.preset_version ?? '');
            const rcText = responseCheckText(p.response_check ?? caps.response_check);
            const presetMapping = asRec(p.field_mapping ?? caps.field_mapping);
            const presetTemplates = asRec(p.command_templates ?? caps.command_templates);
            const hasPresetTemplate = Object.keys(presetMapping).length > 0 || Object.keys(presetTemplates).length > 0;
            return (
              <div className="rounded-md border border-line-1 bg-bg-0/40 p-3 space-y-2" data-testid="firewall-vendor-preset">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-small font-medium text-ink-1">厂商预设：{String(p.display_name ?? form.vendor)}</span>
                  <Tag tone={ADAPTER_TONE[adapterType] ?? 'cyan'}>{ADAPTER_LABEL[adapterType] ?? adapterType}</Tag>
                  {p.default_port != null ? <Tag tone="outline">默认端口 {String(p.default_port)}</Tag> : null}
                  {liveSupported ? <Tag tone="cinnabar">支持实时联动</Tag> : <Tag tone="neutral">默认仅模拟</Tag>}
                  {presetVersion ? <Tag tone="outline">预设 {presetVersion}</Tag> : null}
                  {verified ? <Tag tone="ok">已实机认证</Tag> : <Tag tone="warn">未实机认证 · 模板需按固件调整</Tag>}
                </div>
                <div>
                  <div className="mb-1 flex items-center gap-1 text-caption text-ink-3"><ShieldCheck size={12} className="text-ok" />支持的联动动作（厂商预设）</div>
                  <div className="flex flex-wrap gap-1">
                    {(supported.length ? supported : [...RESPONSE_ACTION_TYPES]).map((a) => (
                      <span key={a} className="rounded-sm border border-ok/25 bg-ok/10 px-1.5 py-0.5 text-[10px] text-ink-1" title={`${ACTION_LABEL[a] ?? a}（${a}）`}>{ACTION_LABEL[a] ?? a}</span>
                    ))}
                  </div>
                </div>
                {unsupported.length > 0 ? (
                  <div className="space-y-1">
                    <div className="flex items-center gap-1 text-caption text-ink-3"><XCircle size={12} className="text-cinnabar-400" />不支持的动作</div>
                    {unsupported.map((u, i) => (
                      <div key={i} className="flex flex-wrap items-start gap-1.5 text-caption">
                        <Tag tone="cinnabar">{ACTION_LABEL[String(u.action)] ?? String(u.action)}</Tag>
                        <span className="min-w-0 break-words text-ink-3">{String(u.reason ?? '该预设不支持此动作')}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
                {configFields.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1 text-caption text-ink-3">
                    <span>预设配置字段：</span>
                    {configFields.map((f, i) => (
                      <span key={i} className="rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[10px] text-ink-2" title={fieldName(f)}>
                        {fieldName(f)}{asRec(f).required ? <span className="text-cinnabar-400"> *</span> : null}
                      </span>
                    ))}
                  </div>
                ) : null}
                {rcText ? <div className="flex items-start gap-1.5 text-caption text-ink-3"><ShieldAlert size={12} className="mt-0.5 shrink-0 text-gold-500" /><span className="min-w-0 break-words">{rcText}</span></div> : null}
                {p.notes ? <div className="rounded border border-gold-400/25 bg-gold-soft/30 px-2 py-1.5 text-caption leading-relaxed text-ink-2 break-words">{String(p.notes)}</div> : null}
                {hasPresetTemplate ? (
                  <details className="rounded border border-line-1 bg-bg-0/60 px-2.5 py-2 text-caption">
                    <summary className="cursor-pointer font-medium text-ink-2">查看厂商预设字段映射 / 命令模板（模板需按固件调整）</summary>
                    <div className="mt-2 grid gap-2 lg:grid-cols-2">
                      {Object.keys(presetMapping).length > 0 ? (
                        <div>
                          <div className="mb-1 text-[11px] text-ink-3">field_mapping（{Object.keys(presetMapping).length} 项）</div>
                          <pre className="max-h-40 overflow-auto whitespace-pre rounded bg-bg-0 p-2 font-mono text-[10px] leading-relaxed text-ink-3">{JSON.stringify(presetMapping, null, 2)}</pre>
                        </div>
                      ) : null}
                      {Object.keys(presetTemplates).length > 0 ? (
                        <div>
                          <div className="mb-1 text-[11px] text-ink-3">command_templates（{Object.keys(presetTemplates).length} 项）</div>
                          <pre className="max-h-40 overflow-auto whitespace-pre rounded bg-bg-0 p-2 font-mono text-[10px] leading-relaxed text-ink-3">{JSON.stringify(presetTemplates, null, 2)}</pre>
                        </div>
                      ) : null}
                    </div>
                  </details>
                ) : null}
                <p className="text-caption text-ink-3">{isEdit ? '编辑时可覆盖下方高级 JSON；留空或未修改则保持现有配置。' : '创建时「字段映射 / 命令模板」留空将使用上述厂商预设；如需按固件调整，可在下方高级选项中覆盖（必须为合法 JSON 对象）。'}</p>
              </div>
            );
          })() : null}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="适配器类型" required><Select value={form.adapter_type} onChange={(e) => setF({ adapter_type: e.target.value })}>{ADAPTER_TYPES.map((a) => <option key={a} value={a}>{ADAPTER_LABEL[a]}</option>)}</Select></Field>
            <Field label="执行模式" required hint={liveReady ? '实时模式需双门控（当前已生效）' : '实时模式需双门控；当前未生效，实时选项已禁用'}>
              <Select value={form.mode} onChange={(e) => setF({ mode: e.target.value })}>
                <option value="simulated">模拟（simulated）</option>
                <option value="live" disabled={!liveReady}>实时（live）{!liveReady ? ' · 需先启用双门控' : ''}</option>
              </Select>
            </Field>
            <Field label="型号 / 备注" hint="可选"><Input value={form.model} onChange={(e) => setF({ model: e.target.value })} placeholder="USG6300 等" maxLength={128} /></Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="管理地址（Base URL）" hint="REST / Webhook / 命令模板适配器使用；live 必填"><Input value={form.base_url} onChange={(e) => setF({ base_url: e.target.value })} placeholder="https://10.0.0.1" className="font-mono text-[12px]" /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="SSH 主机" hint="SSH CLI 适配器使用"><Input value={form.host} onChange={(e) => setF({ host: e.target.value })} placeholder="10.0.0.1" className="font-mono text-[12px]" /></Field>
              <Field label="端口" hint="1–65535"><Input type="number" value={form.port} onChange={(e) => setF({ port: e.target.value })} placeholder="443" /></Field>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="用户名 / API 用户"><Input value={form.username} onChange={(e) => setF({ username: e.target.value })} autoComplete="off" /></Field>
            <Field label="密码" hint={isEdit ? '留空保持原值' : '仅写不读'}><Input type="password" value={form.password} onChange={(e) => setF({ password: e.target.value })} placeholder={isEdit ? '留空保持不变' : '可选'} autoComplete="new-password" /></Field>
            <Field label="API Key" hint={isEdit ? '留空保持原值' : '以 X-API-Key 头发送'}><Input type="password" value={form.api_key} onChange={(e) => setF({ api_key: e.target.value })} placeholder={isEdit ? '留空保持不变' : '可选'} autoComplete="new-password" /></Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="超时（秒）" hint="1–60"><Input type="number" min={1} max={60} value={form.timeout_seconds} onChange={(e) => setF({ timeout_seconds: e.target.value })} /></Field>
            <Field label="设备分组" hint="可选"><Input value={form.device_group} onChange={(e) => setF({ device_group: e.target.value })} placeholder="例如 DMZ 边界" maxLength={64} /></Field>
            <Field label="启用状态"><Select value={form.enabled ? 'true' : 'false'} onChange={(e) => setF({ enabled: e.target.value === 'true' })}><option value="true">启用</option><option value="false">停用</option></Select></Field>
            <div className="flex items-end pb-1.5"><Checkbox checked={form.verify_tls} onCheckedChange={(v) => setF({ verify_tls: v === true })} label="校验 TLS 证书" /></div>
          </div>
          <details className="rounded-md border border-line-1 bg-bg-0/40 p-3" open={Boolean(formError && /JSON|字段映射|命令模板/.test(formError))}>
            <summary className="cursor-pointer text-small font-medium text-ink-2">高级：字段映射与命令模板（JSON，留空使用厂商预设，需按固件版本调整）</summary>
            {selectedVendorPreset ? (
              <p className="mt-2 text-caption text-ink-3">当前厂商预设的字段映射与命令模板可在上方「厂商预设」中展开查看；下方 JSON 仅填写需要覆盖的差异项或完整对象，保存前会做 JSON 语法与对象类型校验。</p>
            ) : null}
            <div className="mt-3 grid gap-3 lg:grid-cols-2">
              <Field label="字段映射 field_mapping" hint="按 action_type 定义 method/path/body_template/success_codes"><Textarea rows={6} value={form.field_mapping} onChange={(e) => setF({ field_mapping: e.target.value })} className="font-mono text-[11px]" placeholder='{ "block_ip": { "method": "POST", "path": "/blacklist/ip" } }' /></Field>
              <Field label="命令模板 command_templates" hint="HTTP 步骤或 SSH 命令模板"><Textarea rows={6} value={form.command_templates} onChange={(e) => setF({ command_templates: e.target.value })} className="font-mono text-[11px]" placeholder='{ "block_ip": { "steps": [{ "method": "POST", "url": "https://…" }] } }' /></Field>
            </div>
          </details>
          <p className="text-caption text-ink-3">通用支持动作（以厂商预设的实际能力为准）：{RESPONSE_ACTION_TYPES.map((a) => ACTION_LABEL[a]).join('、')}。模拟模式下测试只返回本地模拟结果，不会向真实设备发起连接；实时模式测试失败或未开启双门控时会明确显示未通过。</p>
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}
        title="删除响应设备" target={deleteTarget ? String(deleteTarget.name) : undefined}
        impact={<span>设备被响应策略或动作引用时后端会拒绝删除（409）。删除操作写入审计日志。</span>}
        confirmLabel={deleteMut.isPending ? '删除中…' : '删除设备'} loading={deleteMut.isPending} onConfirm={() => deleteTarget && deleteMut.mutate(deleteTarget)}
      >
        {deleteTarget ? <p className="text-body text-ink-2">确定删除响应设备 <span className="font-medium text-ink-1">{String(deleteTarget.name)}</span>（{vendorName[String(deleteTarget.vendor)] ?? deleteTarget.vendor} · {deleteTarget.mode === 'live' ? '实时' : '模拟'}）吗？</p> : null}
      </ConfirmDialog>
      {!isAdmin ? <p className="flex items-center gap-1 text-caption text-ink-3"><Dash />
      <ConfirmDialog
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 台响应设备？`} target={`已选 ${batch.count} 台设备`}
        impact={<span>仍被响应动作或策略引用的设备会被跳过并保留；未被引用的设备将被删除。</span>}
        confirmLabel="批量删除设备" loading={batch.busy} error={batch.error} onConfirm={() => void batch.confirm()}
      /> 仅管理员可新建设备、修改配置、测试或删除设备；查看对所有角色开放。</p> : null}
    </div>
  );
}
