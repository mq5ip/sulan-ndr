// 威胁情报 · 情报源配置（微步 / OTX / abuse.ch / 通用 REST；API Key 不回显）
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { FlaskConical, KeyRound, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { Banner, Button, Checkbox, ConfirmDialog, DataTable, Field, Input, Modal, Select, Switch, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import { toast } from '@/stores/toast';
import type { IntelProvider, ProviderTestResult } from '@/types/ops';

const PROVIDER_KINDS = ['threatbook', 'otx', 'abuse_ch', 'generic'];
const PROVIDER_KIND_LABEL: Record<string, string> = {
  threatbook: '微步在线 ThreatBook',
  otx: 'AlienVault OTX',
  abuse_ch: 'abuse.ch',
  generic: '通用 REST 情报源',
};
const PROVIDER_KIND_HINT: Record<string, string> = {
  threatbook: '微步在线威胁情报 API（需要 API Key）',
  otx: 'AlienVault OTX 开放情报源（需要 API Key）',
  abuse_ch: 'abuse.ch 开放情报源（部分接口可选 Auth-Key）',
  generic: '自定义 HTTP 情报接口，按通用 JSON 响应解析',
};
const STATUS_TONE: Record<string, 'ok' | 'cinnabar' | 'warn' | 'neutral'> = { ok: 'ok', success: 'ok', enabled: 'ok', error: 'cinnabar', failed: 'cinnabar', timeout: 'warn', rate_limited: 'warn', disabled: 'neutral', unknown: 'neutral' };
const STATUS_LABEL: Record<string, string> = { ok: '正常', success: '正常', enabled: '启用', error: '失败', failed: '失败', timeout: '超时', rate_limited: '限流', disabled: '停用', unknown: '未知' };

interface ProviderForm {
  name: string;
  provider: string;
  enabled: boolean;
  api_key: string;
  clear_key: boolean;
  base_url: string;
  timeout_seconds: string;
  rate_limit_per_minute: string;
  cache_ttl_seconds: string;
}

const EMPTY_FORM: ProviderForm = {
  name: '',
  provider: 'threatbook',
  enabled: true,
  api_key: '',
  clear_key: false,
  base_url: '',
  timeout_seconds: '10',
  rate_limit_per_minute: '60',
  cache_ttl_seconds: '3600',
};

function ProviderModal({
  open,
  onOpenChange,
  provider,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  provider: IntelProvider | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<ProviderForm>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [inited, setInited] = useState(false);

  if (open && !inited) {
    setInited(true);
    setErrors({});
    setSubmitError(null);
    setForm(
      provider
        ? {
            name: provider.name ?? '',
            provider: provider.provider ?? 'generic',
            enabled: provider.enabled !== false,
            api_key: '',
            clear_key: false,
            base_url: provider.base_url ?? '',
            timeout_seconds: provider.timeout_seconds != null ? String(provider.timeout_seconds) : '10',
            rate_limit_per_minute: provider.rate_limit_per_minute != null ? String(provider.rate_limit_per_minute) : '60',
            cache_ttl_seconds: provider.cache_ttl_seconds != null ? String(provider.cache_ttl_seconds) : '3600',
          }
        : EMPTY_FORM,
    );
  }
  if (!open && inited) setInited(false);

  const set = <K extends keyof ProviderForm>(k: K, v: ProviderForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = async () => {
    const fe: Record<string, string> = {};
    if (!form.name.trim()) fe.name = '情报源名称必填';
    if (form.base_url.trim() && !/^https?:\/\//i.test(form.base_url.trim())) fe.base_url = 'Base URL 需以 http:// 或 https:// 开头';
    const timeout = Number(form.timeout_seconds);
    if (!Number.isFinite(timeout) || timeout < 1 || timeout > 120) fe.timeout_seconds = '超时需为 1–120 秒';
    const rate = Number(form.rate_limit_per_minute);
    if (!Number.isFinite(rate) || rate < 1 || rate > 10000) fe.rate_limit_per_minute = '限速需为 1–10000 次/分钟';
    const ttl = Number(form.cache_ttl_seconds);
    if (!Number.isFinite(ttl) || ttl < 0 || ttl > 2592000) fe.cache_ttl_seconds = '缓存 TTL 需为 0–2592000 秒';
    setErrors(fe);
    if (Object.keys(fe).length > 0) return;

    const payload: Record<string, unknown> = {
      name: form.name.trim(),
      provider: form.provider,
      enabled: form.enabled,
      base_url: form.base_url.trim() || null,
      timeout_seconds: timeout,
      rate_limit_per_minute: rate,
      cache_ttl_seconds: ttl,
    };
    const key = form.api_key.trim();
    if (form.clear_key && provider) payload.api_key = '';
    else if (key) payload.api_key = key;

    setBusy(true);
    setSubmitError(null);
    try {
      if (provider) {
        await intelApi.updateProvider(provider.id, payload);
        toast.success('情报源已更新：' + form.name.trim(), { title: '保存成功' });
      } else {
        await intelApi.createProvider(payload);
        toast.success('情报源已创建：' + form.name.trim(), { title: '创建成功' });
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length > 0) setErrors(err.fieldErrors);
      setSubmitError(errorMessage(err, provider ? '更新情报源失败' : '创建情报源失败'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!busy) onOpenChange(o);
      }}
      title={provider ? '编辑情报源' : '新增情报源'}
      description="API Key 只写不读：保存后服务端不会回显明文，仅返回是否已配置。"
      size="lg"
      footer={
        <>
          <Button variant="ghost" size="md" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="primary" size="md" loading={busy} onClick={() => void submit()}>
            {provider ? '保存修改' : '创建情报源'}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {submitError ? <Banner tone="danger">{submitError}</Banner> : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="名称" htmlFor="prov-name" required error={errors.name}>
            <Input id="prov-name" value={form.name} onChange={(e) => set('name', e.target.value)} placeholder="例如：微步在线主账号" invalid={Boolean(errors.name)} maxLength={64} />
          </Field>
          <Field label="类型" htmlFor="prov-kind" required error={errors.provider} hint={PROVIDER_KIND_HINT[form.provider]}>
            <Select id="prov-kind" value={form.provider} onChange={(e) => set('provider', e.target.value)}>
              {PROVIDER_KINDS.map((k) => (
                <option key={k} value={k}>
                  {PROVIDER_KIND_LABEL[k]}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label="API Key"
            htmlFor="prov-key"
            error={errors.api_key}
            hint={provider ? (provider.has_api_key ? '已配置 API Key；留空表示保持不变' : '当前未配置 API Key') : '可选；部分开放源（abuse.ch / OTX）需要'}
            className="sm:col-span-2"
          >
            <Input id="prov-key" type="password" autoComplete="new-password" value={form.api_key} onChange={(e) => set('api_key', e.target.value)} placeholder={provider?.has_api_key ? '••••••••（留空保持不变）' : '输入 API Key'} invalid={Boolean(errors.api_key)} disabled={form.clear_key && Boolean(provider)} />
          </Field>
          {provider && provider.has_api_key ? (
            <div className="sm:col-span-2 -mt-1">
              <Checkbox id="prov-clear-key" checked={form.clear_key} onCheckedChange={(v) => set('clear_key', v === true)} label="清除已保存的 API Key（保存后该情报源将不再携带凭据）" />
            </div>
          ) : null}
          <Field label="Base URL（可选，覆盖默认地址）" htmlFor="prov-url" error={errors.base_url} className="sm:col-span-2">
            <Input id="prov-url" value={form.base_url} onChange={(e) => set('base_url', e.target.value)} placeholder="https://api.example.com/v1" invalid={Boolean(errors.base_url)} />
          </Field>
          <Field label="超时（秒）" htmlFor="prov-timeout" error={errors.timeout_seconds}>
            <Input id="prov-timeout" type="number" min={1} max={120} value={form.timeout_seconds} onChange={(e) => set('timeout_seconds', e.target.value)} invalid={Boolean(errors.timeout_seconds)} />
          </Field>
          <Field label="限速（次/分钟）" htmlFor="prov-rate" error={errors.rate_limit_per_minute}>
            <Input id="prov-rate" type="number" min={1} max={10000} value={form.rate_limit_per_minute} onChange={(e) => set('rate_limit_per_minute', e.target.value)} invalid={Boolean(errors.rate_limit_per_minute)} />
          </Field>
          <Field label="缓存 TTL（秒）" htmlFor="prov-ttl" error={errors.cache_ttl_seconds} hint="0 表示不缓存">
            <Input id="prov-ttl" type="number" min={0} max={2592000} value={form.cache_ttl_seconds} onChange={(e) => set('cache_ttl_seconds', e.target.value)} invalid={Boolean(errors.cache_ttl_seconds)} />
          </Field>
          <Field label="启用状态" hint="停用后情报查询会跳过该情报源">
            <div className="flex h-8 items-center gap-2">
              <Switch checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} label="启用情报源" />
              <span className="text-small text-ink-2">{form.enabled ? '启用' : '停用'}</span>
            </div>
          </Field>
        </div>
      </div>
    </Modal>
  );
}

export function ProvidersTab() {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<IntelProvider | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<IntelProvider | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => intelApi.batchDeleteProviders(ids),
    onDeleted: () => invalidate(),
    entityLabel: '情报源',
  });
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, ProviderTestResult>>({});
  const [toggleBusyId, setToggleBusyId] = useState<number | null>(null);

  const providersQuery = useQuery({
    queryKey: ['ops', 'intel', 'providers'],
    queryFn: () => intelApi.providers(),
    retry: 0,
  });
  const providers: IntelProvider[] = providersQuery.data?.items ?? [];
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'intel'] });
  };

  const toggleEnabled = async (p: IntelProvider, enabled: boolean) => {
    setToggleBusyId(p.id);
    try {
      await intelApi.updateProvider(p.id, { enabled });
      toast.success((p.name || '情报源') + ' 已' + (enabled ? '启用' : '停用'));
      invalidate();
    } catch (err) {
      toast.error(errorMessage(err, '切换情报源状态失败'));
    } finally {
      setToggleBusyId(null);
    }
  };

  const testProvider = async (p: IntelProvider) => {
    setTestingId(p.id);
    try {
      const res = await intelApi.testProvider(p.id);
      setTestResults((prev) => ({ ...prev, [p.id]: res }));
      if (res.ok) toast.success((p.name || '情报源') + ' 连通性测试通过' + (res.latency_ms != null ? '（' + res.latency_ms + ' ms）' : ''), { title: '测试成功' });
      else toast.warning((p.name || '情报源') + ' 连通性测试未通过：' + (res.message || res.status || '未知原因'), { title: '测试未通过' });
      invalidate();
    } catch (err) {
      const msg = errorMessage(err, '连通性测试失败');
      setTestResults((prev) => ({ ...prev, [p.id]: { ok: false, message: msg } }));
      toast.error(msg);
    } finally {
      setTestingId(null);
    }
  };

  const doDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await intelApi.deleteProvider(deleteTarget.id);
      toast.success('情报源已删除：' + (deleteTarget.name || '#' + deleteTarget.id));
      setDeleteTarget(null);
      invalidate();
    } catch (err) {
      setDeleteError(errorMessage(err, '删除情报源失败'));
    } finally {
      setDeleteBusy(false);
    }
  };

  const columns: DataTableColumn<IntelProvider>[] = [
    {
      id: 'name',
      header: '情报源',
      cell: (r) => (
        <div className="min-w-0">
          <div className="tj-truncate font-medium text-ink-1">{r.name || '未命名情报源'}</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-1">
            <Tag tone="outline">{PROVIDER_KIND_LABEL[r.provider ?? ''] ?? r.provider ?? '未知类型'}</Tag>
            {r.base_url ? <span className="tj-truncate max-w-[220px] font-mono text-caption text-ink-4" title={r.base_url}>{r.base_url}</span> : null}
          </div>
        </div>
      ),
    },
    {
      id: 'credential',
      header: '凭据',
      width: '104px',
      cell: (r) => (r.has_api_key ? <Tag tone="ok" icon={<KeyRound size={11} />}>已配置</Tag> : <Tag tone="warn">未配置</Tag>),
    },
    {
      id: 'enabled',
      header: '启用',
      width: '118px',
      cell: (r) => (
        <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
          <Switch
            checked={r.enabled !== false}
            disabled={!isAdmin || toggleBusyId === r.id}
            onCheckedChange={(v) => void toggleEnabled(r, v)}
            aria-label={(r.name || '情报源') + ' 启用开关'}
          />
          <span className="text-caption text-ink-3">{r.enabled !== false ? '启用' : '停用'}</span>
        </div>
      ),
    },
    {
      id: 'limits',
      header: '超时 / 限速 / 缓存',
      width: '150px',
      cell: (r) => (
        <div className="font-mono text-caption text-ink-2">
          <div>{r.timeout_seconds != null ? r.timeout_seconds + ' s' : '—'} · {r.rate_limit_per_minute != null ? r.rate_limit_per_minute + ' 次/分' : '—'}</div>
          <div className="text-ink-4">缓存 {r.cache_ttl_seconds != null ? r.cache_ttl_seconds + ' s' : '—'}</div>
        </div>
      ),
    },
    {
      id: 'last_status',
      header: '最近状态',
      cell: (r) => {
        const tr = testResults[r.id];
        return (
          <div className="min-w-0 text-caption">
            <div className="flex flex-wrap items-center gap-1">
              {r.last_status ? <Tag tone={STATUS_TONE[r.last_status] ?? 'neutral'} title={r.last_status}>{STATUS_LABEL[r.last_status] ?? r.last_status}</Tag> : <Tag tone="neutral">未检测</Tag>}
              {r.last_checked_at ? <span className="text-ink-3" title={formatDateTime(r.last_checked_at)}>{formatRelativeTime(r.last_checked_at)}</span> : null}
            </div>
            {r.last_error ? <div className="tj-truncate mt-0.5 text-cinnabar-400" title={r.last_error}>{r.last_error}</div> : null}
            {tr ? <div className={'tj-truncate mt-0.5 ' + (tr.ok ? 'text-ok' : 'text-warn')} title={tr.message}>{'测试：' + (tr.message || (tr.ok ? '通过' : '未通过'))}</div> : null}
          </div>
        );
      },
    },
    {
      id: 'actions',
      header: '操作',
      width: '196px',
      cell: (r) => (
        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" variant="secondary" size="sm" icon={<FlaskConical size={12} />} loading={testingId === r.id} onClick={() => void testProvider(r)}>
            测试
          </RoleButton>
          <RoleButton
            minRole="admin"
            variant="ghost"
            size="sm"
            icon={<Pencil size={12} />}
            onClick={() => {
              setEditing(r);
              setFormOpen(true);
            }}
          >
            编辑
          </RoleButton>
          <RoleButton
            minRole="admin"
            variant="ghost"
            size="sm"
            icon={<Trash2 size={12} />}
            onClick={() => {
              setDeleteError(null);
              setDeleteTarget(r);
            }}
          >
            删除
          </RoleButton>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <Banner tone="info" inline>
        情报源凭据仅管理员可配置；API Key 只写不读。未配置任何启用的情报源时，情报查询会自动降级为「离线 / 仅本地情报」，并在结果中显式标注。
      </Banner>
      <SectionCard
        title="情报源"
        description="微步在线 / AlienVault OTX / abuse.ch / 通用 REST 情报源；测试连通性会以最小请求探测接口可用性。"
        tone="gold"
        padding="none"
        actions={
          <div className="flex items-center gap-1.5">
            <Button variant="secondary" size="sm" icon={<RefreshCw size={13} className={providersQuery.isFetching ? 'animate-spin' : undefined} />} onClick={() => void providersQuery.refetch()}>
              刷新
            </Button>
            <RoleButton
              minRole="admin"
              variant="primary"
              size="sm"
              icon={<Plus size={13} />}
              onClick={() => {
                setEditing(null);
                setFormOpen(true);
              }}
            >
              新增情报源
            </RoleButton>
          </div>
        }
      >
        {providersQuery.isError ? (
          <div className="p-3">
            <OpsErrorBanner error={providersQuery.error} fallback="情报源配置加载失败" onRetry={() => void providersQuery.refetch()} />
          </div>
        ) : (
          <>
          <BatchDeleteBar
            count={batch.count}
            entityLabel="情报源"
            minRole="admin"
            busy={batch.busy}
            deniedTip="批量删除情报源需要管理员权限"
            onDelete={batch.ask}
            onClear={batch.clear}
          />
          <DataTable<IntelProvider>
            columns={columns}
            data={providers}
            rowKey={(r) => String(r.id)}
            selectedKeys={batch.selected}
            onSelectionChange={batch.setSelected}
            loading={providersQuery.isLoading}
            bare
            pageSizes={[10, 20, 50]}
            defaultPageSize={10}
            emptyTitle="尚未配置情报源"
            emptyDescription="未配置情报源时，情报查询仅使用本地 IOC 库并标注降级。管理员可点击「新增情报源」接入微步在线、OTX、abuse.ch 或通用 REST 源。"
            emptyAction={
              isAdmin ? (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus size={13} />}
                  onClick={() => {
                    setEditing(null);
                    setFormOpen(true);
                  }}
                >
                  新增情报源
                </Button>
              ) : undefined
            }
          />
          </>
        )}
      </SectionCard>

      <ProviderModal
        open={formOpen}
        onOpenChange={setFormOpen}
        provider={editing}
        onSaved={invalidate}
      />

      <ConfirmDialog
        open={deleteTarget != null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleteTarget(null);
        }}
        title="删除该情报源？"
        target={deleteTarget ? (deleteTarget.name || '#' + deleteTarget.id) + ' · ' + (PROVIDER_KIND_LABEL[deleteTarget.provider ?? ''] ?? deleteTarget.provider ?? '') : undefined}
        confirmLabel="删除情报源"
        tone="danger"
        loading={deleteBusy}
        error={deleteError}
        onConfirm={() => void doDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>将从情报查询管线中移除该情报源，后续查询不再向它请求。</li>
            <li>已保存的 API Key 会一并删除；历史查询记录保留。</li>
            <li>操作会写入审计日志，删除后无法恢复。</li>
          </ul>
        }
      />

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除情报源（${batch.count} 个）？`}
        target={batch.ids.length > 0 ? `情报源 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">删除后不可恢复；对应缓存与 API Key 会一并清理，历史查询记录保留。该操作写入审计日志（intel.provider.batch_delete）。</p>
      </ConfirmDialog>
      {!isAdmin && providersQuery.isSuccess && providers.length === 0 ? <Dash /> : null}
    </div>
  );
}
