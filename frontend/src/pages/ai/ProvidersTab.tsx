// AI 服务商：模型服务配置、连通性测试与默认服务商切换（仅管理员可写）
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleCheck, CircleAlert, Cpu, Pencil, Plus, RefreshCw, Server, Star, TestTube2, Trash2 } from 'lucide-react';
import {
  Banner, Button, Checkbox, ConfirmDialog, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard, StatCard } from '@/components/domain';
import { Dash, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { aiApi, type Rec } from '@/api/ops/ai';
import { errorMessage } from '@/api/client';
import { useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';

const PROVIDER_TYPES: { value: string; label: string; hint: string }[] = [
  { value: 'openai_compatible', label: 'OpenAI 兼容接口', hint: '兼容 /chat/completions 的外部或私有化模型服务' },
  { value: 'local', label: '本地规则引擎', hint: '无需外部连接，由本地规则降级生成研判结论' },
];
const TEST_STATUS: Record<string, { label: string; tone: 'ok' | 'cinnabar' | 'gold' | 'neutral' }> = {
  ok: { label: '连接正常', tone: 'ok' },
  local: { label: '本地就绪', tone: 'cyan' as never },
  failed: { label: '连接失败', tone: 'cinnabar' },
};

interface ProviderForm {
  name: string; provider_type: string; base_url: string; model: string; api_key: string; enabled: boolean; is_default: boolean;
  temperature: string; max_tokens: string; timeout_seconds: string; max_retries: string; rate_limit_per_minute: string;
  privacy_mode: boolean; system_prompt: string; config_text: string;
  allowLocal: boolean; allowPrivate: boolean;
}
const EMPTY_FORM: ProviderForm = {
  name: '', provider_type: 'openai_compatible', base_url: '', model: '', api_key: '', enabled: true, is_default: false,
  temperature: '0.2', max_tokens: '1024', timeout_seconds: '30', max_retries: '1', rate_limit_per_minute: '30',
  privacy_mode: false, system_prompt: '', config_text: '{}',
  allowLocal: false, allowPrivate: false,
};

export interface AiStatusProps { status?: Rec; statusLoading?: boolean; onRefreshStatus?: () => void; }

export default function ProvidersTab({ status, statusLoading, onRefreshStatus }: AiStatusProps) {
  const qc = useQueryClient();
  const list = useListQuery({ q: '', provider_type: '', enabled: '' }, { defaultPageSize: 50 });
  const query = useQuery({ queryKey: ['ops', 'ai', 'providers', list.query], queryFn: () => aiApi.providers(list.query) });
  const items: Rec[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total: number = query.data?.total ?? items.length;

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: Rec } | null>(null);
  const [form, setForm] = useState<ProviderForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Rec | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => aiApi.batchDeleteProviders(ids),
    onDeleted: () => invalidate(),
    entityLabel: 'AI 服务商',
  });
  const [testResult, setTestResult] = useState<{ id: number; name: string; ok: boolean; status: string; message: string; latency_ms?: number } | null>(null);

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'providers'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'status'] });
    onRefreshStatus?.();
  };

  const openCreate = () => { setForm(EMPTY_FORM); setFormError(null); setModal({ mode: 'create' }); };
  const openEdit = (row: Rec) => {
    const rawCfg: Rec = row.config && typeof row.config === 'object' && !Array.isArray(row.config) ? { ...(row.config as Rec) } : {};
    const allowLocal = rawCfg.allow_local === true;
    const allowPrivate = rawCfg.allow_private === true;
    // allow_local / allow_private 由专用复选框管理，JSON 中移除以免两处取值冲突；其余字段（extra_headers 等）原样保留
    delete rawCfg.allow_local;
    delete rawCfg.allow_private;
    setForm({
      name: String(row.name ?? ''), provider_type: String(row.provider_type ?? 'openai_compatible'), base_url: String(row.base_url ?? ''),
      model: String(row.model ?? ''), api_key: '', enabled: row.enabled !== false, is_default: Boolean(row.is_default),
      temperature: String(row.temperature ?? 0.2), max_tokens: String(row.max_tokens ?? 1024), timeout_seconds: String(row.timeout_seconds ?? 30),
      max_retries: String(row.max_retries ?? 1), rate_limit_per_minute: String(row.rate_limit_per_minute ?? 30),
      privacy_mode: Boolean(row.privacy_mode), system_prompt: String(row.system_prompt ?? ''),
      config_text: Object.keys(rawCfg).length ? JSON.stringify(rawCfg, null, 2) : '{}',
      allowLocal, allowPrivate,
    });
    setFormError(null);
    setModal({ mode: 'edit', row });
  };

  const saveMut = useMutation({
    mutationFn: () => {
      if (modal?.mode !== 'create' && modal?.mode !== 'edit') throw new Error('no modal');
      if (!form.name.trim()) throw new Error('请输入服务商名称');
      let cfg: Rec;
      try { const parsed = JSON.parse(form.config_text.trim() || '{}'); if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('x'); cfg = parsed; } catch { throw new Error('高级配置必须是合法的 JSON 对象'); }
      if (form.allowLocal && form.provider_type === 'local') {
        // 本地规则引擎本身不出站；仅提示保持兼容不报错
      }
      cfg.allow_local = form.allowLocal;
      cfg.allow_private = form.allowPrivate;
      const num = (v: string, label: string, min: number, max: number) => { const n = Number(v); if (!Number.isFinite(n) || n < min || n > max) throw new Error(`${label} 需在 ${min}–${max} 之间`); return n; };
      const body: Rec = {
        name: form.name.trim(), provider_type: form.provider_type, enabled: form.enabled, is_default: form.is_default, privacy_mode: form.privacy_mode,
        temperature: num(form.temperature, '温度', 0, 2), max_tokens: Math.round(num(form.max_tokens, '最大 tokens', 64, 8192)),
        timeout_seconds: num(form.timeout_seconds, '超时时间', 5, 120), max_retries: Math.round(num(form.max_retries, '重试次数', 0, 3)),
        rate_limit_per_minute: Math.round(num(form.rate_limit_per_minute, '速率限制', 1, 600)),
        base_url: form.provider_type === 'local' ? '' : form.base_url.trim(), model: form.provider_type === 'local' ? (form.model.trim() || undefined) : form.model.trim(),
        system_prompt: form.system_prompt.trim() || undefined, config: cfg,
      };
      if (modal.mode === 'create') {
        if (form.provider_type === 'openai_compatible' && !form.base_url.trim()) throw new Error('OpenAI 兼容接口需要填写 Base URL');
        if (form.provider_type === 'openai_compatible' && !form.model.trim()) throw new Error('OpenAI 兼容接口需要填写模型名称');
        if (form.api_key.trim()) body.api_key = form.api_key.trim();
        return aiApi.createProvider(body);
      }
      if (form.api_key.trim()) body.api_key = form.api_key.trim();
      return aiApi.updateProvider(Number(modal.row.id), body);
    },
    onSuccess: () => { toast.success(modal?.mode === 'create' ? '服务商已创建' : '服务商已更新'); setModal(null); invalidate(); },
    onError: (e) => setFormError(errorMessage(e, '保存服务商失败')),
  });

  const testMut = useMutation({
    mutationFn: async (row: Rec) => { const r = await aiApi.testProvider(Number(row.id)); return { row, r }; },
    onSuccess: ({ row, r }) => {
      const ok = Boolean(r?.ok);
      setTestResult({ id: Number(row.id), name: String(row.name ?? ''), ok, status: String(r?.status ?? (ok ? 'ok' : 'failed')), message: String(r?.message ?? ''), latency_ms: r?.latency_ms });
      if (ok) toast.success(`连接测试通过：${String(row.name ?? '')}`); else toast.error(`连接测试失败：${String(row.name ?? '')}`);
      invalidate();
    },
    onError: (e, row) => { toast.error(errorMessage(e, '测试请求失败')); setTestResult({ id: Number(row?.id ?? 0), name: String(row?.name ?? ''), ok: false, status: 'failed', message: errorMessage(e, '测试请求失败') }); },
  });

  const defaultMut = useMutation({
    mutationFn: (row: Rec) => aiApi.setDefaultProvider(Number(row.id)),
    onSuccess: (_d, row) => { toast.success(`已将 ${String(row.name ?? '')} 设为默认服务商`); invalidate(); },
    onError: (e) => toast.error(errorMessage(e, '设置失败')),
  });
  const deleteMut = useMutation({
    mutationFn: (row: Rec) => aiApi.deleteProvider(Number(row.id)),
    onSuccess: () => { toast.success('服务商已删除'); setDeleteTarget(null); invalidate(); },
    onError: (e) => { toast.error(errorMessage(e, '删除失败')); setDeleteTarget(null); },
  });

  const columns = useMemo<DataTableColumn<Rec>[]>(() => [
    {
      id: 'name', header: '服务商',
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{String(r.name ?? '—')}</span>{r.is_default ? <Tag tone="cyan">默认</Tag> : null}{r.is_default && !r.is_available ? <Tag tone="gold">降级</Tag> : null}</div>
          <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[11px] text-ink-3"><span>{String(r.provider_type ?? '—')}</span><span>·</span><span>ID #{String(r.id)}</span></div>
        </div>
      ),
    },
    {
      id: 'endpoint', header: '地址 / 模型',
      cell: (r) => (
        <div className="min-w-0 max-w-[260px]">
          <div className="truncate font-mono text-[12px] text-ink-2" title={String(r.base_url ?? '')}>{r.base_url ? String(r.base_url) : <span className="font-sans text-ink-4">本地引擎</span>}</div>
          <div className="truncate font-mono text-[11px] text-ink-3">{String(r.model ?? '—')}</div>
        </div>
      ),
    },
    { id: 'enabled', header: '启用', cell: (r) => <Tag tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? '已启用' : '已停用'}</Tag> },
    { id: 'available', header: '可用性', cell: (r) => <Tag tone={r.is_available ? 'ok' : 'neutral'}>{r.is_available ? '可用' : '不可用'}</Tag> },
    { id: 'key', header: 'API Key', cell: (r) => r.has_api_key ? <Tag tone="outline">已配置</Tag> : (r.provider_type === 'local' ? <Dash /> : <Tag tone="gold">未配置</Tag>) },
    {
      id: 'last_test', header: '最近测试',
      cell: (r) => r.last_test_at ? (
        <div className="min-w-0 max-w-[240px]">
          <div className="flex items-center gap-1.5"><Tag tone={r.last_test_status === 'failed' ? 'cinnabar' : r.last_test_status === 'local' ? 'cyan' : 'ok'}>{r.last_test_status === 'failed' ? '失败' : r.last_test_status === 'local' ? '本地就绪' : '正常'}</Tag><span className="text-[11px] text-ink-3">{formatRelativeTime(r.last_test_at)}</span></div>
          {r.last_test_message ? <div className="mt-0.5 truncate text-[11px] text-ink-3" title={String(r.last_test_message)}>{String(r.last_test_message)}</div> : null}
        </div>
      ) : <span className="text-[11px] text-ink-3">未测试</span>,
    },
    {
      id: 'actions', header: '操作', align: 'right', width: 270,
      cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<TestTube2 size={13} />} loading={testMut.isPending && testMut.variables?.id === r.id} onClick={() => testMut.mutate(r)}>测试</RoleButton>
          {!r.is_default ? <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Star size={13} />} loading={defaultMut.isPending} onClick={() => defaultMut.mutate(r)}>设为默认</RoleButton> : null}
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [testMut.isPending, defaultMut.isPending]);

  const enabledCount = items.filter((r) => r.enabled).length;
  const availableCount = items.filter((r) => r.is_available).length;
  const isLocal = form.provider_type === 'local';

  return (
    <div className="space-y-4" data-testid="ai-providers-tab">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="服务商总数" value={total} unit="个" icon={<Server size={16} />} hint={`已启用 ${enabledCount} · 可用 ${availableCount}`} tone="cyan" loading={query.isLoading} />
        <StatCard label="默认服务商" value={status?.default_provider?.name ? String(status.default_provider.name) : '本地引擎'} icon={<Star size={16} />} hint={status?.default_provider?.model ? String(status.default_provider.model) : '未配置外部模型'} tone="gold" loading={statusLoading} />
        <StatCard label="运行状态" value={status?.degraded ? '降级运行' : status?.enabled === false ? '未启用' : '正常'} icon={<Cpu size={16} />} hint={status?.mode ? `模式：${String(status.mode)}` : '自动选择'} tone={status?.degraded ? 'gold' : 'ok'} loading={statusLoading} />
        <StatCard label="本地引擎" value={status?.local_engine?.available === false ? '不可用' : '可用'} icon={<TestTube2 size={16} />} hint={String(status?.local_engine?.name ?? '降级规则引擎')} tone="neutral" loading={statusLoading} />
      </div>
      <Banner tone="info">
        仅管理员可配置服务商与 API Key；密钥保存后只读不回显。未配置可用服务商或外部服务不可达时，AI 自动降级为本地规则引擎，并在输出中标注「本地降级」。外部地址仅允许配置的模型端点，不用于抓取任意 URL。
        <span className="mt-1 block text-[11px] text-ink-3">内网/本机模型：在表单底部勾选「允许本机回环 allow_local」或「允许内网地址 allow_private」；两项默认关闭，云元数据/链路本地/保留地址始终拒绝。</span>
      </Banner>
      {testResult ? (
        <Banner
          tone={testResult.ok ? 'info' : 'danger'}
          action={<Button size="sm" variant="ghost" onClick={() => setTestResult(null)}>关闭</Button>}
        >
          <span className="flex flex-wrap items-center gap-2"><strong>{testResult.name} · {testResult.ok ? '连通性测试通过' : '连通性测试失败'}</strong><span>{testResult.message || (testResult.ok ? '服务可达' : '连接失败')}</span>{testResult.latency_ms != null ? <span className="font-mono text-[11px]">延迟 {Math.round(Number(testResult.latency_ms))} ms</span> : null}</span>
        </Banner>
      ) : null}
      {query.error ? <OpsErrorBanner error={query.error} title="服务商列表加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <Input aria-label="搜索服务商" className="w-48" inputSize="sm" placeholder="搜索名称 / 模型…" value={list.filters.q} onChange={(e) => list.setFilter('q', e.target.value)} />
          <Select aria-label="类型筛选" className="w-40" value={list.filters.provider_type} onChange={(e) => list.setFilter('provider_type', e.target.value)}><option value="">全部类型</option>{PROVIDER_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}</Select>
          <Select aria-label="启用状态筛选" className="w-28" value={list.filters.enabled} onChange={(e) => list.setFilter('enabled', e.target.value)}><option value="">全部状态</option><option value="true">已启用</option><option value="false">已停用</option></Select>
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 个服务商</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => { void query.refetch(); onRefreshStatus?.(); }}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新增服务商</RoleButton>
          </div>
        </div>
        <BatchDeleteBar
          count={batch.count}
          entityLabel="AI 服务商"
          minRole="admin"
          busy={batch.busy}
          deniedTip="批量删除 AI 服务商需要管理员权限"
          onDelete={batch.ask}
          onClear={batch.clear}
        />
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          emptyTitle="尚未配置 AI 服务商" emptyDescription="未配置时，AI 助手、研判与报告将由本地规则引擎降级生成。管理员可新增 OpenAI 兼容服务或本地引擎。"
          emptyAction={<RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新增服务商</RoleButton>}
        />
      </SectionCard>

      <Modal
        open={modal != null} onOpenChange={(o) => { if (!saveMut.isPending) setModal(o ? modal : null); }} size="lg"
        title={modal?.mode === 'edit' ? `编辑服务商 · ${String(modal.row.name ?? '')}` : '新增 AI 服务商'}
        description="配置模型服务端点与生成参数。API Key 仅写不读；留空表示保持原值。"
        footer={<><Button variant="secondary" onClick={() => setModal(null)} disabled={saveMut.isPending}>取消</Button><Button icon={<Plus size={14} />} loading={saveMut.isPending} onClick={() => saveMut.mutate()}>{modal?.mode === 'edit' ? '保存修改' : '创建服务商'}</Button></>}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid grid-cols-2 gap-3">
            <Field label="服务商名称" required><Input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="例如：私有化模型主节点" maxLength={64} /></Field>
            <Field label="接口类型" required hint={PROVIDER_TYPES.find((t) => t.value === form.provider_type)?.hint}>
              <Select value={form.provider_type} onChange={(e) => setForm((f) => ({ ...f, provider_type: e.target.value }))}>{PROVIDER_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}</Select>
            </Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Base URL" required={!isLocal} hint={isLocal ? '本地规则引擎无需地址' : '如 https://api.deepseek.com/v1 或 http://127.0.0.1:11434/v1（本机/内网需勾选下方 allow_local / allow_private）'}><Input value={form.base_url} disabled={isLocal} onChange={(e) => setForm((f) => ({ ...f, base_url: e.target.value }))} placeholder="https://…/v1" /></Field>
            <Field label="模型名称" required={!isLocal} hint={isLocal ? '可留空，默认 local-rules' : '如 deepseek-chat / qwen2.5-72b-instruct'}><Input value={form.model} onChange={(e) => setForm((f) => ({ ...f, model: e.target.value.replace(/\s+/g, '') }))} placeholder="如 deepseek-chat / qwen-plus" /></Field>
          </div>
          <Field label="API Key" hint={modal?.mode === 'edit' ? (modal.row.has_api_key ? '已配置密钥；留空保持不变，填写则覆盖' : '当前未配置密钥') : '仅写不读，保存后不再回显；本机/内网模型可留空并勾选下方 allow_local / allow_private'}>
            <Input type="password" autoComplete="new-password" value={form.api_key} disabled={isLocal} onChange={(e) => setForm((f) => ({ ...f, api_key: e.target.value }))} placeholder={modal?.mode === 'edit' ? '留空保持不变' : 'sk-…'} />
          </Field>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
            <Field label="温度 (temperature)"><Input type="number" step="0.1" min={0} max={2} value={form.temperature} onChange={(e) => setForm((f) => ({ ...f, temperature: e.target.value }))} /></Field>
            <Field label="最大 tokens"><Input type="number" min={64} max={8192} value={form.max_tokens} onChange={(e) => setForm((f) => ({ ...f, max_tokens: e.target.value }))} /></Field>
            <Field label="超时（秒）"><Input type="number" min={5} max={120} value={form.timeout_seconds} onChange={(e) => setForm((f) => ({ ...f, timeout_seconds: e.target.value }))} /></Field>
            <Field label="重试次数"><Input type="number" min={0} max={3} value={form.max_retries} onChange={(e) => setForm((f) => ({ ...f, max_retries: e.target.value }))} /></Field>
            <Field label="每分钟限速"><Input type="number" min={1} max={600} value={form.rate_limit_per_minute} onChange={(e) => setForm((f) => ({ ...f, rate_limit_per_minute: e.target.value }))} /></Field>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="flex cursor-pointer items-center gap-2 text-small text-ink-2"><Checkbox checked={form.enabled} onCheckedChange={(v) => setForm((f) => ({ ...f, enabled: v === true }))} aria-label="启用" />启用该服务商</label>
            <label className="flex cursor-pointer items-center gap-2 text-small text-ink-2"><Checkbox checked={form.is_default} onCheckedChange={(v) => setForm((f) => ({ ...f, is_default: v === true }))} aria-label="设为默认" />设为默认服务商</label>
            <label className="flex cursor-pointer items-center gap-2 text-small text-ink-2"><Checkbox checked={form.privacy_mode} onCheckedChange={(v) => setForm((f) => ({ ...f, privacy_mode: v === true }))} aria-label="隐私模式" />隐私模式（脱敏敏感字段后再发送）</label>
          </div>
          <div className="rounded-md border border-line-1 bg-bg-inset/50 px-3 py-2.5" data-testid="provider-outbound-options">
            <div className="mb-1 text-caption font-medium text-ink-2">内网 / 本机模型出站白名单（对应 config.allow_local / config.allow_private）</div>
            <div className="flex flex-col gap-1.5">
              <label className="flex cursor-pointer items-start gap-2 text-small text-ink-2">
                <Checkbox
                  checked={form.allowLocal}
                  onCheckedChange={(v) => setForm((f) => ({ ...f, allowLocal: v === true }))}
                  aria-label="允许本机回环 allow_local"
                  data-testid="provider-allow-local"
                />
                <span><strong className="font-medium text-ink-1">允许本机回环（allow_local）</strong>：允许访问 127.0.0.1 / localhost / [::1] 上的模型服务（如本地 Ollama http://127.0.0.1:11434/v1、本机 vLLM）；可无 API Key。</span>
              </label>
              <label className="flex cursor-pointer items-start gap-2 text-small text-ink-2">
                <Checkbox
                  checked={form.allowPrivate}
                  onCheckedChange={(v) => setForm((f) => ({ ...f, allowPrivate: v === true }))}
                  aria-label="允许内网地址 allow_private"
                  data-testid="provider-allow-private"
                />
                <span><strong className="font-medium text-ink-1">允许内网地址（allow_private）</strong>：允许访问私网网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 等）的内网私有化模型；云元数据、链路本地、组播与保留地址永久拒绝。</span>
              </label>
            </div>
          </div>
          <Field label="系统提示词" hint="可选，≤4000 字符；用于约束模型输出风格与安全边界"><Textarea rows={3} value={form.system_prompt} onChange={(e) => setForm((f) => ({ ...f, system_prompt: e.target.value }))} placeholder="例如：你是溯澜 NDR 安全分析师助手，仅基于给定证据回答，不臆测…" /></Field>
          <Field label="高级配置 (JSON)" hint="其余可选键（如 extra_headers、max_context_tokens 等）会原样保存；allow_local / allow_private 由上方复选框管理，保存时自动写入 config。">
            <Textarea rows={3} value={form.config_text} onChange={(e) => setForm((f) => ({ ...f, config_text: e.target.value }))} className="font-mono text-small" placeholder='{"extra_headers": {}}' data-testid="provider-config-json" />
          </Field>
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteTarget != null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }} tone="danger" title="确认删除该 AI 服务商？"
        target={deleteTarget ? String(deleteTarget.name ?? `#${deleteTarget.id}`) : undefined}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>将删除该服务商的地址、密钥与参数配置</li><li>若其为默认服务商，系统会自动切换到其他可用服务商或本地降级引擎</li><li>历史会话与洞察记录保留</li></ul>}
        confirmLabel="删除服务商" loading={deleteMut.isPending} onConfirm={() => { if (deleteTarget) deleteMut.mutate(deleteTarget); }}
      />

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除 AI 服务商（${batch.count} 个）？`}
        target={batch.ids.length > 0 ? `服务商 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">删除后不可恢复；若删除默认服务商，系统会自动把下一个启用的服务商设为默认。该操作写入审计日志（ai.provider.batch_delete）。</p>
      </ConfirmDialog>
    </div>
  );
}