// 检测中心 · 应用特征（应用指纹）：列表筛选 / 启停 / 新建编辑 / 查看 / 删除 / 导入导出
import { useEffect, useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { Download, Eye, Pencil, Plus, Trash2, Upload } from 'lucide-react';
import {
  Banner,
  Button,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  Drawer,
  Field,
  FilterBar,
  Input,
  Modal,
  Select,
  Switch,
  Textarea,
  type DataTableColumn,
  type DescriptionItem,
} from '@/components/ui';
import { EvidencePanel, SeverityBadge } from '@/components/domain';
import { normalizeSeverity } from '@/components/domain/SeverityBadge';
import { formatDateTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { detectionApi } from '@/api/ops/detection';
import { saveBlob } from '@/api/ops/download';
import { useListQuery } from '@/hooks/useListQuery';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, TagList, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { ImportTextModal, type ImportSummary } from '@/components/ops/ImportTextModal';
import type { AppSignature } from '@/types/ops';

const APP_DEFAULTS = { q: '', severity: '', protocol: '', category: '', enabled: '', is_builtin: '' };
const APP_SORT_MAP: Record<string, string> = {
  app_id: 'app_id',
  name: 'name',
  category: 'category',
  protocol: 'protocol',
  severity: 'severity',
  enabled: 'enabled',
  confidence: 'confidence',
  updated_at: 'updated_at',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const APP_PROTOCOLS = ['any', 'http', 'tls', 'dns', 'ssh', 'smtp', 'ftp', 'smb', 'modbus', 'mqtt', 'icmp'];

type MatchFieldKey = 'http_hosts' | 'http_host_suffixes' | 'http_server_contains' | 'http_user_agent_contains' | 'tls_sni' | 'tls_sni_suffixes' | 'tls_ja3' | 'dns_domains' | 'dns_suffixes';
const MATCH_KEYS: MatchFieldKey[] = ['http_hosts', 'http_host_suffixes', 'http_server_contains', 'http_user_agent_contains', 'tls_sni', 'tls_sni_suffixes', 'tls_ja3', 'dns_domains', 'dns_suffixes'];

const MATCH_FIELDS: { key: MatchFieldKey; label: string; hint: string; placeholder: string }[] = [
  { key: 'http_hosts', label: 'HTTP Host（精确）', hint: '完整主机名，大小写不敏感，逗号或换行分隔', placeholder: 'console.example.internal' },
  { key: 'http_host_suffixes', label: 'HTTP Host 后缀', hint: '匹配主机名或子域，逗号或换行分隔', placeholder: 'example.com, example.org' },
  { key: 'http_server_contains', label: 'HTTP Server 包含', hint: '响应 Server 头包含的标识，逗号或换行分隔', placeholder: 'nginx, Apache' },
  { key: 'http_user_agent_contains', label: 'HTTP User-Agent 包含', hint: '请求 UA 包含的客户端标识，逗号或换行分隔', placeholder: 'Mozilla/, OkHttp' },
  { key: 'tls_sni', label: 'TLS SNI（精确）', hint: 'ClientHello SNI 精确主机名，逗号或换行分隔', placeholder: 'mail.example.com' },
  { key: 'tls_sni_suffixes', label: 'TLS SNI 后缀', hint: '匹配 SNI 主机或其子域，逗号或换行分隔', placeholder: 'cloudflare.com, apple.com' },
  { key: 'tls_ja3', label: 'TLS JA3 MD5', hint: '32 位十六进制 JA3 指纹，逗号或换行分隔', placeholder: 'a1b2…（32 位 hex）' },
  { key: 'dns_domains', label: 'DNS 查询域名（精确）', hint: '完整查询域名，大小写不敏感', placeholder: 'dns.google' },
  { key: 'dns_suffixes', label: 'DNS 域名后缀', hint: '匹配查询域名或其子域', placeholder: 'example.com' },
];

const APP_TEMPLATE = JSON.stringify(
  {
    rules: [
      {
        name: '示例：自建 Web 管理台',
        description: '示例应用指纹，导入前请替换为实际识别条件',
        category: 'web',
        protocol: 'http',
        severity: 'medium',
        enabled: true,
        confidence: 80,
        match: { http_host_suffixes: ['console.example.internal'], http_server_contains: ['ExampleAdmin'] },
        tags: ['web', 'custom'],
      },
    ],
  },
  null,
  2,
);

interface AppFormState {
  name: string;
  description: string;
  category: string;
  protocol: string;
  protocols: string;
  severity: string;
  enabled: boolean;
  confidence: string;
  tags: string;
  dst_ports: string;
  match: Record<MatchFieldKey, string>;
}

const EMPTY_MATCH: Record<MatchFieldKey, string> = {
  http_hosts: '', http_host_suffixes: '', http_server_contains: '', http_user_agent_contains: '',
  tls_sni: '', tls_sni_suffixes: '', tls_ja3: '', dns_domains: '', dns_suffixes: '',
};

const EMPTY_FORM: AppFormState = {
  name: '', description: '', category: 'generic', protocol: 'any', protocols: '',
  severity: 'medium', enabled: true, confidence: '80', tags: '', dst_ports: '', match: { ...EMPTY_MATCH },
};

function splitList(value: string): string[] {
  return value.split(/[,，\n]/).map((s) => s.trim()).filter(Boolean);
}

function joinList(value: unknown): string {
  return Array.isArray(value) ? value.map((v) => String(v)).join(', ') : '';
}

function matchSummary(match: AppSignature['match'] | undefined | null): string {
  if (!match || typeof match !== 'object') return '—';
  const parts: string[] = [];
  const labels: Record<string, string> = {
    protocols: '协议', http_hosts: 'Host', http_host_suffixes: 'Host后缀', http_server_contains: 'Server',
    http_user_agent_contains: 'UA', tls_sni: 'SNI', tls_sni_suffixes: 'SNI后缀', tls_ja3: 'JA3',
    dns_domains: 'DNS', dns_suffixes: 'DNS后缀', dst_ports: '端口(辅助)',
  };
  for (const [key, value] of Object.entries(match)) {
    if (!Array.isArray(value) || value.length === 0) continue;
    parts.push(`${labels[key] ?? key}: ${value.join(' / ')}`);
  }
  return parts.length > 0 ? parts.join('；') : '—';
}

function AppSignatureModal({ open, onOpenChange, signature, onSaved }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  signature: AppSignature | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<AppFormState>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const builtin = Boolean(signature?.is_builtin);

  useEffect(() => {
    if (!open) return;
    setErrors({});
    setServerError(null);
    if (signature) {
      const match = signature.match && typeof signature.match === 'object' ? signature.match : {};
      const nextMatch = { ...EMPTY_MATCH };
      for (const key of MATCH_KEYS) nextMatch[key] = joinList(match[key]);
      setForm({
        name: signature.name ?? '',
        description: signature.description ?? '',
        category: signature.category ?? 'generic',
        protocol: signature.protocol ?? 'any',
        protocols: joinList(match.protocols),
        severity: signature.severity ?? 'medium',
        enabled: Boolean(signature.enabled),
        confidence: signature.confidence != null ? String(signature.confidence) : '80',
        tags: joinList(signature.tags),
        dst_ports: joinList(match.dst_ports),
        match: nextMatch,
      });
    } else {
      setForm({ ...EMPTY_FORM, match: { ...EMPTY_MATCH } });
    }
  }, [open, signature]);

  const set = <K extends keyof AppFormState>(key: K, value: AppFormState[K]) => {
    setForm((f) => ({ ...f, [key]: value }));
    setErrors((e) => {
      if (!(key in e)) return e;
      const next = { ...e };
      delete next[key as string];
      return next;
    });
  };
  const setMatch = (key: MatchFieldKey, value: string) => {
    setForm((f) => ({ ...f, match: { ...f.match, [key]: value } }));
    setErrors((e) => {
      if (!(key in e)) return e;
      const next = { ...e };
      delete next[key];
      return next;
    });
  };

  const submit = async () => {
    const e: Record<string, string> = {};
    if (!builtin) {
      if (!form.name.trim()) e.name = '请输入应用名称';
      if (!form.category.trim()) e.category = '请输入应用分类';
      const ports = splitList(form.dst_ports);
      for (const p of ports) {
        if (!/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535) {
          e.dst_ports = '端口应为 1–65535 的整数，逗号或换行分隔';
          break;
        }
      }
      if (form.match.tls_ja3.split(/[,，\s]+/).some((v) => v && !/^[0-9a-fA-F]{32}$/.test(v))) {
        e.tls_ja3 = 'JA3 需为 32 位十六进制';
      }
    }
    const conf = Number(form.confidence);
    if (form.confidence.trim() !== '' && (!Number.isFinite(conf) || conf < 0 || conf > 100)) e.confidence = '置信度应为 0–100 的数字';
    if (Object.keys(e).length > 0) {
      setErrors(e);
      return;
    }
    let payload: Record<string, unknown> = {};
    if (builtin) {
      payload = { enabled: form.enabled, severity: form.severity, confidence: Number.isFinite(conf) ? conf : 80 };
    } else {
      const match: Record<string, unknown> = {};
      const protocol = form.protocol || 'any';
      const protocols = splitList(form.protocols).map((v) => v.toLowerCase());
      if (protocol !== 'any') match.protocols = [protocol];
      else if (protocols.length > 0) match.protocols = protocols;
      for (const key of MATCH_KEYS) {
        const values = splitList(form.match[key]);
        if (values.length > 0) match[key] = key === 'tls_ja3' ? values.map((v) => v.toLowerCase()) : values;
      }
      const ports = splitList(form.dst_ports);
      if (ports.length > 0) match.dst_ports = ports.map((p) => Number(p));
      payload = {
        name: form.name.trim(),
        description: form.description.trim() || null,
        category: form.category.trim().toLowerCase(),
        protocol,
        severity: form.severity,
        enabled: form.enabled,
        confidence: Number.isFinite(conf) ? conf : 80,
        match,
        tags: splitList(form.tags),
      };
    }
    setSaving(true);
    setServerError(null);
    try {
      if (signature) await detectionApi.updateAppSignature(signature.id, payload);
      else await detectionApi.createAppSignature(payload);
      toast.success(signature ? `应用特征 ${signature.app_id} 已更新` : '应用特征已创建', { title: '保存成功' });
      onSaved();
      onOpenChange(false);
    } catch (err) {
      if (err instanceof ApiError) {
        const fe = err.fieldErrors;
        if (Object.keys(fe).length > 0) setErrors(fe);
      }
      setServerError(errorMessage(err, '保存失败'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onOpenChange={(o) => { if (!saving) onOpenChange(o); }}
      title={signature ? `编辑应用特征 ${signature.app_id}` : '新建应用特征'}
      description={signature ? (builtin ? '内置应用特征：仅允许修改启用状态、严重级与置信度。' : '自定义应用特征：保存后参与后续流量的应用识别。') : '特征编号（app_id）默认由服务端自动分配。'}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>取消</Button>
          <Button variant="primary" loading={saving} onClick={() => void submit()}>{signature ? '保存修改' : '创建特征'}</Button>
        </>
      }
    >
      <div className="space-y-4">
        {builtin ? <Banner tone="info">内置应用特征受保护：仅可调整启用状态、严重级与置信度；匹配条件只读。</Banner> : null}
        {serverError ? <Banner tone="danger">{serverError}</Banner> : null}
        {builtin ? <Banner tone="info" inline>匹配条件：<span className="font-mono">{matchSummary(signature?.match)}</span></Banner> : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="应用名称" required htmlFor="app-name" error={errors.name}>
            <Input id="app-name" value={form.name} onChange={(e) => set('name', e.target.value)} invalid={Boolean(errors.name)} disabled={builtin || saving} placeholder="例如：自建 Web 管理台" />
          </Field>
          <Field label="应用分类（category）" required htmlFor="app-category" error={errors.category} hint="如 web / dns / tls / database / remote-access / proxy / ics / iot / cloud">
            <Input id="app-category" value={form.category} onChange={(e) => set('category', e.target.value)} invalid={Boolean(errors.category)} disabled={builtin || saving} placeholder="web" />
          </Field>
        </div>
        {signature ? (
          <Banner tone="info" inline>
            特征编号：<span className="font-mono">{signature.app_id}</span>
            {signature.version ? <span className="ml-3">版本：{String(signature.version)}</span> : null}
            {signature.source ? <span className="ml-3">来源：{signature.source}</span> : null}
          </Banner>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="协议（protocol）" required htmlFor="app-protocol">
            <Select id="app-protocol" value={form.protocol} onChange={(e) => set('protocol', e.target.value)} disabled={builtin || saving}>
              {APP_PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
            </Select>
          </Field>
          <Field label="严重级" required htmlFor="app-severity" error={errors.severity}>
            <Select id="app-severity" value={form.severity} onChange={(e) => set('severity', e.target.value)} disabled={saving}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </Field>
          <Field label="置信度（0–100）" htmlFor="app-confidence" error={errors.confidence}>
            <Input id="app-confidence" type="number" min={0} max={100} step={1} value={form.confidence} onChange={(e) => set('confidence', e.target.value)} invalid={Boolean(errors.confidence)} disabled={saving} />
          </Field>
          <Field label="启用该特征" htmlFor="app-enabled">
            <div className="flex h-9 items-center"><Switch checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} label={form.enabled ? '已启用' : '已停用'} disabled={saving} /></div>
          </Field>
        </div>
        {!builtin ? (
          <>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="组合协议条件（protocols，可选）" htmlFor="app-protocols" hint={form.protocol !== 'any' ? 'protocol 非 any 时由服务端按 protocol 自动填入' : '留空表示不限协议；勾选匹配该应用需同时出现的应用层协议'}>
                <Input id="app-protocols" value={form.protocols} onChange={(e) => set('protocols', e.target.value)} disabled={builtin || saving} placeholder="http, tls" />
              </Field>
              <Field label="目的端口（辅助条件，可选）" htmlFor="app-ports" error={errors.dst_ports} hint="仅作辅助，不能单独构成识别条件">
                <Input id="app-ports" value={form.dst_ports} onChange={(e) => set('dst_ports', e.target.value)} invalid={Boolean(errors.dst_ports)} disabled={builtin || saving} placeholder="8443, 9443" />
              </Field>
            </div>
            <div className="rounded-md border border-line-subtle p-3">
              <div className="mb-2 text-small font-medium text-ink-1">匹配条件 <span className="text-caption font-normal text-ink-3">（同一字段内为 OR，字段之间为 AND；至少填写一项）</span></div>
              <div className="grid gap-3 sm:grid-cols-2">
                {MATCH_FIELDS.map((f) => (
                  <Field key={f.key} label={f.label} htmlFor={`app-match-${f.key}`} hint={f.hint} error={errors[f.key]}>
                    <Input id={`app-match-${f.key}`} value={form.match[f.key]} onChange={(e) => setMatch(f.key, e.target.value)} invalid={Boolean(errors[f.key])} disabled={builtin || saving} placeholder={f.placeholder} />
                  </Field>
                ))}
              </div>
            </div>
            <Field label="标签（逗号分隔）" htmlFor="app-tags">
              <Input id="app-tags" value={form.tags} onChange={(e) => set('tags', e.target.value)} disabled={builtin || saving} placeholder="web, custom" />
            </Field>
          </>
        ) : null}
        <Field label="应用描述" htmlFor="app-desc">
          <Textarea id="app-desc" rows={2} value={form.description} onChange={(e) => set('description', e.target.value)} disabled={builtin || saving} placeholder="应用用途、识别依据与误报说明…" />
        </Field>
      </div>
    </Modal>
  );
}

export function AppSignaturesTab() {
  const { canWrite, isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const LQ = useListQuery(APP_DEFAULTS, { defaultSort: 'app_id', sortFieldMap: APP_SORT_MAP });
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<AppSignature | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [deleting, setDeleting] = useState<AppSignature | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => detectionApi.batchDeleteAppSignatures(ids),
    onDeleted: () => invalidate(),
    entityLabel: '应用特征',
  });
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [exporting, setExporting] = useState(false);

  const query = useQuery({
    queryKey: ['ops', 'detection', 'app', LQ.query],
    queryFn: () => detectionApi.listAppSignatures(LQ.query),
    placeholderData: keepPreviousData,
  });
  const detail = useQuery({
    queryKey: ['ops', 'detection', 'app', 'detail', detailId],
    queryFn: () => detectionApi.getAppSignature(detailId as number),
    enabled: detailId != null,
    staleTime: 5_000,
  });
  const invalidate = () => { void qc.invalidateQueries({ queryKey: ['ops', 'detection'] }); };

  const toggleEnabled = async (sig: AppSignature, enabled: boolean) => {
    setTogglingId(sig.id);
    try {
      await detectionApi.updateAppSignature(sig.id, { enabled });
      toast.success(`应用特征 ${sig.app_id} 已${enabled ? '启用' : '停用'}`);
      invalidate();
    } catch (err) {
      toast.error(errorMessage(err, '切换启用状态失败'));
    } finally {
      setTogglingId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await detectionApi.deleteAppSignature(deleting.id);
      toast.success(`应用特征 ${deleting.app_id} 已删除`);
      setDeleting(null);
      if (detailId === deleting.id) setDetailId(null);
      invalidate();
    } catch (err) {
      toast.error(errorMessage(err, '删除失败'));
    } finally {
      setDeleteBusy(false);
    }
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const res = await detectionApi.exportAppSignatures();
      const items = res.items ?? [];
      const payload = JSON.stringify({ rules: items }, null, 2);
      saveBlob(new Blob([payload], { type: 'application/json;charset=utf-8' }), `app-signatures-${new Date().toISOString().slice(0, 10)}.json`);
      toast.success(`已导出 ${items.length} 条应用特征`, { title: '导出成功' });
    } catch (err) {
      toast.error(errorMessage(err, '导出失败'));
    } finally {
      setExporting(false);
    }
  };

  const runImport = async (content: string, mode: 'skip' | 'upsert', dryRun: boolean): Promise<ImportSummary> => {
    const parsed = JSON.parse(content) as unknown;
    const rules = Array.isArray(parsed) ? (parsed as Record<string, unknown>[]) : ((parsed as { rules?: Record<string, unknown>[] })?.rules ?? []);
    if (!Array.isArray(rules) || rules.length === 0) {
      throw new Error('导入内容必须是特征数组，或形如 {"rules":[...]} 的 JSON 对象');
    }
    return detectionApi.importAppSignatures({ rules, mode, dry_run: dryRun });
  };

  const rows = query.data?.items ?? [];
  const columns: DataTableColumn<AppSignature>[] = [
    { id: 'app_id', header: '特征编号', accessor: 'app_id', sortable: true, width: '118px', cell: (r) => <span className="font-mono text-cyan-400">{r.app_id}</span> },
    {
      id: 'name', header: '应用', accessor: 'name', sortable: true,
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-medium text-ink-1">{r.name}</span>
            {r.is_builtin ? <span className="shrink-0 rounded-sm border border-line-2 px-1 text-[10px] leading-4 text-ink-3">内置</span> : null}
          </div>
          <div className="tj-truncate text-caption text-ink-3">{r.description || r.category || '—'}</div>
        </div>
      ),
    },
    { id: 'category', header: '分类', accessor: 'category', sortable: true, width: '110px', cell: (r) => (r.category ? <span className="font-mono text-caption text-ink-2">{r.category}</span> : <Dash />) },
    { id: 'protocol', header: '协议', accessor: 'protocol', sortable: true, width: '78px', cell: (r) => <span className="font-mono text-caption text-ink-2">{r.protocol || 'any'}</span> },
    { id: 'severity', header: '严重级', accessor: 'severity', sortable: true, width: '84px', cell: (r) => <SeverityBadge severity={normalizeSeverity(r.severity)} size="sm" /> },
    { id: 'match', header: '匹配条件', cell: (r) => <span className="block max-w-[220px] truncate font-mono text-[11px] text-ink-2" title={matchSummary(r.match)}>{matchSummary(r.match)}</span> },
    {
      id: 'enabled', header: '启用', accessor: 'enabled', sortable: true, width: '70px',
      cell: (r) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Switch checked={r.enabled} disabled={!canWrite || togglingId === r.id} onCheckedChange={(v) => void toggleEnabled(r, v)} aria-label={`${r.enabled ? '停用' : '启用'}应用特征 ${r.app_id}`} />
        </span>
      ),
    },
    { id: 'confidence', header: '置信度', accessor: 'confidence', sortable: true, width: '78px', align: 'right', cell: (r) => <span className="tj-nums font-mono text-ink-2">{r.confidence != null ? String(r.confidence) : '—'}</span> },
    { id: 'updated_at', header: '更新时间', accessor: 'updated_at', sortable: true, width: '150px', cell: (r) => <span className="font-mono text-caption text-ink-3">{formatDateTime(r.updated_at)}</span> },
    {
      id: 'actions', header: '操作', width: '132px', align: 'right', hideable: false,
      cell: (r) => (
        <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => setDetailId(r.id)}>详情</Button>
          <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => { setEditing(r); setFormOpen(true); }} aria-label={`编辑应用特征 ${r.app_id}`}>
            {r.is_builtin ? '调整' : '编辑'}
          </RoleButton>
          {isAdmin && !r.is_builtin ? (
            <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} className="text-cinnabar-400 hover:text-cinnabar-400" onClick={() => setDeleting(r)} aria-label={`删除应用特征 ${r.app_id}`}>删除</Button>
          ) : null}
        </div>
      ),
    },
  ];

  const detailFields: DescriptionItem[] = detail.data ? [
    { label: '特征编号', value: detail.data.app_id, mono: true, copyable: true },
    { label: '应用名称', value: detail.data.name },
    { label: '应用分类', value: detail.data.category || <Dash /> },
    { label: '协议', value: detail.data.protocol || 'any', mono: true },
    { label: '严重级', value: <SeverityBadge severity={normalizeSeverity(detail.data.severity)} size="sm" /> },
    { label: '启用状态', value: detail.data.enabled ? '已启用' : '已停用' },
    { label: '置信度', value: detail.data.confidence != null ? String(detail.data.confidence) : <Dash /> },
    { label: '来源 / 版本', value: `${detail.data.source ?? (detail.data.is_builtin ? 'builtin' : 'custom')}${detail.data.version ? ` · v${String(detail.data.version)}` : ''}` },
    { label: '标签', value: <TagList values={detail.data.tags} /> },
    { label: '创建 / 更新时间', value: `${formatDateTime(detail.data.created_at)} / ${formatDateTime(detail.data.updated_at)}`, span: 'full' },
    { label: '描述', value: detail.data.description || <Dash />, span: 'full' },
  ] : [];

  return (
    <div className="space-y-3">
      <FilterBar
        onRefresh={() => void query.refetch()}
        loading={query.isFetching}
        stats={<span className="text-caption text-ink-3">共 <span className="tj-nums font-mono text-ink-1">{query.data?.total ?? '—'}</span> 条特征{LQ.activeCount > 0 ? ` · 已筛选 ${LQ.activeCount} 项` : ''}</span>}
        actions={
          <>
            {LQ.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={LQ.reset}>重置筛选</Button> : null}
            <Button size="sm" variant="ghost" icon={<Download size={13} />} loading={exporting} onClick={() => void handleExport()}>导出</Button>
            <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<Upload size={13} />} onClick={() => setImportOpen(true)}>导入</RoleButton>
            <RoleButton minRole="analyst" size="sm" variant="primary" icon={<Plus size={14} />} onClick={() => { setEditing(null); setFormOpen(true); }}>新建特征</RoleButton>
          </>
        }
      >
        <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索编号 / 名称 / 主机 / Server / SNI / JA3…" />
        <Select aria-label="严重级筛选" className="w-[112px]" value={LQ.filters.severity} onChange={(e) => LQ.setFilter('severity', e.target.value)}>
          <option value="">全部严重级</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <Select aria-label="协议筛选" className="w-[108px]" value={LQ.filters.protocol} onChange={(e) => LQ.setFilter('protocol', e.target.value)}>
          <option value="">全部协议</option>
          {APP_PROTOCOLS.filter((p) => p !== 'any').map((p) => <option key={p} value={p}>{p}</option>)}
        </Select>
        <Input aria-label="分类筛选" className="w-[118px]" value={LQ.filters.category} onChange={(e) => LQ.setFilter('category', e.target.value)} placeholder="应用分类" />
        <Select aria-label="启用状态筛选" className="w-[104px]" value={LQ.filters.enabled} onChange={(e) => LQ.setFilter('enabled', e.target.value)}>
          <option value="">全部状态</option>
          <option value="true">已启用</option>
          <option value="false">已停用</option>
        </Select>
        <Select aria-label="来源筛选" className="w-[104px]" value={LQ.filters.is_builtin} onChange={(e) => LQ.setFilter('is_builtin', e.target.value)}>
          <option value="">全部来源</option>
          <option value="true">内置</option>
          <option value="false">自定义</option>
        </Select>
      </FilterBar>
      {!isAdmin ? (
        <div className="text-caption text-ink-3">
          {canWrite ? '提示：内置应用特征仅可调整启用状态、严重级与置信度；删除自定义特征需要管理员权限。' : '当前为只读角色：可查看、筛选与导出特征，编辑/导入/删除需分析员或管理员权限。'}
        </div>
      ) : null}
      <BatchDeleteBar
        count={batch.count}
        entityLabel="应用特征"
        minRole="analyst"
        busy={batch.busy}
        deniedTip="批量删除应用特征需要分析员及以上权限"
        onDelete={batch.ask}
        onClear={batch.clear}
      />
      <DataTable<AppSignature>
        columns={columns}
        data={rows}
        rowKey={(r) => String(r.id)}
        selectedKeys={batch.selected}
        onSelectionChange={batch.setSelected}
        loading={query.isLoading}
        error={query.isError ? errorMessage(query.error, '应用特征加载失败') : null}
        onRetry={() => void query.refetch()}
        emptyTitle={LQ.activeCount > 0 ? '没有符合筛选条件的应用特征' : '暂无应用特征'}
        emptyDescription={LQ.activeCount > 0 ? '尝试调整或重置筛选条件。' : '可新建应用特征，或通过「导入」载入 JSON 应用指纹集。'}
        emptyAction={LQ.activeCount > 0 ? <Button size="sm" variant="secondary" onClick={LQ.reset}>重置筛选</Button> : null}
        serverPagination={{
          page: LQ.page, pageSize: LQ.pageSize, total: query.data?.total ?? 0,
          onPageChange: LQ.setPage, onPageSizeChange: LQ.setPageSize,
        }}
        sorting={LQ.sorting}
        onSortingChange={LQ.makeSortHandler(APP_SORT_MAP)}
        activeKey={detailId != null ? String(detailId) : null}
        onRowClick={(r) => setDetailId(r.id)}
      />
      <Drawer
        open={detailId != null}
        onOpenChange={(o) => { if (!o) setDetailId(null); }}
        title={detail.data ? `应用特征详情 · ${detail.data.app_id}` : '应用特征详情'}
        description="应用指纹匹配条件与元数据"
        size="lg"
        headerExtra={detail.data ? (
          <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<Pencil size={13} />} onClick={() => { setEditing(detail.data ?? null); setFormOpen(true); setDetailId(null); }}>编辑特征</RoleButton>
        ) : undefined}
      >
        {detail.isLoading ? (
          <div className="text-small text-ink-3">加载中…</div>
        ) : detail.isError ? (
          <OpsErrorBanner error={detail.error} fallback="应用特征详情加载失败" onRetry={() => void detail.refetch()} />
        ) : detail.data ? (
          <EvidencePanel
            fields={detailFields}
            fieldColumns={2}
            sections={[{ id: 'match', title: '匹配条件（match）', content: <CodeBlock code={JSON.stringify(detail.data.match ?? {}, null, 2)} filename={`${detail.data.app_id}-match.json`} language="json" maxHeight={260} /> }]}
          />
        ) : null}
      </Drawer>
      <AppSignatureModal
        open={formOpen}
        onOpenChange={(o) => { setFormOpen(o); if (!o) setEditing(null); }}
        signature={editing}
        onSaved={invalidate}
      />
      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(o) => { if (!o && !deleteBusy) setDeleting(null); }}
        title="删除该自定义应用特征？"
        target={deleting ? `${deleting.app_id} · ${deleting.name}` : ''}
        confirmLabel="删除特征"
        tone="danger"
        loading={deleteBusy}
        onConfirm={() => void confirmDelete()}
        impact={<ul className="list-disc space-y-1 pl-4 text-small text-ink-2"><li>该应用指纹将立即停止参与后续流量的应用识别；</li><li>已识别的历史流量与应用标签保留，不再产生新的命中；</li><li>仅自定义特征可删除，操作写入审计日志。</li></ul>}
      />
      <ImportTextModal
        open={importOpen}
        onOpenChange={setImportOpen}
        title="导入应用特征（JSON）"
        description={'粘贴或选择 JSON 文件；支持特征数组或 {"rules":[…]} 结构。建议先「校验预览」。'}
        templateName="app-signatures-template.json"
        templateContent={APP_TEMPLATE}
        accept=".json,application/json"
        placeholder={'{\n  "rules": [ { "name": "…", "protocol": "http", "match": { "http_host_suffixes": ["example.com"] } } ]\n}'}
        hint="每批最多 2000 条；内置应用特征不可被导入覆盖。"
        submitLabel="导入特征"
        onSubmit={runImport}
        onImported={(res) => {
          toast.success(`新增 ${res.created ?? 0} 条，更新 ${res.updated ?? 0} 条，跳过 ${res.skipped ?? 0} 条，失败 ${res.failed ?? 0} 条`, { title: '应用特征导入完成' });
          invalidate();
        }}
      />
      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除应用特征（${batch.count} 条）？`}
        target={batch.ids.length > 0 ? `ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">内置项会自动跳过，仅删除自定义项；删除后不可恢复并写入审计日志。</p>
      </ConfirmDialog>
    </div>
  );
}
