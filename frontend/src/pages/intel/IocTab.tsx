// 威胁情报 · IOC 库：统计 / 列表 / CRUD / 批量 / 导入导出
import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Ban,
  CircleCheck,
  Download,
  FileUp,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  DescriptionList,
  Drawer,
  Field,
  FilterBar,
  Input,
  Modal,
  Select,
  Switch,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { IocChip, RiskScore, StatCard } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, TagList, useOpsRole } from '@/components/ops/common';
import { ImportTextModal, type ImportSummary } from '@/components/ops/ImportTextModal';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatNumber, formatRelativeTime, quickRangeToIso } from '@/lib/format';
import { asText } from '@/lib/arrays';
import { ApiError, errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import { toast } from '@/stores/toast';
import type { IocRecord } from '@/types/ops';

const IOC_DEFAULTS = { q: '', ioc_type: '', threat_level: '', is_active: '', source: '', range: '' };
const IOC_SORT_MAP: Record<string, string> = { created_at: 'created_at', value: 'value', hit_count: 'hit_count' };

const IOC_TYPES = ['ip', 'domain', 'url', 'md5', 'sha1', 'sha256', 'ja3', 'email'];
const IOC_TYPE_LABEL: Record<string, string> = { ip: 'IP', domain: '域名', url: 'URL', md5: 'MD5', sha1: 'SHA1', sha256: 'SHA256', ja3: 'JA3', email: '邮箱' };
const THREAT_LEVELS = ['malicious', 'suspicious', 'benign', 'unknown'];
const THREAT_LEVEL_LABEL: Record<string, string> = { malicious: '恶意', suspicious: '可疑', benign: '良性', unknown: '未知' };
const THREAT_LEVEL_TONE: Record<string, 'cinnabar' | 'warn' | 'ok' | 'neutral'> = { malicious: 'cinnabar', suspicious: 'warn', benign: 'ok', unknown: 'neutral' };
const TLP_OPTIONS = ['clear', 'white', 'green', 'amber', 'red'];

const CSV_TEMPLATE = [
  'ioc_type,value,threat_level,threat_type,confidence,source,description,tags,tlp,is_active',
  'ip,203.0.113.66,malicious,c2,90,manual,示例恶意 C2 地址,c2|botnet,amber,true',
  'domain,evil.example.com,suspicious,phishing,70,manual,示例钓鱼域名,phishing,green,true',
].join('\n');

const JSON_TEMPLATE = JSON.stringify(
  {
    items: [
      { ioc_type: 'ip', value: '198.51.100.23', threat_level: 'malicious', threat_type: 'c2', confidence: 85, source: 'manual', description: '示例', tags: ['c2'], tlp: 'amber', is_active: true },
    ],
  },
  null,
  2,
);

function detectFormat(content: string): 'csv' | 'json' | 'txt' {
  const t = content.trim();
  if (!t) return 'csv';
  if (t.startsWith('{') || t.startsWith('[')) return 'json';
  const firstLine = t.split(/\r?\n/)[0] ?? '';
  if (firstLine.includes('ioc_type') && firstLine.includes(',')) return 'csv';
  if (firstLine.includes(',') && /^[a-z0-9_.:-]+,[^,\s]+/i.test(firstLine)) return 'csv';
  return 'txt';
}

function toDatetimeLocal(iso?: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function isValidIndicator(type: string, value: string): string | null {
  const v = value.trim();
  if (!v) return 'IOC 值必填';
  if (type === 'ip' && !/^(\d{1,3})(\.\d{1,3}){3}$/.test(v)) return 'IP 地址格式不合法';
  if (type === 'ip' && !v.split('.').every((p) => Number(p) >= 0 && Number(p) <= 255)) return 'IP 地址每段需在 0–255 之间';
  if (type === 'md5' && !/^[a-fA-F0-9]{32}$/.test(v)) return 'MD5 需为 32 位十六进制';
  if (type === 'sha1' && !/^[a-fA-F0-9]{40}$/.test(v)) return 'SHA1 需为 40 位十六进制';
  if (type === 'sha256' && !/^[a-fA-F0-9]{64}$/.test(v)) return 'SHA256 需为 64 位十六进制';
  if (type === 'url' && !/^https?:\/\//i.test(v)) return 'URL 需以 http:// 或 https:// 开头';
  if (type === 'domain' && (/\s/.test(v) || v.includes('/'))) return '域名不应包含空白或路径';
  if (type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return '邮箱格式不合法';
  return null;
}

interface IocForm {
  ioc_type: string;
  value: string;
  threat_type: string;
  threat_level: string;
  confidence: string;
  source: string;
  source_ref: string;
  description: string;
  tags: string;
  tlp: string;
  expires_at: string;
  is_active: boolean;
}

const EMPTY_FORM: IocForm = {
  ioc_type: 'ip',
  value: '',
  threat_type: '',
  threat_level: 'malicious',
  confidence: '70',
  source: 'manual',
  source_ref: '',
  description: '',
  tags: '',
  tlp: 'amber',
  expires_at: '',
  is_active: true,
};

function formFromIoc(i: IocRecord): IocForm {
  return {
    ioc_type: i.ioc_type ?? 'ip',
    value: i.value ?? '',
    threat_type: i.threat_type ?? '',
    threat_level: i.threat_level ?? 'unknown',
    confidence: i.confidence != null ? String(i.confidence) : '',
    source: i.source ?? '',
    source_ref: i.source_ref ?? '',
    description: i.description ?? '',
    tags: (i.tags ?? []).join(', '),
    tlp: i.tlp ?? 'amber',
    expires_at: toDatetimeLocal(i.expires_at),
    is_active: i.is_active !== false,
  };
}

function IocFormModal({
  open,
  onOpenChange,
  ioc,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  ioc: IocRecord | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<IocForm>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [inited, setInited] = useState(false);

  if (open && !inited) {
    setInited(true);
    setForm(ioc ? formFromIoc(ioc) : EMPTY_FORM);
    setErrors({});
    setSubmitError(null);
  }
  if (!open && inited) setInited(false);

  const set = <K extends keyof IocForm>(k: K, v: IocForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = async () => {
    const fe: Record<string, string> = {};
    const valErr = isValidIndicator(form.ioc_type, form.value);
    if (valErr) fe.value = valErr;
    const confRaw = form.confidence.trim();
    if (confRaw !== '') {
      const n = Number(confRaw);
      if (!Number.isFinite(n) || n < 0 || n > 100) fe.confidence = '置信度需为 0–100 的数字';
    }
    const expireIso = form.expires_at ? new Date(form.expires_at).toISOString() : null;
    setErrors(fe);
    if (Object.keys(fe).length > 0) return;

    const payload: Record<string, unknown> = {
      ioc_type: form.ioc_type,
      value: form.value.trim(),
      threat_type: form.threat_type.trim() || null,
      threat_level: form.threat_level,
      confidence: confRaw !== '' ? Number(confRaw) : null,
      source_ref: form.source_ref.trim() || null,
      description: form.description.trim() || null,
      tags: form.tags.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
      tlp: form.tlp,
      expires_at: expireIso,
      is_active: form.is_active,
    };
    if (!ioc) payload.source = form.source.trim() || 'manual';

    setBusy(true);
    setSubmitError(null);
    try {
      if (ioc) {
        await intelApi.updateIoc(ioc.id, payload);
        toast.success('IOC 已更新', { title: '保存成功' });
      } else {
        await intelApi.createIoc(payload);
        toast.success('IOC 已创建：' + form.value.trim(), { title: '创建成功' });
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      if (err instanceof ApiError) {
        if (Object.keys(err.fieldErrors).length > 0) setErrors(err.fieldErrors);
        if (err.status === 409) {
          const eid = (err.details as { existing_id?: number } | null)?.existing_id;
          setSubmitError('该 IOC 已存在' + (eid != null ? '（#' + eid + '）' : '') + '，可搜索后直接编辑。');
          return;
        }
      }
      setSubmitError(errorMessage(err, ioc ? '更新 IOC 失败' : '创建 IOC 失败'));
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
      title={ioc ? '编辑 IOC' : '新增 IOC'}
      description={ioc ? 'IOC 的类型与值不可修改；如需修正请删除后重新创建。' : '手工录入一个威胁情报指标；重复值会返回已存在的记录 ID。'}
      size="lg"
      footer={
        <>
          <Button variant="ghost" size="md" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="primary" size="md" loading={busy} onClick={() => void submit()}>
            {ioc ? '保存修改' : '创建 IOC'}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {submitError ? <Banner tone="danger">{submitError}</Banner> : null}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="IOC 类型" htmlFor="ioc-type" required>
            <Select id="ioc-type" value={form.ioc_type} onChange={(e) => set('ioc_type', e.target.value)} disabled={Boolean(ioc)}>
              {IOC_TYPES.map((t) => (
                <option key={t} value={t}>
                  {IOC_TYPE_LABEL[t]}（{t}）
                </option>
              ))}
            </Select>
          </Field>
          <Field label="IOC 值" htmlFor="ioc-value" required error={errors.value} className="sm:col-span-2">
            <Input id="ioc-value" value={form.value} onChange={(e) => set('value', e.target.value)} disabled={Boolean(ioc)} placeholder={form.ioc_type === 'ip' ? '203.0.113.66' : form.ioc_type === 'domain' ? 'evil.example.com' : '指标值'} invalid={Boolean(errors.value)} />
          </Field>
          <Field label="威胁等级" htmlFor="ioc-level" required>
            <Select id="ioc-level" value={form.threat_level} onChange={(e) => set('threat_level', e.target.value)}>
              {THREAT_LEVELS.map((t) => (
                <option key={t} value={t}>
                  {THREAT_LEVEL_LABEL[t]}（{t}）
                </option>
              ))}
            </Select>
          </Field>
          <Field label="威胁类型" htmlFor="ioc-threat-type" error={errors.threat_type}>
            <Input id="ioc-threat-type" value={form.threat_type} onChange={(e) => set('threat_type', e.target.value)} placeholder="c2 / phishing / botnet / scanner…" invalid={Boolean(errors.threat_type)} />
          </Field>
          <Field label="置信度（0–100）" htmlFor="ioc-conf" error={errors.confidence}>
            <Input id="ioc-conf" type="number" min={0} max={100} value={form.confidence} onChange={(e) => set('confidence', e.target.value)} invalid={Boolean(errors.confidence)} />
          </Field>
          <Field label="来源" htmlFor="ioc-source" error={errors.source}>
            <Input id="ioc-source" value={form.source} onChange={(e) => set('source', e.target.value)} disabled={Boolean(ioc)} placeholder="manual / threatbook / otx…" invalid={Boolean(errors.source)} />
          </Field>
          <Field label="来源引用" htmlFor="ioc-source-ref" error={errors.source_ref}>
            <Input id="ioc-source-ref" value={form.source_ref} onChange={(e) => set('source_ref', e.target.value)} placeholder="报告链接 / 编号" invalid={Boolean(errors.source_ref)} />
          </Field>
          <Field label="TLP" htmlFor="ioc-tlp">
            <Select id="ioc-tlp" value={form.tlp} onChange={(e) => set('tlp', e.target.value)}>
              {TLP_OPTIONS.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="标签" htmlFor="ioc-tags" hint="逗号分隔" className="sm:col-span-2">
            <Input id="ioc-tags" value={form.tags} onChange={(e) => set('tags', e.target.value)} placeholder="c2, botnet" />
          </Field>
          <Field label="过期时间（可选）" htmlFor="ioc-expires" error={errors.expires_at}>
            <Input id="ioc-expires" type="datetime-local" value={form.expires_at} onChange={(e) => set('expires_at', e.target.value)} invalid={Boolean(errors.expires_at)} />
          </Field>
          <Field label="启用状态" className="sm:col-span-1">
            <div className="flex h-8 items-center gap-2">
              <Switch checked={form.is_active} onCheckedChange={(v) => set('is_active', v)} label="启用" />
              <span className="text-small text-ink-2">{form.is_active ? '启用（参与检测匹配）' : '停用'}</span>
            </div>
          </Field>
          <Field label="描述" htmlFor="ioc-desc" className="sm:col-span-3">
            <Textarea id="ioc-desc" rows={2} value={form.description} onChange={(e) => set('description', e.target.value)} placeholder="情报背景、处置建议…" />
          </Field>
        </div>
      </div>
    </Modal>
  );
}

// ============================ IOC 列表 Tab ============================
export function IocTab() {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const LQ = useListQuery(IOC_DEFAULTS, { defaultSort: '-created_at', sortFieldMap: IOC_SORT_MAP });
  const qDeb = useDebouncedValue(LQ.filters.q, 350);

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [detailId, setDetailId] = useState<number | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<IocRecord | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<IocRecord | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [bulkAction, setBulkAction] = useState<'enable' | 'disable' | 'delete' | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkError, setBulkError] = useState<string | null>(null);

  const apiParams = useMemo(() => {
    const p: Record<string, string | number | boolean | undefined> = { ...LQ.query };
    p.q = qDeb || undefined;
    const f = LQ.filters;
    if (f.ioc_type) p.ioc_type = f.ioc_type;
    if (f.threat_level) p.threat_level = f.threat_level;
    if (f.is_active === 'true') p.is_active = 'true';
    else if (f.is_active === 'false') p.is_active = 'false';
    if (f.source) p.source = f.source;
    if (f.range) {
      const r = quickRangeToIso(f.range as Parameters<typeof quickRangeToIso>[0]);
      p.start = r.start;
      p.end = r.end;
    }
    return p;
  }, [LQ.query, LQ.filters, qDeb]);

  const listQuery = useQuery({
    queryKey: ['ops', 'intel', 'iocs', apiParams],
    queryFn: () => intelApi.listIocs(apiParams),
    placeholderData: (prev) => prev,
    retry: 0,
  });
  const statsQuery = useQuery({
    queryKey: ['ops', 'intel', 'stats'],
    queryFn: () => intelApi.stats(),
    staleTime: 30_000,
    retry: 0,
  });
  const detailQuery = useQuery({
    queryKey: ['ops', 'intel', 'ioc-detail', detailId],
    queryFn: () => intelApi.getIoc(detailId as number),
    enabled: detailId != null,
    retry: 0,
  });
  const detail = detailQuery.data ?? null;

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'intel'] });
  };

  const stats = statsQuery.data;
  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;
  const selectedIds = useMemo(() => Array.from(selected).map((s) => Number(s)).filter((n) => Number.isFinite(n)), [selected]);

  const openCreate = () => {
    setEditing(null);
    setFormOpen(true);
  };
  const openEdit = (i: IocRecord) => {
    setEditing(i);
    setFormOpen(true);
  };

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const filters = { ...apiParams } as Record<string, string | number | undefined>;
      delete filters.page;
      delete filters.page_size;
      delete filters.sort;
      const name = await intelApi.exportIocs(format, filters);
      toast.success('IOC 清单已导出：' + name, { title: '导出成功' });
    } catch (err) {
      toast.error(errorMessage(err, '导出 IOC 失败'));
    } finally {
      setExporting(null);
    }
  };

  const doDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await intelApi.deleteIoc(deleteTarget.id);
      toast.success('IOC 已删除：' + deleteTarget.value);
      setDeleteTarget(null);
      if (detailId === deleteTarget.id) setDetailId(null);
      invalidate();
    } catch (err) {
      setDeleteError(errorMessage(err, '删除 IOC 失败'));
    } finally {
      setDeleteBusy(false);
    }
  };

  const doBulk = async () => {
    if (!bulkAction || selectedIds.length === 0) return;
    setBulkBusy(true);
    setBulkError(null);
    try {
      const res = await intelApi.batchIocs({ action: bulkAction, ids: selectedIds });
      const affected = res.affected ?? 0;
      const missing = res.missing_ids?.length ?? 0;
      toast.success('批量' + (bulkAction === 'delete' ? '删除' : bulkAction === 'enable' ? '启用' : '停用') + '完成：影响 ' + affected + ' 条' + (missing > 0 ? '，缺失 ' + missing + ' 条' : ''));
      setBulkAction(null);
      setSelected(new Set());
      invalidate();
    } catch (err) {
      setBulkError(errorMessage(err, '批量操作失败'));
    } finally {
      setBulkBusy(false);
    }
  };

  const columns: DataTableColumn<IocRecord>[] = [
    { id: 'ioc_type', header: '类型', width: '84px', cell: (r) => <Tag tone="outline">{IOC_TYPE_LABEL[r.ioc_type] ?? r.ioc_type}</Tag> },
    {
      id: 'value',
      header: 'IOC 值',
      accessor: 'value',
      sortable: true,
      cell: (r) => (
        <div className="min-w-0">
          <div className="tj-truncate font-mono text-small text-ink-1" title={r.value}>{r.value}</div>
          {r.description ? <div className="tj-truncate text-caption text-ink-3" title={r.description}>{r.description}</div> : null}
        </div>
      ),
    },
    {
      id: 'threat',
      header: '威胁等级 / 类型',
      width: '164px',
      cell: (r) => (
        <div className="flex flex-wrap items-center gap-1">
          <Tag tone={THREAT_LEVEL_TONE[r.threat_level ?? ''] ?? 'neutral'}>{THREAT_LEVEL_LABEL[r.threat_level ?? ''] ?? r.threat_level ?? '未知'}</Tag>
          {r.threat_type ? <span className="text-caption text-ink-3">{r.threat_type}</span> : null}
        </div>
      ),
    },
    { id: 'source', header: '来源', width: '120px', cell: (r) => <span className="tj-truncate block text-caption text-ink-2" title={r.source ?? ''}>{r.source || '—'}</span> },
    { id: 'confidence', header: '置信度', width: '84px', align: 'right', cell: (r) => (r.confidence != null ? <span className="font-mono text-caption text-ink-2">{r.confidence}</span> : <Dash />) },
    { id: 'hit_count', header: '命中', width: '70px', align: 'right', accessor: 'hit_count', sortable: true, cell: (r) => <span className="font-mono text-caption text-ink-2">{formatNumber(r.hit_count ?? 0)}</span> },
    {
      id: 'is_active',
      header: '状态',
      width: '92px',
      cell: (r) => (
        <div className="flex flex-wrap items-center gap-1">
          <Tag tone={r.is_active !== false ? 'ok' : 'neutral'}>{r.is_active !== false ? '启用' : '停用'}</Tag>
          {r.expires_at && Date.parse(r.expires_at) < Date.now() ? <Tag tone="warn">已过期</Tag> : null}
        </div>
      ),
    },
    { id: 'created_at', header: '创建时间', width: '132px', accessor: 'created_at', sortable: true, cell: (r) => <span className="font-mono text-caption text-ink-2" title={formatDateTime(r.created_at ?? null)}>{r.created_at ? formatRelativeTime(r.created_at) : '—'}</span> },
    {
      id: 'actions',
      header: '操作',
      width: '116px',
      cell: (r) => (
        <div className="flex items-center gap-1">
          <RoleButton
            minRole="analyst"
            size="sm"
            variant="ghost"
            icon={<Pencil size={12} />}
            onClick={(e) => {
              e.stopPropagation();
              openEdit(r);
            }}
          >
            编辑
          </RoleButton>
          <RoleButton
            minRole="analyst"
            size="sm"
            variant="ghost"
            icon={<Trash2 size={12} />}
            onClick={(e) => {
              e.stopPropagation();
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
      {statsQuery.isError ? (
        <Banner tone="warn" inline>
          IOC 统计暂不可用（{errorMessage(statsQuery.error, 'GET /intel/stats 调用失败')}）。列表与维护功能不受影响。
        </Banner>
      ) : null}
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard label="IOC 总数" value={stats?.total ?? '—'} unit="条" icon={<ShieldAlert size={15} />} tone="cyan" loading={statsQuery.isLoading} hint={stats ? '启用 ' + stats.active + ' · 已过期 ' + stats.expired : undefined} />
        <StatCard
          label="恶意 / 可疑"
          value={stats?.by_level ? (stats.by_level.malicious ?? 0) + (stats.by_level.suspicious ?? 0) : '—'}
          tone="cinnabar"
          loading={statsQuery.isLoading}
          hint={stats?.by_level ? '恶意 ' + (stats.by_level.malicious ?? 0) + ' · 可疑 ' + (stats.by_level.suspicious ?? 0) : undefined}
        />
        <StatCard label="累计命中" value={stats?.hits_total ?? '—'} icon={<Ban size={15} />} tone="gold" loading={statsQuery.isLoading} hint={stats?.top_hit?.[0] ? 'Top：' + stats.top_hit[0].value : undefined} />
        <StatCard
          label="威胁类型数"
          value={stats?.by_threat_type?.length ?? '—'}
          tone="ok"
          loading={statsQuery.isLoading}
          hint={stats?.by_threat_type?.slice(0, 2).map((t) => (t.threat_type ?? '未分类') + ' ' + t.count).join(' · ') || undefined}
        />
      </div>

      <div className="rounded-md border border-line-1 bg-bg-2">
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => {
            void listQuery.refetch();
            void statsQuery.refetch();
          }}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 条 IOC
            </span>
          }
          actions={
            <div className="flex flex-wrap items-center gap-1.5">
              <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<FileUp size={13} />} onClick={() => setImportOpen(true)}>
                导入
              </RoleButton>
              <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Download size={13} />} loading={exporting === 'csv'} disabled={exporting != null} onClick={() => void doExport('csv')}>
                导出 CSV
              </RoleButton>
              <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Download size={13} />} loading={exporting === 'json'} disabled={exporting != null} onClick={() => void doExport('json')}>
                导出 JSON
              </RoleButton>
              <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Plus size={13} />} onClick={openCreate}>
                新增 IOC
              </RoleButton>
            </div>
          }
        >
          <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索 IOC 值 / 描述 / 来源…" />
          <Select aria-label="IOC 类型" selectSize="sm" value={LQ.filters.ioc_type} onChange={(e) => LQ.setFilter('ioc_type', e.target.value)} wrapperClassName="w-[108px]">
            <option value="">全部类型</option>
            {IOC_TYPES.map((t) => (
              <option key={t} value={t}>
                {IOC_TYPE_LABEL[t]}
              </option>
            ))}
          </Select>
          <Select aria-label="威胁等级" selectSize="sm" value={LQ.filters.threat_level} onChange={(e) => LQ.setFilter('threat_level', e.target.value)} wrapperClassName="w-[108px]">
            <option value="">全部等级</option>
            {THREAT_LEVELS.map((t) => (
              <option key={t} value={t}>
                {THREAT_LEVEL_LABEL[t]}
              </option>
            ))}
          </Select>
          <Select aria-label="启用状态" selectSize="sm" value={LQ.filters.is_active} onChange={(e) => LQ.setFilter('is_active', e.target.value)} wrapperClassName="w-[96px]">
            <option value="">全部状态</option>
            <option value="true">启用</option>
            <option value="false">停用</option>
          </Select>
          <Select aria-label="时间范围" selectSize="sm" value={LQ.filters.range} onChange={(e) => LQ.setFilter('range', e.target.value)} wrapperClassName="w-[116px]">
            <option value="">全部时间</option>
            <option value="24h">最近 24 小时</option>
            <option value="7d">最近 7 天</option>
            <option value="30d">最近 30 天</option>
          </Select>
          {LQ.filters.source ? (
            <span
              data-testid="ioc-source-chip"
              className="inline-flex items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_35%,transparent)] bg-cyan-soft px-2 py-1 text-small text-ink-2"
            >
              <span className="text-ink-4">来源筛选</span>
              <span className="font-mono text-cyan-400">{LQ.filters.source === 'feed' ? 'feed（批量订阅入库）' : LQ.filters.source}</span>
              <button
                type="button"
                aria-label="清除来源筛选"
                className="rounded-sm px-1 text-ink-3 hover:bg-bg-3 hover:text-ink-1"
                onClick={() => LQ.setFilter('source', '')}
              >
                ×
              </button>
            </span>
          ) : null}
          {LQ.activeCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>

        {selected.size > 0 ? (
          <div className="flex flex-wrap items-center gap-2 border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-cyan-500)_7%,transparent)] px-3 py-2">
            <span className="text-caption text-ink-2">
              已选 <span className="tj-nums font-mono text-cyan-400">{selected.size}</span> 条
            </span>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<CircleCheck size={13} />} onClick={() => { setBulkError(null); setBulkAction('enable'); }}>
              批量启用
            </RoleButton>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Ban size={13} />} onClick={() => { setBulkError(null); setBulkAction('disable'); }}>
              批量停用
            </RoleButton>
            <RoleButton minRole="analyst" variant="outline-danger" size="sm" icon={<Trash2 size={13} />} onClick={() => { setBulkError(null); setBulkAction('delete'); }}>
              批量删除
            </RoleButton>
            <Button variant="ghost" size="sm" onClick={() => setSelected(new Set())}>
              取消选择
            </Button>
          </div>
        ) : null}

        {listQuery.isError ? (
          <div className="p-3">
            <OpsErrorBanner error={listQuery.error} fallback="IOC 列表加载失败" onRetry={() => void listQuery.refetch()} />
          </div>
        ) : (
          <DataTable<IocRecord>
            columns={columns}
            data={items}
            rowKey={(r) => String(r.id)}
            loading={listQuery.isLoading}
            bare
            selectedKeys={selected}
            onSelectionChange={setSelected}
            activeKey={detailId != null ? String(detailId) : undefined}
            onRowClick={(r) => setDetailId(r.id)}
            sorting={LQ.sorting}
            onSortingChange={LQ.makeSortHandler(IOC_SORT_MAP)}
            serverPagination={{
              page: LQ.page,
              pageSize: LQ.pageSize,
              total,
              onPageChange: LQ.setPage,
              onPageSizeChange: LQ.setPageSize,
            }}
            emptyTitle={LQ.activeCount > 0 ? '没有匹配筛选条件的 IOC' : '暂无威胁情报 IOC'}
            emptyDescription={LQ.activeCount > 0 ? '尝试调整类型、威胁等级或重置筛选条件。' : '可手工新增、批量导入（CSV / JSON / TXT），或通过「情报查询」把命中结果沉淀为本地 IOC。'}
            emptyAction={
              LQ.activeCount > 0 ? (
                <Button size="sm" variant="secondary" onClick={() => LQ.reset()}>
                  重置筛选
                </Button>
              ) : (
                <RoleButton minRole="analyst" size="sm" variant="primary" icon={<Plus size={13} />} onClick={openCreate}>
                  新增 IOC
                </RoleButton>
              )
            }
          />
        )}
      </div>

      {/* 详情抽屉 */}
      <Drawer
        open={detailId != null}
        onOpenChange={(o) => {
          if (!o) setDetailId(null);
        }}
        size="lg"
        title={detail ? 'IOC 详情 · ' + detail.value : 'IOC 详情'}
        description={detail ? '记录 #' + detail.id + ' · ' + (IOC_TYPE_LABEL[detail.ioc_type] ?? detail.ioc_type) : undefined}
        headerExtra={
          detail ? (
            <div className="flex items-center gap-1.5">
              <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Pencil size={12} />} onClick={() => openEdit(detail)}>
                编辑
              </RoleButton>
              <RoleButton
                minRole="analyst"
                variant="ghost"
                size="sm"
                icon={<Trash2 size={12} />}
                onClick={() => {
                  setDeleteError(null);
                  setDeleteTarget(detail);
                }}
              >
                删除
              </RoleButton>
            </div>
          ) : undefined
        }
      >
        {detailQuery.isLoading ? (
          <div className="space-y-2">
            <div className="h-6 w-2/3 animate-shimmer rounded-sm bg-bg-3" />
            <div className="h-4 w-1/2 animate-shimmer rounded-sm bg-bg-3" />
            <div className="h-32 animate-shimmer rounded-sm bg-bg-3" />
          </div>
        ) : detailQuery.isError ? (
          <OpsErrorBanner error={detailQuery.error} fallback="IOC 详情加载失败" onRetry={() => void detailQuery.refetch()} />
        ) : detail ? (
          <div className="space-y-4">
            <Banner tone={detail.is_active !== false ? 'info' : 'warn'} inline>
              {detail.is_active !== false ? '该 IOC 处于启用状态，会参与检测引擎与检索的威胁匹配。' : '该 IOC 已停用，不会参与新的检测匹配（历史命中记录保留）。'}
            </Banner>
            <DescriptionList
              columns={2}
              items={[
                { label: 'IOC 类型', value: IOC_TYPE_LABEL[detail.ioc_type] ?? detail.ioc_type },
                { label: '威胁等级', value: <Tag tone={THREAT_LEVEL_TONE[detail.threat_level ?? ''] ?? 'neutral'}>{THREAT_LEVEL_LABEL[detail.threat_level ?? ''] ?? detail.threat_level ?? '未知'}</Tag> },
                { label: 'IOC 值', value: <span className="font-mono text-ink-1">{detail.value}</span>, copyable: true, span: 'full' },
                { label: '规范化值', value: detail.normalized_value || '—', mono: true, span: 'full' },
                { label: '威胁类型', value: detail.threat_type || '—' },
                { label: '置信度', value: detail.confidence != null ? String(detail.confidence) : '—' },
                { label: '来源', value: detail.source || '—' },
                { label: '来源引用', value: detail.source_ref || '—', copyable: Boolean(detail.source_ref) },
                { label: 'TLP', value: detail.tlp || '—' },
                { label: '启用状态', value: detail.is_active !== false ? '启用' : '停用' },
                { label: '标签', value: <TagList values={detail.tags} max={10} /> },
                { label: '命中次数', value: formatNumber(detail.hit_count ?? 0) },
                { label: '最近命中', value: formatDateTime(detail.last_hit_at ?? null) },
                { label: '首次发现', value: formatDateTime(detail.first_seen ?? null) },
                { label: '最近发现', value: formatDateTime(detail.last_seen ?? null) },
                { label: '过期时间', value: detail.expires_at ? formatDateTime(detail.expires_at) : '永久有效', span: 'full' },
                { label: '创建 / 更新', value: formatDateTime(detail.created_at ?? null) + ' / ' + formatDateTime(detail.updated_at ?? null), span: 'full' },
                { label: '描述', value: detail.description || '—', span: 'full' },
              ]}
            />
            <div>
              <div className="mb-1 text-caption text-ink-3">原始数据</div>
              <CodeBlock code={JSON.stringify(detail, null, 2)} language="json" maxHeight={280} />
            </div>
            <div className="flex flex-wrap gap-2">
              <div className="rounded-md border border-line-1 bg-bg-1 px-3 py-2 text-caption text-ink-3">
                检索关联：<IocChip type={asText(detail.ioc_type)} value={detail.value ?? ''} />
              </div>
            </div>
          </div>
        ) : null}
      </Drawer>

      <IocFormModal
        open={formOpen}
        onOpenChange={setFormOpen}
        ioc={editing}
        onSaved={() => {
          invalidate();
          if (editing && detailId === editing.id) void detailQuery.refetch();
        }}
      />

      <ImportTextModal
        open={importOpen}
        onOpenChange={setImportOpen}
        title="批量导入 IOC"
        description="支持 CSV / JSON / TXT 三种格式，可先校验预览（dry_run）再执行导入；重复值按模式跳过或更新。"
        templateName="ioc-template.json"
        templateContent={JSON_TEMPLATE}
        hint="CSV 表头：ioc_type,value,threat_level,threat_type,confidence,source,description,tags,tlp,is_active（tags 用 | 分隔）；JSON 支持数组或 {items:[...]}；TXT 每行一个指标（可 type,value 或纯 value）。单次 ≤ 10MB。"
        placeholder="粘贴 CSV / JSON / TXT 内容，或选择文件…"
        accept=".csv,.json,.txt"
        modeHint="skip：已存在则跳过；upsert：已存在则更新威胁等级/类型/描述等字段"
        onImported={() => {
          invalidate();
        }}
        onSubmit={async (content, mode, dryRun): Promise<ImportSummary> => {
          const format = detectFormat(content);
          const res = await intelApi.importIocs({ format, content, mode, dry_run: dryRun });
          return res as ImportSummary;
        }}
      />

      <ConfirmDialog
        open={deleteTarget != null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleteTarget(null);
        }}
        title="删除该 IOC？"
        target={deleteTarget ? deleteTarget.ioc_type + ' · ' + deleteTarget.value : undefined}
        confirmLabel="删除 IOC"
        tone="danger"
        loading={deleteBusy}
        error={deleteError}
        onConfirm={() => void doDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>该 IOC 将从本地情报库移除，后续检测不再命中此指标。</li>
            <li>已有的告警、事件以及历史命中记录不会被删除。</li>
            <li>操作会写入审计日志，删除后无法恢复。</li>
          </ul>
        }
      />

      <ConfirmDialog
        open={bulkAction != null}
        onOpenChange={(o) => {
          if (!o && !bulkBusy) setBulkAction(null);
        }}
        title={bulkAction === 'delete' ? '批量删除所选 IOC？' : bulkAction === 'enable' ? '批量启用所选 IOC？' : '批量停用所选 IOC？'}
        target={'已选 ' + selectedIds.length + ' 条 IOC'}
        confirmLabel={bulkAction === 'delete' ? '批量删除' : bulkAction === 'enable' ? '批量启用' : '批量停用'}
        tone={bulkAction === 'delete' ? 'danger' : 'primary'}
        loading={bulkBusy}
        error={bulkError}
        onConfirm={() => void doBulk()}
        impact={
          bulkAction === 'delete' ? (
            <ul className="list-disc space-y-1 pl-4">
              <li>将永久删除已选中的 {selectedIds.length} 条 IOC，历史告警与命中记录不受影响。</li>
              <li>操作写入审计日志，删除后无法恢复。</li>
            </ul>
          ) : (
            <p className="text-body text-ink-2">
              {bulkAction === 'enable' ? '启用后这些 IOC 将立即参与检测引擎的威胁匹配。' : '停用后这些 IOC 不再参与新的检测匹配，历史命中记录保留。'}
            </p>
          )
        }
      />
    </div>
  );
}