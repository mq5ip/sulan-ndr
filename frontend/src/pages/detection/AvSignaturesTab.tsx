// 检测中心 · AV 特征：列表筛选 / 启停 / 新建编辑 / 查看 / 删除 / 导入导出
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
import type { AvSignature } from '@/types/ops';

const AV_DEFAULTS = { q: '', severity: '', match_type: '', enabled: '', is_builtin: '', malware_family: '' };
const AV_SORT_MAP: Record<string, string> = {
  signature_id: 'signature_id',
  name: 'name',
  malware_family: 'malware_family',
  severity: 'severity',
  enabled: 'enabled',
  match_type: 'match_type',
  confidence: 'confidence',
  updated_at: 'updated_at',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const MATCH_TYPES: { value: string; label: string; hint: string }[] = [
  { value: 'hash_md5', label: 'MD5 哈希', hint: '32 位十六进制' },
  { value: 'hash_sha1', label: 'SHA1 哈希', hint: '40 位十六进制' },
  { value: 'hash_sha256', label: 'SHA256 哈希', hint: '64 位十六进制' },
  { value: 'byte_pattern', label: '字节特征（hex）', hint: '十六进制字节，可含空格，≤4096 字节' },
  { value: 'string', label: '字符串特征', hint: '≤512 字节字符串' },
  { value: 'heuristic', label: '启发式规则', hint: '启发式标识（见选项）' },
];
const HEURISTICS: { value: string; label: string }[] = [
  { value: 'elf_upx', label: 'ELF UPX 加壳' },
  { value: 'pe_packed', label: 'PE 加壳' },
  { value: 'script_obfuscated', label: '脚本混淆' },
  { value: 'double_extension', label: '双扩展名' },
  { value: 'high_entropy', label: '高熵' },
  { value: 'embedded_exe', label: '内嵌可执行体' },
];
const ENCODINGS = ['ascii', 'hex', 'base64'];

const AV_TEMPLATE = JSON.stringify(
  {
    rules: [
      {
        name: '示例：可疑 WebShell 标记字符串',
        description: '示例特征，导入前请替换为真实检测内容',
        malware_family: 'webshell',
        severity: 'high',
        enabled: true,
        match_type: 'string',
        pattern: 'eval($_POST[',
        pattern_encoding: 'ascii',
        alert_type: 'malware',
        confidence: 80,
        tags: ['webshell', 'php'],
      },
    ],
  },
  null,
  2,
);

interface AvFormState {
  name: string;
  description: string;
  malware_family: string;
  severity: string;
  enabled: boolean;
  match_type: string;
  pattern: string;
  pattern_encoding: string;
  offset: string;
  case_sensitive: boolean;
  min_file_size: string;
  max_file_size: string;
  file_types: string;
  alert_type: string;
  confidence: string;
  tags: string;
}

const EMPTY_FORM: AvFormState = {
  name: '',
  description: '',
  malware_family: '',
  severity: 'high',
  enabled: true,
  match_type: 'string',
  pattern: '',
  pattern_encoding: 'ascii',
  offset: '0',
  case_sensitive: false,
  min_file_size: '',
  max_file_size: '',
  file_types: '',
  alert_type: 'malware',
  confidence: '80',
  tags: '',
};

function splitList(value: string): string[] {
  return value
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function matchTypeLabel(value: string): string {
  return MATCH_TYPES.find((m) => m.value === value)?.label ?? value;
}

function AvSignatureModal({
  open,
  onOpenChange,
  signature,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  signature: AvSignature | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<AvFormState>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const builtin = Boolean(signature?.is_builtin);

  useEffect(() => {
    if (!open) return;
    setErrors({});
    setServerError(null);
    if (signature) {
      setForm({
        name: signature.name,
        description: signature.description ?? '',
        malware_family: signature.malware_family ?? '',
        severity: signature.severity,
        enabled: signature.enabled,
        match_type: signature.match_type,
        pattern: signature.pattern ?? '',
        pattern_encoding: signature.pattern_encoding ?? 'ascii',
        offset: String(signature.offset ?? 0),
        case_sensitive: Boolean(signature.case_sensitive),
        min_file_size: signature.min_file_size != null ? String(signature.min_file_size) : '',
        max_file_size: signature.max_file_size != null ? String(signature.max_file_size) : '',
        file_types: (signature.file_types ?? []).join(', '),
        alert_type: signature.alert_type ?? 'malware',
        confidence: String(signature.confidence ?? 80),
        tags: (signature.tags ?? []).join(', '),
      });
    } else {
      setForm(EMPTY_FORM);
    }
  }, [open, signature]);

  const set = <K extends keyof AvFormState>(key: K, value: AvFormState[K]) => {
    setForm((f) => ({ ...f, [key]: value }));
    setErrors((e) => {
      if (!(key in e)) return e;
      const next = { ...e };
      delete next[key as string];
      return next;
    });
  };

  const submit = async () => {
    const e: Record<string, string> = {};
    if (!builtin) {
      if (!form.name.trim()) e.name = '请输入特征名称';
      const pattern = form.pattern.trim();
      if (!pattern) e.pattern = '请输入匹配模式（pattern）';
      else if (form.match_type === 'hash_md5' && !/^[0-9a-fA-F]{32}$/.test(pattern)) e.pattern = 'MD5 需为 32 位十六进制';
      else if (form.match_type === 'hash_sha1' && !/^[0-9a-fA-F]{40}$/.test(pattern)) e.pattern = 'SHA1 需为 40 位十六进制';
      else if (form.match_type === 'hash_sha256' && !/^[0-9a-fA-F]{64}$/.test(pattern)) e.pattern = 'SHA256 需为 64 位十六进制';
      else if (form.match_type === 'byte_pattern' && !/^[0-9a-fA-F\s]+$/.test(pattern)) e.pattern = '字节特征只能包含十六进制字符与空格';
      else if (form.match_type === 'heuristic' && !HEURISTICS.some((h) => h.value === pattern)) e.pattern = '启发式规则需选择有效的启发式标识';
    }
    const conf = Number(form.confidence);
    if (form.confidence.trim() !== '' && (!Number.isFinite(conf) || conf < 0 || conf > 100)) e.confidence = '置信度应为 0–100 的数字';
    const minSize = form.min_file_size.trim() === '' ? null : Number(form.min_file_size);
    const maxSize = form.max_file_size.trim() === '' ? null : Number(form.max_file_size);
    if (minSize != null && (!Number.isFinite(minSize) || minSize < 0)) e.min_file_size = '最小文件大小应为非负整数';
    if (maxSize != null && (!Number.isFinite(maxSize) || maxSize < 0)) e.max_file_size = '最大文件大小应为非负整数';
    if (minSize != null && maxSize != null && minSize > maxSize) e.max_file_size = '最大文件大小不能小于最小文件大小';
    if (Object.keys(e).length > 0) {
      setErrors(e);
      return;
    }
    const payload: Record<string, unknown> = builtin
      ? { enabled: form.enabled, severity: form.severity, confidence: Number.isFinite(conf) ? conf : 80 }
      : {
          name: form.name.trim(),
          description: form.description.trim() || null,
          malware_family: form.malware_family.trim() || null,
          severity: form.severity,
          enabled: form.enabled,
          match_type: form.match_type,
          pattern: form.match_type === 'heuristic' ? form.pattern : form.pattern.trim(),
          pattern_encoding: form.pattern_encoding,
          offset: Number(form.offset) >= 0 ? Math.floor(Number(form.offset) || 0) : 0,
          case_sensitive: form.case_sensitive,
          min_file_size: minSize,
          max_file_size: maxSize,
          file_types: splitList(form.file_types).map((t) => t.toLowerCase()),
          alert_type: form.alert_type.trim() || 'malware',
          confidence: Number.isFinite(conf) ? conf : 80,
          tags: splitList(form.tags),
        };
    setSaving(true);
    setServerError(null);
    try {
      if (signature) await detectionApi.updateAvSignature(signature.id, payload);
      else await detectionApi.createAvSignature(payload);
      toast.success(signature ? `AV 特征 ${signature.signature_id} 已更新` : 'AV 特征已创建', { title: '保存成功' });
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

  const encodingDisabled = builtin || saving || form.match_type !== 'string';

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!saving) onOpenChange(o);
      }}
      title={signature ? `编辑 AV 特征 ${signature.signature_id}` : '新建 AV 特征'}
      description={signature ? (builtin ? '内置特征：仅允许修改启用状态、严重级与置信度。' : '自定义特征：保存后立即参与文件扫描。') : '特征编号（signature_id）由服务端自动分配。'}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button variant="primary" loading={saving} onClick={() => void submit()}>
            {signature ? '保存修改' : '创建特征'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {builtin ? <Banner tone="info">内置特征受保护：仅可调整启用状态、严重级与置信度。</Banner> : null}
        {serverError ? <Banner tone="danger">{serverError}</Banner> : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="特征名称" required htmlFor="av-name" error={errors.name}>
            <Input id="av-name" value={form.name} onChange={(e) => set('name', e.target.value)} invalid={Boolean(errors.name)} disabled={builtin || saving} placeholder="例如：ELF UPX 加壳样本" />
          </Field>
          <Field label="恶意家族（malware_family）" htmlFor="av-family" error={errors.malware_family}>
            <Input id="av-family" value={form.malware_family} onChange={(e) => set('malware_family', e.target.value)} disabled={builtin || saving} placeholder="webshell / trojan / miner …" />
          </Field>
        </div>
        {signature ? (
          <Banner tone="info" inline>
            特征编号：<span className="font-mono">{signature.signature_id}</span>
            {signature.version ? <span className="ml-3">版本：{String(signature.version)}</span> : null}
            {signature.source ? <span className="ml-3">来源：{signature.source}</span> : null}
          </Banner>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="严重级" required htmlFor="av-severity" error={errors.severity}>
            <Select id="av-severity" value={form.severity} onChange={(e) => set('severity', e.target.value)} disabled={saving}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="匹配类型" required htmlFor="av-match" error={errors.match_type}>
            <Select
              id="av-match"
              value={form.match_type}
              onChange={(e) => {
                set('match_type', e.target.value);
                if (e.target.value === 'heuristic') set('pattern', HEURISTICS[0].value);
                else if (form.match_type === 'heuristic') set('pattern', '');
              }}
              disabled={builtin || saving}
            >
              {MATCH_TYPES.map((m) => (
                <option key={m.value} value={m.value}>
                  {m.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="置信度（0–100）" htmlFor="av-confidence" error={errors.confidence}>
            <Input id="av-confidence" type="number" min={0} max={100} step={1} value={form.confidence} onChange={(e) => set('confidence', e.target.value)} invalid={Boolean(errors.confidence)} disabled={saving} />
          </Field>
        </div>
        {form.match_type === 'heuristic' ? (
          <Field label="启发式标识" required htmlFor="av-pattern" error={errors.pattern} hint="服务端按启发式引擎执行，不执行样本">
            <Select id="av-pattern" value={form.pattern} onChange={(e) => set('pattern', e.target.value)} invalid={Boolean(errors.pattern)} disabled={builtin || saving}>
              {HEURISTICS.map((h) => (
                <option key={h.value} value={h.value}>
                  {h.value} · {h.label}
                </option>
              ))}
            </Select>
          </Field>
        ) : (
          <Field
            label="匹配模式（pattern）"
            required
            htmlFor="av-pattern-text"
            error={errors.pattern}
            hint={builtin ? '内置特征模式不可修改' : (MATCH_TYPES.find((m) => m.value === form.match_type)?.hint ?? '')}
          >
            <Textarea
              id="av-pattern-text"
              rows={form.match_type === 'byte_pattern' ? 3 : 2}
              value={form.pattern}
              onChange={(e) => set('pattern', e.target.value)}
              invalid={Boolean(errors.pattern)}
              disabled={builtin || saving}
              className="font-mono text-[12px]"
              spellCheck={false}
              placeholder={form.match_type.startsWith('hash') ? '十六进制哈希值' : form.match_type === 'byte_pattern' ? '4D 5A 90 00' : '特征字符串'}
            />
          </Field>
        )}
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="模式编码" htmlFor="av-enc" error={errors.pattern_encoding}>
            <Select id="av-enc" value={form.pattern_encoding} onChange={(e) => set('pattern_encoding', e.target.value)} disabled={encodingDisabled}>
              {ENCODINGS.map((enc) => (
                <option key={enc} value={enc}>
                  {enc}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="偏移（offset）" htmlFor="av-offset" error={errors.offset}>
            <Input id="av-offset" type="number" min={0} step={1} value={form.offset} onChange={(e) => set('offset', e.target.value)} disabled={builtin || saving} />
          </Field>
          <Field label="最小文件大小（字节）" htmlFor="av-min" error={errors.min_file_size}>
            <Input id="av-min" type="number" min={0} step={1} value={form.min_file_size} onChange={(e) => set('min_file_size', e.target.value)} invalid={Boolean(errors.min_file_size)} disabled={builtin || saving} placeholder="不限" />
          </Field>
          <Field label="最大文件大小（字节）" htmlFor="av-max" error={errors.max_file_size}>
            <Input id="av-max" type="number" min={0} step={1} value={form.max_file_size} onChange={(e) => set('max_file_size', e.target.value)} invalid={Boolean(errors.max_file_size)} disabled={builtin || saving} placeholder="不限" />
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="文件类型（逗号分隔）" htmlFor="av-types" hint="小写扩展名，如 exe, elf, php">
            <Input id="av-types" value={form.file_types} onChange={(e) => set('file_types', e.target.value)} disabled={builtin || saving} placeholder="exe, elf, php" />
          </Field>
          <Field label="告警类型（alert_type）" htmlFor="av-alert">
            <Input id="av-alert" value={form.alert_type} onChange={(e) => set('alert_type', e.target.value)} disabled={builtin || saving} placeholder="malware" />
          </Field>
          <Field label="标签（逗号分隔）" htmlFor="av-tags">
            <Input id="av-tags" value={form.tags} onChange={(e) => set('tags', e.target.value)} disabled={builtin || saving} placeholder="trojan, packed" />
          </Field>
        </div>
        <div className="flex flex-wrap items-center gap-6">
          <Switch checked={form.case_sensitive} onCheckedChange={(v) => set('case_sensitive', v)} label="区分大小写" disabled={builtin || saving} />
          <Switch checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} label="启用该特征" disabled={saving} />
        </div>
        <Field label="特征描述" htmlFor="av-desc">
          <Textarea id="av-desc" rows={2} value={form.description} onChange={(e) => set('description', e.target.value)} disabled={builtin || saving} placeholder="特征用途、命中样本家族与误报说明…" />
        </Field>
      </div>
    </Modal>
  );
}

export function AvSignaturesTab() {
  const { canWrite, isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const LQ = useListQuery(AV_DEFAULTS, { defaultSort: 'signature_id', sortFieldMap: AV_SORT_MAP });

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<AvSignature | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [deleting, setDeleting] = useState<AvSignature | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => detectionApi.batchDeleteAvSignatures(ids),
    onDeleted: () => invalidate(),
    entityLabel: 'AV 特征',
  });
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [exporting, setExporting] = useState(false);

  const query = useQuery({
    queryKey: ['ops', 'detection', 'av', LQ.query],
    queryFn: () => detectionApi.listAvSignatures(LQ.query),
    placeholderData: keepPreviousData,
  });

  const detail = useQuery({
    queryKey: ['ops', 'detection', 'av', 'detail', detailId],
    queryFn: () => detectionApi.getAvSignature(detailId as number),
    enabled: detailId != null,
    staleTime: 5_000,
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'detection'] });
  };

  const toggleEnabled = async (sig: AvSignature, enabled: boolean) => {
    setTogglingId(sig.id);
    try {
      await detectionApi.updateAvSignature(sig.id, { enabled });
      toast.success(`AV 特征 ${sig.signature_id} 已${enabled ? '启用' : '停用'}`);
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
      await detectionApi.deleteAvSignature(deleting.id);
      toast.success(`AV 特征 ${deleting.signature_id} 已删除`);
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
      const res = await detectionApi.exportAvSignatures();
      const items = res.items ?? [];
      const payload = JSON.stringify({ rules: items }, null, 2);
      saveBlob(new Blob([payload], { type: 'application/json;charset=utf-8' }), `av-signatures-${new Date().toISOString().slice(0, 10)}.json`);
      toast.success(`已导出 ${items.length} 条 AV 特征`, { title: '导出成功' });
    } catch (err) {
      toast.error(errorMessage(err, '导出失败'));
    } finally {
      setExporting(false);
    }
  };

  const runImport = async (content: string, mode: 'skip' | 'upsert', dryRun: boolean): Promise<ImportSummary> => {
    const parsed = JSON.parse(content) as unknown;
    const rules = Array.isArray(parsed)
      ? (parsed as Record<string, unknown>[])
      : ((parsed as { rules?: Record<string, unknown>[] })?.rules ?? []);
    if (!Array.isArray(rules) || rules.length === 0) {
      throw new Error('导入内容必须是特征数组，或形如 {"rules":[...]} 的 JSON 对象');
    }
    return detectionApi.importAvSignatures({ rules, mode, dry_run: dryRun });
  };

  const rows = query.data?.items ?? [];
  const columns: DataTableColumn<AvSignature>[] = [
    { id: 'signature_id', header: '特征编号', accessor: 'signature_id', sortable: true, width: '120px', cell: (r) => <span className="font-mono text-cyan-400">{r.signature_id}</span> },
    {
      id: 'name',
      header: '特征',
      accessor: 'name',
      sortable: true,
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-medium text-ink-1">{r.name}</span>
            {r.is_builtin ? <span className="shrink-0 rounded-sm border border-line-2 px-1 text-[10px] leading-4 text-ink-3">内置</span> : null}
          </div>
          <div className="tj-truncate text-caption text-ink-3">{r.description || r.alert_type || '—'}</div>
        </div>
      ),
    },
    { id: 'malware_family', header: '恶意家族', accessor: 'malware_family', sortable: true, width: '120px', cell: (r) => (r.malware_family ? <span className="font-mono text-caption text-ink-2">{r.malware_family}</span> : <Dash />) },
    { id: 'severity', header: '严重级', accessor: 'severity', sortable: true, width: '84px', cell: (r) => <SeverityBadge severity={normalizeSeverity(r.severity)} size="sm" /> },
    { id: 'match_type', header: '匹配类型', accessor: 'match_type', sortable: true, width: '132px', cell: (r) => <span className="font-mono text-caption text-ink-2" title={r.match_type}>{matchTypeLabel(r.match_type)}</span> },
    {
      id: 'pattern',
      header: '模式',
      cell: (r) => (
        <span className="block max-w-[220px] truncate font-mono text-[11px] text-ink-2" title={r.pattern ?? ''}>
          {r.pattern || '—'}
        </span>
      ),
    },
    {
      id: 'enabled',
      header: '启用',
      accessor: 'enabled',
      sortable: true,
      width: '72px',
      cell: (r) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Switch checked={r.enabled} disabled={!canWrite || togglingId === r.id} onCheckedChange={(v) => void toggleEnabled(r, v)} aria-label={`${r.enabled ? '停用' : '启用'}特征 ${r.signature_id}`} />
        </span>
      ),
    },
    { id: 'confidence', header: '置信度', accessor: 'confidence', sortable: true, width: '80px', align: 'right', cell: (r) => <span className="tj-nums font-mono text-ink-2">{r.confidence != null ? String(r.confidence) : '—'}</span> },
    { id: 'updated_at', header: '更新时间', accessor: 'updated_at', sortable: true, width: '150px', cell: (r) => <span className="font-mono text-caption text-ink-3">{formatDateTime(r.updated_at)}</span> },
    {
      id: 'actions',
      header: '操作',
      width: '132px',
      align: 'right',
      hideable: false,
      cell: (r) => (
        <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => setDetailId(r.id)}>
            详情
          </Button>
          <RoleButton
            minRole="analyst"
            size="sm"
            variant="ghost"
            icon={<Pencil size={13} />}
            onClick={() => {
              setEditing(r);
              setFormOpen(true);
            }}
            aria-label={`编辑特征 ${r.signature_id}`}
          >
            {r.is_builtin ? '调整' : '编辑'}
          </RoleButton>
          {isAdmin && !r.is_builtin ? (
            <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} className="text-cinnabar-400 hover:text-cinnabar-400" onClick={() => setDeleting(r)} aria-label={`删除特征 ${r.signature_id}`}>
              删除
            </Button>
          ) : null}
        </div>
      ),
    },
  ];

  const detailFields: DescriptionItem[] = detail.data
    ? [
        { label: '特征编号', value: detail.data.signature_id, mono: true, copyable: true },
        { label: '名称', value: detail.data.name },
        { label: '严重级', value: <SeverityBadge severity={normalizeSeverity(detail.data.severity)} size="sm" /> },
        { label: '启用状态', value: detail.data.enabled ? '已启用' : '已停用' },
        { label: '匹配类型', value: `${detail.data.match_type}（${matchTypeLabel(detail.data.match_type)}）`, mono: true },
        { label: '模式编码', value: detail.data.pattern_encoding || 'ascii', mono: true },
        { label: '恶意家族', value: detail.data.malware_family || <Dash /> },
        { label: '偏移', value: detail.data.offset != null ? String(detail.data.offset) : '0', mono: true },
        { label: '区分大小写', value: detail.data.case_sensitive ? '是' : '否' },
        { label: '文件大小范围', value: detail.data.min_file_size != null || detail.data.max_file_size != null ? `${detail.data.min_file_size ?? 0} – ${detail.data.max_file_size ?? '不限'} 字节` : '不限' },
        { label: '文件类型', value: <TagList values={detail.data.file_types} /> },
        { label: '告警类型', value: detail.data.alert_type || 'malware' },
        { label: '置信度', value: detail.data.confidence != null ? String(detail.data.confidence) : <Dash /> },
        { label: '来源 / 版本', value: `${detail.data.source ?? (detail.data.is_builtin ? 'builtin' : 'custom')}${detail.data.version ? ` · v${String(detail.data.version)}` : ''}` },
        { label: '标签', value: <TagList values={detail.data.tags} /> },
        { label: '创建 / 更新时间', value: `${formatDateTime(detail.data.created_at)} / ${formatDateTime(detail.data.updated_at)}` },
        { label: '描述', value: detail.data.description || <Dash />, span: 'full' },
      ]
    : [];

  return (
    <div className="space-y-3">
      <FilterBar
        onRefresh={() => void query.refetch()}
        loading={query.isFetching}
        stats={
          <span className="text-caption text-ink-3">
            共 <span className="tj-nums font-mono text-ink-1">{query.data?.total ?? '—'}</span> 条特征
            {LQ.activeCount > 0 ? ` · 已筛选 ${LQ.activeCount} 项` : ''}
          </span>
        }
        actions={
          <>
            {LQ.activeCount > 0 ? (
              <Button size="sm" variant="ghost" onClick={LQ.reset}>
                重置筛选
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" icon={<Download size={13} />} loading={exporting} onClick={() => void handleExport()}>
              导出
            </Button>
            <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<Upload size={13} />} onClick={() => setImportOpen(true)}>
              导入
            </RoleButton>
            <RoleButton
              minRole="analyst"
              size="sm"
              variant="primary"
              icon={<Plus size={14} />}
              onClick={() => {
                setEditing(null);
                setFormOpen(true);
              }}
            >
              新建特征
            </RoleButton>
          </>
        }
      >
        <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索编号 / 名称 / 模式…" />
        <Select aria-label="严重级筛选" className="w-[112px]" value={LQ.filters.severity} onChange={(e) => LQ.setFilter('severity', e.target.value)}>
          <option value="">全部严重级</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>
        <Select aria-label="匹配类型筛选" className="w-[136px]" value={LQ.filters.match_type} onChange={(e) => LQ.setFilter('match_type', e.target.value)}>
          <option value="">全部匹配类型</option>
          {MATCH_TYPES.map((m) => (
            <option key={m.value} value={m.value}>
              {m.label}
            </option>
          ))}
        </Select>
        <Input aria-label="恶意家族筛选" className="w-[128px]" value={LQ.filters.malware_family} onChange={(e) => LQ.setFilter('malware_family', e.target.value)} placeholder="恶意家族" />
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
          {canWrite ? '提示：内置特征仅可调整启用状态、严重级与置信度；删除自定义特征需要管理员权限。' : '当前为只读角色：可查看、筛选与导出特征，编辑/导入/删除需分析员或管理员权限。'}
        </div>
      ) : null}

      <BatchDeleteBar
        count={batch.count}
        entityLabel="AV 特征"
        minRole="analyst"
        busy={batch.busy}
        deniedTip="批量删除 AV 特征需要分析员及以上权限"
        onDelete={batch.ask}
        onClear={batch.clear}
      />
      <DataTable<AvSignature>
        columns={columns}
        data={rows}
        rowKey={(r) => String(r.id)}
        selectedKeys={batch.selected}
        onSelectionChange={batch.setSelected}
        loading={query.isLoading}
        error={query.isError ? errorMessage(query.error, 'AV 特征加载失败') : null}
        onRetry={() => void query.refetch()}
        emptyTitle={LQ.activeCount > 0 ? '没有符合筛选条件的特征' : '暂无 AV 特征'}
        emptyDescription={LQ.activeCount > 0 ? '尝试调整或重置筛选条件。' : '可新建特征，或通过「导入」载入 JSON 特征集。'}
        emptyAction={
          LQ.activeCount > 0 ? (
            <Button size="sm" variant="secondary" onClick={LQ.reset}>
              重置筛选
            </Button>
          ) : null
        }
        serverPagination={{
          page: LQ.page,
          pageSize: LQ.pageSize,
          total: query.data?.total ?? 0,
          onPageChange: LQ.setPage,
          onPageSizeChange: LQ.setPageSize,
        }}
        sorting={LQ.sorting}
        onSortingChange={LQ.makeSortHandler(AV_SORT_MAP)}
        activeKey={detailId != null ? String(detailId) : null}
        onRowClick={(r) => setDetailId(r.id)}
      />

      <Drawer
        open={detailId != null}
        onOpenChange={(o) => {
          if (!o) setDetailId(null);
        }}
        title={detail.data ? `特征详情 · ${detail.data.signature_id}` : '特征详情'}
        description="AV 特征定义与元数据"
        size="lg"
        headerExtra={
          detail.data ? (
            <RoleButton
              minRole="analyst"
              size="sm"
              variant="secondary"
              icon={<Pencil size={13} />}
              onClick={() => {
                setEditing(detail.data ?? null);
                setFormOpen(true);
                setDetailId(null);
              }}
            >
              编辑特征
            </RoleButton>
          ) : undefined
        }
      >
        {detail.isLoading ? (
          <div className="text-small text-ink-3">加载中…</div>
        ) : detail.isError ? (
          <OpsErrorBanner error={detail.error} fallback="特征详情加载失败" onRetry={() => void detail.refetch()} />
        ) : detail.data ? (
          <EvidencePanel
            fields={detailFields}
            fieldColumns={2}
            sections={[
              {
                id: 'pattern',
                title: '匹配模式（pattern）',
                content: <CodeBlock code={detail.data.pattern ?? ''} language="text" highlight="none" maxHeight={220} wrap />,
              },
            ]}
          />
        ) : null}
      </Drawer>

      <AvSignatureModal
        open={formOpen}
        onOpenChange={(o) => {
          setFormOpen(o);
          if (!o) setEditing(null);
        }}
        signature={editing}
        onSaved={invalidate}
      />

      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleting(null);
        }}
        title="删除该自定义 AV 特征？"
        target={deleting ? `${deleting.signature_id} · ${deleting.name}` : ''}
        confirmLabel="删除特征"
        tone="danger"
        loading={deleteBusy}
        onConfirm={() => void confirmDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>特征将立即从 AV 检测引擎移除，删除后不可恢复；</li>
            <li>历史告警与文件扫描结果保留，但不再产生新的命中；</li>
            <li>仅自定义特征可删除，操作写入审计日志。</li>
          </ul>
        }
      />

      <ImportTextModal
        open={importOpen}
        onOpenChange={setImportOpen}
        title="导入 AV 特征（JSON）"
        description={'粘贴或选择 JSON 文件；支持特征数组或 {"rules":[…]} 结构。建议先「校验预览」。'}
        templateName="av-signatures-template.json"
        templateContent={AV_TEMPLATE}
        accept=".json,application/json"
        placeholder={'{\n  "rules": [ { "name": "…", "severity": "high", "match_type": "string", "pattern": "…" } ]\n}'}
        hint="每批最多 2000 条；内置特征不可被导入覆盖。"
        submitLabel="导入特征"
        onSubmit={runImport}
        onImported={(res) => {
          toast.success(`新增 ${res.created ?? 0} 条，更新 ${res.updated ?? 0} 条，跳过 ${res.skipped ?? 0} 条，失败 ${res.failed ?? 0} 条`, { title: 'AV 特征导入完成' });
          invalidate();
        }}
      />
      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除 AV 特征（${batch.count} 条）？`}
        target={batch.ids.length > 0 ? `特征 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">内置特征会自动跳过，仅删除自定义特征；删除后不可恢复并写入审计日志。</p>
      </ConfirmDialog>
    </div>
  );
}
