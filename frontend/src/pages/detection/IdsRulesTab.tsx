// 检测中心 · IDS 规则：列表筛选 / 启停 / 新建编辑 / 查看 / 删除 / 导入导出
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
import { EvidencePanel, KillChainRibbon, MitreBadge, SeverityBadge, killChainLabel } from '@/components/domain';
import { KILL_CHAIN_PHASES } from '@/components/domain/KillChainRibbon';
import { formatDateTime } from '@/lib/format';
import { asArray, asText } from '@/lib/arrays';
import { normalizeSeverity } from '@/components/domain/SeverityBadge';
import { ApiError, errorMessage } from '@/api/client';
import { detectionApi } from '@/api/ops/detection';
import { saveBlob } from '@/api/ops/download';
import { useListQuery } from '@/hooks/useListQuery';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, TagList, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { ImportTextModal, type ImportSummary } from '@/components/ops/ImportTextModal';
import type { IdsRule } from '@/types/ops';

const IDS_DEFAULTS = { q: '', severity: '', protocol: '', pattern_type: '', enabled: '', is_builtin: '' };
const IDS_SORT_MAP: Record<string, string> = {
  sid: 'sid',
  name: 'name',
  severity: 'severity',
  protocol: 'protocol',
  pattern_type: 'pattern_type',
  enabled: 'enabled',
  confidence: 'confidence',
  updated_at: 'updated_at',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const PROTOCOLS = ['any', 'http', 'dns', 'tls', 'generic'];
const PATTERN_TYPES: { value: string; label: string }[] = [
  { value: 'contains', label: '包含（contains）' },
  { value: 'regex', label: '正则（regex）' },
  { value: 'exact', label: '精确（exact）' },
  { value: 'prefix', label: '前缀（prefix）' },
  { value: 'suffix', label: '后缀（suffix）' },
];

const IDS_TEMPLATE = JSON.stringify(
  {
    rules: [
      {
        name: '示例：可疑 User-Agent 扫描器',
        description: '命中常见扫描器 User-Agent（示例规则，导入前请替换为真实检测内容）',
        category: 'web-attack',
        severity: 'medium',
        enabled: true,
        action: 'alert',
        protocol: 'http',
        pattern_type: 'contains',
        pattern: 'sqlmap',
        alert_type: 'web_scan',
        confidence: 70,
        mitre_tactic: 'reconnaissance',
        mitre_technique: 'T1595',
        kill_chain_phase: 'recon',
        tags: ['web', 'scanner'],
      },
    ],
  },
  null,
  2,
);

interface IdsFormState {
  name: string;
  description: string;
  category: string;
  severity: string;
  enabled: boolean;
  action: string;
  protocol: string;
  pattern_type: string;
  pattern: string;
  alert_type: string;
  confidence: string;
  cve: string;
  mitre_tactic: string;
  mitre_technique: string;
  kill_chain_phase: string;
  tags: string;
  references: string;
}

const EMPTY_FORM: IdsFormState = {
  name: '',
  description: '',
  category: 'generic',
  severity: 'medium',
  enabled: true,
  action: 'alert',
  protocol: 'http',
  pattern_type: 'contains',
  pattern: '',
  alert_type: '',
  confidence: '60',
  cve: '',
  mitre_tactic: '',
  mitre_technique: '',
  kill_chain_phase: '',
  tags: '',
  references: '',
};

function splitList(value: string): string[] {
  return value
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function IdsRuleModal({
  open,
  onOpenChange,
  rule,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  rule: IdsRule | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<IdsFormState>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const isEdit = Boolean(rule);
  const builtin = Boolean(rule?.is_builtin);

  useEffect(() => {
    if (!open) return;
    setErrors({});
    setServerError(null);
    if (rule) {
      setForm({
        name: rule.name,
        description: rule.description ?? '',
        category: rule.category ?? '',
        severity: rule.severity,
        enabled: rule.enabled,
        action: rule.action ?? 'alert',
        protocol: rule.protocol,
        pattern_type: rule.pattern_type,
        pattern: rule.pattern,
        alert_type: rule.alert_type ?? '',
        confidence: String(rule.confidence ?? 60),
        cve: rule.cve ?? '',
        mitre_tactic: rule.mitre_tactic ?? '',
        mitre_technique: rule.mitre_technique ?? '',
        kill_chain_phase: rule.kill_chain_phase ?? '',
        tags: (rule.tags ?? []).join(', '),
        references: (rule.references ?? []).join('\n'),
      });
    } else {
      setForm(EMPTY_FORM);
    }
  }, [open, rule]);

  const set = <K extends keyof IdsFormState>(key: K, value: IdsFormState[K]) => {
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
      if (!form.name.trim()) e.name = '请输入规则名称';
      if (!form.pattern.trim()) e.pattern = '请输入匹配模式（pattern）';
      if (form.pattern_type === 'regex' && form.pattern.trim()) {
        try {
          new RegExp(form.pattern);
        } catch (err) {
          e.pattern = `正则表达式无法编译：${err instanceof Error ? err.message : '语法错误'}`;
        }
      }
    }
    const conf = Number(form.confidence);
    if (form.confidence.trim() !== '' && (!Number.isFinite(conf) || conf < 0 || conf > 100)) {
      e.confidence = '置信度应为 0–100 的数字';
    }
    if (Object.keys(e).length > 0) {
      setErrors(e);
      return;
    }
    const payload: Record<string, unknown> = builtin
      ? { enabled: form.enabled, severity: form.severity, confidence: Number.isFinite(conf) ? conf : 60 }
      : {
          name: form.name.trim(),
          description: form.description.trim() || null,
          category: form.category.trim() || 'generic',
          severity: form.severity,
          enabled: form.enabled,
          action: form.action.trim() || 'alert',
          protocol: form.protocol,
          pattern_type: form.pattern_type,
          pattern: form.pattern,
          alert_type: form.alert_type.trim() || null,
          confidence: Number.isFinite(conf) ? conf : 60,
          cve: form.cve.trim() || null,
          mitre_tactic: form.mitre_tactic.trim() || null,
          mitre_technique: form.mitre_technique.trim() || null,
          kill_chain_phase: form.kill_chain_phase || null,
          tags: splitList(form.tags),
          references: form.references.split(/\n/).map((s) => s.trim()).filter(Boolean),
        };
    setSaving(true);
    setServerError(null);
    try {
      if (rule) await detectionApi.updateIdsRule(rule.id, payload);
      else await detectionApi.createIdsRule(payload);
      toast.success(rule ? `规则 SID ${rule.sid} 已更新` : 'IDS 规则已创建', { title: '保存成功' });
      onSaved();
      onOpenChange(false);
    } catch (err) {
      if (err instanceof ApiError) {
        const fe = err.fieldErrors;
        if (Object.keys(fe).length > 0) setErrors(fe);
        setServerError(errorMessage(err, '保存失败'));
      } else {
        setServerError(errorMessage(err, '保存失败'));
      }
    } finally {
      setSaving(false);
    }
  };

  const disabled = saving;

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!saving) onOpenChange(o);
      }}
      title={rule ? `编辑 IDS 规则 ${rule.sid}` : '新建 IDS 规则'}
      description={rule ? (builtin ? '内置规则：仅允许修改启用状态、严重级与置信度。' : '自定义规则：修改后立即生效于检测引擎。') : '规则 SID 由服务端自动分配。'}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={disabled}>
            取消
          </Button>
          <Button variant="primary" loading={saving} onClick={() => void submit()}>
            {rule ? '保存修改' : '创建规则'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {builtin ? <Banner tone="info">内置规则受保护：名称、模式、协议等字段不可变更，仅可调整启用状态、严重级与置信度。</Banner> : null}
        {serverError ? <Banner tone="danger">{serverError}</Banner> : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="规则名称" required htmlFor="ids-name" error={errors.name}>
            <Input id="ids-name" value={form.name} onChange={(e) => set('name', e.target.value)} invalid={Boolean(errors.name)} disabled={builtin || disabled} maxLength={255} placeholder="例如：可疑 SQL 注入探测" />
          </Field>
          <Field label="分类（category）" htmlFor="ids-category" error={errors.category} hint="服务端默认 generic">
            <Input id="ids-category" value={form.category} onChange={(e) => set('category', e.target.value)} disabled={builtin || disabled} placeholder="web-attack / malware / c2 …" />
          </Field>
        </div>
        {rule ? (
          <div className="flex flex-wrap gap-2">
            <Banner tone="info" inline>
              规则 SID：<span className="font-mono">{rule.sid}</span>
              {rule.version ? <span className="ml-3">版本：{String(rule.version)}</span> : null}
              {rule.source ? <span className="ml-3">来源：{rule.source}</span> : null}
            </Banner>
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="严重级" required htmlFor="ids-severity" error={errors.severity}>
            <Select id="ids-severity" value={form.severity} onChange={(e) => set('severity', e.target.value)} disabled={disabled}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="协议" required htmlFor="ids-protocol" error={errors.protocol}>
            <Select id="ids-protocol" value={form.protocol} onChange={(e) => set('protocol', e.target.value)} disabled={builtin || disabled}>
              {PROTOCOLS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="匹配方式" required htmlFor="ids-pattern-type" error={errors.pattern_type}>
            <Select id="ids-pattern-type" value={form.pattern_type} onChange={(e) => set('pattern_type', e.target.value)} disabled={builtin || disabled}>
              {PATTERN_TYPES.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="动作（action）" htmlFor="ids-action" error={errors.action} hint="默认 alert">
            <Input id="ids-action" value={form.action} onChange={(e) => set('action', e.target.value)} disabled={builtin || disabled} placeholder="alert" />
          </Field>
        </div>
        <Field
          label="匹配模式（pattern）"
          required
          htmlFor="ids-pattern"
          error={errors.pattern}
          hint={
            builtin
              ? '内置规则模式不可修改'
              : form.pattern_type === 'regex'
                ? 'Python 正则语法（服务端校验能否编译），最长 8192 字符'
                : '按所选匹配方式在协议载荷 / 规范化字段中匹配，最长 8192 字符'
          }
        >
          <Textarea id="ids-pattern" rows={3} value={form.pattern} onChange={(e) => set('pattern', e.target.value)} invalid={Boolean(errors.pattern)} disabled={builtin || disabled} className="font-mono text-[12px]" spellCheck={false} placeholder="例如：union select 或 (?i)sqlmap" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="置信度（0–100）" htmlFor="ids-confidence" error={errors.confidence}>
            <Input id="ids-confidence" type="number" min={0} max={100} step={1} value={form.confidence} onChange={(e) => set('confidence', e.target.value)} invalid={Boolean(errors.confidence)} disabled={disabled} />
          </Field>
          <Field label="告警类型（alert_type）" htmlFor="ids-alert-type" error={errors.alert_type}>
            <Input id="ids-alert-type" value={form.alert_type} onChange={(e) => set('alert_type', e.target.value)} disabled={builtin || disabled} placeholder="web_attack / c2 …" />
          </Field>
          <Field label="CVE" htmlFor="ids-cve" error={errors.cve}>
            <Input id="ids-cve" value={form.cve} onChange={(e) => set('cve', e.target.value)} disabled={builtin || disabled} placeholder="CVE-2024-XXXX" />
          </Field>
          <Field label="MITRE 战术（tactic）" htmlFor="ids-tactic" error={errors.mitre_tactic}>
            <Input id="ids-tactic" value={form.mitre_tactic} onChange={(e) => set('mitre_tactic', e.target.value)} disabled={builtin || disabled} placeholder="initial_access" />
          </Field>
          <Field label="MITRE 技术（technique）" htmlFor="ids-technique" error={errors.mitre_technique}>
            <Input id="ids-technique" value={form.mitre_technique} onChange={(e) => set('mitre_technique', e.target.value)} disabled={builtin || disabled} placeholder="T1190" />
          </Field>
          <Field label="杀伤链阶段" htmlFor="ids-killchain" error={errors.kill_chain_phase}>
            <Select id="ids-killchain" value={form.kill_chain_phase} onChange={(e) => set('kill_chain_phase', e.target.value)} disabled={builtin || disabled}>
              <option value="">（不指定）</option>
              {KILL_CHAIN_PHASES.map((p) => (
                <option key={p.key} value={p.key}>
                  {p.label}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="标签（逗号分隔）" htmlFor="ids-tags">
            <Input id="ids-tags" value={form.tags} onChange={(e) => set('tags', e.target.value)} disabled={builtin || disabled} placeholder="web, scanner" />
          </Field>
          <div className="flex items-end pb-1.5">
            <Switch checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} label="启用该规则" disabled={disabled} />
          </div>
        </div>
        <Field label="参考链接（每行一个）" htmlFor="ids-refs">
          <Textarea id="ids-refs" rows={2} value={form.references} onChange={(e) => set('references', e.target.value)} disabled={builtin || disabled} className="font-mono text-[12px]" placeholder="https://…" />
        </Field>
        <Field label="规则描述" htmlFor="ids-desc">
          <Textarea id="ids-desc" rows={3} value={form.description} onChange={(e) => set('description', e.target.value)} disabled={builtin || disabled} placeholder="规则用途、检测逻辑与误报说明…" />
        </Field>
      </div>
    </Modal>
  );
}

export function IdsRulesTab() {
  const { canWrite, isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const LQ = useListQuery(IDS_DEFAULTS, { defaultSort: 'sid', sortFieldMap: IDS_SORT_MAP });

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<IdsRule | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [deleting, setDeleting] = useState<IdsRule | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => detectionApi.batchDeleteIdsRules(ids),
    onDeleted: () => invalidate(),
    entityLabel: 'IDS 规则',
  });
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [exporting, setExporting] = useState(false);

  const query = useQuery({
    queryKey: ['ops', 'detection', 'ids', LQ.query],
    queryFn: () => detectionApi.listIdsRules(LQ.query),
    placeholderData: keepPreviousData,
  });

  const detail = useQuery({
    queryKey: ['ops', 'detection', 'ids', 'detail', detailId],
    queryFn: () => detectionApi.getIdsRule(detailId as number),
    enabled: detailId != null,
    staleTime: 5_000,
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'detection'] });
  };

  const toggleEnabled = async (rule: IdsRule, enabled: boolean) => {
    setTogglingId(rule.id);
    try {
      await detectionApi.updateIdsRule(rule.id, { enabled });
      toast.success(`规则 SID ${rule.sid} 已${enabled ? '启用' : '停用'}`);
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
      await detectionApi.deleteIdsRule(deleting.id);
      toast.success(`规则 SID ${deleting.sid} 已删除`);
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
      const res = await detectionApi.exportIdsRules();
      const items = res.items ?? [];
      const payload = JSON.stringify({ rules: items }, null, 2);
      saveBlob(new Blob([payload], { type: 'application/json;charset=utf-8' }), `ids-rules-${new Date().toISOString().slice(0, 10)}.json`);
      toast.success(`已导出 ${items.length} 条 IDS 规则`, { title: '导出成功' });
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
      throw new Error('导入内容必须是规则数组，或形如 {"rules":[...]} 的 JSON 对象');
    }
    return detectionApi.importIdsRules({ rules, mode, dry_run: dryRun });
  };

  const rows = asArray<IdsRule>(query.data?.items);
  const columns: DataTableColumn<IdsRule>[] = [
    { id: 'sid', header: 'SID', accessor: 'sid', sortable: true, width: '108px', cell: (r) => <span className="font-mono text-cyan-400">{r.sid}</span> },
    {
      id: 'name',
      header: '规则',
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
    { id: 'severity', header: '严重级', accessor: 'severity', sortable: true, width: '84px', cell: (r) => <SeverityBadge severity={normalizeSeverity(r.severity)} size="sm" /> },
    { id: 'protocol', header: '协议', accessor: 'protocol', sortable: true, width: '84px', cell: (r) => <span className="font-mono text-ink-2">{r.protocol}</span> },
    {
      id: 'pattern',
      header: '匹配方式 / 模式',
      cell: (r) => {
        const pattern = asText(r.pattern);
        return (
        <div className="min-w-0 max-w-[280px]">
          <span className="rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[11px] text-cyan-400">{r.pattern_type}</span>
          <span className="ml-1.5 font-mono text-[11px] text-ink-2" title={pattern || undefined}>
            {!pattern ? '—' : pattern.length > 40 ? `${pattern.slice(0, 40)}…` : pattern}
          </span>
        </div>
        );
      },
    },
    { id: 'category', header: '分类', accessor: 'category', width: '104px', cell: (r) => <span className="text-ink-2">{r.category || '—'}</span> },
    {
      id: 'enabled',
      header: '启用',
      accessor: 'enabled',
      sortable: true,
      width: '72px',
      cell: (r) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Switch
            checked={r.enabled}
            disabled={!canWrite || togglingId === r.id}
            onCheckedChange={(v) => void toggleEnabled(r, v)}
            aria-label={`${r.enabled ? '停用' : '启用'}规则 ${r.sid}`}
          />
        </span>
      ),
    },
    { id: 'confidence', header: '置信度', accessor: 'confidence', sortable: true, width: '80px', align: 'right', cell: (r) => <span className="tj-nums font-mono text-ink-2">{r.confidence != null ? `${r.confidence}` : '—'}</span> },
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
            aria-label={`编辑规则 ${r.sid}`}
          >
            {r.is_builtin ? '调整' : '编辑'}
          </RoleButton>
          {isAdmin && !r.is_builtin ? (
            <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} className="text-cinnabar-400 hover:text-cinnabar-400" onClick={() => setDeleting(r)} aria-label={`删除规则 ${r.sid}`}>
              删除
            </Button>
          ) : null}
        </div>
      ),
    },
  ];

  const detailFields: DescriptionItem[] = detail.data
    ? [
        { label: 'SID', value: detail.data.sid, mono: true, copyable: true },
        { label: '名称', value: detail.data.name },
        { label: '严重级', value: <SeverityBadge severity={normalizeSeverity(detail.data.severity)} size="sm" /> },
        { label: '启用状态', value: detail.data.enabled ? '已启用' : '已停用' },
        { label: '协议', value: detail.data.protocol, mono: true },
        { label: '匹配方式', value: asText(detail.data.pattern_type) || <Dash />, mono: true },
        { label: '动作', value: detail.data.action || 'alert', mono: true },
        { label: '分类', value: detail.data.category || <Dash /> },
        { label: '置信度', value: detail.data.confidence != null ? String(detail.data.confidence) : <Dash /> },
        { label: '告警类型', value: detail.data.alert_type || <Dash /> },
        { label: 'CVE', value: detail.data.cve || <Dash />, mono: true },
        { label: 'MITRE', value: <MitreBadge tactic={detail.data.mitre_tactic ?? undefined} technique={detail.data.mitre_technique ?? undefined} compact /> },
        { label: '杀伤链阶段', value: detail.data.kill_chain_phase ? killChainLabel(detail.data.kill_chain_phase) : <Dash /> },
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
            共 <span className="tj-nums font-mono text-ink-1">{query.data?.total ?? '—'}</span> 条规则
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
              新建规则
            </RoleButton>
          </>
        }
      >
        <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索 SID / 名称 / 模式…" />
        <Select aria-label="严重级筛选" className="w-[112px]" value={LQ.filters.severity} onChange={(e) => LQ.setFilter('severity', e.target.value)}>
          <option value="">全部严重级</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>
        <Select aria-label="协议筛选" className="w-[104px]" value={LQ.filters.protocol} onChange={(e) => LQ.setFilter('protocol', e.target.value)}>
          <option value="">全部协议</option>
          {PROTOCOLS.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </Select>
        <Select aria-label="匹配方式筛选" className="w-[128px]" value={LQ.filters.pattern_type} onChange={(e) => LQ.setFilter('pattern_type', e.target.value)}>
          <option value="">全部匹配方式</option>
          {PATTERN_TYPES.map((p) => (
            <option key={p.value} value={p.value}>
              {p.label}
            </option>
          ))}
        </Select>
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
          {canWrite ? '提示：内置规则仅可调整启用状态、严重级与置信度；删除自定义规则需要管理员权限。' : '当前为只读角色：可查看、筛选与导出规则，编辑/导入/删除需分析员或管理员权限。'}
        </div>
      ) : null}

      <BatchDeleteBar
        count={batch.count}
        entityLabel="IDS 规则"
        minRole="analyst"
        busy={batch.busy}
        deniedTip="批量删除 IDS 规则需要分析员及以上权限"
        onDelete={batch.ask}
        onClear={batch.clear}
      />
      <DataTable<IdsRule>
        columns={columns}
        data={rows}
        rowKey={(r) => String(r.id)}
        selectedKeys={batch.selected}
        onSelectionChange={batch.setSelected}
        loading={query.isLoading}
        error={query.isError ? errorMessage(query.error, 'IDS 规则加载失败') : null}
        onRetry={() => void query.refetch()}
        emptyTitle={LQ.activeCount > 0 ? '没有符合筛选条件的规则' : '暂无 IDS 规则'}
        emptyDescription={LQ.activeCount > 0 ? '尝试调整或重置筛选条件。' : '可新建规则，或通过「导入」载入 JSON 规则集。'}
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
        onSortingChange={LQ.makeSortHandler(IDS_SORT_MAP)}
        activeKey={detailId != null ? String(detailId) : null}
        onRowClick={(r) => setDetailId(r.id)}
      />

      <Drawer
        open={detailId != null}
        onOpenChange={(o) => {
          if (!o) setDetailId(null);
        }}
        title={detail.data ? `规则详情 · SID ${detail.data.sid}` : '规则详情'}
        description="IDS 规则定义与元数据"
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
              编辑规则
            </RoleButton>
          ) : undefined
        }
      >
        {detail.isLoading ? (
          <div className="text-small text-ink-3">加载中…</div>
        ) : detail.isError ? (
          <OpsErrorBanner error={detail.error} fallback="规则详情加载失败" onRetry={() => void detail.refetch()} />
        ) : detail.data ? (
          <EvidencePanel
            fields={detailFields}
            fieldColumns={2}
            sections={[
              {
                id: 'pattern',
                title: '匹配模式（pattern）',
                content: <CodeBlock code={asText(detail.data.pattern)} language="text" highlight="none" maxHeight={220} wrap />,
              },
              ...(detail.data.mitre_tactic || detail.data.kill_chain_phase
                ? [
                    {
                      id: 'chain',
                      title: '攻击阶段映射',
                      content: (
                        <div className="space-y-2">
                          <KillChainRibbon phases={detail.data.kill_chain_phase ? [detail.data.kill_chain_phase] : []} compact />
                          <div className="flex flex-wrap gap-2">
                            <MitreBadge tactic={detail.data.mitre_tactic ?? undefined} technique={detail.data.mitre_technique ?? undefined} />
                          </div>
                        </div>
                      ),
                    },
                  ]
                : []),
              ...((detail.data.references ?? []).length > 0
                ? [
                    {
                      id: 'refs',
                      title: '参考链接',
                      content: (
                        <ul className="space-y-1">
                          {(detail.data.references ?? []).map((ref) => (
                            <li key={ref} className="break-all font-mono text-caption text-cyan-400">
                              {ref}
                            </li>
                          ))}
                        </ul>
                      ),
                    },
                  ]
                : []),
            ]}
          />
        ) : null}
      </Drawer>

      <IdsRuleModal
        open={formOpen}
        onOpenChange={(o) => {
          setFormOpen(o);
          if (!o) setEditing(null);
        }}
        rule={editing}
        onSaved={invalidate}
      />

      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleting(null);
        }}
        title="删除该自定义 IDS 规则？"
        target={deleting ? `SID ${deleting.sid} · ${deleting.name}` : ''}
        confirmLabel="删除规则"
        tone="danger"
        loading={deleteBusy}
        onConfirm={() => void confirmDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>规则将立即从 IDS 检测引擎移除，删除后不可恢复；</li>
            <li>历史告警保留，但不再产生新的命中；</li>
            <li>仅自定义规则可删除，操作写入审计日志。</li>
          </ul>
        }
      />

      <ImportTextModal
        open={importOpen}
        onOpenChange={setImportOpen}
        title="导入 IDS 规则（JSON）"
        description={'粘贴或选择 JSON 文件；支持规则数组或 {"rules":[…]} 结构。建议先「校验预览」。'}
        templateName="ids-rules-template.json"
        templateContent={IDS_TEMPLATE}
        accept=".json,application/json"
        placeholder={'{\n  "rules": [ { "name": "…", "severity": "high", "protocol": "http", "pattern_type": "contains", "pattern": "…" } ]\n}'}
        hint="每批最多 2000 条；内置规则不可被导入覆盖。"
        submitLabel="导入规则"
        onSubmit={runImport}
        onImported={(res) => {
          toast.success(`新增 ${res.created ?? 0} 条，更新 ${res.updated ?? 0} 条，跳过 ${res.skipped ?? 0} 条，失败 ${res.failed ?? 0} 条`, { title: 'IDS 规则导入完成' });
          invalidate();
        }}
      />
      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除 IDS 规则（${batch.count} 条）？`}
        target={batch.ids.length > 0 ? `规则 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">内置规则会自动跳过，仅删除自定义规则；删除后不可恢复并写入审计日志。</p>
      </ConfirmDialog>
    </div>
  );
}
