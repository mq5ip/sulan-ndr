// 资产中心：统计 / 列表 / 资产台账维护 / 导入导出向导 / 被动发现候选
import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Download,
  FileUp,
  MonitorSmartphone,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  DataTable,
  Field,
  FilterBar,
  Input,
  Modal,
  Radio,
  Select,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, RiskScore, SectionCard, SeverityBadge, StatCard } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useTabParam } from '@/hooks/useUrlParam';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { assetsApi } from '@/api/ops/assets';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { AssetImportModal } from '@/components/ops/AssetImportModal';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import type { AssetRecord, AssetSubnetBatchResult, DiscoveryCandidate } from '@/types/ops';
import { previewSubnet } from './subnet';

const ASSET_DEFAULTS = { q: '', status: '', is_internal: '', device_type: '', importance: '', risk_level: '' };

const ASSET_SORT_MAP: Record<string, string> = {
  ip: 'ip',
  hostname: 'hostname',
  risk_score: 'risk_score',
  alert_count: 'alert_count',
  last_seen: 'last_seen',
};

const DEVICE_TYPES = ['server', 'workstation', 'network_device', 'security_device', 'iot', 'printer', 'unknown'];
const DEVICE_TYPE_LABEL: Record<string, string> = {
  server: '服务器',
  workstation: '工作站',
  network_device: '网络设备',
  security_device: '安全设备',
  iot: '物联网设备',
  printer: '打印设备',
  unknown: '未知',
};
const IMPORTANCE_OPTIONS = [
  { value: 'critical', label: '核心（critical）' },
  { value: 'high', label: '重要（high）' },
  { value: 'medium', label: '一般（medium）' },
  { value: 'low', label: '低（low）' },
];
const ASSET_STATUS_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'discovered', label: '已发现' },
  { value: 'confirmed', label: '已确认' },
  { value: 'ignored', label: '已忽略' },
  { value: 'merged', label: '已合并' },
];
const ASSET_STATUS_LABEL: Record<string, string> = { discovered: '已发现', confirmed: '已确认', ignored: '已忽略', merged: '已合并' };
const RISK_LEVEL_OPTIONS = [
  { value: '', label: '全部风险等级' },
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高' },
  { value: 'medium', label: '中' },
  { value: 'low', label: '低' },
  { value: 'info', label: '信息' },
];

function deviceTypeLabel(t?: string | null): string {
  if (!t) return '—';
  return DEVICE_TYPE_LABEL[t] ?? t;
}

function importanceTone(v?: string | null): 'cinnabar' | 'orange' | 'gold' | 'neutral' {
  switch (v) {
    case 'critical':
      return 'cinnabar';
    case 'high':
      return 'orange';
    case 'medium':
      return 'gold';
    default:
      return 'neutral';
  }
}

function assetStatusTone(v?: string | null): 'cyan' | 'ok' | 'neutral' | 'gold' {
  switch (v) {
    case 'confirmed':
      return 'ok';
    case 'discovered':
      return 'cyan';
    case 'merged':
      return 'gold';
    default:
      return 'neutral';
  }
}

function isValidIp(v: string): boolean {
  if (!/^(\d{1,3})(\.\d{1,3}){3}$/.test(v)) return false;
  return v.split('.').every((p) => Number(p) >= 0 && Number(p) <= 255);
}

interface AssetForm {
  ip: string;
  mac: string;
  hostname: string;
  os_guess: string;
  device_type: string;
  vendor: string;
  model: string;
  importance: string;
  owner: string;
  department: string;
  group_name: string;
  tags: string;
  is_internal: boolean;
  notes: string;
  status: string;
}

const EMPTY_FORM: AssetForm = {
  ip: '',
  mac: '',
  hostname: '',
  os_guess: '',
  device_type: 'unknown',
  vendor: '',
  model: '',
  importance: 'medium',
  owner: '',
  department: '',
  group_name: '',
  tags: '',
  is_internal: true,
  notes: '',
  status: 'discovered',
};

function formFromAsset(a: AssetRecord): AssetForm {
  return {
    ip: a.ip ?? '',
    mac: a.mac ?? '',
    hostname: a.hostname ?? '',
    os_guess: a.os_guess ?? '',
    device_type: a.device_type ?? 'unknown',
    vendor: a.vendor ?? '',
    model: a.model ?? '',
    importance: a.importance ?? 'medium',
    owner: a.owner ?? '',
    department: a.department ?? '',
    group_name: a.group_name ?? '',
    tags: (a.tags ?? []).join(', '),
    is_internal: a.is_internal !== false,
    notes: a.notes ?? '',
    status: a.status ?? 'discovered',
  };
}

// 网段批量结果字段可能缺失或被裁剪，展示前统一归一化
function safeCount(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0;
}

function safeIpList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
}

// ---------- 资产编辑弹窗 ----------
export function AssetFormModal({
  open,
  onOpenChange,
  asset,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  asset: AssetRecord | null;
  onSaved: () => void;
}) {
  const [form, setForm] = useState<AssetForm>(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [inited, setInited] = useState(false);
  const [mode, setMode] = useState<'single' | 'subnet'>('single');
  const [cidr, setCidr] = useState('');
  const [batchResult, setBatchResult] = useState<AssetSubnetBatchResult | null>(null);
  const subnetMode = !asset && mode === 'subnet';
  const subnetPreview = useMemo(() => (subnetMode && cidr.trim() ? previewSubnet(cidr) : null), [subnetMode, cidr]);

  // 打开时重置表单
  if (open && !inited) {
    setInited(true);
    setForm(asset ? formFromAsset(asset) : EMPTY_FORM);
    setErrors({});
    setSubmitError(null);
    setMode('single');
    setCidr('');
    setBatchResult(null);
  }
  if (!open && inited) setInited(false);

  const set = <K extends keyof AssetForm>(k: K, v: AssetForm[K]) => {
    setForm((f) => ({ ...f, [k]: v }));
    if (batchResult) setBatchResult(null);
  };
  const switchMode = (next: 'single' | 'subnet') => {
    if (next === mode) return;
    setMode(next);
    setErrors({});
    setSubmitError(null);
    setBatchResult(null);
  };
  const changeCidr = (value: string) => {
    setCidr(value);
    setBatchResult(null);
    if (errors.cidr) {
      setErrors((prev) => {
        const next = { ...prev };
        delete next.cidr;
        return next;
      });
    }
  };

  const submit = async () => {
    const fe: Record<string, string> = {};
    const ip = form.ip.trim();
    const isSubnet = !asset && mode === 'subnet';
    const cidrText = cidr.trim();
    if (isSubnet) {
      if (!cidrText) {
        fe.cidr = '请输入 IP 网段（CIDR），例如 192.168.10.0/24';
      } else {
        const preview = previewSubnet(cidrText);
        if (!preview.ok) fe.cidr = preview.error;
        else if (preview.tooMany) fe.cidr = preview.message;
      }
    } else if (!ip) {
      fe.ip = 'IP 地址必填';
    } else if (!isValidIp(ip)) {
      fe.ip = '请输入合法的 IPv4 地址';
    }
    const mac = form.mac.trim();
    if (!isSubnet && mac && !/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(mac)) fe.mac = 'MAC 格式应类似 00:1A:2B:3C:4D:5E';
    setErrors(fe);
    if (Object.keys(fe).length > 0) return;

    const payload: Record<string, unknown> = {
      mac: mac || null,
      hostname: form.hostname.trim() || null,
      os_guess: form.os_guess.trim() || null,
      device_type: form.device_type,
      vendor: form.vendor.trim() || null,
      model: form.model.trim() || null,
      importance: form.importance,
      owner: form.owner.trim() || null,
      department: form.department.trim() || null,
      group_name: form.group_name.trim() || null,
      tags: form.tags.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
      is_internal: form.is_internal,
      notes: form.notes.trim() || null,
      status: form.status,
    };

    if (isSubnet) {
      // MAC 是单机标识，网段批量模式不提交，避免把同一 MAC 复制到整个网段
      delete payload.mac;
      setSaving(true);
      setSubmitError(null);
      setBatchResult(null);
      try {
        const res = await assetsApi.batchSubnet({ ...payload, cidr: cidrText });
        setBatchResult(res ?? {});
        onSaved();
        toast.success(`已创建 ${safeCount(res?.created_count)} 个资产，跳过 ${safeCount(res?.skipped_existing)} 个已存在 IP`, { title: '网段添加完成' });
      } catch (err) {
        if (err instanceof ApiError && Object.keys(err.fieldErrors).length > 0) setErrors(err.fieldErrors);
        setSubmitError(errorMessage(err, '按网段添加资产失败'));
      } finally {
        setSaving(false);
      }
      return;
    }

    if (!asset) payload.ip = ip;

    setSaving(true);
    setSubmitError(null);
    try {
      if (asset) {
        await assetsApi.update(asset.id, payload);
        toast.success(`资产 ${ip} 已更新`, { title: '保存成功' });
      } else {
        await assetsApi.create(payload);
        toast.success(`资产 ${ip} 已创建`, { title: '创建成功' });
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      if (err instanceof ApiError) {
        if (Object.keys(err.fieldErrors).length > 0) setErrors(err.fieldErrors);
        if (err.status === 409) {
          const eid = (err.details as { existing_id?: number } | null)?.existing_id;
          setSubmitError(`该 IP 已存在资产${eid != null ? `（#${eid}）` : ''}，请直接编辑已有资产。`);
          return;
        }
      }
      setSubmitError(errorMessage(err, asset ? '更新资产失败' : '创建资产失败'));
    } finally {
      setSaving(false);
    }
  };

  const resultCreated = batchResult ? safeCount(batchResult.created_count) : 0;
  const resultSkipped = batchResult ? safeCount(batchResult.skipped_existing) : 0;
  const resultSkippedIps = batchResult ? safeIpList(batchResult.skipped_ips) : [];
  const previewText = subnetPreview ? (subnetPreview.ok ? subnetPreview.message : subnetPreview.error) : null;
  const showPreview = Boolean(previewText) && !errors.cidr;

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!saving) onOpenChange(o);
      }}
      title={asset ? `编辑资产 · ${asset.ip}` : '新增资产'}
      description={
        asset
          ? 'IP 地址为资产唯一标识，创建后不可修改；其余属性可随时维护。'
          : subnetMode
            ? '按 CIDR 展开主机地址批量登记到台账；网络地址/广播地址自动排除，已有 IP 自动跳过。'
            : '手工登记一个资产到台账；被动发现与导入也会自动补充资产。'
      }
      size="lg"
      footer={
        <>
          <Button variant="ghost" size="md" onClick={() => onOpenChange(false)} disabled={saving}>
            {batchResult ? '完成' : '取消'}
          </Button>
          {batchResult ? null : (
            <Button variant="primary" size="md" loading={saving} onClick={() => void submit()}>
              {asset ? '保存修改' : '创建资产'}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        {submitError ? <Banner tone="danger">{submitError}</Banner> : null}
        {!asset ? (
          <Field label="添加方式">
            <div className="flex flex-wrap items-center gap-4" role="radiogroup" aria-label="添加方式">
              <Radio name="asset-create-mode" value="single" checked={mode === 'single'} onChange={() => switchMode('single')} label="单个 IP" disabled={saving} />
              <Radio name="asset-create-mode" value="subnet" checked={mode === 'subnet'} onChange={() => switchMode('subnet')} label="IP 网段" disabled={saving} />
            </div>
          </Field>
        ) : null}
        {showPreview ? (
          <div data-testid="asset-cidr-preview">
            <Banner tone={subnetPreview && subnetPreview.ok && !subnetPreview.tooMany ? 'info' : 'warn'}>{previewText}</Banner>
          </div>
        ) : null}
        {batchResult ? (
          <div data-testid="asset-subnet-result">
            <Banner tone="info" title="网段添加完成">
              <span>已创建 {resultCreated} 个资产，跳过 {resultSkipped} 个已存在 IP。</span>
              {resultSkippedIps.length > 0 ? (
                <span className="block">
                  跳过的 IP：{resultSkippedIps.slice(0, 20).join('、')}
                  {resultSkippedIps.length > 20 ? ' 等' : ''}
                </span>
              ) : null}
            </Banner>
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-3">
          {subnetMode ? (
            <Field
              label="IP 网段（CIDR）"
              htmlFor="asset-cidr"
              required
              error={errors.cidr}
              hint="例如 192.168.10.0/24；自动排除网络地址/广播地址，已有 IP 会跳过且不覆盖"
            >
              <Input id="asset-cidr" value={cidr} onChange={(e) => changeCidr(e.target.value)} placeholder="192.168.10.0/24" invalid={Boolean(errors.cidr)} disabled={saving} />
            </Field>
          ) : (
            <Field label="IP 地址" htmlFor="asset-ip" required error={errors.ip} hint={asset ? '创建后不可修改' : undefined}>
              <Input id="asset-ip" value={form.ip} onChange={(e) => set('ip', e.target.value)} disabled={Boolean(asset)} placeholder="10.20.1.10" invalid={Boolean(errors.ip)} />
            </Field>
          )}
          {subnetMode ? null : (
            <Field label="MAC 地址" htmlFor="asset-mac" error={errors.mac}>
              <Input id="asset-mac" value={form.mac} onChange={(e) => set('mac', e.target.value)} placeholder="00:1A:2B:3C:4D:5E" invalid={Boolean(errors.mac)} />
            </Field>
          )}
          <Field label="主机名" htmlFor="asset-hostname" error={errors.hostname}>
            <Input id="asset-hostname" value={form.hostname} onChange={(e) => set('hostname', e.target.value)} placeholder="web-01" invalid={Boolean(errors.hostname)} />
          </Field>
          <Field label="设备类型" htmlFor="asset-device-type">
            <Select id="asset-device-type" value={form.device_type} onChange={(e) => set('device_type', e.target.value)}>
              {DEVICE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {DEVICE_TYPE_LABEL[t]}（{t}）
                </option>
              ))}
            </Select>
          </Field>
          <Field label="重要性" htmlFor="asset-importance">
            <Select id="asset-importance" value={form.importance} onChange={(e) => set('importance', e.target.value)}>
              {IMPORTANCE_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="台账状态" htmlFor="asset-status">
            <Select id="asset-status" value={form.status} onChange={(e) => set('status', e.target.value)}>
              {ASSET_STATUS_OPTIONS.filter((o) => o.value !== '').map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="操作系统（推断）" htmlFor="asset-os" error={errors.os_guess}>
            <Input id="asset-os" value={form.os_guess} onChange={(e) => set('os_guess', e.target.value)} placeholder="Ubuntu 22.04" invalid={Boolean(errors.os_guess)} />
          </Field>
          <Field label="厂商" htmlFor="asset-vendor" error={errors.vendor}>
            <Input id="asset-vendor" value={form.vendor} onChange={(e) => set('vendor', e.target.value)} placeholder="Dell / 华为 / 深信服" invalid={Boolean(errors.vendor)} />
          </Field>
          <Field label="型号" htmlFor="asset-model" error={errors.model}>
            <Input id="asset-model" value={form.model} onChange={(e) => set('model', e.target.value)} placeholder="PowerEdge R740" invalid={Boolean(errors.model)} />
          </Field>
          <Field label="负责人" htmlFor="asset-owner" error={errors.owner}>
            <Input id="asset-owner" value={form.owner} onChange={(e) => set('owner', e.target.value)} placeholder="张三" invalid={Boolean(errors.owner)} />
          </Field>
          <Field label="部门" htmlFor="asset-dept" error={errors.department}>
            <Input id="asset-dept" value={form.department} onChange={(e) => set('department', e.target.value)} placeholder="运维部" invalid={Boolean(errors.department)} />
          </Field>
          <Field label="业务分组" htmlFor="asset-group" error={errors.group_name}>
            <Input id="asset-group" value={form.group_name} onChange={(e) => set('group_name', e.target.value)} placeholder="核心业务" invalid={Boolean(errors.group_name)} />
          </Field>
          <Field label="标签" htmlFor="asset-tags" hint="逗号分隔" className="sm:col-span-2">
            <Input id="asset-tags" value={form.tags} onChange={(e) => set('tags', e.target.value)} placeholder="web, prod" />
          </Field>
          <Field label="网络位置" hint="内网 / 外网属性，影响外部暴露面统计">
            <div className="flex h-8 items-center gap-2">
              <Switch checked={form.is_internal} onCheckedChange={(v) => set('is_internal', v)} label="内网资产" />
              <span className="text-small text-ink-2">{form.is_internal ? '内网资产' : '外网资产'}</span>
            </div>
          </Field>
          <Field label="备注" htmlFor="asset-notes" className="sm:col-span-3">
            <Textarea id="asset-notes" rows={2} value={form.notes} onChange={(e) => set('notes', e.target.value)} placeholder="补充说明，例如业务用途、责任人变更记录…" />
          </Field>
        </div>
      </div>
    </Modal>
  );
}

// ---------- 被动发现候选 ----------
function DiscoveryTab() {
  const qc = useQueryClient();
  const { canWrite } = useOpsRole();
  const [status, setStatus] = useState('pending');
  const [source, setSource] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [q, setQ] = useState('');
  const qDeb = useDebouncedValue(q, 350);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runNotice, setRunNotice] = useState<string | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<DiscoveryCandidate | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [ignoreTarget, setIgnoreTarget] = useState<DiscoveryCandidate | null>(null);
  const [ignoreReason, setIgnoreReason] = useState('');
  const [ignoreBusy, setIgnoreBusy] = useState(false);
  const [ignoreError, setIgnoreError] = useState<string | null>(null);

  const params = { status: status || undefined, source: source || undefined, q: qDeb || undefined, page, page_size: pageSize };
  const query = useQuery({
    queryKey: ['ops', 'assets', 'candidates', params],
    queryFn: () => assetsApi.candidates(params),
    placeholderData: (prev) => prev,
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'assets'] });
  };

  const runDiscovery = async () => {
    setRunning(true);
    setRunError(null);
    setRunNotice(null);
    try {
      const res = (await assetsApi.runDiscovery({ lookback_hours: 24 })) as Record<string, unknown>;
      const parts: string[] = [];
      if (res && typeof res === 'object') {
        for (const k of ['total', 'scanned', 'created', 'updated', 'candidates_created', 'candidates', 'flows_scanned', 'logs_scanned', 'duration_ms', 'status']) {
          if (k in res) parts.push(`${k}=${typeof res[k] === 'object' ? JSON.stringify(res[k]) : String(res[k])}`);
        }
      }
      setRunNotice(parts.length > 0 ? `发现任务已执行：${parts.join('，')}` : '发现任务已提交执行');
      toast.success('被动发现任务已执行');
      invalidate();
    } catch (err) {
      setRunError(errorMessage(err, '执行被动发现失败'));
    } finally {
      setRunning(false);
    }
  };

  const doConfirm = async () => {
    if (!confirmTarget) return;
    setConfirmBusy(true);
    setConfirmError(null);
    try {
      const res = await assetsApi.confirmCandidate(confirmTarget.id, {});
      toast.success(res.merged ? `候选资产 ${confirmTarget.ip ?? ''} 已合并到已有资产` : `候选资产 ${confirmTarget.ip ?? ''} 已确认为正式资产`, { title: '确认成功' });
      setConfirmTarget(null);
      invalidate();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const eid = (err.details as { existing_asset_id?: number } | null)?.existing_asset_id;
        setConfirmError(`该 IP 已存在资产${eid != null ? `（#${eid}）` : ''}，请改由资产台账管理或合并。`);
      } else {
        setConfirmError(errorMessage(err, '确认候选失败'));
      }
    } finally {
      setConfirmBusy(false);
    }
  };

  const doIgnore = async () => {
    if (!ignoreTarget) return;
    setIgnoreBusy(true);
    setIgnoreError(null);
    try {
      await assetsApi.ignoreCandidate(ignoreTarget.id, { reason: ignoreReason.trim() || undefined });
      toast.success('候选资产已忽略');
      setIgnoreTarget(null);
      invalidate();
    } catch (err) {
      setIgnoreError(errorMessage(err, '忽略候选失败'));
    } finally {
      setIgnoreBusy(false);
    }
  };

  const columns: DataTableColumn<DiscoveryCandidate>[] = [
    {
      id: 'ip',
      header: 'IP / 主机',
      cell: (r) => (
        <div>
          <div className="font-mono text-ink-1">{r.ip ?? '—'}</div>
          <div className="text-caption text-ink-3">
            {[r.hostname, r.mac].filter(Boolean).join(' · ') || '—'}
          </div>
        </div>
      ),
    },
    { id: 'source', header: '发现来源', width: '120px', cell: (r) => (r.source ? <Tag tone="outline">{r.source}</Tag> : <Dash />) },
    {
      id: 'status',
      header: '状态',
      width: '92px',
      cell: (r) => <Tag tone={r.status === 'pending' ? 'gold' : r.status === 'confirmed' ? 'ok' : 'neutral'}>{r.status === 'pending' ? '待确认' : r.status === 'confirmed' ? '已确认' : r.status === 'ignored' ? '已忽略' : r.status ?? '—'}</Tag>,
    },
    { id: 'seen_count', header: '出现次数', width: '88px', align: 'right', cell: (r) => (r.seen_count != null ? <span className="font-mono text-ink-2">{r.seen_count}</span> : <Dash />) },
    {
      id: 'suggested',
      header: '推断属性',
      cell: (r) => {
        const s = r.suggested_fields;
        if (!s || typeof s !== 'object' || Object.keys(s).length === 0) return <Dash />;
        const entries = Object.entries(s as Record<string, unknown>).slice(0, 4);
        return (
          <div className="flex flex-wrap gap-1">
            {entries.map(([k, v]) => (
              <span key={k} className="max-w-full break-all rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                {k}={typeof v === 'object' ? JSON.stringify(v) : String(v)}
              </span>
            ))}
          </div>
        );
      },
    },
    { id: 'last_seen', header: '最近出现', width: '128px', cell: (r) => (r.last_seen ? <span className="text-caption text-ink-2" title={formatDateTime(r.last_seen)}>{formatRelativeTime(r.last_seen)}</span> : <Dash />) },
    {
      id: 'actions',
      header: '操作',
      width: '168px',
      cell: (r) => (
        <div className="flex items-center gap-1">
          {r.status === 'pending' ? (
            <>
              <RoleButton
                minRole="analyst"
                size="sm"
                variant="secondary"
                onClick={(e) => {
                  e.stopPropagation();
                  setConfirmError(null);
                  setConfirmTarget(r);
                }}
              >
                确认
              </RoleButton>
              <RoleButton
                minRole="analyst"
                size="sm"
                variant="ghost"
                onClick={(e) => {
                  e.stopPropagation();
                  setIgnoreReason('');
                  setIgnoreError(null);
                  setIgnoreTarget(r);
                }}
              >
                忽略
              </RoleButton>
            </>
          ) : r.status === 'confirmed' && r.asset_id ? (
            <Link to={`/assets/${r.asset_id}`} className="text-caption text-cyan-400 hover:underline">
              查看资产 #{r.asset_id}
            </Link>
          ) : (
            <span className="text-caption text-ink-4">—</span>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      {runError ? <Banner tone="danger">{runError}</Banner> : null}
      {runNotice ? <Banner tone="info" onClose={() => setRunNotice(null)}>{runNotice}</Banner> : null}
      <SectionCard>
        <FilterBar
          loading={query.isFetching}
          onRefresh={() => void query.refetch()}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{query.data?.total ?? 0}</span> 条候选
            </span>
          }
        >
          <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索 IP / 主机名 / MAC…" />
          <Select aria-label="候选状态" selectSize="sm" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} wrapperClassName="w-[112px]">
            <option value="pending">待确认</option>
            <option value="confirmed">已确认</option>
            <option value="ignored">已忽略</option>
            <option value="">全部状态</option>
          </Select>
          <Select aria-label="发现来源" selectSize="sm" value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }} wrapperClassName="w-[116px]">
            <option value="">全部来源</option>
            <option value="dns">DNS</option>
            <option value="dhcp">DHCP</option>
            <option value="flow">流量</option>
            <option value="log">日志</option>
            <option value="manual">手工</option>
          </Select>
        </FilterBar>
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 bg-bg-1 px-3 py-2">
          <RoleButton minRole="analyst" size="sm" variant="primary" icon={<Radar size={13} />} loading={running} onClick={() => void runDiscovery()}>
            立即执行被动发现
          </RoleButton>
          <span className="text-caption text-ink-3">{canWrite ? '根据最近 24 小时的 DNS / 流量 / 日志 / DHCP 记录推断未登记主机。' : '只读角色仅可查看候选列表，确认/忽略/执行发现需分析员及以上权限。'}</span>
        </div>
        {query.isError ? (
          <div className="p-3">
            <OpsErrorBanner error={query.error} fallback="候选资产加载失败" onRetry={() => void query.refetch()} />
          </div>
        ) : (
          <DataTable<DiscoveryCandidate>
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(r) => String(r.id)}
            loading={query.isLoading}
            bare
            stickyFirstColumn={false}
            serverPagination={{
              page,
              pageSize,
              total: query.data?.total ?? 0,
              onPageChange: setPage,
              onPageSizeChange: (n) => {
                setPageSize(n);
                setPage(1);
              },
            }}
            emptyTitle="暂无发现候选"
            emptyDescription="执行「立即执行被动发现」后，未登记的新主机将出现在这里等待确认。"
          />
        )}
      </SectionCard>

      <ConfirmDialog
        open={confirmTarget != null}
        onOpenChange={(o) => {
          if (!o && !confirmBusy) setConfirmTarget(null);
        }}
        title="确认该候选主机为正式资产？"
        target={confirmTarget ? `${confirmTarget.ip ?? ''}${confirmTarget.hostname ? ` · ${confirmTarget.hostname}` : ''}${confirmTarget.mac ? ` · ${confirmTarget.mac}` : ''}` : undefined}
        confirmLabel="确认入库"
        loading={confirmBusy}
        error={confirmError}
        onConfirm={() => void doConfirm()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>若不存在同 IP 资产：新建一条资产（状态 confirmed），并继承候选的推断属性。</li>
            <li>若已存在同 IP 资产：候选会被合并到已有资产并刷新其最近出现时间。</li>
            <li>此操作会写入审计日志，确认后可在资产台账中继续完善信息。</li>
          </ul>
        }
      >
        <p className="text-body text-ink-2">确认后，该候选将进入资产台账并参与风险评估与告警关联。</p>
      </ConfirmDialog>

      <Modal
        open={ignoreTarget != null}
        onOpenChange={(o) => {
          if (!o && !ignoreBusy) setIgnoreTarget(null);
        }}
        title="忽略候选资产"
        description="被忽略的候选不会入库，也不再提示；后续可切换状态筛选查看。"
        size="md"
        footer={
          <>
            <Button variant="ghost" size="md" onClick={() => setIgnoreTarget(null)} disabled={ignoreBusy}>
              取消
            </Button>
            <Button variant="danger" size="md" loading={ignoreBusy} onClick={() => void doIgnore()}>
              忽略候选
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {ignoreError ? <Banner tone="danger">{ignoreError}</Banner> : null}
          <Field label="忽略原因（可选）" htmlFor="cand-ignore-reason">
            <Textarea id="cand-ignore-reason" rows={3} value={ignoreReason} onChange={(e) => setIgnoreReason(e.target.value)} placeholder="例如：访客设备 / 临时测试机" />
          </Field>
        </div>
      </Modal>
    </div>
  );
}

// ---------- 资产列表 ----------
export default function AssetsPage() {
  useDocumentTitle('资产中心');
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const [rawTab, setTab] = useTabParam('list');
  const tab = rawTab === 'discovery' ? 'discovery' : 'list';

  const LQ = useListQuery(ASSET_DEFAULTS, { defaultSort: '-risk_score', sortFieldMap: ASSET_SORT_MAP });
  const qDebounced = useDebouncedValue(LQ.filters.q, 350);

  const [importOpen, setImportOpen] = useState(false);
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null);
  const [editing, setEditing] = useState<AssetRecord | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AssetRecord | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => assetsApi.batchRemove(ids),
    onDeleted: () => { if (deleteTarget) setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'assets'] }); },
    entityLabel: '资产',
  });

  const apiParams = useMemo(() => {
    const p: Record<string, string | number | boolean | null | undefined> = { ...LQ.query };
    p.q = qDebounced || undefined;
    const f = LQ.filters;
    if (f.status) p.status = f.status;
    if (f.is_internal === 'true') p.is_internal = 'true';
    else if (f.is_internal === 'false') p.is_internal = 'false';
    if (f.device_type) p.device_type = f.device_type;
    if (f.importance) p.importance = f.importance;
    if (f.risk_level) p.risk_level = f.risk_level;
    return p;
  }, [LQ.query, LQ.filters, qDebounced]);

  const listQuery = useQuery({
    queryKey: ['ops', 'assets', 'list', apiParams],
    queryFn: () => assetsApi.list(apiParams),
    placeholderData: (prev) => prev,
  });

  const statsQuery = useQuery({
    queryKey: ['ops', 'assets', 'stats'],
    queryFn: () => assetsApi.stats(),
    retry: 0,
    staleTime: 30_000,
  });

  const stats = statsQuery.data;
  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;
  const activeCount = LQ.activeCount;

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'assets'] });
  };

  const openCreate = () => {
    setEditing(null);
    setFormOpen(true);
  };

  const openEdit = (a: AssetRecord) => {
    setEditing(a);
    setFormOpen(true);
  };

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const filters = { ...apiParams } as Record<string, string | number | undefined>;
      delete filters.page;
      delete filters.page_size;
      delete filters.sort;
      const name = await assetsApi.exportAssets(format, filters);
      toast.success(`资产清单已导出：${name}`, { title: '导出成功' });
    } catch (err) {
      toast.error(errorMessage(err, '导出资产失败'));
    } finally {
      setExporting(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await assetsApi.remove(deleteTarget.id);
      toast.success(`资产 ${deleteTarget.ip} 已删除`, { title: '删除成功' });
      setDeleteTarget(null);
      invalidate();
    } catch (err) {
      setDeleteError(errorMessage(err, '删除资产失败'));
    } finally {
      setDeleteBusy(false);
    }
  };

  const columns: DataTableColumn<AssetRecord>[] = [
    {
      id: 'ip',
      header: '资产',
      accessor: 'ip',
      sortable: true,
      cell: (r) => (
        <div className="min-w-0">
          <Link
            to={`/assets/${r.id}`}
            onClick={(e) => e.stopPropagation()}
            className="font-mono font-medium text-ink-1 hover:text-cyan-400"
          >
            {r.ip}
          </Link>
          <div className="flex flex-wrap items-center gap-x-2 text-caption text-ink-3">
            <span className="tj-truncate max-w-[220px]">{r.hostname || '—'}</span>
            <Tag tone={r.is_internal === false ? 'orange' : 'neutral'}>{r.is_internal === false ? '外网' : '内网'}</Tag>
          </div>
        </div>
      ),
    },
    { id: 'device_type', header: '设备类型', width: '104px', cell: (r) => <span className="text-small text-ink-2">{deviceTypeLabel(r.device_type)}</span> },
    { id: 'importance', header: '重要性', width: '84px', cell: (r) => (r.importance ? <Tag tone={importanceTone(r.importance)}>{r.importance}</Tag> : <Dash />) },
    {
      id: 'org',
      header: '归属',
      width: '150px',
      cell: (r) => (
        <div className="min-w-0 text-caption">
          <div className="tj-truncate text-ink-1">{r.owner || '—'}</div>
          <div className="tj-truncate text-ink-3">{[r.department, r.group_name].filter(Boolean).join(' · ') || '—'}</div>
        </div>
      ),
    },
    { id: 'risk_score', header: '风险', width: '116px', accessor: 'risk_score', sortable: true, cell: (r) => (r.risk_score != null ? <RiskScore score={r.risk_score} size="sm" /> : <Dash />) },
    {
      id: 'status',
      header: '状态',
      width: '84px',
      cell: (r) => <Tag tone={assetStatusTone(r.status)}>{r.status ? ASSET_STATUS_LABEL[r.status] ?? r.status : '—'}</Tag>,
    },
    {
      id: 'counts',
      header: '告警 / 事件',
      width: '100px',
      align: 'right',
      accessor: 'alert_count',
      sortable: true,
      cell: (r) => (
        <span className="font-mono text-caption text-ink-2">
          <span className={r.alert_count && r.alert_count > 0 ? 'text-sev-high' : ''}>{r.alert_count ?? 0}</span>
          {' / '}
          {r.incident_count ?? 0}
        </span>
      ),
    },
    {
      id: 'last_seen',
      header: '最近发现',
      width: '124px',
      accessor: 'last_seen',
      sortable: true,
      cell: (r) => (r.last_seen ? <span className="text-caption text-ink-2" title={formatDateTime(r.last_seen)}>{formatRelativeTime(r.last_seen)}</span> : <Dash />),
    },
    {
      id: 'actions',
      header: '操作',
      width: '130px',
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
          {isAdmin ? (
            <RoleButton
              minRole="admin"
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
          ) : null}
        </div>
      ),
    },
  ];

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="assets-page">
      <PageHeader
        title="资产中心"
        icon={<Server size={20} />}
        description="旁路流量与日志被动识别内网资产，汇聚风险评分、告警与事件画像；支持台账维护、批量导入导出与发现候选确认。"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone="outline">GET /api/v1/assets</Tag>
            <Tag tone="outline">被动发现 · 不改动主机</Tag>
          </div>
        }
        actions={
          <>
            <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => { void listQuery.refetch(); void statsQuery.refetch(); }}>
              刷新
            </Button>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Upload size={13} />} loading={exporting === 'csv'} disabled={exporting != null} onClick={() => void doExport('csv')}>
              导出 CSV
            </RoleButton>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Download size={13} />} loading={exporting === 'json'} disabled={exporting != null} onClick={() => void doExport('json')}>
              导出 JSON
            </RoleButton>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<FileUp size={13} />} onClick={() => setImportOpen(true)}>
              导入向导
            </RoleButton>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<Plus size={13} />} onClick={openCreate}>
              新增资产
            </RoleButton>
          </>
        }
      />

      {statsQuery.isError ? (
        <Banner tone="warn" inline>
          资产统计暂不可用（{errorMessage(statsQuery.error, 'GET /assets/stats 调用失败')}）。列表与维护功能不受影响。
        </Banner>
      ) : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-5">
        <StatCard label="资产总数" value={stats?.total ?? '—'} unit="台" icon={<MonitorSmartphone size={15} />} tone="cyan" loading={statsQuery.isLoading && !stats} hint={stats ? `24h 新增 ${stats.new_24h ?? 0}` : undefined} />
        <StatCard
          label="内网 / 外网"
          value={stats ? `${stats.internal ?? 0} / ${stats.external ?? 0}` : '—'}
          tone="ok"
          loading={statsQuery.isLoading && !stats}
          hint="内网按私有地址段自动推断"
        />
        <StatCard
          label="严重 / 高风险资产"
          value={stats ? (stats.by_risk_level?.critical ?? 0) + (stats.by_risk_level?.high ?? 0) : '—'}
          icon={<ShieldAlert size={15} />}
          tone="cinnabar"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `严重 ${stats.by_risk_level?.critical ?? 0} · 高 ${stats.by_risk_level?.high ?? 0}` : undefined}
        />
        <StatCard
          label="核心重要性"
          value={stats ? (stats.by_importance?.critical ?? 0) + (stats.by_importance?.high ?? 0) : '—'}
          tone="gold"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `核心 ${stats.by_importance?.critical ?? 0} · 重要 ${stats.by_importance?.high ?? 0}` : undefined}
        />
        <StatCard
          label="待确认发现候选"
          value={stats?.discovered_candidates_pending ?? '—'}
          tone="warn"
          loading={statsQuery.isLoading && !stats}
          hint="被动发现后需人工确认入库"
          onClick={() => setTab('discovery')}
        />
      </div>
      {!statsQuery.isError && !statsQuery.isLoading && !stats ? null : null}

      <Tabs value={tab} onValueChange={(v) => setTab(v)}>
        <TabsList aria-label="资产中心分区">
          <TabsTrigger value="list">资产台账</TabsTrigger>
          <TabsTrigger value="discovery">
            被动发现候选
            {stats?.discovered_candidates_pending ? <span className="ml-1 rounded-sm bg-gold-soft px-1.5 font-mono text-[11px] text-gold-500">{stats.discovered_candidates_pending}</span> : null}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="list" className="mt-4">
          <SectionCard padding="none">
            <FilterBar
              loading={listQuery.isFetching}
              onRefresh={() => { void listQuery.refetch(); void statsQuery.refetch(); }}
              stats={
                <span className="text-caption text-ink-3">
                  共 <span className="tj-nums font-mono text-ink-1">{total}</span> 台资产
                </span>
              }
            >
              <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索 IP / MAC / 主机名 / 负责人 / 分组…" />
              <Select aria-label="台账状态" selectSize="sm" value={LQ.filters.status} onChange={(e) => LQ.setFilter('status', e.target.value)} wrapperClassName="w-[108px]">
                {ASSET_STATUS_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </Select>
              <Select aria-label="设备类型" selectSize="sm" value={LQ.filters.device_type} onChange={(e) => LQ.setFilter('device_type', e.target.value)} wrapperClassName="w-[124px]">
                <option value="">全部设备类型</option>
                {DEVICE_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {DEVICE_TYPE_LABEL[t]}
                  </option>
                ))}
              </Select>
              <Select aria-label="内外部" selectSize="sm" value={LQ.filters.is_internal} onChange={(e) => LQ.setFilter('is_internal', e.target.value)} wrapperClassName="w-[104px]">
                <option value="">内网 + 外网</option>
                <option value="true">仅内网</option>
                <option value="false">仅外网</option>
              </Select>
              <Select aria-label="重要性" selectSize="sm" value={LQ.filters.importance} onChange={(e) => LQ.setFilter('importance', e.target.value)} wrapperClassName="w-[116px]">
                <option value="">全部重要性</option>
                <option value="critical">核心（critical）</option>
                <option value="high">重要（high）</option>
                <option value="medium">一般（medium）</option>
                <option value="low">低（low）</option>
              </Select>
              <Select aria-label="风险等级" selectSize="sm" value={LQ.filters.risk_level} onChange={(e) => LQ.setFilter('risk_level', e.target.value)} wrapperClassName="w-[120px]">
                {RISK_LEVEL_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </Select>
              {activeCount > 0 ? (
                <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
                  重置筛选
                </Button>
              ) : null}
            </FilterBar>

            <div className="flex flex-wrap items-center gap-2 border-b border-line-1 bg-bg-1 px-3 py-2 text-caption text-ink-3">
              <span>
                内外部属性：内网资产按 RFC1918 私有地址段自动推断，可在资产编辑中手动调整（is_internal）；外网暴露资产同样纳入风险评估。
              </span>
            </div>

            <BatchDeleteBar
              count={batch.count}
              entityLabel="资产"
              minRole="admin"
              busy={batch.busy}
              deniedTip="批量删除资产需要管理员权限"
              onDelete={batch.ask}
              onClear={batch.clear}
            />
            {listQuery.isError ? (
              <div className="p-3">
                <OpsErrorBanner error={listQuery.error} fallback="资产列表加载失败" onRetry={() => void listQuery.refetch()} />
              </div>
            ) : (
              <DataTable<AssetRecord>
                columns={columns}
                data={items}
                rowKey={(r) => String(r.id)}
                loading={listQuery.isLoading}
                bare
                selectedKeys={batch.selected}
                onSelectionChange={batch.setSelected}
                onRowClick={(r) => navigate(`/assets/${r.id}`)}
                sorting={LQ.sorting}
                onSortingChange={LQ.makeSortHandler(ASSET_SORT_MAP)}
                serverPagination={{
                  page: LQ.page,
                  pageSize: LQ.pageSize,
                  total,
                  onPageChange: LQ.setPage,
                  onPageSizeChange: LQ.setPageSize,
                }}
                emptyTitle={activeCount > 0 ? '没有匹配筛选条件的资产' : '暂无资产'}
                emptyDescription={
                  activeCount > 0
                    ? '尝试放宽设备类型、重要性或风险等级筛选，或重置全部条件。'
                    : '可点击「新增资产」手工登记，或使用「导入向导」批量导入，亦可运行被动发现从流量与日志中识别主机。'
                }
                emptyAction={
                  activeCount > 0 ? (
                    <Button size="sm" variant="secondary" onClick={() => LQ.reset()}>
                      重置筛选
                    </Button>
                  ) : (
                    <RoleButton minRole="analyst" size="sm" variant="primary" icon={<Plus size={13} />} onClick={openCreate}>
                      新增资产
                    </RoleButton>
                  )
                }
              />
            )}
          </SectionCard>
        </TabsContent>

        <TabsContent value="discovery" className="mt-4">
          <DiscoveryTab />
        </TabsContent>
      </Tabs>

      <AssetFormModal
        open={formOpen}
        onOpenChange={(o) => {
          setFormOpen(o);
          if (!o) setEditing(null);
        }}
        asset={editing}
        onSaved={() => {
          invalidate();
        }}
      />

      <AssetImportModal
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => {
          invalidate();
        }}
      />

      <ConfirmDialog
        open={deleteTarget != null}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleteTarget(null);
        }}
        title="删除该资产？"
        target={deleteTarget ? `${deleteTarget.ip}${deleteTarget.hostname ? ` · ${deleteTarget.hostname}` : ''}` : undefined}
        confirmLabel="删除资产"
        tone="danger"
        loading={deleteBusy}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>资产台账记录将被删除，历史流量、告警与事件本身不会删除。</li>
            <li>该资产的风险评分画像与归属信息将丢失，无法恢复。</li>
            <li>仅管理员可删除资产，操作写入审计日志。</li>
          </ul>
        }
      >
        <p className="text-body text-ink-2">若只是主机下线或临时使用，建议先忽略或保留资产并备注，而不是直接删除。</p>
      </ConfirmDialog>

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 个资产？`}
        target={`已选 ${batch.count} 个资产`}
        confirmLabel="批量删除资产"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>所选资产台账记录将一并删除，历史流量、告警与事件本身不会删除。</li>
            <li>这些资产的风险评分画像与归属信息将丢失，无法恢复。</li>
            <li>仅管理员可批量删除资产，操作写入审计日志。</li>
          </ul>
        }
      />
    </div>
  );
}
