// 检测中心 · 特征库升级中心：状态 / 离线包 / 升级源 / 升级历史 / 离线导入导出
import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import {
  ArrowUpCircle,
  Download,
  History,
  Network,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload,
  Wifi,
  Zap,
} from 'lucide-react';
import {
  Banner,
  Button,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  DescriptionList,
  Drawer,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  Switch,
  Tag,
  type DataTableColumn,
  type DescriptionItem,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { signaturesApi } from '@/api/ops/signatures';
import { systemOpsApi } from '@/api/ops/system';
import { toast } from '@/stores/toast';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import type {
  BuiltinSignatureState,
  SignatureKindState,
  SignaturePackage,
  UpgradeCheckResponse,
  UpgradeHistoryItem,
  UpgradeSource,
} from '@/types/ops';

const KIND_LABEL: Record<string, string> = { ips: 'IPS 入侵防御', av: 'AV 病毒库', app: '应用特征', all: '全部（IPS/AV/应用）' };

function kindLabel(kind?: string | null): string {
  return kind ? KIND_LABEL[kind] ?? kind : '—';
}

function historyStatusTone(status?: string | null): 'ok' | 'warn' | 'cinnabar' | 'cyan' | 'neutral' {
  switch (status) {
    case 'success':
    case 'completed':
      return 'ok';
    case 'running':
    case 'pending':
      return 'cyan';
    case 'failed':
    case 'error':
      return 'cinnabar';
    case 'skipped':
    case 'cancelled':
      return 'warn';
    default:
      return 'neutral';
  }
}

function packageStatusTone(status?: string | null): 'ok' | 'neutral' | 'warn' | 'cinnabar' | 'cyan' {
  switch (status) {
    case 'active':
      return 'ok';
    case 'inactive':
      return 'neutral';
    case 'invalid':
    case 'failed':
      return 'cinnabar';
    default:
      return 'cyan';
  }
}

function sourceStatusTone(status?: string | null): 'ok' | 'warn' | 'cinnabar' | 'neutral' {
  if (!status) return 'neutral';
  if (status === 'ok' || status === 'success' || status === 'available') return 'ok';
  if (status === 'failed' || status === 'error') return 'cinnabar';
  return 'warn';
}

function builtinStatusLabel(status?: string | null): string {
  switch (status) {
    case 'active':
      return '内置离线库使用中';
    case 'superseded':
      return '已被联网升级版本替代';
    case 'unavailable':
      return '内置库暂不可用';
    case 'missing':
      return '内置库缺失';
    default:
      return status || '未知状态';
  }
}

function builtinStatusTone(status?: string | null): 'ok' | 'cyan' | 'warn' | 'cinnabar' | 'neutral' {
  switch (status) {
    case 'active':
      return 'ok';
    case 'superseded':
      return 'cyan';
    case 'unavailable':
    case 'missing':
      return 'cinnabar';
    default:
      return 'neutral';
  }
}

function checkStatusLabel(status?: string | null): string {
  switch (status) {
    case 'ok':
      return '全部升级源可达';
    case 'partial':
      return '部分升级源不可用';
    case 'failed':
      return '升级源均不可达';
    case 'no_sources':
      return '未配置可用升级源';
    default:
      return status || '检查完成';
  }
}

function checkStatusTone(status?: string | null): 'ok' | 'warn' | 'cinnabar' | 'neutral' {
  if (status === 'ok') return 'ok';
  if (status === 'partial') return 'warn';
  if (status === 'failed') return 'cinnabar';
  return 'neutral';
}

/* ------------------------------------------------------------------ */
/* 离线导入离线包                                                       */
/* ------------------------------------------------------------------ */
function ImportPackageModal({ open, onOpenChange, onDone }: { open: boolean; onOpenChange: (o: boolean) => void; onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [kind, setKind] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setFile(null);
    setKind('');
    setError(null);
  }, [open]);

  const submit = async () => {
    if (!file) {
      setError('请选择离线特征包文件（JSON）');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const pkg = await signaturesApi.importPackage(file, kind === 'ips' || kind === 'av' || kind === 'app' ? kind : undefined);
      toast.success(`离线包 ${pkg.version ? `v${pkg.version} ` : ''}已导入（状态：${pkg.status}），激活后生效`, { title: '导入成功' });
      onDone();
      onOpenChange(false);
    } catch (err) {
      setError(errorMessage(err, '离线包导入失败'));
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
      title="离线导入特征包"
      description="上传符合溯澜离线包格式的 JSON 文件；导入后为未激活状态，需在列表中激活。"
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="primary" loading={busy} onClick={() => void submit()}>
            上传并导入
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error ? <Banner tone="danger">{error}</Banner> : null}
        <Field label="离线包文件" required htmlFor="pkg-file" hint={'格式：{ format: "sulan-signature-package", format_version: 1, kind, version, rules, checksum_sha256 }'}>
          <div className="flex items-center gap-2">
            <input
              ref={inputRef}
              id="pkg-file"
              type="file"
              accept=".json,application/json"
              className="sr-only"
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null;
                setFile(f);
                setError(null);
              }}
            />
            <Button variant="secondary" icon={<Upload size={14} />} onClick={() => inputRef.current?.click()} disabled={busy}>
              选择文件
            </Button>
            <span className="tj-truncate text-small text-ink-2">{file ? `${file.name} · ${(file.size / 1024).toFixed(1)} KB` : '未选择文件'}</span>
          </div>
        </Field>
        <Field label="特征库类型（可选）" htmlFor="pkg-kind" hint="留空则按包内 kind 字段自动判定；指定时需与包内 kind 一致">
          <Select id="pkg-kind" value={kind} onChange={(e) => setKind(e.target.value)} disabled={busy}>
            <option value="">自动判定</option>
            <option value="ips">IPS 入侵防御规则</option>
            <option value="av">AV 病毒库</option>
            <option value="app">应用特征库</option>
          </Select>
        </Field>
        <Banner tone="info">离线导入与激活均需管理员权限，并写入审计日志；校验失败（SIGNATURE_INVALID / CHECKSUM_MISMATCH）时不会产生任何变更。</Banner>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* 升级源表单                                                          */
/* ------------------------------------------------------------------ */
interface SourceFormState {
  name: string;
  kind: string;
  url: string;
  mirror_url: string;
  enabled: boolean;
  auto_update: boolean;
  interval_minutes: string;
  auth_type: string;
  auth_token: string;
  proxy: string;
  verify_tls: boolean;
}
const EMPTY_SOURCE: SourceFormState = {
  name: '',
  kind: 'all',
  url: '',
  mirror_url: '',
  enabled: true,
  auto_update: false,
  interval_minutes: '1440',
  auth_type: 'none',
  auth_token: '',
  proxy: '',
  verify_tls: true,
};

function SourceModal({ open, onOpenChange, source, onSaved }: { open: boolean; onOpenChange: (o: boolean) => void; source: UpgradeSource | null; onSaved: () => void }) {
  const isBuiltin = Boolean(source?.is_builtin);
  const [form, setForm] = useState<SourceFormState>(EMPTY_SOURCE);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    setErrors({});
    setServerError(null);
    if (source) {
      setForm({
        name: source.name,
        kind: source.kind || 'all',
        url: source.url,
        mirror_url: source.mirror_url ?? '',
        enabled: source.enabled,
        auto_update: Boolean(source.auto_update),
        interval_minutes: String(source.interval_minutes ?? 1440),
        auth_type: source.auth_type ?? 'none',
        auth_token: '',
        proxy: source.proxy ?? '',
        verify_tls: source.verify_tls !== false,
      });
    } else {
      setForm(EMPTY_SOURCE);
    }
  }, [open, source]);

  const set = <K extends keyof SourceFormState>(key: K, value: SourceFormState[K]) => {
    setForm((f) => ({ ...f, [key]: value }));
    setErrors((e) => {
      if (!(key in e)) return e;
      const n = { ...e };
      delete n[key as string];
      return n;
    });
  };

  const submit = async () => {
    const e: Record<string, string> = {};
    if (!isBuiltin) {
      if (!form.name.trim()) e.name = '请输入升级源名称';
      if (!/^https?:\/\/[^\s]+$/i.test(form.url.trim())) e.url = '请输入 http(s):// 开头的升级源地址';
      if (form.mirror_url.trim() && !/^https?:\/\/[^\s]+$/i.test(form.mirror_url.trim())) e.mirror_url = '镜像地址需为 http(s):// 开头';
      if (form.auth_type !== 'none' && !source?.has_auth_token && !form.auth_token.trim()) e.auth_token = '所选鉴权方式需要填写令牌 / 凭据';
    }
    const interval = Number(form.interval_minutes);
    if (!Number.isFinite(interval) || interval < 5) e.interval_minutes = '自动更新间隔应不少于 5 分钟';
    if (Object.keys(e).length > 0) {
      setErrors(e);
      return;
    }
    // 内置升级源仅允许修改启用状态、自动升级与间隔；地址/类型/名称/鉴权/代理/TLS 由后端管理
    const payload: Record<string, unknown> = isBuiltin
      ? { enabled: form.enabled, auto_update: form.auto_update, interval_minutes: Math.floor(interval) }
      : {
          name: form.name.trim(),
          kind: form.kind,
          url: form.url.trim(),
          mirror_url: form.mirror_url.trim() || null,
          enabled: form.enabled,
          auto_update: form.auto_update,
          interval_minutes: Math.floor(interval),
          auth_type: form.auth_type,
          proxy: form.proxy.trim() || null,
          verify_tls: form.verify_tls,
          ...(form.auth_token.trim() ? { auth_token: form.auth_token.trim() } : {}),
        };
    setSaving(true);
    setServerError(null);
    try {
      if (source) await signaturesApi.updateSource(source.id, payload);
      else await signaturesApi.createSource(payload);
      toast.success(source ? (isBuiltin ? '内置升级源计划已更新' : '升级源已更新') : '升级源已创建', { title: '保存成功' });
      onSaved();
      onOpenChange(false);
    } catch (err) {
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length > 0) setErrors(err.fieldErrors);
      setServerError(errorMessage(err, '保存升级源失败'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!saving) onOpenChange(o);
      }}
      title={source ? `${isBuiltin ? '编辑内置升级源' : '编辑升级源'} · ${source.name}` : '新建特征库升级源'}
      description={isBuiltin ? '内置升级源由系统提供，不可删除或更换地址/类型；可调整启用状态、自动升级与间隔。' : '升级源可从上游镜像拉取特征包并执行自动升级；失败不影响当前已激活特征库。'}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button variant="primary" loading={saving} onClick={() => void submit()}>
            {source ? '保存修改' : '创建升级源'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {serverError ? <Banner tone="danger">{serverError}</Banner> : null}
        {isBuiltin ? (
          <div data-testid="source-builtin-lock-note">
            <Banner tone="info">
              内置升级源：名称、类型、地址、鉴权、代理与 TLS 配置由安装包/后端管理且不可修改或删除；仅启用状态、定时自动升级（含间隔）可编辑。
            </Banner>
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="名称" required htmlFor="src-name" error={errors.name}>
            <Input id="src-name" value={form.name} onChange={(e) => set('name', e.target.value)} invalid={Boolean(errors.name)} disabled={saving || isBuiltin} placeholder="例如：官方特征库镜像" />
          </Field>
          <Field label="特征类型" required htmlFor="src-kind" error={errors.kind}>
            <Select id="src-kind" value={form.kind} onChange={(e) => set('kind', e.target.value)} disabled={saving || isBuiltin}>
              <option value="all">全部（IPS + AV + 应用）</option>
              <option value="ips">IPS 入侵防御</option>
              <option value="av">AV 病毒库</option>
              <option value="app">应用特征</option>
            </Select>
          </Field>
        </div>
        <Field label="升级源地址（URL）" required htmlFor="src-url" error={errors.url}>
          <Input id="src-url" value={form.url} onChange={(e) => set('url', e.target.value)} invalid={Boolean(errors.url)} disabled={saving || isBuiltin} placeholder="https://mirror.example.com/signatures/" className="font-mono text-[12px]" />
        </Field>
        <Field label="镜像地址（可选）" htmlFor="src-mirror" error={errors.mirror_url} hint="主地址不可用时作为备用拉取地址">
          <Input id="src-mirror" value={form.mirror_url} onChange={(e) => set('mirror_url', e.target.value)} invalid={Boolean(errors.mirror_url)} disabled={saving || isBuiltin} placeholder="https://mirror2.example.com/signatures/" className="font-mono text-[12px]" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="自动更新间隔（分钟）" htmlFor="src-interval" error={errors.interval_minutes}>
            <Input id="src-interval" type="number" min={5} step={1} value={form.interval_minutes} onChange={(e) => set('interval_minutes', e.target.value)} invalid={Boolean(errors.interval_minutes)} disabled={saving} />
          </Field>
          <Field label="鉴权方式" htmlFor="src-auth">
            <Select id="src-auth" value={form.auth_type} onChange={(e) => set('auth_type', e.target.value)} disabled={saving || isBuiltin}>
              <option value="none">无鉴权</option>
              <option value="bearer">Bearer Token</option>
              <option value="basic">Basic</option>
              <option value="header">自定义请求头</option>
            </Select>
          </Field>
          <div className="flex items-end pb-1.5">
            <Switch checked={form.verify_tls} onCheckedChange={(v) => set('verify_tls', v)} label="校验 TLS 证书" disabled={saving || isBuiltin} />
          </div>
        </div>
        <Field
          label="鉴权令牌（auth_token）"
          htmlFor="src-token"
          error={errors.auth_token}
          hint={source?.has_auth_token ? '已配置令牌（服务端不回显）；留空保持不变，填写则覆盖' : '仅 auth_type 非 none 时必填；保存后不会回显'}
        >
          <Input id="src-token" type="password" autoComplete="new-password" value={form.auth_token} onChange={(e) => set('auth_token', e.target.value)} invalid={Boolean(errors.auth_token)} disabled={saving || isBuiltin || form.auth_type === 'none'} placeholder={source?.has_auth_token ? '••••••••（留空保持不变）' : '鉴权令牌'} />
        </Field>
        <Field label="代理（可选）" htmlFor="src-proxy" hint="例如 http://127.0.0.1:8080">
          <Input id="src-proxy" value={form.proxy} onChange={(e) => set('proxy', e.target.value)} disabled={saving || isBuiltin} placeholder="http://proxy:8080" className="font-mono text-[12px]" />
        </Field>
        <div className="flex flex-wrap items-center gap-6">
          <Switch checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} label="启用该升级源" disabled={saving} />
          <Switch checked={form.auto_update} onCheckedChange={(v) => set('auto_update', v)} label="定时自动升级" disabled={saving} />
        </div>
        <Banner tone="info">升级源仅允许 http(s) 地址；离线环境下请使用「离线导入」方式更新特征库。所有变更写入审计日志。</Banner>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* 立即升级                                                            */
/* ------------------------------------------------------------------ */
function RunUpgradeModal({
  open,
  onOpenChange,
  sources,
  defaultKind,
  onDone,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  sources: UpgradeSource[];
  defaultKind: 'ips' | 'av' | 'app';
  onDone: (historyId?: number) => void;
}) {
  const [kind, setKind] = useState<'ips' | 'av' | 'app'>(defaultKind);
  const [sourceId, setSourceId] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setKind(defaultKind);
    setSourceId('');
    setError(null);
  }, [open, defaultKind]);

  const candidates = sources.filter((s) => s.enabled && (s.kind === 'all' || s.kind === kind));

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await signaturesApi.runUpgrade({ kind, ...(sourceId ? { source_id: Number(sourceId) } : {}) });
      toast.success(`升级任务已提交（历史 #${res.history_id}），正在后台执行`, { title: '已开始升级' });
      onDone(res.history_id);
      onOpenChange(false);
    } catch (err) {
      setError(errorMessage(err, '启动升级失败'));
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
      title="立即升级特征库"
      description="从已启用的升级源拉取最新特征包，校验后导入并激活；当前已激活特征包保留用于回滚。"
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="primary" icon={<Zap size={14} />} loading={busy} onClick={() => void submit()}>
            开始升级
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error ? <Banner tone="danger">{error}</Banner> : null}
        <Field label="特征库类型" htmlFor="up-kind">
          <Select
            id="up-kind"
            value={kind}
            onChange={(e) => {
              setKind(e.target.value === 'av' ? 'av' : e.target.value === 'app' ? 'app' : 'ips');
              setSourceId('');
            }}
            disabled={busy}
          >
            <option value="ips">IPS 入侵防御</option>
            <option value="av">AV 病毒库</option>
            <option value="app">应用特征</option>
          </Select>
        </Field>
        <Field label="升级源" htmlFor="up-source" hint={candidates.length === 0 ? '没有匹配的已启用升级源；将尝试由系统默认计划选择，如失败请先配置升级源。' : '留空由服务端自动选择已启用的来源'}>
          <Select id="up-source" value={sourceId} onChange={(e) => setSourceId(e.target.value)} disabled={busy}>
            <option value="">自动选择</option>
            {candidates.map((s) => (
              <option key={s.id} value={String(s.id)}>
                {s.name}（{kindLabel(s.kind)}）
              </option>
            ))}
          </Select>
        </Field>
        {candidates.length === 0 ? <Banner tone="warn">当前没有已启用且类型匹配的升级源。离线环境请改用「离线导入」。</Banner> : null}
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* 主 Tab                                                              */
/* ------------------------------------------------------------------ */
export function SignatureUpgradeTab({ initialAction }: { initialAction?: 'run-upgrade' | 'import' | null } = {}) {
  const { canWrite, isAdmin } = useOpsRole();
  const qc = useQueryClient();

  const [pkgPage, setPkgPage] = useState(1);
  const [pkgPageSize, setPkgPageSize] = useState(20);
  const [pkgKind, setPkgKind] = useState('');
  const [pkgStatus, setPkgStatus] = useState('');
  const [histPage, setHistPage] = useState(1);
  const [histPageSize, setHistPageSize] = useState(20);
  const [histKind, setHistKind] = useState('');
  const [histStatus, setHistStatus] = useState('');

  const [importOpen, setImportOpen] = useState(false);
  const [runOpen, setRunOpen] = useState(false);
  const [runKind, setRunKind] = useState<'ips' | 'av' | 'app'>('ips');
  const [pkgDetailId, setPkgDetailId] = useState<number | null>(null);
  const [histDetailId, setHistDetailId] = useState<number | null>(null);
  const [sourceForm, setSourceForm] = useState<{ open: boolean; source: UpgradeSource | null }>({ open: false, source: null });
  const [confirm, setConfirm] = useState<{ kind: 'activate' | 'rollback' | 'delete'; pkg: SignaturePackage } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [deletingSource, setDeletingSource] = useState<UpgradeSource | null>(null);
  const [sourceBusy, setSourceBusy] = useState(false);
  const [testingSourceId, setTestingSourceId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, { ok: boolean; message: string }>>({});
  const [checkResult, setCheckResult] = useState<UpgradeCheckResponse | null>(null);
  const [checking, setChecking] = useState(false);
  const [restoreConfirm, setRestoreConfirm] = useState<'ips' | 'av' | 'app' | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [autoDraft, setAutoDraft] = useState<{ enabled: boolean; interval: string }>({ enabled: true, interval: '360' });
  const [autoSaving, setAutoSaving] = useState(false);
  const lastServerKey = useRef('');
  const actionHandled = useRef(false);
  const terminalHistorySyncRef = useRef('');

  useEffect(() => {
    if (initialAction && !actionHandled.current) {
      actionHandled.current = true;
      if (initialAction === 'import') setImportOpen(true);
      if (initialAction === 'run-upgrade') setRunOpen(true);
    }
  }, [initialAction]);

  const statusQuery = useQuery({
    queryKey: ['ops', 'signatures', 'status'],
    queryFn: () => signaturesApi.status(),
    refetchInterval: 30_000,
  });

  const summaryQuery = useQuery({
    queryKey: ['ops', 'signatures', 'summary'],
    queryFn: () => signaturesApi.upgradeSummary(),
    refetchInterval: (q) => {
      const data = q.state.data as { status?: string } | undefined;
      return data?.status === 'running' ? 2500 : 30_000;
    },
  });

  const packagesQuery = useQuery({
    queryKey: ['ops', 'signatures', 'packages', { pkgPage, pkgPageSize, pkgKind, pkgStatus }],
    queryFn: () => signaturesApi.packages({ page: pkgPage, page_size: pkgPageSize, ...(pkgKind ? { kind: pkgKind } : {}), ...(pkgStatus ? { status: pkgStatus } : {}) }),
    placeholderData: keepPreviousData,
  });

  const pkgDetailQuery = useQuery({
    queryKey: ['ops', 'signatures', 'package', pkgDetailId],
    queryFn: () => signaturesApi.packageDetail(pkgDetailId as number),
    enabled: pkgDetailId != null,
  });

  const sourcesQuery = useQuery({
    queryKey: ['ops', 'signatures', 'sources'],
    queryFn: () => signaturesApi.sources({ page: 1, page_size: 100 }),
  });

  const historyQuery = useQuery({
    queryKey: ['ops', 'signatures', 'history', { histPage, histPageSize, histKind, histStatus }],
    queryFn: () =>
      signaturesApi.upgradeHistory({
        page: histPage,
        page_size: histPageSize,
        ...(histKind ? { kind: histKind } : {}),
        ...(histStatus ? { status: histStatus } : {}),
      }),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => {
      const data = q.state.data as { items?: UpgradeHistoryItem[] } | undefined;
      return data?.items?.some((h) => h.status === 'running' || h.status === 'pending') ? 2500 : false;
    },
  });

  const histDetailQuery = useQuery({
    queryKey: ['ops', 'signatures', 'history', 'detail', histDetailId],
    queryFn: () => signaturesApi.upgradeHistoryDetail(histDetailId as number),
    enabled: histDetailId != null,
    refetchInterval: (q) => {
      const d = q.state.data as UpgradeHistoryItem | undefined;
      return d && (d.status === 'running' || d.status === 'pending') ? 2500 : false;
    },
  });

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'signatures'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'detection'] });
  };
  const handleSourceChanged = () => {
    setCheckResult(null);
    invalidateAll();
  };

  // 历史详情中的升级任务进入终态后立即刷新摘要、状态、特征包与规则列表。
  useEffect(() => {
    const d = histDetailQuery.data;
    if (!d) return;
    if (d.status === 'running' || d.status === 'pending') return;
    const key = `${d.id}:${d.status}`;
    if (terminalHistorySyncRef.current === key) return;
    terminalHistorySyncRef.current = key;
    handleSourceChanged();
  }, [histDetailQuery.data]);

  const summary = summaryQuery.data;
  const autoEnabledServer = Boolean(summary?.auto_enabled ?? statusQuery.data?.auto_enabled ?? true);
  const autoIntervalServer = Number(summary?.interval_minutes ?? statusQuery.data?.interval_minutes ?? 360);
  const serverKey = `${autoEnabledServer}:${autoIntervalServer}`;

  useEffect(() => {
    if (summaryQuery.isLoading && statusQuery.isLoading) return;
    if (lastServerKey.current === serverKey) return;
    lastServerKey.current = serverKey;
    setAutoDraft({ enabled: autoEnabledServer, interval: String(autoIntervalServer) });
  }, [serverKey, autoEnabledServer, autoIntervalServer, summaryQuery.isLoading, statusQuery.isLoading]);

  const saveAutoConfig = async () => {
    const interval = Number(autoDraft.interval);
    if (!Number.isInteger(interval) || interval < 5 || interval > 10080) {
      toast.error('自动升级间隔需为 5–10080 之间的整数（分钟）');
      return;
    }
    setAutoSaving(true);
    try {
      await systemOpsApi.updateSettings([
        { key: 'upgrade.auto_enabled', value: autoDraft.enabled },
        { key: 'upgrade.interval_minutes', value: interval },
      ]);
      lastServerKey.current = '';
      toast.success('自动升级计划已保存', { title: '设置已更新' });
      invalidateAll();
      void qc.invalidateQueries({ queryKey: ['ops', 'system'] });
    } catch (err) {
      toast.error(errorMessage(err, '保存自动升级设置失败'));
    } finally {
      setAutoSaving(false);
    }
  };

  const checkNow = async () => {
    setChecking(true);
    try {
      const res = await signaturesApi.checkUpgrade({});
      setCheckResult(res);
      if (res.status === 'ok') toast.success(res.message || '全部升级源可达', { title: '检查完成' });
      else if (res.status === 'no_sources') toast.error(res.message || '未配置可用的升级源');
      else toast.error(res.message || '部分或全部升级源不可用');
      invalidateAll();
    } catch (err) {
      setCheckResult(null);
      toast.error(errorMessage(err, '检查升级源失败'));
    } finally {
      setChecking(false);
    }
  };

  const restoreBuiltin = async () => {
    if (!restoreConfirm) return;
    setRestoring(true);
    try {
      const kind = restoreConfirm;
      const res = await signaturesApi.restoreBuiltin(kind);
      const version = kind === 'ips' ? res.ids_version : kind === 'app' ? res.app_version : res.av_version;
      toast.success(
        res.already_active ? `${kindLabel(kind)} 内置特征库当前已生效` : `已恢复内置 ${kindLabel(kind)} 特征库${version ? ` · v${version}` : ''}`,
        { title: '已恢复内置库' }
      );
      setRestoreConfirm(null);
      invalidateAll();
    } catch (err) {
      toast.error(errorMessage(err, '恢复内置特征库失败'));
    } finally {
      setRestoring(false);
    }
  };

  const sources = useMemo(() => sourcesQuery.data?.items ?? [], [sourcesQuery.data]);

  const openRun = (kind: 'ips' | 'av' | 'app') => {
    setRunKind(kind);
    setRunOpen(true);
  };

  const runConfirm = async () => {
    if (!confirm) return;
    setConfirmBusy(true);
    try {
      const { kind, pkg } = confirm;
      if (kind === 'activate') {
        await signaturesApi.activate(pkg.id);
        toast.success(`特征包 v${pkg.version}（${kindLabel(pkg.kind)}）已激活`, { title: '激活成功' });
      } else if (kind === 'rollback') {
        await signaturesApi.rollback(pkg.id);
        toast.success(`特征包 v${pkg.version} 已回滚，上一个生效版本已恢复`, { title: '回滚成功' });
      } else {
        await signaturesApi.removePackage(pkg.id);
        toast.success(`特征包 v${pkg.version} 已删除`);
      }
      setConfirm(null);
      invalidateAll();
    } catch (err) {
      toast.error(errorMessage(err, '操作失败'));
    } finally {
      setConfirmBusy(false);
    }
  };

  const testSource = async (s: UpgradeSource) => {
    setTestingSourceId(s.id);
    try {
      const res = await signaturesApi.testSource(s.id);
      setTestResults((prev) => ({ ...prev, [s.id]: { ok: res.ok, message: `${res.message}${res.latency_ms != null ? ` · ${res.latency_ms} ms` : ''}${res.http_status ? ` · HTTP ${res.http_status}` : ''}` } }));
      if (res.ok) toast.success(`升级源「${s.name}」连接正常`, { title: '测试通过' });
      else toast.error(`升级源「${s.name}」测试失败：${res.message}`);
      void qc.invalidateQueries({ queryKey: ['ops', 'signatures', 'sources'] });
    } catch (err) {
      const msg = errorMessage(err, '测试失败');
      setTestResults((prev) => ({ ...prev, [s.id]: { ok: false, message: msg } }));
      toast.error(msg);
    } finally {
      setTestingSourceId(null);
    }
  };

  const removeSource = async () => {
    if (!deletingSource) return;
    if (deletingSource.is_builtin) {
      toast.error('内置升级源不可删除');
      return;
    }
    setSourceBusy(true);
    try {
      await signaturesApi.deleteSource(deletingSource.id);
      toast.success(`升级源「${deletingSource.name}」已删除`);
      setDeletingSource(null);
      handleSourceChanged();
    } catch (err) {
      toast.error(errorMessage(err, '删除升级源失败'));
    } finally {
      setSourceBusy(false);
    }
  };

  /* ---------------- 列定义 ---------------- */
  const pkgColumns: DataTableColumn<SignaturePackage>[] = [
    { id: 'id', header: 'ID', accessor: 'id', width: '64px', cell: (r) => <span className="font-mono text-caption text-ink-3">#{r.id}</span> },
    { id: 'kind', header: '类型', accessor: 'kind', width: '96px', cell: (r) => <Tag tone={r.kind === 'app' ? 'ok' : r.kind === 'av' ? 'purple' : 'cyan'}>{r.kind === 'app' ? 'APP' : r.kind === 'av' ? 'AV' : r.kind === 'ips' ? 'IPS' : r.kind}</Tag> },
    { id: 'version', header: '版本', accessor: 'version', cell: (r) => <span className="font-mono text-ink-1">{r.version}</span> },
    { id: 'rule_count', header: '规则数', accessor: 'rule_count', width: '84px', align: 'right', cell: (r) => <span className="tj-nums font-mono text-ink-2">{r.rule_count ?? '—'}</span> },
    {
      id: 'status',
      header: '状态',
      accessor: 'status',
      width: '88px',
      cell: (r) => (
        <Tag tone={packageStatusTone(r.status)}>
          {r.status === 'active' ? '已激活' : r.status === 'inactive' ? '未激活' : r.status}
        </Tag>
      ),
    },
    { id: 'source', header: '来源', accessor: 'source', width: '110px', cell: (r) => (r.source ? <span className="text-caption text-ink-2">{r.source}</span> : <Dash />) },
    { id: 'checksum', header: '校验和', cell: (r) => <span className="block max-w-[120px] truncate font-mono text-[11px] text-ink-3" title={r.checksum_sha256 ?? ''}>{r.checksum_sha256 ? `${r.checksum_sha256.slice(0, 12)}…` : '—'}</span> },
    { id: 'created_at', header: '导入时间', accessor: 'created_at', width: '150px', cell: (r) => <span className="font-mono text-caption text-ink-3">{formatDateTime(r.created_at)}</span> },
    {
      id: 'actions',
      header: '操作',
      width: '280px',
      align: 'right',
      hideable: false,
      cell: (r) => (
        <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" onClick={() => setPkgDetailId(r.id)}>
            详情
          </Button>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Download size={12} />} onClick={() => void signaturesApi.exportPackage(r.id).then((name) => toast.success(`已导出 ${name}`)).catch((err) => toast.error(errorMessage(err, '导出失败')))}>
            导出
          </RoleButton>
          {r.status !== 'active' ? (
            <RoleButton minRole="admin" size="sm" variant="ghost" icon={<ArrowUpCircle size={12} />} onClick={() => setConfirm({ kind: 'activate', pkg: r })}>
              激活
            </RoleButton>
          ) : null}
          {r.status === 'active' ? (
            <RoleButton minRole="admin" size="sm" variant="ghost" icon={<RotateCcw size={12} />} onClick={() => setConfirm({ kind: 'rollback', pkg: r })}>
              回滚
            </RoleButton>
          ) : null}
          {r.status !== 'active' ? (
            <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={12} />} className="text-cinnabar-400 hover:text-cinnabar-400" onClick={() => setConfirm({ kind: 'delete', pkg: r })}>
              删除
            </RoleButton>
          ) : null}
        </div>
      ),
    },
  ];

  const sourceColumns: DataTableColumn<UpgradeSource>[] = [
    {
      id: 'name',
      header: '升级源',
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-medium text-ink-1">{r.name}</span>
            {r.is_builtin ? <Tag tone="cyan">内置源</Tag> : null}
            <Tag tone="outline">{kindLabel(r.kind)}</Tag>
            {r.auto_update ? (
              <Tag tone="cyan">
                自动 · {r.interval_minutes ?? '—'} 分钟
              </Tag>
            ) : null}
          </div>
          <div className="tj-truncate max-w-[380px] font-mono text-caption text-ink-3" title={r.url}>
            {r.url}
          </div>
        </div>
      ),
    },
    { id: 'auth', header: '鉴权', width: '104px', cell: (r) => (r.auth_type && r.auth_type !== 'none' ? <Tag tone={r.has_auth_token ? 'ok' : 'warn'}>{r.auth_type}{r.has_auth_token ? '' : ' · 未配置'}</Tag> : <span className="text-caption text-ink-3">无</span>) },
    {
      id: 'status',
      header: '状态',
      width: '180px',
      cell: (r) => {
        const tr = testResults[r.id];
        return (
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Switch checked={r.enabled} disabled={!isAdmin} onCheckedChange={(v) => void signaturesApi.updateSource(r.id, { enabled: v }).then(() => { toast.success(`升级源已${v ? '启用' : '停用'}`); handleSourceChanged(); }).catch((err) => toast.error(errorMessage(err, '更新失败')))} aria-label={`${r.enabled ? '停用' : '启用'}升级源 ${r.name}`} />
              {r.last_status ? <Tag tone={sourceStatusTone(r.last_status)}>{r.last_status}</Tag> : <span className="text-caption text-ink-3">未检测</span>}
            </div>
            {r.last_checked_at ? <div className="text-caption text-ink-3">{formatRelativeTime(r.last_checked_at)}</div> : null}
            {tr ? <div className={`text-caption ${tr.ok ? 'text-ok' : 'text-cinnabar-400'}`} title={tr.message}>{tr.message}</div> : null}
            {r.last_error && !tr ? <div className="tj-truncate max-w-[170px] text-caption text-cinnabar-400" title={r.last_error}>{r.last_error}</div> : null}
          </div>
        );
      },
    },
    {
      id: 'actions',
      header: '操作',
      width: '220px',
      align: 'right',
      hideable: false,
      cell: (r) => (
        <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Zap size={12} />} loading={testingSourceId === r.id} onClick={() => void testSource(r)}>
            测试
          </RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={12} />} onClick={() => setSourceForm({ open: true, source: r })}>
            编辑
          </RoleButton>
          {!r.is_builtin ? (
            <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={12} />} className="text-cinnabar-400 hover:text-cinnabar-400" onClick={() => setDeletingSource(r)}>
              删除
            </RoleButton>
          ) : null}
        </div>
      ),
    },
  ];

  const histColumns: DataTableColumn<UpgradeHistoryItem>[] = [
    { id: 'id', header: 'ID', accessor: 'id', width: '64px', cell: (r) => <span className="font-mono text-caption text-ink-3">#{r.id}</span> },
    { id: 'kind', header: '类型', accessor: 'kind', width: '80px', cell: (r) => <Tag tone={r.kind === 'app' ? 'ok' : r.kind === 'av' ? 'purple' : 'cyan'}>{r.kind ? (r.kind === 'app' ? 'APP' : r.kind === 'av' ? 'AV' : r.kind === 'ips' ? 'IPS' : r.kind) : '—'}</Tag> },
    { id: 'action', header: '动作', accessor: 'action', width: '92px', cell: (r) => <span className="text-caption text-ink-2">{r.action || 'upgrade'}</span> },
    {
      id: 'status',
      header: '状态',
      accessor: 'status',
      width: '96px',
      cell: (r) => <Tag tone={historyStatusTone(r.status)}>{r.status === 'running' ? '执行中' : r.status === 'success' ? '成功' : r.status === 'failed' ? '失败' : r.status}</Tag>,
    },
    { id: 'version', header: '版本变化', cell: (r) => <span className="font-mono text-caption text-ink-2">{r.from_version || '—'} → {r.to_version || '—'}</span> },
    { id: 'message', header: '信息', cell: (r) => <span className="block max-w-[260px] truncate text-caption text-ink-3" title={r.message ?? ''}>{r.message || '—'}</span> },
    { id: 'started_at', header: '开始时间', accessor: 'started_at', width: '150px', cell: (r) => <span className="font-mono text-caption text-ink-3">{formatDateTime(r.started_at ?? r.created_at)}</span> },
    {
      id: 'actions',
      header: '操作',
      width: '84px',
      align: 'right',
      hideable: false,
      cell: (r) => (
        <Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); setHistDetailId(r.id); }}>
          详情
        </Button>
      ),
    },
  ];

  /* ---------------- 状态卡片 ---------------- */
  const renderKindState = (title: string, state: SignatureKindState | undefined, kind: 'ips' | 'av' | 'app', builtin: BuiltinSignatureState | undefined, icon: React.ReactNode, tone: 'cyan' | 'gold' | 'ok') => (
    <SectionCard
      title={title}
      tone={tone === 'gold' ? 'gold' : 'default'}
      padding="md"
      actions={
        <div className="flex flex-wrap items-center justify-end gap-1.5">
          {builtin?.available && !builtin.active ? (
            <RoleButton minRole="admin" size="sm" variant="secondary" icon={<RotateCcw size={13} />} onClick={() => setRestoreConfirm(kind)}>
              恢复内置库
            </RoleButton>
          ) : null}
          <RoleButton minRole="admin" size="sm" variant="secondary" icon={<Zap size={13} />} onClick={() => openRun(kind)}>
            立即升级
          </RoleButton>
        </div>
      }
    >
      {statusQuery.isLoading ? (
        <Skeleton className="h-[128px] w-full" />
      ) : (
        <div className="space-y-3" data-testid={`sig-kind-state-${kind}`}>
          <div className="flex items-start gap-4">
            <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-md ${tone === 'gold' ? 'bg-gold-soft text-gold-500' : tone === 'ok' ? 'bg-cyan-soft text-ok' : 'bg-cyan-soft text-cyan-400'}`}>{icon}</div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-caption text-ink-3">当前生效版本</span>
                <Tag tone={state?.version ? (state?.activated_at ? 'cyan' : 'ok') : 'neutral'}>
                  {state?.activated_at ? '已激活特征包' : '内置离线库'}
                </Tag>
              </div>
              <div className="tj-nums break-all font-mono text-h1 font-semibold text-ink-1">{state?.version ?? '未激活'}</div>
              <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-caption text-ink-2 sm:grid-cols-3">
                <span>规则数：<span className="font-mono text-ink-1">{state?.rule_count ?? '—'}</span></span>
                <span>特征包：<span className="font-mono text-ink-1">{state?.package_id != null ? `#${state.package_id}` : '—'}</span></span>
                <span>激活时间：<span className="font-mono text-ink-1">{state?.activated_at ? formatDateTime(state.activated_at) : '内置（未激活包）'}</span></span>
              </div>
            </div>
          </div>
          <div className="rounded-md border border-line-subtle bg-ink-3/20 px-3 py-2" data-testid={`sig-builtin-state-${kind}`}>
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck size={13} className="text-ink-3" />
              <span className="text-caption text-ink-3">内置离线库</span>
              {builtin ? <Tag tone={builtinStatusTone(builtin.status)}>{builtinStatusLabel(builtin.status)}</Tag> : <Tag tone="neutral">状态未提供</Tag>}
              {builtin?.version ? <span className="font-mono text-caption text-ink-2">v{builtin.version}</span> : null}
              {builtin?.rule_count != null ? <span className="text-caption text-ink-3">· {builtin.rule_count} 条</span> : null}
              {builtin?.available === false ? <span className="text-caption text-cinnabar-400">内置库不可用，需检查安装包</span> : null}
            </div>
            <div className="mt-1 break-words text-caption text-ink-3">
              {builtin?.description || '内置特征库随安装包提供，离线可用作兜底；联网升级需配置可达的升级源并校验通过后才会替换生效版本。'}
            </div>
            {builtin?.error ? <div className="mt-1 break-words text-caption text-cinnabar-400">{builtin.error}</div> : null}
            {builtin && builtin.active_source && builtin.active_source !== 'builtin' ? (
              <div className="mt-1 text-caption text-ink-3">当前生效来源：<span className="font-mono text-ink-2">{builtin.active_source}</span>{builtin.active_version ? ` · v${builtin.active_version}` : ''}</div>
            ) : null}
          </div>
        </div>
      )}
    </SectionCard>
  );

  const pkgDetail = pkgDetailQuery.data;
  const pkgDetailFields: DescriptionItem[] = pkgDetail
    ? [
        { label: '包 ID', value: `#${pkgDetail.id}`, mono: true },
        { label: '类型', value: kindLabel(pkgDetail.kind) },
        { label: '版本', value: pkgDetail.version, mono: true },
        { label: '状态', value: pkgDetail.status === 'active' ? '已激活' : pkgDetail.status === 'inactive' ? '未激活' : pkgDetail.status },
        { label: '规则数', value: pkgDetail.rule_count != null ? String(pkgDetail.rule_count) : <Dash /> },
        { label: '来源', value: pkgDetail.source || <Dash /> },
        { label: '导入人', value: pkgDetail.imported_by || <Dash /> },
        { label: '文件可用', value: pkgDetail.file_available == null ? <Dash /> : pkgDetail.file_available ? '是（可导出）' : '否（仅清单）' },
        { label: '导入时间', value: formatDateTime(pkgDetail.created_at) },
        { label: '激活时间', value: pkgDetail.activated_at ? formatDateTime(pkgDetail.activated_at) : <Dash /> },
        { label: '校验和（SHA256）', value: pkgDetail.checksum_sha256 || <Dash />, mono: true, span: 'full' },
        { label: '备注', value: pkgDetail.notes || <Dash />, span: 'full' },
      ]
    : [];

  const confirmCopy = (() => {
    if (!confirm) return { title: '', label: '', impact: null as React.ReactNode };
    const { kind, pkg } = confirm;
    const target = `特征包 v${pkg.version} · ${kindLabel(pkg.kind)}（#${pkg.id}）`;
    if (kind === 'activate') {
      return {
        title: '激活该特征包？',
        label: '激活特征包',
        target,
        impact: (
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>激活后检测引擎立即改用该版本规则，当前生效版本保留以便回滚；</li>
            <li>激活期间会进行完整性校验，校验失败不会切换；</li>
            <li>该操作需要管理员权限，并写入审计日志。</li>
          </ul>
        ),
      };
    }
    if (kind === 'rollback') {
      return {
        title: '回滚当前生效特征包？',
        label: '回滚特征包',
        target: `当前生效：${target}`,
        impact: (
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>回滚后检测规则退回至上一个曾激活的版本，当前版本的规则匹配将失效；</li>
            <li>当前生效版本仍保留为历史特征包，可再次激活；</li>
            <li>该操作需要管理员权限，并写入审计日志。</li>
          </ul>
        ),
      };
    }
    return {
      title: '删除该特征包？',
      label: '删除特征包',
      target,
      impact: (
        <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
          <li>将删除特征包文件与导入记录，删除后不可恢复；</li>
          <li>不能删除当前已激活的特征包；</li>
          <li>该操作需要管理员权限，并写入审计日志。</li>
        </ul>
      ),
    };
  })();

  return (
    <div className="space-y-4">
      {statusQuery.isError ? <OpsErrorBanner error={statusQuery.error} fallback="特征库状态加载失败" onRetry={() => void statusQuery.refetch()} /> : null}

      <div className="grid gap-4 lg:grid-cols-3">
        {renderKindState('IPS 入侵防御规则库', statusQuery.data?.ids, 'ips', statusQuery.data?.builtin?.ips, <RefreshCw size={20} />, 'cyan')}
        {renderKindState('AV 病毒特征库', statusQuery.data?.av, 'av', statusQuery.data?.builtin?.av, <History size={20} />, 'gold')}
        {renderKindState('应用特征库', statusQuery.data?.app, 'app', statusQuery.data?.builtin?.app, <Network size={20} />, 'ok')}
      </div>

      {/* 联网升级与调度 */}
      <div data-testid="sig-upgrade-summary">
        <SectionCard
          title="联网升级与调度"
          description="内置特征库已内置可用（离线兜底）；联网升级需配置可达的升级源并探测通过后，才会拉取特征包并校验激活。"
          padding="md"
          actions={
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={summaryQuery.isFetching && !summaryQuery.isLoading} onClick={() => { void summaryQuery.refetch(); void statusQuery.refetch(); }}>
                刷新状态
              </Button>
              <RoleButton minRole="admin" size="sm" variant="secondary" icon={<Wifi size={13} />} loading={checking} onClick={() => void checkNow()}>
                检查升级源
              </RoleButton>
            </div>
          }
        >
          {summaryQuery.isLoading && !summary ? (
            <Skeleton className="h-28 w-full" />
          ) : (
            <div className="space-y-3">
              {summaryQuery.isError && !summary ? (
                <OpsErrorBanner error={summaryQuery.error} fallback="升级摘要加载失败" onRetry={() => void summaryQuery.refetch()} />
              ) : (
                <Banner
                  tone={
                    summary?.status === 'running' || summary?.status === 'ready' || sources.some((s) => s.is_builtin) || Number(summary?.builtin_source_count ?? 0) > 0
                      ? 'info'
                      : 'warn'
                  }
                  icon={
                    summary?.status === 'ready' || sources.some((s) => s.is_builtin) || Number(summary?.builtin_source_count ?? 0) > 0 ? (
                      <ShieldCheck size={14} />
                    ) : (
                      <Wifi size={14} />
                    )
                  }
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">
                      {summary?.status === 'running'
                        ? '升级任务进行中'
                        : summary?.status === 'ready'
                          ? '升级通道就绪'
                          : sources.some((s) => s.is_builtin) || Number(summary?.builtin_source_count ?? 0) > 0
                            ? '内置升级源已就绪'
                            : '未配置可用的升级源'}
                    </span>
                    <Tag
                      tone={
                        summary?.status === 'ready' || sources.some((s) => s.is_builtin) || Number(summary?.builtin_source_count ?? 0) > 0
                          ? 'ok'
                          : summary?.status === 'running'
                            ? 'cyan'
                            : 'warn'
                      }
                    >
                      {summary?.status || (sources.some((s) => s.is_builtin) ? 'ready' : '—')}
                    </Tag>
                    <span className="break-words">
                      {summary?.status === 'no_sources' && (sources.some((s) => s.is_builtin) || Number(summary?.builtin_source_count ?? 0) > 0)
                        ? '安装包已内置升级源（不可删除），可启用后按计划拉取特征包；离线环境也可直接使用「离线导入」更新特征库。'
                        : summary?.message || '未配置升级源时，请使用离线导入更新特征库；系统不会伪造在线升级成功。'}
                    </span>
                  </div>
                </Banner>
              )}

              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-md border border-line-subtle bg-ink-3/20 p-3">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="text-small font-medium text-ink-1">自动升级计划</div>
                    {!isAdmin ? <Tag tone="outline">管理员可编辑</Tag> : null}
                  </div>
                  <div className="flex flex-wrap items-end gap-3">
                    <label className="flex items-center gap-2 text-caption text-ink-2">
                      <Switch checked={autoDraft.enabled} disabled={!isAdmin || autoSaving} onCheckedChange={(v) => setAutoDraft((prev) => ({ ...prev, enabled: v === true }))} aria-label="自动升级开关" data-testid="sig-auto-switch" />
                      <span>{autoDraft.enabled ? '已开启自动升级' : '已关闭自动升级'}</span>
                    </label>
                    <label className="flex items-center gap-2 text-caption text-ink-2">
                      <span>间隔</span>
                      <Input
                        type="number"
                        min={5}
                        max={10080}
                        step={1}
                        value={autoDraft.interval}
                        disabled={!isAdmin || autoSaving}
                        onChange={(e) => setAutoDraft((prev) => ({ ...prev, interval: e.target.value }))}
                        className="w-[96px]"
                        data-testid="sig-auto-interval"
                        aria-label="自动升级间隔（分钟）"
                      />
                      <span>分钟</span>
                    </label>
                    <RoleButton minRole="admin" size="sm" variant="secondary" loading={autoSaving} onClick={() => void saveAutoConfig()}>
                      保存计划
                    </RoleButton>
                  </div>
                  <div className="mt-2 grid grid-cols-1 gap-1 text-caption text-ink-3 sm:grid-cols-2">
                    <span>下次计划检查：<span className="font-mono text-ink-2" data-testid="sig-next-check">{summary?.next_check ? formatDateTime(summary.next_check) : '—'}</span></span>
                    <span>距下次：<span className="text-ink-2">{summary?.next_check ? formatRelativeTime(summary.next_check) : '—'}</span></span>
                    <span>自动升级源：<span className="font-mono text-ink-2">{summary?.auto_source_count ?? 0} / {summary?.source_count ?? 0}</span></span>
                    <span>已启用升级源：<span className="font-mono text-ink-2">{summary?.enabled_source_count ?? 0}</span></span>
                  </div>
                </div>
                <div className="rounded-md border border-line-subtle bg-ink-3/20 p-3">
                  <div className="mb-2 text-small font-medium text-ink-1">最近检查与任务</div>
                  <div className="space-y-1.5 text-caption text-ink-2">
                    <div>
                      <span className="text-ink-3">最近一次升级任务：</span>
                      {summary?.last_check ? (
                        <span className="inline-flex flex-wrap items-center gap-1.5">
                          <Tag tone={historyStatusTone(summary.last_check.status)}>{summary.last_check.status || '—'}</Tag>
                          <span className="font-mono text-ink-3">#{summary.last_check.history_id ?? '—'}</span>
                          <span>{summary.last_check.message || '—'}</span>
                          {summary.last_check.started_at ? <span className="text-ink-3">· {formatDateTime(summary.last_check.started_at)}</span> : null}
                        </span>
                      ) : (
                        <span className="text-ink-3">暂无记录</span>
                      )}
                    </div>
                    <div>
                      <span className="text-ink-3">最近一次源检查：</span>
                      {summary?.last_source_check ? (
                        <span className="inline-flex flex-wrap items-center gap-1.5">
                          <span className="text-ink-2">{summary.last_source_check.name || (summary.last_source_check.source_id != null ? `源 #${summary.last_source_check.source_id}` : '—')}</span>
                          {summary.last_source_check.last_status ? <Tag tone={sourceStatusTone(summary.last_source_check.last_status)}>{summary.last_source_check.last_status}</Tag> : null}
                          {summary.last_source_check.last_checked_at ? <span className="font-mono text-ink-3">{formatDateTime(summary.last_source_check.last_checked_at)}</span> : null}
                          {summary.last_source_check.last_error ? <span className="break-words text-cinnabar-400">{summary.last_source_check.last_error}</span> : null}
                        </span>
                      ) : (
                        <span className="text-ink-3">暂无记录</span>
                      )}
                    </div>
                    <div>
                      <span className="text-ink-3">运行中的升级：</span>
                      {summary?.running_upgrade ? (
                        <span className="inline-flex flex-wrap items-center gap-1.5">
                          <Tag tone="cyan">running</Tag>
                          <span className="font-mono">#{summary.running_upgrade.history_id ?? '—'}</span>
                          <span>{kindLabel(summary.running_upgrade.kind)}</span>
                          {summary.running_upgrade.source_id != null ? <span className="text-ink-3">· 源 #{summary.running_upgrade.source_id}</span> : null}
                        </span>
                      ) : (
                        <span className="text-ink-3">当前无运行中任务</span>
                      )}
                    </div>
                  </div>
                  {summary?.sources && summary.sources.length > 0 ? (
                    <div className="mt-2 border-t border-line-subtle pt-2" data-testid="sig-source-schedule-list">
                      <div className="mb-1 text-caption text-ink-3">升级源调度计划</div>
                      <ul className="space-y-1 text-caption">
                        {summary.sources.map((src) => (
                          <li key={String(src.source_id)} className="flex flex-wrap items-center gap-1.5">
                            <span className="text-ink-2">{src.name || `源 #${src.source_id}`}</span>
                            <Tag tone={!src.enabled ? 'neutral' : src.auto_update ? 'cyan' : 'outline'}>
                              {!src.enabled ? '已停用' : src.auto_update ? `自动 · ${src.interval_minutes ?? '—'} 分钟` : '仅手动'}
                            </Tag>
                            {src.last_status ? <Tag tone={sourceStatusTone(src.last_status)}>{src.last_status}</Tag> : null}
                            {src.next_check ? <span className="font-mono text-ink-3">下次 {formatDateTime(src.next_check)}</span> : null}
                            {src.due ? <Tag tone="warn">到期</Tag> : null}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  {summary?.source_templates && summary.source_templates.length > 0 ? (
                    <div className="mt-2 border-t border-line-subtle pt-2 text-caption text-ink-3">
                      <span className="text-ink-3">可选源模板：</span>
                      {summary.source_templates.map((tpl) => (
                        <span key={tpl.key} className="mr-2 inline-block">
                          <span className="text-ink-2">{tpl.name}</span>（{tpl.description || '需配置 URL'}）
                        </span>
                      ))}
                    </div>
                  ) : null}
                </div>
              </div>

              {checkResult ? (
                <div className="rounded-md border border-line-subtle bg-ink-3/20 p-3" data-testid="sig-check-result">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <span className="text-small font-medium text-ink-1">升级源可达性检查</span>
                    <Tag tone={checkStatusTone(checkResult.status)}>{checkStatusLabel(checkResult.status)}</Tag>
                    <span className="text-caption text-ink-2">{checkResult.message || '—'}</span>
                    {checkResult.checked_at ? <span className="font-mono text-caption text-ink-3">· {formatDateTime(checkResult.checked_at)}</span> : null}
                  </div>
                  {checkResult.sources && checkResult.sources.length > 0 ? (
                    <ul className="space-y-1.5">
                      {checkResult.sources.map((src, i) => (
                        <li key={`${src.source_id ?? i}`} className="flex flex-wrap items-center gap-2 text-caption">
                          <Tag tone={src.ok ? 'ok' : 'cinnabar'}>{src.ok ? '可达' : '不可达'}</Tag>
                          <span className="text-ink-1">{src.name || `源 #${src.source_id ?? i}`}</span>
                          {src.enabled === false ? <Tag tone="outline">已停用</Tag> : null}
                          {src.http_status != null ? <span className="font-mono text-ink-3">HTTP {src.http_status}</span> : null}
                          {src.latency_ms != null ? <span className="font-mono text-ink-3">{src.latency_ms} ms</span> : null}
                          <span className="min-w-0 break-words text-ink-2">{src.message || '—'}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-caption text-ink-3">没有可检查的已启用升级源；可新建升级源后再检查，或使用「离线导入」。</div>
                  )}
                </div>
              ) : null}
            </div>
          )}
        </SectionCard>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
          <span>升级源：<span className="font-mono text-ink-1">{summary?.source_count ?? sourcesQuery.data?.total ?? sources.length}</span> 个</span>
          <span>·</span>
          <span>自动升级：<span className="text-ink-1">{summary?.auto_enabled ?? statusQuery.data?.auto_enabled ? '已开启' : '已关闭'}</span>{summary?.interval_minutes || statusQuery.data?.interval_minutes ? `（每 ${summary?.interval_minutes ?? statusQuery.data?.interval_minutes} 分钟）` : ''}</span>
          <span>·</span>
          <span>内置库：<Tag tone="ok">内置可用</Tag></span>
          <span>离线模式：<Tag tone="outline">特征库离线导入 / 导出 / 激活 / 回滚</Tag></span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <RoleButton minRole="admin" variant="secondary" size="sm" icon={<Upload size={13} />} onClick={() => setImportOpen(true)}>
            离线导入
          </RoleButton>
          <RoleButton
            minRole="admin"
            variant="primary"
            size="sm"
            icon={<Zap size={13} />}
            onClick={() => openRun('ips')}
          >
            立即升级
          </RoleButton>
        </div>
      </div>
      {!isAdmin ? <div className="text-caption text-ink-3">{canWrite ? '特征包导入、激活、回滚、删除与升级源配置需要管理员权限。' : '当前为只读角色：可查看特征库版本与升级记录，变更操作需要管理员权限。'}</div> : null}

      {/* 离线包 */}
      <SectionCard
        title="特征包（离线包）"
        description="已导入的 IPS / AV / 应用特征包；激活切换生效版本，回滚用于故障恢复"
        tone="gold"
        padding="sm"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select aria-label="特征包类型筛选" className="w-[112px]" value={pkgKind} onChange={(e) => { setPkgKind(e.target.value); setPkgPage(1); }}>
              <option value="">全部类型</option>
              <option value="ips">IPS</option>
              <option value="av">AV</option>
              <option value="app">应用</option>
            </Select>
            <Select aria-label="特征包状态筛选" className="w-[112px]" value={pkgStatus} onChange={(e) => { setPkgStatus(e.target.value); setPkgPage(1); }}>
              <option value="">全部状态</option>
              <option value="active">已激活</option>
              <option value="inactive">未激活</option>
            </Select>
            <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => void packagesQuery.refetch()} loading={packagesQuery.isFetching}>
              刷新
            </Button>
          </div>
        }
      >
        <DataTable<SignaturePackage>
          columns={pkgColumns}
          data={packagesQuery.data?.items ?? []}
          rowKey={(r) => String(r.id)}
          loading={packagesQuery.isLoading}
          error={packagesQuery.isError ? errorMessage(packagesQuery.error, '特征包列表加载失败') : null}
          onRetry={() => void packagesQuery.refetch()}
          emptyTitle={pkgKind || pkgStatus ? '没有符合条件的特征包' : '暂无特征包'}
          emptyDescription="可通过「离线导入」上传离线特征包，或配置升级源后执行「立即升级」。"
          serverPagination={{
            page: pkgPage,
            pageSize: pkgPageSize,
            total: packagesQuery.data?.total ?? 0,
            onPageChange: setPkgPage,
            onPageSizeChange: (n) => {
              setPkgPageSize(n);
              setPkgPage(1);
            },
          }}
          activeKey={pkgDetailId != null ? String(pkgDetailId) : null}
          onRowClick={(r) => setPkgDetailId(r.id)}
          defaultPageSize={20}
        />
      </SectionCard>

      {/* 升级源 */}
      <SectionCard
        title="升级源"
        description="配置 IPS / AV / 应用特征库的拉取来源、鉴权与自动更新计划"
        padding="sm"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => void sourcesQuery.refetch()} loading={sourcesQuery.isFetching}>
              刷新
            </Button>
            <RoleButton minRole="admin" size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setSourceForm({ open: true, source: null })}>
              新建升级源
            </RoleButton>
          </div>
        }
      >
        {sourcesQuery.isError ? (
          <OpsErrorBanner error={sourcesQuery.error} fallback="升级源加载失败" onRetry={() => void sourcesQuery.refetch()} />
        ) : (
          <DataTable<UpgradeSource>
            columns={sourceColumns}
            data={sources}
            rowKey={(r) => String(r.id)}
            loading={sourcesQuery.isLoading}
            emptyTitle="暂无升级源"
            emptyDescription="离线环境可使用「离线导入」更新特征库；联网环境可新建升级源并定时拉取。"
            emptyAction={
              <RoleButton minRole="admin" size="sm" variant="secondary" icon={<Plus size={13} />} onClick={() => setSourceForm({ open: true, source: null })}>
                新建升级源
              </RoleButton>
            }
            bare
            stickyFirstColumn={false}
          />
        )}
      </SectionCard>

      {/* 升级历史 */}
      <SectionCard
        title="升级历史"
        description="特征库升级、激活、回滚与导入任务的执行记录"
        padding="sm"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select aria-label="升级历史类型筛选" className="w-[112px]" value={histKind} onChange={(e) => { setHistKind(e.target.value); setHistPage(1); }}>
              <option value="">全部类型</option>
              <option value="ips">IPS</option>
              <option value="av">AV</option>
              <option value="app">应用</option>
            </Select>
            <Select aria-label="升级历史状态筛选" className="w-[112px]" value={histStatus} onChange={(e) => { setHistStatus(e.target.value); setHistPage(1); }}>
              <option value="">全部状态</option>
              <option value="running">执行中</option>
              <option value="success">成功</option>
              <option value="failed">失败</option>
            </Select>
            <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => void historyQuery.refetch()} loading={historyQuery.isFetching}>
              刷新
            </Button>
          </div>
        }
      >
        <DataTable<UpgradeHistoryItem>
          columns={histColumns}
          data={historyQuery.data?.items ?? []}
          rowKey={(r) => String(r.id)}
          loading={historyQuery.isLoading}
          error={historyQuery.isError ? errorMessage(historyQuery.error, '升级历史加载失败') : null}
          onRetry={() => void historyQuery.refetch()}
          emptyTitle={histKind || histStatus ? '没有符合条件的升级记录' : '暂无升级记录'}
          emptyDescription="执行「立即升级」或导入 / 激活 / 回滚特征包后，记录会显示在这里。"
          serverPagination={{
            page: histPage,
            pageSize: histPageSize,
            total: historyQuery.data?.total ?? 0,
            onPageChange: setHistPage,
            onPageSizeChange: (n) => {
              setHistPageSize(n);
              setHistPage(1);
            },
          }}
          onRowClick={(r) => setHistDetailId(r.id)}
          defaultPageSize={20}
        />
      </SectionCard>

      {historyQuery.data?.items?.some((h) => h.status === 'running' || h.status === 'pending') ? (
        <Banner tone="info" icon={<Play size={14} />}>
          有升级任务正在后台执行，列表每 2.5 秒自动刷新。
        </Banner>
      ) : null}

      {/* 弹层 */}
      <ImportPackageModal open={importOpen} onOpenChange={setImportOpen} onDone={invalidateAll} />

      <RunUpgradeModal
        open={runOpen}
        onOpenChange={setRunOpen}
        sources={sources}
        defaultKind={runKind}
        onDone={(historyId) => {
          invalidateAll();
          if (historyId != null) setHistDetailId(historyId);
        }}
      />

      <SourceModal
        open={sourceForm.open}
        onOpenChange={(o) => setSourceForm((prev) => ({ ...prev, open: o, source: o ? prev.source : null }))}
        source={sourceForm.source}
        onSaved={handleSourceChanged}
      />

      <ConfirmDialog
        open={confirm != null}
        onOpenChange={(o) => {
          if (!o && !confirmBusy) setConfirm(null);
        }}
        title={confirmCopy.title}
        target={confirmCopy.target}
        confirmLabel={confirmCopy.label}
        tone={confirm?.kind === 'delete' ? 'danger' : 'primary'}
        loading={confirmBusy}
        onConfirm={() => void runConfirm()}
        impact={confirmCopy.impact}
      />

      <ConfirmDialog
        open={deletingSource != null}
        onOpenChange={(o) => {
          if (!o && !sourceBusy) setDeletingSource(null);
        }}
        title="删除该升级源？"
        target={deletingSource?.name ?? ''}
        confirmLabel="删除升级源"
        tone="danger"
        loading={sourceBusy}
        onConfirm={() => void removeSource()}
        impact={
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>删除后自动升级任务不再使用该来源；</li>
            <li>已激活的特征库不受影响；</li>
            <li>该操作需要管理员权限，并写入审计日志。</li>
          </ul>
        }
      />

      <ConfirmDialog
        open={restoreConfirm != null}
        onOpenChange={(o) => {
          if (!o && !restoring) setRestoreConfirm(null);
        }}
        title="恢复内置特征库？"
        target={restoreConfirm ? `${kindLabel(restoreConfirm)} · 内置离线库` : ''}
        confirmLabel="恢复内置库"
        tone="primary"
        loading={restoring}
        onConfirm={() => void restoreBuiltin()}
        impact={
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>将把当前生效版本切换回随安装包提供的内置特征库，可离线完成；</li>
            <li>已激活的联网/离线特征包会保留在特征包列表中，可再次激活；</li>
            <li>该操作需要管理员权限，并写入审计日志。</li>
          </ul>
        }
      />

      {/* 特征包详情抽屉 */}
      <Drawer
        open={pkgDetailId != null}
        onOpenChange={(o) => {
          if (!o) setPkgDetailId(null);
        }}
        title={pkgDetail ? `特征包详情 · v${pkgDetail.version}` : '特征包详情'}
        description="离线包清单、校验和与状态"
        size="lg"
        headerExtra={
          pkgDetail ? (
            <RoleButton minRole="admin" size="sm" variant="secondary" icon={<Download size={13} />} onClick={() => void signaturesApi.exportPackage(pkgDetail.id).then((name) => toast.success(`已导出 ${name}`)).catch((err) => toast.error(errorMessage(err, '导出失败')))}>
              导出离线包
            </RoleButton>
          ) : undefined
        }
      >
        {pkgDetailQuery.isLoading ? (
          <Skeleton className="h-40 w-full" />
        ) : pkgDetailQuery.isError ? (
          <OpsErrorBanner error={pkgDetailQuery.error} fallback="特征包详情加载失败" onRetry={() => void pkgDetailQuery.refetch()} />
        ) : pkgDetail ? (
          <div className="space-y-4">
            <DescriptionList items={pkgDetailFields} columns={2} />
            {pkgDetail.manifest ? (
              <div>
                <div className="mb-2 text-small font-medium text-ink-1">清单（manifest）</div>
                <CodeBlock code={JSON.stringify(pkgDetail.manifest, null, 2)} filename="manifest.json" maxHeight={280} />
              </div>
            ) : null}
          </div>
        ) : (
          <EmptyState title="未找到特征包" compact />
        )}
      </Drawer>

      {/* 升级历史详情 */}
      <Drawer
        open={histDetailId != null}
        onOpenChange={(o) => {
          if (!o) setHistDetailId(null);
        }}
        title={histDetailQuery.data ? `升级任务 #${histDetailQuery.data.id}` : '升级任务详情'}
        description="任务执行明细与错误信息"
        size="lg"
      >
        {histDetailQuery.isLoading ? (
          <Skeleton className="h-40 w-full" />
        ) : histDetailQuery.isError ? (
          <OpsErrorBanner error={histDetailQuery.error} fallback="升级任务详情加载失败" onRetry={() => void histDetailQuery.refetch()} />
        ) : histDetailQuery.data ? (
          <div className="space-y-4">
            <DescriptionList
              columns={2}
              items={[
                { label: '任务 ID', value: `#${histDetailQuery.data.id}`, mono: true },
                { label: '状态', value: <Tag tone={historyStatusTone(histDetailQuery.data.status)}>{histDetailQuery.data.status}</Tag> },
                { label: '类型 / 动作', value: `${kindLabel(histDetailQuery.data.kind)} · ${histDetailQuery.data.action || 'upgrade'}` },
                { label: '来源 ID', value: histDetailQuery.data.source_id != null ? `#${histDetailQuery.data.source_id}` : <Dash /> },
                { label: '版本变化', value: `${histDetailQuery.data.from_version || '—'} → ${histDetailQuery.data.to_version || '—'}`, mono: true },
                { label: '特征包', value: histDetailQuery.data.package_id != null ? `#${histDetailQuery.data.package_id}` : <Dash /> },
                { label: '触发人', value: histDetailQuery.data.triggered_by || <Dash /> },
                { label: '校验和', value: histDetailQuery.data.checksum || <Dash />, mono: true },
                { label: '开始时间', value: formatDateTime(histDetailQuery.data.started_at ?? histDetailQuery.data.created_at) },
                { label: '结束时间', value: histDetailQuery.data.finished_at ? formatDateTime(histDetailQuery.data.finished_at) : <Dash /> },
                { label: '信息', value: histDetailQuery.data.message || <Dash />, span: 'full' },
              ]}
            />
            {histDetailQuery.data.detail ? (
              <div>
                <div className="mb-2 text-small font-medium text-ink-1">执行明细</div>
                <CodeBlock code={JSON.stringify(histDetailQuery.data.detail, null, 2)} filename={`upgrade-history-${histDetailQuery.data.id}.json`} maxHeight={320} />
              </div>
            ) : null}
          </div>
        ) : (
          <EmptyState title="未找到升级任务" compact />
        )}
      </Drawer>
    </div>
  );
}
