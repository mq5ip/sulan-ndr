// GeoIP 数据集与联网升级（T34）：内置离线库状态、当前生效数据集、自动升级配置与升级源管理
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Globe2, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import {
  Banner, Button, ConfirmDialog, Field, Input, Modal, Select, Switch, Tag, Tooltip,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatNumber } from '@/lib/format';
import { toast } from '@/stores/toast';
import type {
  GeoipRollbackResult,
  GeoipSource,
  GeoipSourceTestResult,
  GeoipUpgradeResult,
} from '@/types/system';

interface SourceFormState {
  name: string;
  url: string;
  format: 'auto' | 'csv' | 'json';
  enabled: boolean;
  verify_tls: boolean;
  sha256: string;
}

const EMPTY_SOURCE_FORM: SourceFormState = {
  name: '', url: '', format: 'auto', enabled: true, verify_tls: true, sha256: '',
};

function sourceToForm(s: GeoipSource): SourceFormState {
  const fmt = s.format === 'csv' || s.format === 'json' ? s.format : 'auto';
  return {
    name: s.name ?? '',
    url: s.url ?? '',
    format: fmt,
    enabled: Boolean(s.enabled),
    verify_tls: s.verify_tls !== false,
    sha256: s.sha256 ?? '',
  };
}

function lastStatusMeta(status?: string | null): { label: string; tone: 'ok' | 'cinnabar' | 'gold' | 'neutral' } {
  const v = String(status ?? '').toLowerCase();
  if (v === 'success' || v === 'ok' || v === 'updated') return { label: '成功', tone: 'ok' };
  if (v === 'failed' || v === 'fail' || v === 'error') return { label: '失败', tone: 'cinnabar' };
  if (v === 'rolled_back' || v === 'rollback') return { label: '已回滚', tone: 'gold' };
  return { label: status ? String(status) : '尚未执行', tone: 'neutral' };
}

/** GeoIP 状态与联网升级区（嵌入 GeoipTab 顶部）。 */
export function GeoipUpgradeSection() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();

  const statusQ = useQuery({
    queryKey: ['ops', 'system', 'geoip', 'status'],
    queryFn: () => systemOpsApi.geoipStatus(),
    refetchInterval: 30_000,
    retry: 1,
  });
  const sourcesQ = useQuery({
    queryKey: ['ops', 'system', 'geoip', 'sources'],
    queryFn: () => systemOpsApi.geoipSources(),
    retry: 1,
  });

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'system', 'geoip'] });
  };

  const status = statusQ.data;
  const sources: GeoipSource[] = Array.isArray(sourcesQ.data?.items)
    ? sourcesQ.data.items
    : Array.isArray(status?.sources) ? status.sources : [];
  const enabledSources = sources.filter((s) => s.enabled);
  const builtin = status?.builtin;
  const current = status?.current;

  // ---- 自动升级配置 ----
  const [autoEnabled, setAutoEnabled] = useState(false);
  const [intervalStr, setIntervalStr] = useState('1440');
  const [configDirty, setConfigDirty] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);

  useEffect(() => {
    if (!status) return;
    setAutoEnabled(Boolean(status.auto_update_enabled));
    setIntervalStr(String(status.interval_minutes ?? 1440));
    setConfigDirty(false);
    setConfigError(null);
  }, [status?.auto_update_enabled, status?.interval_minutes]);

  const configMut = useMutation({
    mutationFn: (body: { auto_update_enabled?: boolean; interval_minutes?: number }) => systemOpsApi.updateGeoipConfig(body),
    onSuccess: () => {
      setConfigDirty(false);
      setConfigError(null);
      toast.success('GeoIP 自动升级配置已保存');
      invalidateAll();
    },
    onError: (e) => {
      const msg = errorMessage(e, '保存 GeoIP 自动升级配置失败');
      setConfigError(msg);
      toast.error(msg);
    },
  });

  const handleSaveConfig = () => {
    if (!isAdmin) return;
    const n = Number(intervalStr);
    if (!Number.isInteger(n) || n < 5 || n > 10080) {
      setConfigError('自动升级间隔必须为 5 ~ 10080 之间的整数（分钟）');
      return;
    }
    setConfigError(null);
    configMut.mutate({ auto_update_enabled: autoEnabled, interval_minutes: n });
  };

  // ---- 联网升级 / 回滚 ----
  const [upgradeSourceId, setUpgradeSourceId] = useState<string>('');
  const [upgradeResult, setUpgradeResult] = useState<GeoipUpgradeResult | null>(null);
  const [upgradeError, setUpgradeError] = useState<string | null>(null);
  const [rollbackResult, setRollbackResult] = useState<GeoipRollbackResult | null>(null);
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [rollbackError, setRollbackError] = useState<string | null>(null);

  const upgradeMut = useMutation({
    mutationFn: (sourceId: number | null) => systemOpsApi.upgradeGeoip(sourceId),
    onSuccess: (res) => {
      setUpgradeResult(res);
      setUpgradeError(null);
      setRollbackResult(null);
      if (res.ok && res.updated) toast.success(`GeoIP 数据集已更新：${res.version}（${formatNumber(res.record_count)} 条）`);
      else if (res.ok) toast.info(res.message || '数据集已是最新');
      else toast.error(res.message || 'GeoIP 联网升级失败，已保留当前生效库');
      invalidateAll();
    },
    onError: (e) => {
      const msg = errorMessage(e, 'GeoIP 联网升级失败');
      setUpgradeResult(null);
      setUpgradeError(msg);
      toast.error(msg);
    },
  });

  const rollbackMut = useMutation({
    mutationFn: () => systemOpsApi.rollbackGeoip(),
    onSuccess: (res) => {
      setRollbackOpen(false);
      setRollbackError(null);
      setRollbackResult(res);
      setUpgradeResult(null);
      setUpgradeError(null);
      toast.success(`已回滚 GeoIP 数据集：${res.version}（${formatNumber(res.record_count)} 条）`);
      invalidateAll();
    },
    onError: (e) => {
      const msg = errorMessage(e, 'GeoIP 回滚失败');
      setRollbackError(msg);
      toast.error(msg);
    },
  });

  // ---- 升级源测试 ----
  const [testResults, setTestResults] = useState<Record<number, GeoipSourceTestResult>>({});
  const testMut = useMutation({
    mutationFn: (id: number) => systemOpsApi.testGeoipSource(id),
    onSuccess: (res, id) => {
      setTestResults((prev) => ({ ...prev, [id]: res }));
      if (res.ok) toast.success(`升级源测试通过：解析 ${formatNumber(res.record_count)} 条记录`);
      else toast.error(res.message || '升级源测试失败');
    },
    onError: (e, id) => {
      const msg = errorMessage(e, '升级源测试失败');
      setTestResults((prev) => ({ ...prev, [id]: { ok: false, record_count: 0, format: null, message: msg } }));
      toast.error(msg);
    },
  });
  const testingId = testMut.isPending ? testMut.variables : null;

  // ---- 升级源新增 / 编辑 / 删除 ----
  const [sourceFormOpen, setSourceFormOpen] = useState(false);
  const [editingSource, setEditingSource] = useState<GeoipSource | null>(null);
  const [sourceForm, setSourceForm] = useState<SourceFormState>(EMPTY_SOURCE_FORM);
  const [sourceErrors, setSourceErrors] = useState<Record<string, string>>({});
  const [savingSource, setSavingSource] = useState(false);

  const openCreateSource = () => {
    setEditingSource(null);
    setSourceForm(EMPTY_SOURCE_FORM);
    setSourceErrors({});
    setSourceFormOpen(true);
  };
  const openEditSource = (s: GeoipSource) => {
    setEditingSource(s);
    setSourceForm(sourceToForm(s));
    setSourceErrors({});
    setSourceFormOpen(true);
  };
  const closeSourceForm = (open: boolean) => {
    if (!open && !savingSource) {
      setSourceFormOpen(false);
      setEditingSource(null);
      setSourceErrors({});
    }
  };
  const setSourceField = <K extends keyof SourceFormState>(key: K, value: SourceFormState[K]) => {
    setSourceForm((prev) => ({ ...prev, [key]: value }));
    setSourceErrors((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key as string];
      return next;
    });
  };

  const validateSource = (): Record<string, string> => {
    const errs: Record<string, string> = {};
    const name = sourceForm.name.trim();
    const url = sourceForm.url.trim();
    const sha = sourceForm.sha256.trim();
    if (!name) errs.name = '请输入升级源名称';
    else if (name.length > 128) errs.name = '名称不超过 128 个字符';
    if (!url) errs.url = '请输入升级源 URL';
    else if (!/^https?:\/\/.+/i.test(url)) errs.url = 'URL 必须以 http:// 或 https:// 开头';
    else if (url.length > 2048) errs.url = 'URL 不超过 2048 个字符';
    if (sha && !/^[a-fA-F0-9]{64}$/.test(sha)) errs.sha256 = 'SHA-256 必须为 64 位十六进制字符串（可留空）';
    return errs;
  };

  const handleSaveSource = async () => {
    const errs = validateSource();
    setSourceErrors(errs);
    if (Object.keys(errs).length > 0) return;
    const sha = sourceForm.sha256.trim();
    const body: Record<string, unknown> = {
      name: sourceForm.name.trim(),
      url: sourceForm.url.trim(),
      format: sourceForm.format,
      enabled: sourceForm.enabled,
      verify_tls: sourceForm.verify_tls,
    };
    if (sha) body.sha256 = sha.toLowerCase();
    else if (editingSource) body.sha256 = null;
    setSavingSource(true);
    try {
      if (editingSource) {
        await systemOpsApi.updateGeoipSource(editingSource.id, body);
        toast.success(`已更新升级源「${sourceForm.name.trim()}」`);
      } else {
        await systemOpsApi.createGeoipSource(body);
        toast.success(`已新增升级源「${sourceForm.name.trim()}」`);
      }
      setSourceFormOpen(false);
      setEditingSource(null);
      invalidateAll();
    } catch (e) {
      toast.error(errorMessage(e, '保存升级源失败'));
    } finally {
      setSavingSource(false);
    }
  };

  const [togglingId, setTogglingId] = useState<number | null>(null);
  const handleToggleSource = async (s: GeoipSource, enabled: boolean) => {
    setTogglingId(s.id);
    try {
      await systemOpsApi.updateGeoipSource(s.id, { enabled });
      toast.success(enabled ? `已启用升级源「${s.name}」` : `已停用升级源「${s.name}」`);
      invalidateAll();
    } catch (e) {
      toast.error(errorMessage(e, '切换升级源状态失败'));
    } finally {
      setTogglingId(null);
    }
  };

  const [deletingSource, setDeletingSource] = useState<GeoipSource | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const deleteMut = useMutation({
    mutationFn: (id: number) => systemOpsApi.deleteGeoipSource(id),
    onSuccess: () => {
      toast.success('升级源已删除');
      setDeletingSource(null);
      setDeleteError(null);
      invalidateAll();
    },
    onError: (e) => {
      const msg = errorMessage(e, '删除升级源失败');
      setDeleteError(msg);
      toast.error(msg);
    },
  });

  const checkMeta = lastStatusMeta(status?.last_status);
  const anyPending = upgradeMut.isPending || rollbackMut.isPending;
  const sourcesLoading = (statusQ.isLoading || sourcesQ.isLoading) && !sourcesQ.data;

  return (
    <div className="flex flex-col gap-4" data-testid="geoip-upgrade-section">
      {statusQ.isError ? (
        <OpsErrorBanner error={statusQ.error} title="加载 GeoIP 数据集状态失败" onRetry={() => { void statusQ.refetch(); void sourcesQ.refetch(); }} />
      ) : null}

      <SectionCard
        title="GeoIP 数据集与联网升级"
        description="内置 DB-IP Lite 离线库兜底；可按需配置升级源联网下载新数据集并原子切换，失败保留当前生效库"
        tone="gold"
        padding="md"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="ghost"
              size="sm"
              icon={<RefreshCw size={14} className={statusQ.isFetching || sourcesQ.isFetching ? 'animate-spin' : ''} />}
              onClick={() => { void statusQ.refetch(); void sourcesQ.refetch(); }}
              disabled={statusQ.isFetching}
            >
              刷新状态
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-4">
          {!isAdmin ? <Banner tone="readonly">只读账号可查看 GeoIP 数据集状态与升级源；联网升级、回滚、配置与升级源管理需要管理员权限。</Banner> : null}

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
            <div className="flex min-w-0 flex-col gap-2 rounded-lg border border-line-2 bg-bg-2 p-3" data-testid="geoip-status-builtin">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-small font-medium text-ink-2">
                  <ShieldCheck size={14} className="text-cyan-300" />内置离线库
                </span>
                <Tag tone="cyan">内置版本</Tag>
              </div>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="font-mono text-xl font-semibold text-ink-1">{builtin?.version ?? '—'}</span>
                <span className="text-small text-ink-3">{formatNumber(builtin?.record_count)} 条国家/地区区间</span>
              </div>
              <div className="text-[11px] leading-relaxed text-ink-3 break-words">
                {builtin?.attribution || 'IP Geolocation by DB-IP (https://db-ip.com) - DB-IP Lite，CC BY 4.0 署名'}
              </div>
              {builtin?.updated_at ? (
                <div className="text-[11px] text-ink-4">内置数据日期：{formatDateTime(builtin.updated_at)}</div>
              ) : null}
            </div>

            <div className="flex min-w-0 flex-col gap-2 rounded-lg border border-line-2 bg-bg-2 p-3" data-testid="geoip-status-current">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-small font-medium text-ink-2">
                  <Globe2 size={14} className="text-gold-300" />当前生效库
                </span>
                <Tag tone={current && !current.is_builtin ? 'gold' : 'neutral'}>
                  {current ? (current.is_builtin ? '内置离线库' : '联网升级数据集') : '—'}
                </Tag>
              </div>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="font-mono text-xl font-semibold text-ink-1">{current?.version ?? '—'}</span>
                <span className="text-small text-ink-3">{formatNumber(current?.record_count)} 条记录</span>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-ink-3">
                <span>来源：{current && !current.is_builtin && current.source_name ? current.source_name : '内置离线库'}</span>
                <span>更新时间：{current?.updated_at ? formatDateTime(current.updated_at) : '—'}</span>
                <span>上一版：{current?.previous_available ? '可回滚' : '无'}</span>
              </div>
            </div>

            <div className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-line-2 bg-bg-2 p-3" data-testid="geoip-status-auto">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-small font-medium text-ink-2">自动联网升级</span>
                <Switch
                  checked={autoEnabled}
                  disabled={!isAdmin || !status || configMut.isPending}
                  onCheckedChange={(v) => { setAutoEnabled(v === true); setConfigDirty(true); setConfigError(null); }}
                  aria-label="启用 GeoIP 自动升级"
                  data-testid="geoip-auto-switch"
                />
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <Field label="升级间隔（分钟）" className="min-w-[140px] flex-1">
                  <Input
                    type="number"
                    min={5}
                    max={10080}
                    value={intervalStr}
                    disabled={!isAdmin || !status}
                    onChange={(e) => { setIntervalStr(e.target.value); setConfigDirty(true); setConfigError(null); }}
                    aria-label="GeoIP 自动升级间隔（分钟）"
                    data-testid="geoip-interval-input"
                  />
                </Field>
                <RoleButton
                  minRole="admin"
                  variant="primary"
                  size="sm"
                  loading={configMut.isPending}
                  disabled={!status || !configDirty}
                  tooltip={configDirty ? undefined : '当前没有未保存的配置修改'}
                  deniedTip="修改自动升级配置需要管理员权限"
                  onClick={() => void handleSaveConfig()}
                  data-testid="geoip-config-save"
                >
                  保存配置
                </RoleButton>
              </div>
              <div className="text-[11px] leading-relaxed text-ink-3">
                间隔范围 5 ~ 10080 分钟；开启后由后端调度器按间隔检查并更新数据集。
                {configDirty ? <span className="ml-1 text-gold-300">有未保存的修改</span> : null}
              </div>
              {configError ? <div role="alert" className="text-small text-cinnabar-400">{configError}</div> : null}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <div className="min-w-0 rounded-md border border-line-1 bg-bg-1 px-2.5 py-2">
              <div className="text-[11px] text-ink-3">最近检查</div>
              <div className="truncate text-small text-ink-1" title={status?.last_check_at ?? ''}>{status?.last_check_at ? formatDateTime(status.last_check_at) : '—'}</div>
            </div>
            <div className="min-w-0 rounded-md border border-line-1 bg-bg-1 px-2.5 py-2">
              <div className="text-[11px] text-ink-3">最近更新</div>
              <div className="truncate text-small text-ink-1" title={status?.last_update_at ?? ''}>{status?.last_update_at ? formatDateTime(status.last_update_at) : '—'}</div>
            </div>
            <div className="min-w-0 rounded-md border border-line-1 bg-bg-1 px-2.5 py-2">
              <div className="text-[11px] text-ink-3">上次状态</div>
              <div className="flex items-center gap-1.5"><Tag tone={checkMeta.tone}>{checkMeta.label}</Tag></div>
            </div>
            <div className="min-w-0 rounded-md border border-line-1 bg-bg-1 px-2.5 py-2">
              <div className="text-[11px] text-ink-3">升级源（启用 / 总数）</div>
              <div className="text-small text-ink-1">{enabledSources.length} / {sources.length}</div>
            </div>
          </div>

          {status?.last_error ? (
            <Banner tone="danger" data-testid="geoip-last-error">
              上次联网升级/检查错误：<span className="break-words">{status.last_error}</span>
            </Banner>
          ) : null}

          <div className="flex flex-col gap-2 rounded-lg border border-line-2 bg-bg-1 p-3">
            <div className="flex flex-wrap items-end gap-2">
              <Field label="升级源" className="min-w-[220px] flex-1 sm:max-w-[420px]">
                <Select
                  value={upgradeSourceId}
                  onChange={(e) => { setUpgradeSourceId(e.target.value); setUpgradeError(null); }}
                  disabled={upgradeMut.isPending || enabledSources.length === 0}
                  aria-label="选择联网升级源"
                  data-testid="geoip-upgrade-source-select"
                >
                  <option value="">自动选择已启用的升级源</option>
                  {enabledSources.map((s) => (
                    <option key={s.id} value={String(s.id)}>{s.name}{s.is_default ? '（预设 DB-IP 月度源）' : ''}</option>
                  ))}
                </Select>
              </Field>
              <RoleButton
                minRole="admin"
                variant="primary"
                size="sm"
                icon={<Download size={14} />}
                loading={upgradeMut.isPending}
                disabled={anyPending || sourcesLoading || enabledSources.length === 0}
                tooltip={enabledSources.length === 0 ? '没有已启用的升级源，请先新增或启用升级源' : '下载并校验所选升级源的数据集，成功后原子切换'}
                deniedTip="联网升级 GeoIP 数据集需要管理员权限"
                onClick={() => {
                  setUpgradeError(null);
                  setUpgradeResult(null);
                  const sid = upgradeSourceId ? Number(upgradeSourceId) : null;
                  upgradeMut.mutate(Number.isFinite(sid as number) && sid ? sid : null);
                }}
                data-testid="geoip-upgrade-btn"
              >
                {upgradeMut.isPending ? '正在联网升级…' : '立即联网升级'}
              </RoleButton>
              <RoleButton
                minRole="admin"
                variant="secondary"
                size="sm"
                icon={<RefreshCw size={14} />}
                disabled={anyPending || !current?.previous_available}
                tooltip={current?.previous_available ? '回滚到上一版升级数据集（保留当前库为可回滚版本）' : '当前没有可回滚的上一版升级数据集'}
                deniedTip="回滚 GeoIP 数据集需要管理员权限"
                onClick={() => { setRollbackError(null); setRollbackOpen(true); }}
                data-testid="geoip-rollback-btn"
              >
                回滚上一版
              </RoleButton>
            </div>
            {enabledSources.length === 0 && !sourcesLoading ? (
              <div className="text-small text-gold-300" data-testid="geoip-no-source-hint">
                未启用任何升级源：联网升级不可用，当前仍使用生效库（内置或上次升级数据集）。请先在下方新增或启用升级源。
              </div>
            ) : (
              <div className="text-[11px] text-ink-3">
                联网下载经服务端出站校验（默认仅 HTTPS 公网地址）；升级失败不会破坏当前生效库与内置离线库。
                {current?.previous_available ? '' : ' 首次升级成功后才能使用「回滚上一版」。'}
              </div>
            )}
          </div>

          {upgradeError ? (
            <Banner tone="danger" data-testid="geoip-upgrade-error">
              <span className="font-medium">联网升级失败：</span><span className="break-words">{upgradeError}</span>
            </Banner>
          ) : null}
          {upgradeResult ? (
            <Banner
              tone={upgradeResult.ok ? 'info' : 'danger'}
              data-testid="geoip-upgrade-result"
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">{upgradeResult.ok ? (upgradeResult.updated ? '联网升级成功' : '无需更新') : '联网升级失败，当前生效库保持不变'}</span>
                {upgradeResult.ok ? (
                  <>
                    <span className="font-mono">版本 {upgradeResult.version || '—'}</span>
                    <span>{formatNumber(upgradeResult.record_count)} 条记录</span>
                  </>
                ) : null}
                {typeof upgradeResult.duration_ms === 'number' ? <span className="text-ink-3">耗时 {formatNumber(upgradeResult.duration_ms)} ms</span> : null}
              </div>
              {upgradeResult.message ? <div className="mt-1 break-words text-small text-ink-2">{upgradeResult.message}</div> : null}
            </Banner>
          ) : null}
          {rollbackResult ? (
            <Banner tone="info" data-testid="geoip-rollback-result">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">已回滚到上一版数据集</span>
                <span className="font-mono">版本 {rollbackResult.version || '—'}</span>
                <span>{formatNumber(rollbackResult.record_count)} 条记录</span>
                {rollbackResult.source_name ? <span>来源：{rollbackResult.source_name}</span> : null}
              </div>
              {rollbackResult.message ? <div className="mt-1 break-words text-small text-ink-2">{rollbackResult.message}</div> : null}
            </Banner>
          ) : null}

          {/* 升级源列表 */}
          <div className="flex flex-col gap-2" data-testid="geoip-sources-list">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-small font-medium text-ink-1">联网升级源</div>
                <div className="text-[11px] text-ink-3">默认预设为 DB-IP Lite 月度源模板，可修改或停用但不可删除；自定义源支持 auto / csv / json。</div>
              </div>
              <RoleButton
                minRole="admin"
                variant="secondary"
                size="sm"
                icon={<Plus size={14} />}
                deniedTip="新增 GeoIP 升级源需要管理员权限"
                onClick={openCreateSource}
                data-testid="geoip-source-add"
              >
                新增升级源
              </RoleButton>
            </div>
            {sourcesQ.isError && !statusQ.data ? (
              <OpsErrorBanner error={sourcesQ.error} title="加载 GeoIP 升级源失败" onRetry={() => void sourcesQ.refetch()} />
            ) : null}
            {sourcesLoading ? (
              <div className="flex flex-col gap-2" aria-busy="true">
                <div className="h-16 animate-pulse rounded-lg bg-bg-2" />
                <div className="h-16 animate-pulse rounded-lg bg-bg-2" />
              </div>
            ) : sources.length === 0 ? (
              <div className="rounded-lg border border-dashed border-line-2 px-4 py-6 text-center text-small text-ink-3">
                暂无升级源。可新增一个 CSV / JSON 数据集 URL 作为联网升级源。
              </div>
            ) : (
              <div className="flex flex-col gap-2">
                {sources.map((s) => {
                  const tr = testResults[s.id];
                  const toggling = togglingId === s.id;
                  return (
                    <div
                      key={s.id}
                      className="flex flex-col gap-2 rounded-lg border border-line-2 bg-bg-2 p-3"
                      data-testid={`geoip-source-row-${s.id}`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex min-w-0 flex-1 flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-small font-medium text-ink-1">{s.name}</span>
                            {s.is_default ? <Tag tone="cyan">默认预设源</Tag> : <Tag tone="neutral">自定义源</Tag>}
                            <Tag tone={s.enabled ? 'ok' : 'neutral'}>{s.enabled ? '已启用' : '已停用'}</Tag>
                            <Tag tone="outline">{String(s.format || 'auto').toUpperCase()}</Tag>
                            {s.verify_tls === false ? <Tag tone="gold">跳过 TLS 校验</Tag> : null}
                          </div>
                          <div className="break-all font-mono text-[11px] leading-relaxed text-ink-2">{s.url}</div>
                          {s.sha256 ? <div className="break-all text-[11px] text-ink-3">SHA-256：{s.sha256}</div> : <div className="text-[11px] text-ink-4">未配置 SHA-256 校验</div>}
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          <div className="mr-1 flex h-8 items-center">
                            <Switch
                              checked={s.enabled}
                              disabled={!isAdmin || toggling}
                              onCheckedChange={(v) => void handleToggleSource(s, v === true)}
                              aria-label={`启用升级源 ${s.name}`}
                            />
                          </div>
                          <RoleButton
                            minRole="admin"
                            variant="ghost"
                            size="sm"
                            icon={<RefreshCw size={13} className={testingId === s.id ? 'animate-spin' : ''} />}
                            loading={testingId === s.id}
                            deniedTip="测试升级源需要管理员权限"
                            onClick={() => testMut.mutate(s.id)}
                            data-testid={`geoip-source-test-${s.id}`}
                          >
                            测试
                          </RoleButton>
                          <RoleButton
                            minRole="admin"
                            variant="ghost"
                            size="sm"
                            icon={<Pencil size={13} />}
                            deniedTip="编辑升级源需要管理员权限"
                            onClick={() => openEditSource(s)}
                            data-testid={`geoip-source-edit-${s.id}`}
                          >
                            编辑
                          </RoleButton>
                          {s.is_default ? (
                            <Tooltip content="默认预设源不可删除，可修改或停用">
                              <span className="inline-flex" tabIndex={-1}>
                                <Button variant="ghost" size="sm" icon={<Trash2 size={13} />} disabled>删除</Button>
                              </span>
                            </Tooltip>
                          ) : (
                            <RoleButton
                              minRole="admin"
                              variant="ghost"
                              size="sm"
                              icon={<Trash2 size={13} />}
                              deniedTip="删除升级源需要管理员权限"
                              onClick={() => { setDeleteError(null); setDeletingSource(s); }}
                              data-testid={`geoip-source-delete-${s.id}`}
                            >
                              删除
                            </RoleButton>
                          )}
                        </div>
                      </div>
                      {tr ? (
                        <div
                          role="status"
                          data-testid={`geoip-source-test-result-${s.id}`}
                          className={tr.ok
                            ? 'rounded-md border border-ok/40 bg-ok/10 px-2.5 py-1.5 text-small text-ink-1'
                            : 'rounded-md border border-danger/40 bg-danger/10 px-2.5 py-1.5 text-small text-ink-1'}
                        >
                          <span className="font-medium">{tr.ok ? '测试通过' : '测试失败'}</span>
                          {tr.ok ? (
                            <>
                              <span className="ml-2">可解析 {formatNumber(tr.record_count)} 条记录</span>
                              {tr.format ? <span className="ml-2 font-mono text-ink-3">{String(tr.format).toUpperCase()}</span> : null}
                            </>
                          ) : null}
                          <div className="mt-0.5 break-words text-ink-2">{tr.message}</div>
                          <div className="mt-0.5 text-[11px] text-ink-4">测试仅下载解析验证，不会激活或替换当前生效库。</div>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </SectionCard>

      {/* 回滚确认 */}
      <ConfirmDialog
        open={rollbackOpen}
        onOpenChange={(open) => { if (!open && !rollbackMut.isPending) { setRollbackOpen(false); setRollbackError(null); } }}
        title="确认回滚 GeoIP 数据集？"
        target={current ? `${current.version} → 上一版` : '上一版数据集'}
        impact="回滚后将立即把当前生效库切换到上一版升级数据集（若上一版为内置库则回到内置库）；当前库会保留为可再次回滚的版本。"
        confirmLabel="回滚上一版"
        tone="danger"
        loading={rollbackMut.isPending}
        error={rollbackError}
        onConfirm={() => { setRollbackError(null); rollbackMut.mutate(); }}
      />

      {/* 删除升级源确认 */}
      <ConfirmDialog
        open={Boolean(deletingSource)}
        onOpenChange={(open) => { if (!open && !deleteMut.isPending) { setDeletingSource(null); setDeleteError(null); } }}
        title="确认删除 GeoIP 升级源？"
        target={deletingSource?.name ?? ''}
        impact="删除后该升级源不再可用于联网升级；默认预设源受保护不可删除。"
        confirmLabel="删除升级源"
        tone="danger"
        loading={deleteMut.isPending}
        error={deleteError}
        onConfirm={() => { if (deletingSource) deleteMut.mutate(deletingSource.id); }}
      />

      {/* 新增 / 编辑升级源 */}
      <Modal
        open={sourceFormOpen}
        onOpenChange={closeSourceForm}
        title={editingSource ? `编辑升级源 #${editingSource.id}` : '新增 GeoIP 升级源'}
        description="升级源 URL 需指向 GeoIP country CSV（可 gzip）或 JSON 数据集；下载由服务端校验并解析。"
        size="lg"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => closeSourceForm(false)} disabled={savingSource}>取消</Button>
            <Button variant="primary" loading={savingSource} icon={<Plus size={14} />} onClick={() => void handleSaveSource()} data-testid="geoip-source-save">
              {editingSource ? '保存修改' : '创建升级源'}
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-3" data-testid="geoip-source-form">
          {editingSource?.is_default ? (
            <Banner tone="info">默认预设源（DB-IP Lite 月度源模板）可修改 URL 或停用，但不可删除；URL 支持 {'{yyyy}'} / {'{mm}'} 占位符。</Banner>
          ) : null}
          <Field label="名称" required error={sourceErrors.name || null}>
            <Input
              value={sourceForm.name}
              onChange={(e) => setSourceField('name', e.target.value)}
              placeholder="例如 内部镜像 GeoIP 数据集"
              invalid={Boolean(sourceErrors.name)}
              maxLength={128}
              data-testid="geoip-source-name"
            />
          </Field>
          <Field label="URL" required error={sourceErrors.url || null} hint="支持 http:// 或 https://；默认出站策略仅允许 HTTPS 公网地址">
            <Input
              value={sourceForm.url}
              onChange={(e) => setSourceField('url', e.target.value)}
              placeholder="例如 https://mirror.example.com/geoip/country-lite.csv.gz"
              invalid={Boolean(sourceErrors.url)}
              className="font-mono text-small"
              data-testid="geoip-source-url"
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field label="数据格式">
              <Select
                value={sourceForm.format}
                onChange={(e) => setSourceField('format', e.target.value === 'csv' ? 'csv' : e.target.value === 'json' ? 'json' : 'auto')}
                aria-label="升级源数据格式"
              >
                <option value="auto">自动识别（auto）</option>
                <option value="csv">CSV（csv / csv.gz）</option>
                <option value="json">JSON</option>
              </Select>
            </Field>
            <Field label="启用升级源">
              <div className="flex h-8 items-center">
                <Switch checked={sourceForm.enabled} onCheckedChange={(v) => setSourceField('enabled', v === true)} aria-label="启用升级源" />
              </div>
            </Field>
            <Field label="TLS 证书校验">
              <div className="flex h-8 items-center">
                <Switch checked={sourceForm.verify_tls} onCheckedChange={(v) => setSourceField('verify_tls', v === true)} aria-label="校验 TLS 证书" />
              </div>
            </Field>
          </div>
          <Field label="SHA-256 校验值（可选）" error={sourceErrors.sha256 || null} hint="64 位十六进制；填写后下载内容必须匹配才会激活">
            <Input
              value={sourceForm.sha256}
              onChange={(e) => setSourceField('sha256', e.target.value)}
              placeholder="留空则不校验摘要"
              invalid={Boolean(sourceErrors.sha256)}
              className="font-mono text-small"
              maxLength={64}
              data-testid="geoip-source-sha256"
            />
          </Field>
        </div>
      </Modal>
    </div>
  );
}
