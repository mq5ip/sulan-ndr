// 存储与磁盘水位：展示磁盘空间、数据量、保留策略，提供立即水位清理与按类型手动清理（预览 + 确认令牌）
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Database, Eraser, HardDrive, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { Banner, Button, ConfirmDialog, Input, Switch, Tag } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatNumber } from '@/lib/format';
import { toast } from '@/stores/toast';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import type { StorageOverview, StoragePurgeResult, StoragePurgeTarget } from '@/types/system';

const COUNT_LABEL: Record<string, string> = {
  flows: '流记录',
  dns: 'DNS 记录',
  tls: 'TLS 会话',
  logs: '日志',
  alerts: '告警',
  audit: '审计日志',
  pcap: 'PCAP 文件',
  files: '还原文件',
};

const PURGE_TARGETS: Array<{ key: StoragePurgeTarget; label: string; hint: string }> = [
  { key: 'flows', label: '流记录', hint: '删除指定天数之前的会话流（TimescaleDB 优先整块删除）' },
  { key: 'dns', label: 'DNS 记录', hint: '删除指定天数之前的 DNS 记录' },
  { key: 'tls', label: 'TLS 会话', hint: '删除指定天数之前的 TLS 会话' },
  { key: 'logs', label: '日志', hint: '删除指定天数之前的日志条目' },
  { key: 'alerts', label: '告警', hint: '删除指定天数之前的告警（不可恢复）' },
  { key: 'audit', label: '审计日志', hint: '删除指定天数之前的审计记录' },
  { key: 'pcap', label: 'PCAP 文件', hint: '仅删除未被引用且早于指定天数的 PCAP 证据文件' },
  { key: 'files', label: '还原文件', hint: '仅删除未被告警引用的旧还原文件' },
];

function percentTone(percent: number): 'ok' | 'gold' | 'cinnabar' {
  if (percent >= 90) return 'cinnabar';
  if (percent >= 80) return 'gold';
  return 'ok';
}

function usageBarClass(percent: number): string {
  if (percent >= 90) return 'bg-cinnabar-500';
  if (percent >= 80) return 'bg-gold-500';
  return 'bg-cyan-500';
}

export default function StorageTab() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const [selected, setSelected] = useState<StoragePurgeTarget[]>(['flows', 'pcap']);
  const [days, setDays] = useState(30);
  const [preview, setPreview] = useState<{ counts: Record<string, number>; estimated_bytes: number; cutoff: string } | null>(null);

  const q = useQuery({
    queryKey: ['ops', 'system', 'storage', 'overview'],
    queryFn: () => systemOpsApi.storageOverview(),
    staleTime: 15_000,
    refetchInterval: 30_000,
  });
  const ov: StorageOverview | undefined = q.data;

  const refresh = () => {
    void q.refetch();
    void qc.invalidateQueries({ queryKey: ['ops', 'system', 'settings'] });
  };

  const guard = useConfirmedAction<[boolean], { triggered: boolean; removed?: Record<string, number>; usage_before?: { percent?: number } | null; usage_after?: { percent?: number } | null }>({
    action: 'storage.purge',
    target: 'system',
    purpose: 'ui:storage.disk_guard',
    execute: ([force], token) => systemOpsApi.storageDiskGuard(force, token),
    successMessage: (res) => {
      const removed = res.removed ?? {};
      const total = Object.values(removed).reduce((a, b) => a + (Number(b) || 0), 0);
      return res.triggered ? `水位清理完成：共清理 ${formatNumber(total)} 条/个对象` : '当前磁盘使用率未达到紧急水位，无需清理';
    },
    onSuccess: () => {
      setPreview(null);
      refresh();
    },
  });

  const purge = useConfirmedAction<[StoragePurgeTarget[], number], StoragePurgeResult>({
    action: 'storage.purge',
    target: 'system',
    purpose: 'ui:storage.purge',
    execute: ([targets, olderThan], token) => systemOpsApi.storagePurge({ targets, older_than_days: olderThan }, token),
    successMessage: (res) => `手动清理完成：共删除 ${formatNumber(res.total_removed)} 条/个对象`,
    onSuccess: () => {
      setPreview(null);
      refresh();
    },
  });

  const previewMut = useMutation({
    mutationFn: () => systemOpsApi.storagePurgePreview({ targets: selected, older_than_days: days }),
    onSuccess: (res) => setPreview({ counts: res.counts, estimated_bytes: res.estimated_bytes, cutoff: res.cutoff }),
    onError: (e) => toast.error(errorMessage(e, '预览清理失败')),
  });

  const retention = ov?.retention;
  const disk = ov?.disk;
  const diskPercent = disk ? Number(disk.percent) || 0 : 0;
  const counts = ov?.counts ?? {};
  const selectedCount = selected.length;

  const toggleTarget = (key: StoragePurgeTarget) => {
    setSelected((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));
    setPreview(null);
  };

  const previewTotal = useMemo(
    () => (preview ? Object.values(preview.counts).reduce((a, b) => a + (Number(b) || 0), 0) : 0),
    [preview],
  );

  const guardConfirmMessage = guard.lastResult?.triggered
    ? '水位清理已完成。'
    : '将立即执行磁盘紧急水位清理：按最旧优先删除未引用 PCAP、过期数据与孤立文件，引用中的证据默认保留（除非其所属数据行按保留策略过期）。';

  return (
    <div className="flex flex-col gap-4" data-testid="system-storage-tab">
      <Banner tone={isAdmin ? 'info' : 'readonly'}>
        {isAdmin
          ? '磁盘水位守护每 30 秒检查一次：使用率达到“紧急水位”后自动按最旧优先清理，降到“目标水位”以下；手动强制清理与清理历史数据需要管理员权限与二次确认令牌。'
          : '只读账号可查看磁盘、数据量、保留策略与清理预览；执行清理需要管理员权限。'}
      </Banner>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-small text-ink-3">
          {ov?.generated_at ? `最近刷新：${formatDateTime(ov.generated_at)} · 每 30 秒自动刷新` : '正在加载存储概览…'}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" icon={<RefreshCw size={14} className={q.isFetching ? 'animate-spin' : ''} />} onClick={refresh} disabled={q.isFetching}>
            刷新
          </Button>
          <RoleButton
            minRole="admin"
            size="sm"
            variant="secondary"
            icon={<ShieldAlert size={14} />}
            loading={guard.running}
            disabled={!ov}
            deniedTip="执行水位清理需要管理员权限"
            onClick={() => void guard.run(false)}
            data-testid="storage-run-guard"
          >
            立即检查水位
          </RoleButton>
          <RoleButton
            minRole="admin"
            size="sm"
            variant="danger"
            icon={<AlertTriangle size={14} />}
            loading={guard.running}
            disabled={!ov}
            deniedTip="强制水位清理需要管理员权限"
            onClick={() => void guard.run(true)}
            data-testid="storage-force-guard"
          >
            强制清理至目标水位
          </RoleButton>
        </div>
      </div>

      {q.isError ? (
        <OpsErrorBanner error={q.error} title="加载存储概览失败" onRetry={() => void q.refetch()} />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4" data-testid="storage-kpi-grid">
            <SectionCard title="数据盘使用率" padding="sm" loading={q.isLoading}>
              <div className="flex items-baseline gap-2">
                <span className="font-mono text-2xl font-semibold text-ink-1">{disk ? `${diskPercent.toFixed(1)}%` : '—'}</span>
                <Tag tone={percentTone(diskPercent)}>{disk ? `${formatBytes(disk.used)} / ${formatBytes(disk.total)}` : '不可用'}</Tag>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-bg-3" aria-hidden>
                <div className={`h-full rounded-full ${usageBarClass(diskPercent)}`} style={{ width: `${Math.min(100, Math.max(0, diskPercent))}%` }} />
              </div>
              <div className="mt-1.5 text-caption text-ink-4">
                可用 {disk ? formatBytes(disk.free) : '—'}
                {disk?.path ? ` · 探测路径 ${disk.path}` : ''}
              </div>
            </SectionCard>
            <SectionCard title="数据库大小" padding="sm" loading={q.isLoading}>
              <div className="font-mono text-2xl font-semibold text-ink-1">{ov?.db_size_bytes ? formatBytes(ov.db_size_bytes) : '—'}</div>
              <div className="mt-1.5 text-caption text-ink-4">
                流记录 {formatNumber(counts.flows ?? 0)} · 告警 {formatNumber(counts.alerts ?? 0)} · 日志 {formatNumber(counts.logs ?? 0)}
              </div>
            </SectionCard>
            <SectionCard title="PCAP 磁盘占用" padding="sm" loading={q.isLoading}>
              <div className="font-mono text-2xl font-semibold text-ink-1">{formatBytes(ov?.pcap_storage_bytes ?? 0)}</div>
              <div className="mt-1.5 text-caption text-ink-4">
                登记 {formatNumber(counts.pcap ?? 0)} 个 · {formatBytes(ov?.pcap_recorded_bytes ?? 0)}
              </div>
            </SectionCard>
            <SectionCard title="水位守护" padding="sm" loading={q.isLoading}>
              <div className="flex items-center gap-2 text-small">
                {retention?.disk_guard_enabled ? <Tag tone="ok">已启用</Tag> : <Tag tone="neutral">已关闭</Tag>}
                <span className="text-ink-3">
                  紧急 {retention?.disk_emergency_percent ?? '—'}% → 目标 {retention?.disk_target_percent ?? '—'}%
                </span>
              </div>
              <div className="mt-1.5 text-caption text-ink-4">
                {ov?.job?.last_run_at
                  ? `上次运行：${formatDateTime(ov.job.last_run_at)} · ${ov.job.last_status ?? '—'}`
                  : '调度任务已注册，尚未运行'}
              </div>
            </SectionCard>
          </div>

          <SectionCard
            title="数据保留策略（天）"
            description="自动保留周期来自“系统设置 → 数据保留”；磁盘紧急水位触发时会按严重程度分档缩短有效保留天数，避免磁盘写满。"
            padding="md"
            loading={q.isLoading}
          >
            {retention ? (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4 2xl:grid-cols-6" data-testid="storage-retention-grid">
                {[
                  ['流记录', retention.flow_days],
                  ['DNS 记录', retention.dns_days],
                  ['TLS 会话', retention.tls_days],
                  ['日志', retention.log_days],
                  ['告警', retention.alert_days],
                  ['审计日志', retention.audit_days],
                  ['还原文件', retention.file_days],
                  ['PCAP 文件', retention.pcap_days],
                ].map(([label, value]) => (
                  <div key={String(label)} className="rounded-md border border-line-1 bg-bg-1/50 px-3 py-2">
                    <div className="text-caption text-ink-4">{label}</div>
                    <div className="mt-0.5 font-mono text-h2 font-semibold text-ink-1">{String(value)} <span className="text-small font-normal text-ink-3">天</span></div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-small text-ink-3">暂无保留策略数据。</div>
            )}
            <div className="mt-3 flex flex-wrap items-center gap-2 text-caption text-ink-4">
              <Database size={13} aria-hidden />
              数据量：流 {formatNumber(counts.flows ?? 0)} · DNS {formatNumber(counts.dns ?? 0)} · TLS {formatNumber(counts.tls ?? 0)} · 日志 {formatNumber(counts.logs ?? 0)} · 告警 {formatNumber(counts.alerts ?? 0)} · 审计 {formatNumber(counts.audit ?? 0)} · 还原文件 {formatNumber(counts.files ?? 0)}
            </div>
          </SectionCard>

          <SectionCard
            title="手动清理历史数据"
            description="选择数据类型与保留最近多少天；先预览将删除的数量，再执行。执行需要二次确认令牌，清理不可恢复。被告警/攻击链引用的 PCAP 与还原文件不会被删除。"
            padding="md"
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <RoleButton
                  minRole="admin"
                  size="sm"
                  variant="secondary"
                  icon={<Eraser size={14} />}
                  loading={previewMut.isPending}
                  disabled={selectedCount === 0 || days < 1}
                  deniedTip="预览清理需要管理员权限"
                  onClick={() => previewMut.mutate()}
                  data-testid="storage-purge-preview"
                >
                  预览将删除的数据
                </RoleButton>
                <RoleButton
                  minRole="admin"
                  size="sm"
                  variant="danger"
                  icon={<Trash2 size={14} />}
                  loading={purge.running}
                  disabled={selectedCount === 0 || days < 1 || !preview}
                  deniedTip="执行清理需要管理员权限"
                  onClick={() => void purge.run(selected, days)}
                  data-testid="storage-purge-execute"
                >
                  执行清理
                </RoleButton>
              </div>
            }
          >
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-3">
                <label className="flex flex-col gap-1 text-small text-ink-2">
                  保留最近天数
                  <Input
                    type="number"
                    min={1}
                    max={3650}
                    value={String(days)}
                    onChange={(e) => {
                      const n = Math.max(1, Math.min(3650, Math.floor(Number(e.target.value) || 1)));
                      setDays(n);
                      setPreview(null);
                    }}
                    className="w-32 font-mono"
                    aria-label="清理早于多少天的数据"
                  />
                </label>
                <div className="text-caption text-ink-4">
                  将删除早于 <span className="font-mono text-ink-2">{days}</span> 天的所选数据；当前选择 {selectedCount} 类。
                </div>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4" role="group" aria-label="选择要清理的数据类型">
                {PURGE_TARGETS.map((t) => {
                  const on = selected.includes(t.key);
                  return (
                    <label
                      key={t.key}
                      className={
                        'flex min-w-0 cursor-pointer items-start gap-2 rounded-md border px-3 py-2 transition-colors ' +
                        (on ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]' : 'border-line-1 bg-bg-1/40 hover:border-line-2')
                      }
                    >
                      <Switch checked={on} onCheckedChange={() => toggleTarget(t.key)} disabled={!isAdmin} aria-label={`清理${t.label}`} />
                      <span className="min-w-0">
                        <span className="block text-small font-medium text-ink-1">{t.label}</span>
                        <span className="block break-words text-caption leading-4 text-ink-4">{t.hint}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
              {preview ? (
                <div className="rounded-md border border-line-1 bg-bg-1/60 px-3 py-2.5" data-testid="storage-purge-preview-result">
                  <div className="flex flex-wrap items-center gap-2 text-small text-ink-2">
                    <Tag tone={previewTotal > 0 ? 'gold' : 'ok'}>预计删除 {formatNumber(previewTotal)} 条/个对象</Tag>
                    <span>约 {formatBytes(preview.estimated_bytes)}</span>
                    <span className="text-caption text-ink-4">截止时间 {formatDateTime(preview.cutoff)}</span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-caption text-ink-3">
                    {Object.entries(preview.counts).map(([k, v]) => (
                      <span key={k} className="font-mono">{COUNT_LABEL[k] ?? k}：{formatNumber(v)}</span>
                    ))}
                  </div>
                  {previewTotal === 0 ? (
                    <div className="mt-1.5 text-caption text-ink-4">没有满足条件的数据，无需清理。</div>
                  ) : null}
                </div>
              ) : null}
              {purge.error ? (
                <Banner tone="danger" onClose={() => purge.reset()}>{purge.error}</Banner>
              ) : null}
              <div className="rounded-md border border-line-1/70 bg-bg-1/30 px-3 py-2 text-caption leading-5 text-ink-4">
                <HardDrive size={12} className="mr-1 inline" aria-hidden />
                提示：根分区承载 /opt/sulan-ndr 下全部数据（PCAP、还原文件、备份）与数据库；请确保根分区容量充足。自动保留与磁盘水位守护可在“系统设置 → 数据保留”调整。
              </div>
            </div>
          </SectionCard>
        </>
      )}

      <ConfirmDialog
        open={guard.open}
        onOpenChange={(o) => {
          if (!o) guard.cancel();
        }}
        title="磁盘水位清理二次确认"
        target="system"
        impact={guardConfirmMessage}
        confirmLabel="确认执行清理"
        tone="danger"
        loading={guard.confirming || guard.running}
        error={guard.error}
        onConfirm={() => void guard.confirm()}
      >
        {guard.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-3 px-3 py-2 text-small text-ink-2">
            <span>确认令牌已过期，需要重新获取。</span>
            <Button variant="secondary" size="sm" loading={guard.issuing} onClick={() => void guard.reissue()}>
              重新获取令牌
            </Button>
          </div>
        ) : null}
      </ConfirmDialog>
      <ConfirmDialog
        open={purge.open}
        onOpenChange={(o) => {
          if (!o) purge.cancel();
        }}
        title="手动清理历史数据二次确认"
        target="system"
        impact={`将删除早于 ${days} 天的所选数据（${selected.map((k) => COUNT_LABEL[k] ?? k).join('、')}），操作不可恢复；被引用的证据 PCAP/还原文件会保留。`}
        confirmLabel="确认删除"
        tone="danger"
        loading={purge.confirming || purge.running}
        error={purge.error}
        onConfirm={() => void purge.confirm()}
      >
        {purge.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-3 px-3 py-2 text-small text-ink-2">
            <span>确认令牌已过期，需要重新获取。</span>
            <Button variant="secondary" size="sm" loading={purge.issuing} onClick={() => void purge.reissue()}>
              重新获取令牌
            </Button>
          </div>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}
