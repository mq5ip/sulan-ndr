// 检测中心 · 引擎：多引擎状态、启停管理与文件重扫
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { FileSearch, RefreshCw, RotateCw, ShieldCheck, Sparkles } from 'lucide-react';
import {
  Banner,
  Button,
  DataTable,
  Field,
  Input,
  Select,
  Skeleton,
  Switch,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { formatDateTime } from '@/lib/format';
import { errorMessage } from '@/api/client';
import { detectionApi } from '@/api/ops/detection';
import { toast } from '@/stores/toast';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import type { EngineInfo, FileScanResult, RescanRequest } from '@/types/ops';

const ENGINE_CATEGORY_LABEL: Record<string, string> = {
  network: '网络检测',
  file: '文件检测',
  behavior: '行为分析',
  anomaly: '异常检测',
  intel: '威胁情报',
  sandbox: '沙箱分析',
};

function engineStatusTone(status?: string): 'ok' | 'warn' | 'cinnabar' | 'neutral' | 'cyan' {
  switch (status) {
    case 'ready':
    case 'enabled':
    case 'ok':
    case 'running':
      return 'ok';
    case 'degraded':
      return 'warn';
    case 'disabled':
    case 'stopped':
      return 'neutral';
    case 'error':
    case 'failed':
      return 'cinnabar';
    default:
      return 'cyan';
  }
}

function engineStatusLabel(status?: string): string {
  switch (status) {
    case 'ready':
      return '就绪';
    case 'degraded':
      return '降级可用';
    case 'disabled':
      return '已停用';
    case 'error':
      return '异常';
    case 'failed':
      return '失败';
    default:
      return status ?? '未知';
  }
}

export function EnginesTab() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const [toggling, setToggling] = useState<string | null>(null);

  // 重扫表单
  const [scope, setScope] = useState<'all' | 'unscanned' | 'since'>('unscanned');
  const [limit, setLimit] = useState('200');
  const [since, setSince] = useState('');
  const [rescanError, setRescanError] = useState<string | null>(null);
  const [rescanning, setRescanning] = useState(false);
  const [rescanResult, setRescanResult] = useState<string | null>(null);

  // 单文件扫描
  const [fileId, setFileId] = useState('');
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<FileScanResult | null>(null);

  const enginesQuery = useQuery({
    queryKey: ['ops', 'detection', 'engines'],
    queryFn: () => detectionApi.engines(),
    refetchInterval: 30_000,
  });

  const summaryQuery = useQuery({
    queryKey: ['ops', 'detection', 'summary'],
    queryFn: () => detectionApi.summary(),
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'detection'] });
  };

  const toggleEngine = async (engine: EngineInfo, enabled: boolean) => {
    if (!isAdmin) return;
    setToggling(engine.name);
    try {
      await detectionApi.updateEngine(engine.name, { enabled });
      toast.success(`引擎「${engine.display_name}」已${enabled ? '启用' : '停用'}`);
      invalidate();
    } catch (err) {
      toast.error(errorMessage(err, '更新引擎状态失败'));
    } finally {
      setToggling(null);
    }
  };

  const submitRescan = async () => {
    setRescanError(null);
    setRescanResult(null);
    const lim = Number(limit);
    if (limit.trim() !== '' && (!Number.isFinite(lim) || lim <= 0)) {
      setRescanError('数量上限应为正整数');
      return;
    }
    if (scope === 'since' && !since) {
      setRescanError('按时间重扫需要填写起始时间');
      return;
    }
    setRescanning(true);
    try {
      const body: RescanRequest = { scope: scope as RescanRequest['scope'] };
      if (limit.trim() !== '') body.limit = Math.floor(lim);
      if (scope === 'since') body.since = new Date(since).toISOString();
      const res = (await detectionApi.rescan(body)) as unknown as Record<string, unknown>;
      const summary =
        res && typeof res === 'object'
          ? Object.entries(res)
              .filter(([k]) => ['queued', 'scanned', 'matched', 'alerts_created', 'files', 'total', 'skipped', 'task_id', 'status'].includes(k))
              .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
              .join('，')
          : '';
      setRescanResult(summary || '重扫任务已提交');
      toast.success('文件重扫任务已提交', { title: '已开始' });
      invalidate();
    } catch (err) {
      setRescanError(errorMessage(err, '提交重扫失败'));
    } finally {
      setRescanning(false);
    }
  };

  const submitScan = async () => {
    setScanError(null);
    setScanResult(null);
    const id = fileId.trim();
    if (!/^\d+$/.test(id)) {
      setScanError('请输入数字形式的文件 ID（可在采集与解析 / 全流量检索的文件结果中查看）');
      return;
    }
    setScanning(true);
    try {
      const res = await detectionApi.scanFile(id);
      setScanResult(res);
      if (res.verdict === 'malicious' || res.verdict === 'suspicious') toast.warning(`文件 #${id} 扫描判定为 ${res.verdict}`);
      else toast.success(`文件 #${id} 扫描完成：${res.verdict ?? 'unknown'}`);
      invalidate();
    } catch (err) {
      setScanError(errorMessage(err, '文件扫描失败'));
    } finally {
      setScanning(false);
    }
  };

  const engines = enginesQuery.data?.items ?? [];
  const summary = summaryQuery.data;
  const files = summary?.files;
  const sigVersions = summary?.signature_version;
  const avEngine = engines.find((e) => e.name === 'av');
  const rescanBlocked = Boolean(avEngine && !avEngine.enabled);

  const columns: DataTableColumn<EngineInfo>[] = [
    {
      id: 'engine',
      header: '检测引擎',
      cell: (r) => (
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-cyan-soft text-cyan-400">
            {r.name === 'ids' ? <ShieldCheck size={16} /> : r.name === 'av' ? <FileSearch size={16} /> : <Sparkles size={16} />}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-medium text-ink-1">{r.display_name}</span>
              <span className="font-mono text-caption text-ink-3">{r.name}</span>
            </div>
            <div className="tj-clamp-2 text-caption text-ink-3">{r.description || '—'}</div>
          </div>
        </div>
      ),
    },
    { id: 'category', header: '类别', width: '100px', cell: (r) => <Tag tone="outline">{ENGINE_CATEGORY_LABEL[r.category ?? ''] ?? r.category ?? '—'}</Tag> },
    {
      id: 'status',
      header: '状态',
      width: '104px',
      cell: (r) => <Tag tone={engineStatusTone(r.status)}>{engineStatusLabel(r.status)}</Tag>,
    },
    { id: 'rules_count', header: '启用规则数', width: '104px', align: 'right', cell: (r) => (r.rules_count != null ? <span className="tj-nums font-mono text-ink-1">{r.rules_count}</span> : <Dash />) },
    { id: 'last_run_at', header: '最近运行', width: '150px', cell: (r) => (r.last_run_at ? <span className="font-mono text-caption text-ink-3">{formatDateTime(r.last_run_at)}</span> : <Dash />) },
    { id: 'notes', header: '备注', cell: (r) => (r.notes ? <span className="tj-clamp-2 block max-w-[260px] text-caption text-ink-2">{r.notes}</span> : <Dash />) },
    {
      id: 'enabled',
      header: '启用',
      width: '84px',
      cell: (r) => {
        const patchable = r.name === 'ids' || r.name === 'av';
        if (!patchable) {
          return (
            <span title={`${r.display_name}由系统设置控制`}>
              <Switch checked={r.enabled} disabled onCheckedChange={() => undefined} aria-label={`${r.display_name}由系统设置控制`} />
            </span>
          );
        }
        return (
          <Switch
            checked={r.enabled}
            disabled={!isAdmin || toggling === r.name}
            onCheckedChange={(v) => void toggleEngine(r, v)}
            aria-label={`${r.enabled ? '停用' : '启用'}引擎 ${r.display_name}`}
          />
        );
      },
    },
  ];

  return (
    <div className="space-y-4">
      {enginesQuery.isError ? <OpsErrorBanner error={enginesQuery.error} fallback="引擎列表加载失败" onRetry={() => void enginesQuery.refetch()} /> : null}

      <SectionCard
        title="多引擎检测管线"
        description="旁路流量进入检测管线后依次经过各引擎；IDS 与 AV 可由管理员在此启停，其余引擎由系统设置控制并显示可用状态"
        padding="sm"
        actions={
          <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={enginesQuery.isFetching} onClick={() => void enginesQuery.refetch()}>
            刷新
          </Button>
        }
      >
        <DataTable<EngineInfo>
          columns={columns}
          data={engines}
          rowKey={(r) => r.name}
          loading={enginesQuery.isLoading}
          emptyTitle="暂无引擎信息"
          emptyDescription="检测引擎信息由 GET /detection/engines 提供。"
          bare
          stickyFirstColumn={false}
        />
        {!isAdmin ? <div className="mt-2 text-caption text-ink-3">提示：IDS / AV 引擎启停需要管理员权限；其他引擎的启用状态由系统设置（detection.engines）统一控制。</div> : null}
      </SectionCard>

      <div className="grid gap-4 lg:grid-cols-2">
        <SectionCard
          title="文件重扫"
          description="对已恢复文件重新执行 AV 特征匹配与启发式判断；沙箱仅做静态分析，不执行样本"
          padding="md"
        >
          {rescanError ? <Banner tone="danger" className="mb-3">{rescanError}</Banner> : null}
          {rescanResult ? <Banner tone="info" className="mb-3">重扫结果：{rescanResult}</Banner> : null}
          {rescanBlocked ? <Banner tone="warn" className="mb-3">AV 引擎当前已停用，重扫可能在跳过 AV 匹配的情况下执行；如需完整判定请先启用 AV 引擎。</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="重扫范围" htmlFor="rescan-scope">
              <Select id="rescan-scope" value={scope} onChange={(e) => setScope(e.target.value as 'all' | 'unscanned' | 'since')}>
                <option value="unscanned">未扫描的文件</option>
                <option value="all">全部文件</option>
                <option value="since">指定时间之后</option>
              </Select>
            </Field>
            <Field label="数量上限" htmlFor="rescan-limit" hint="留空由服务端决定">
              <Input id="rescan-limit" type="number" min={1} step={1} value={limit} onChange={(e) => setLimit(e.target.value)} />
            </Field>
            {scope === 'since' ? (
              <Field label="起始时间" htmlFor="rescan-since" hint="本地时间，提交时转换为 UTC">
                <Input id="rescan-since" type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} />
              </Field>
            ) : (
              <div className="flex items-end pb-1.5 text-caption text-ink-3">重扫会产生新的告警并更新检测统计，操作写入审计日志。</div>
            )}
          </div>
          <div className="mt-3 flex items-center justify-between gap-2">
            <span className="text-caption text-ink-3">最近扫描：{summary?.last_scan_at ? formatDateTime(summary.last_scan_at) : '—'}</span>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<RotateCw size={13} />} loading={rescanning} onClick={() => void submitRescan()}>
              提交重扫
            </RoleButton>
          </div>
        </SectionCard>

        <SectionCard title="单文件即时扫描" description="按文件 ID 触发一次 AV 特征匹配；扫描仅在本地静态进行，不执行样本" padding="md">
          {scanError ? <Banner tone="danger" className="mb-3">{scanError}</Banner> : null}
          <div className="flex flex-wrap items-end gap-2">
            <Field label="文件 ID" htmlFor="scan-file-id" className="min-w-[180px] flex-1">
              <Input id="scan-file-id" value={fileId} onChange={(e) => setFileId(e.target.value)} placeholder="例如 1024" inputMode="numeric" />
            </Field>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<FileSearch size={13} />} loading={scanning} onClick={() => void submitScan()}>
              扫描该文件
            </RoleButton>
          </div>
          {scanResult ? (
            <div className="mt-3 space-y-2 rounded-md border border-line-1 bg-bg-1 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-small text-ink-2">判定：</span>
                <Tag tone={scanResult.verdict === 'malicious' ? 'cinnabar' : scanResult.verdict === 'suspicious' ? 'warn' : scanResult.verdict === 'clean' ? 'ok' : 'neutral'}>
                  {scanResult.verdict ?? 'unknown'}
                </Tag>
                {scanResult.av_verdict ? <Tag tone="outline">AV：{scanResult.av_verdict}</Tag> : null}
                {scanResult.alerts_created != null ? <Tag tone="gold">新增告警：{scanResult.alerts_created}</Tag> : null}
              </div>
              <div className="grid gap-x-4 gap-y-1 text-caption text-ink-2 sm:grid-cols-2">
                <span>文件：<span className="text-ink-1">{scanResult.filename ?? '—'}</span></span>
                <span>文件 ID：<span className="font-mono text-ink-1">{scanResult.file_id ?? fileId}</span></span>
                <span className="sm:col-span-2">SHA256：<span className="break-all font-mono text-ink-1">{scanResult.sha256 ?? '—'}</span></span>
                <span>扫描时间：<span className="font-mono text-ink-1">{scanResult.scanned_at ? formatDateTime(scanResult.scanned_at) : '—'}</span></span>
                <span>命中特征：<span className="text-ink-1">{Array.isArray(scanResult.matched) && scanResult.matched.length > 0 ? `${scanResult.matched.length} 条` : '无'}</span></span>
              </div>
              {Array.isArray(scanResult.matched) && scanResult.matched.length > 0 ? (
                <Textarea
                  readOnly
                  rows={Math.min(4, scanResult.matched.length)}
                  value={scanResult.matched.map((m) => (typeof m === 'string' ? m : JSON.stringify(m))).join('\n')}
                  className="font-mono text-[11px]"
                  aria-label="命中特征列表"
                />
              ) : null}
            </div>
          ) : (
            <div className="mt-3 text-caption text-ink-3">尚未执行单文件扫描。扫描结果（判定 / 命中特征 / 新增告警）将显示在此处。</div>
          )}
        </SectionCard>
      </div>

      {summaryQuery.isLoading ? <Skeleton className="h-10 w-full" /> : null}
      {summary ? (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-md border border-line-1 bg-bg-1 px-3 py-2 text-caption text-ink-3">
          <span>
            特征库版本：IPS <span className="font-mono text-ink-1">{sigVersions?.ids ?? '—'}</span> · AV <span className="font-mono text-ink-1">{sigVersions?.av ?? '—'}</span>
          </span>
          <span>
            已扫描文件：<span className="font-mono text-ink-1">{files?.scanned ?? 0}</span> / {files?.total ?? 0}
          </span>
          <span>
            恶意 <span className="font-mono text-sev-critical">{files?.malicious ?? 0}</span> · 可疑 <span className="font-mono text-sev-high">{files?.suspicious ?? 0}</span> · 未扫描{' '}
            <span className="font-mono text-ink-2">{files?.unscanned ?? 0}</span>
          </span>
        </div>
      ) : null}
    </div>
  );
}
