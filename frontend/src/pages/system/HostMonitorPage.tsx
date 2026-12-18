// 主机实时监控页：2 秒串行轮询、暂停/继续、时间窗切换、CPU/内存/磁盘/网络/进程/传感器全量指标
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  ArrowUpDown,
  BatteryCharging,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  Fan,
  HardDrive,
  ListChecks,
  MemoryStick,
  Network,
  Pause,
  Play,
  RefreshCw,
  Server,
  ShieldAlert,
  Thermometer,
} from 'lucide-react';
import { errorMessage } from '@/api/client';
import { EChart } from '@/charts/EChart';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { Banner, Button, EmptyState, Progress, Skeleton, Spinner, Tag } from '@/components/ui';
import { useHostMetrics } from '@/hooks/useHostMetrics';
import { cn } from '@/lib/cn';
import {
  formatBitrate,
  formatBytes,
  formatDateTime,
  formatNumber,
  formatPercent,
  formatRelativeTime,
  formatTime,
  formatUptime,
} from '@/lib/format';
import type { HostProcessSortDirection, HostProcessSortKey } from './hostMonitorUtils';
import {
  DEFAULT_HOST_WINDOW,
  HOST_LEVEL_META,
  HOST_POLL_INTERVAL_MS,
  HOST_TOP_N,
  HOST_WINDOW_OPTIONS,
  clampPercent,
  countUpInterfaces,
  formatHostUptime,
  formatInterfaceAddresses,
  formatLoadAvg,
  hostCapabilityItems,
  hostLoadLevel,
  hostMetricLevel,
  hostWindowLabel,
  isHostForbiddenError,
  sortHostInterfaces,
  sortHostProcesses,
  filterDisplayProcesses,
  summarizeHostSensors,
} from './hostMonitorUtils';
import {
  buildCoreBarOption,
  buildCpuMemoryTrendOption,
  buildCpuRingOption,
  buildDiskIoTrendOption,
  buildNetworkTrendOption,
} from './hostMonitorCharts';

function percentNumber(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(Number(v))) return '—';
  return Number(v).toFixed(1);
}

function fmtPps(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(Number(v))) return '—';
  return `${formatNumber(Number(v), 1)} pps`;
}

function sumFinite(...values: Array<number | null | undefined>): number | null {
  let total = 0;
  let any = false;
  for (const value of values) {
    if (value != null && Number.isFinite(Number(value))) {
      total += Number(value);
      any = true;
    }
  }
  return any ? total : null;
}

function MetaItem({ label, value, title, mono = true, className }: { label: string; value: string; title?: string; mono?: boolean; className?: string }) {
  return (
    <div className={cn('min-w-0', className)} title={title ?? (value !== '—' ? value : undefined)}>
      <div className="text-caption text-ink-4">{label}</div>
      <div className={cn('mt-0.5 truncate text-small text-ink-1', mono && 'font-mono')}>{value}</div>
    </div>
  );
}

export default function HostMonitorPage() {
  const navigate = useNavigate();
  const {
    data,
    error,
    isLoading,
    isRefreshing,
    paused,
    windowSeconds,
    lastSuccessAt,
    swapSamples,
    setWindowSeconds,
    togglePaused,
    refresh,
  } = useHostMetrics({
    windowSeconds: DEFAULT_HOST_WINDOW,
    topN: HOST_TOP_N,
    includeProcesses: true,
    intervalMs: HOST_POLL_INTERVAL_MS,
  });

  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const [sortKey, setSortKey] = useState<HostProcessSortKey>('cpu');
  const [sortDir, setSortDir] = useState<HostProcessSortDirection>('desc');
  const handleSort = useCallback(
    (key: HostProcessSortKey) => {
      if (key === sortKey) {
        setSortDir((prev) => (prev === 'desc' ? 'asc' : 'desc'));
      } else {
        setSortKey(key);
        setSortDir('desc');
      }
    },
    [sortKey],
  );

  const host = data?.host;
  const cpu = data?.cpu;
  const memory = data?.memory;
  const diskIo = data?.disk_io;
  const network = data?.network;
  const processes = data?.processes;
  const capabilities = data?.capabilities;

  const disks = useMemo(() => (Array.isArray(data?.disks) ? data!.disks : []), [data?.disks]);
  const history = useMemo(() => (Array.isArray(data?.history) ? data!.history : []), [data?.history]);
  const limitations = useMemo(() => (Array.isArray(data?.limitations) ? data!.limitations : []), [data?.limitations]);
  const notes = useMemo(() => (Array.isArray(data?.notes) ? data!.notes : []), [data?.notes]);
  const interfaces = useMemo(() => sortHostInterfaces(network?.interfaces), [network?.interfaces]);
  const sensorSummary = useMemo(() => summarizeHostSensors(data?.sensors, capabilities), [data?.sensors, capabilities]);
  const capabilityItems = useMemo(() => hostCapabilityItems(capabilities), [capabilities]);
  const sortedProcesses = useMemo(
    () => sortHostProcesses(filterDisplayProcesses(processes?.top), sortKey, sortDir),
    [processes?.top, sortKey, sortDir],
  );

  const cpuRingOption = useMemo(() => buildCpuRingOption(cpu?.percent), [cpu?.percent]);
  const coreBarOption = useMemo(() => buildCoreBarOption(cpu?.per_core), [cpu?.per_core]);
  const trendOption = useMemo(() => buildCpuMemoryTrendOption(history, swapSamples), [history, swapSamples]);
  const networkTrendOption = useMemo(() => buildNetworkTrendOption(history), [history]);
  const diskIoOption = useMemo(() => buildDiskIoTrendOption(history), [history]);

  const forbidden = isHostForbiddenError(error);
  const windowLabel = hostWindowLabel(windowSeconds);
  const coresCount = cpu?.logical_cores ?? host?.cpu_count ?? null;
  const perCoreCount = Array.isArray(cpu?.per_core) ? cpu!.per_core.length : 0;
  const coreChartHeight = perCoreCount > 24 ? Math.min(360, perCoreCount * 11 + 30) : 260;
  const cpuLevel = hostMetricLevel(cpu?.percent);
  const cpuMeta = HOST_LEVEL_META[cpuLevel];
  const memLevel = hostMetricLevel(memory?.percent);
  const memMeta = HOST_LEVEL_META[memLevel];
  const swapTotal = memory?.swap_total;
  const swapPercent = memory?.swap_percent;
  const swapAvailable = capabilities?.swap !== false && swapTotal != null && Number.isFinite(Number(swapTotal)) && Number(swapTotal) > 0;
  const swapMeta = HOST_LEVEL_META[hostMetricLevel(swapPercent)];
  const swapUnavailableText = capabilities?.swap === false || swapTotal == null ? '平台未提供交换分区指标' : '当前主机未配置交换分区';
  const loadAvg = cpu?.load_avg;
  const load1 = Array.isArray(loadAvg) && loadAvg.length > 0 && Number.isFinite(Number(loadAvg[0])) ? Number(loadAvg[0]) : null;
  const loadLevel = hostLoadLevel(load1, coresCount);
  const loadMeta = HOST_LEVEL_META[loadLevel];
  const loadText = load1 == null ? '不可用' : load1.toFixed(2);
  const loadHint =
    Array.isArray(loadAvg) && loadAvg.length >= 3
      ? `5m ${Number(loadAvg[1]).toFixed(2)} · 15m ${Number(loadAvg[2]).toFixed(2)}`
      : Array.isArray(loadAvg) && loadAvg.length > 0
        ? formatLoadAvg(loadAvg)
        : '负载均值不可用';
  const netTotal = sumFinite(network?.total_sent_per_sec, network?.total_recv_per_sec);
  const diskTotal = sumFinite(diskIo?.read_bytes_per_sec, diskIo?.write_bytes_per_sec);
  const upInterfaces = countUpInterfaces(interfaces);
  const availableCapCount = capabilityItems.filter((item) => item.available).length;
  const lastUpdatedText = lastSuccessAt
    ? `最近更新 ${formatTime(lastSuccessAt)}（${formatRelativeTime(lastSuccessAt, nowMs)}）`
    : '尚未获取到数据';

  let statusLabel = '实时采集中 · 每 2 秒';
  let statusDotClass = 'bg-ok';
  let statusTextClass = 'text-ok';
  let statusPulsing = true;
  if (paused) {
    statusLabel = '已暂停刷新';
    statusDotClass = 'bg-gold-500';
    statusTextClass = 'text-gold-500';
    statusPulsing = false;
  } else if (error) {
    statusLabel = data ? '刷新异常 · 保留上次数据' : '采集异常';
    statusDotClass = 'bg-cinnabar-500';
    statusTextClass = 'text-cinnabar-400';
    statusPulsing = false;
  } else if (isLoading && !data) {
    statusLabel = '首次采集中…';
    statusDotClass = 'bg-cyan-400';
    statusTextClass = 'text-cyan-400';
  }

  const cpuSortState: 'descending' | 'ascending' | 'none' =
    sortKey === 'cpu' ? (sortDir === 'desc' ? 'descending' : 'ascending') : 'none';
  const memSortState: 'descending' | 'ascending' | 'none' =
    sortKey === 'memory' ? (sortDir === 'desc' ? 'descending' : 'ascending') : 'none';

  const headerActions = (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <div
        className="inline-flex h-8 items-center gap-0.5 rounded-md border border-line-1 bg-bg-2 p-0.5"
        role="group"
        aria-label="趋势时间窗"
      >
        {HOST_WINDOW_OPTIONS.map((opt) => {
          const active = windowSeconds === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              data-testid={`host-window-${opt.value}`}
              aria-pressed={active}
              title={`趋势时间窗：${opt.label}`}
              onClick={() => setWindowSeconds(opt.value)}
              className={cn(
                'inline-flex h-7 items-center gap-1 rounded-sm px-2 text-small transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                active
                  ? 'border border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] bg-cyan-soft text-cyan-400'
                  : 'border border-transparent text-ink-3 hover:bg-bg-3 hover:text-ink-1',
              )}
            >
              <span className="font-mono text-caption">{opt.caption}</span>
              <span className="hidden sm:inline">{opt.label}</span>
            </button>
          );
        })}
      </div>
      <Button
        data-testid="host-pause"
        variant={paused ? 'primary' : 'secondary'}
        size="md"
        icon={paused ? <Play size={13} /> : <Pause size={13} />}
        onClick={togglePaused}
        aria-pressed={paused}
        title={paused ? '继续自动刷新' : '暂停自动刷新'}
      >
        {paused ? '继续刷新' : '暂停刷新'}
      </Button>
      <Button
        data-testid="host-refresh"
        variant="secondary"
        size="md"
        icon={<RefreshCw size={13} className={isRefreshing ? 'animate-spin' : ''} />}
        onClick={refresh}
        title="立即刷新一次"
      >
        立即刷新
      </Button>
    </div>
  );

  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="host-monitor-page">
      <PageHeader
        breadcrumb={[
          { label: '控制台', to: '/dashboard' },
          { label: '系统设置', to: '/system?tab=host' },
          { label: '主机实时监控' },
        ]}
        title="主机实时监控"
        icon={<Activity size={18} />}
        description="实时查看主机 CPU、内存、磁盘、网络与进程状态；每 2 秒串行轮询，上一请求未返回不会发起下一次请求，接口异常时保留上次数据并如实提示。"
        meta={
          <>
            <span>
              数据源 <span className="font-mono text-ink-2">GET /api/v1/system/host/metrics</span>
            </span>
            <span>串行轮询 2 秒</span>
            <Link to="/system?tab=host" className="inline-flex items-center gap-0.5 text-cyan-400 transition-colors hover:text-cyan-300">
              系统运维（服务 / 主机重启）
              <ChevronRight size={12} aria-hidden />
            </Link>
          </>
        }
        actions={headerActions}
      />

      <div
        className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2 text-small"
        data-testid="host-status"
      >
        <span className="inline-flex items-center gap-1.5">
          <span className={cn('h-1.5 w-1.5 rounded-full', statusDotClass, statusPulsing && 'animate-pulse')} aria-hidden />
          <span className={cn('font-medium', statusTextClass)}>{statusLabel}</span>
        </span>
        <span className="inline-flex items-center gap-1.5 text-ink-3" data-testid="host-last-updated">
          <Clock size={12} aria-hidden />
          {lastUpdatedText}
        </span>
        {data?.collected_at ? (
          <span className="text-ink-3">
            采集时刻 <span className="font-mono text-ink-2">{formatTime(data.collected_at)}</span>
          </span>
        ) : null}
        <span className="text-ink-3">
          时间窗 <span className="font-mono text-ink-2">{windowLabel}</span>
        </span>
        <span className="ml-auto inline-flex items-center gap-1.5 text-caption text-ink-3">
          {isRefreshing ? (
            <>
              <Spinner size={12} />
              正在采样…
            </>
          ) : paused ? (
            <span>自动刷新已暂停，可手动刷新</span>
          ) : (
            <span>采样间隔 {data?.sample_interval_seconds ?? 2} 秒</span>
          )}
        </span>
      </div>

      {forbidden ? (
        <div className="rounded-md border border-line-1 bg-bg-2" data-testid="host-forbidden">
          <EmptyState
            icon={<ShieldAlert size={20} />}
            title="无权限查看主机实时监控"
            description={`当前账号无权读取主机实时指标（需要 viewer 及以上角色）。${error ? errorMessage(error, '') : ''}`}
            action={
              <Button variant="secondary" size="md" icon={<ArrowLeft size={13} />} onClick={() => navigate('/dashboard')}>
                返回总览
              </Button>
            }
          />
        </div>
      ) : null}

      {!forbidden && data && (data.degraded || limitations.length > 0 || notes.length > 0) ? (
        <div data-testid="host-degraded-banner">
          <Banner tone={data.degraded ? 'warn' : 'info'} icon={<AlertTriangle size={13} aria-hidden />}>
            <div className="flex min-w-0 flex-col gap-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-medium">{data.degraded ? '部分主机监控指标不可用（降级运行）' : '采集提示'}</span>
                {limitations.map((item) => (
                  <span
                    key={item}
                    className="inline-flex max-w-full items-center rounded-sm border border-line-1 bg-bg-2/70 px-1.5 py-0.5 text-caption text-ink-2"
                  >
                    {item}
                  </span>
                ))}
              </div>
              <div className="text-caption text-ink-2">
                {data.degraded
                  ? '以上为主机监控指标（如虚拟机温度、风扇传感器等）不可用或平台限制，不影响流量采集与威胁检测。'
                  : '主机监控部分采集提示，不影响流量采集与威胁检测。'}
                <Link to="/capture" className="ml-1 inline-flex items-center gap-0.5 text-cyan-300 underline-offset-2 hover:underline">
                  前往采集与解析查看流量采集健康 <ChevronRight size={11} aria-hidden />
                </Link>
              </div>
              {notes.length > 0 ? <div className="text-caption text-ink-3">{notes.join(' · ')}</div> : null}
            </div>
          </Banner>
        </div>
      ) : null}

      {!forbidden && error && data ? (
        <div data-testid="host-error-banner">
          <Banner
            tone="danger"
            action={
              <Button
                size="sm"
                variant="secondary"
                icon={<RefreshCw size={13} />}
                loading={isRefreshing}
                onClick={refresh}
              >
                重试
              </Button>
            }
          >
            刷新失败，已保留上次成功采集的数据（{lastSuccessAt ? formatTime(lastSuccessAt) : '—'}）：
            {errorMessage(error, '无法连接主机指标接口')}
          </Banner>
        </div>
      ) : null}

      {!forbidden && isLoading && !data ? (
        <div className="flex flex-col gap-3" data-testid="host-skeleton" aria-busy="true" aria-label="正在加载主机实时指标">
          <div className="rounded-md border border-line-1 bg-bg-2 p-4">
            <div className="flex items-center gap-3">
              <Skeleton className="h-10 w-10 shrink-0" />
              <div className="min-w-0 flex-1">
                <Skeleton className="h-5 w-48" />
                <Skeleton className="mt-2 h-3 w-72 max-w-full" />
              </div>
              <Skeleton className="h-8 w-28 shrink-0" />
            </div>
            <div className="mt-4 grid grid-cols-2 gap-3 border-t border-line-1 pt-3 sm:grid-cols-3 xl:grid-cols-6">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i}>
                  <Skeleton className="h-3 w-14" />
                  <Skeleton className="mt-2 h-4 w-24 max-w-full" />
                </div>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="rounded-md border border-line-1 bg-bg-2 px-4 py-3.5">
                <Skeleton className="h-3 w-16" />
                <Skeleton className="mt-3 h-7 w-24" />
                <Skeleton className="mt-2.5 h-3 w-28 max-w-full" />
              </div>
            ))}
          </div>
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
            <div className="rounded-md border border-line-1 bg-bg-2 p-4 xl:col-span-5">
              <Skeleton className="h-4 w-32" />
              <div className="mt-4 flex flex-col gap-4 sm:flex-row">
                <Skeleton className="h-[156px] w-[156px] shrink-0 rounded-full self-center" />
                <div className="min-w-0 flex-1 space-y-2.5">
                  {Array.from({ length: 8 }).map((_, i) => (
                    <Skeleton key={i} className="h-3 w-full" />
                  ))}
                </div>
              </div>
            </div>
            <div className="rounded-md border border-line-1 bg-bg-2 p-4 xl:col-span-7">
              <Skeleton className="h-4 w-36" />
              <Skeleton className="mt-4 h-[286px] w-full" />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
            <div className="rounded-md border border-line-1 bg-bg-2 p-4 xl:col-span-7">
              <Skeleton className="h-4 w-36" />
              <Skeleton className="mt-4 h-[190px] w-full" />
              <Skeleton className="mt-3 h-3 w-40" />
              <Skeleton className="mt-3 h-[180px] w-full" />
            </div>
            <div className="rounded-md border border-line-1 bg-bg-2 p-4 xl:col-span-5">
              <Skeleton className="h-4 w-32" />
              <Skeleton className="mt-4 h-[150px] w-full" />
              {Array.from({ length: 3 }).map((_, i) => (
                <div key={i} className="mt-4">
                  <Skeleton className="h-3 w-32" />
                  <Skeleton className="mt-2 h-2 w-full" />
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : null}

      {!forbidden && error && !data && !isLoading ? (
        <div className="rounded-md border border-line-1 bg-bg-2" data-testid="host-error-banner">
          <EmptyState
            icon={<AlertTriangle size={20} />}
            title="主机实时指标加载失败"
            description={`无法获取主机运行状态：${errorMessage(error, '主机指标接口暂时不可用')}。请检查后端服务与网络后，点击重新加载。`}
            action={
              <Button variant="primary" size="md" icon={<RefreshCw size={13} />} loading={isRefreshing} onClick={refresh}>
                重新加载
              </Button>
            }
          />
        </div>
      ) : null}

      {data && !forbidden ? (
        <>
          <section className="rounded-md border border-line-1 bg-bg-2 px-4 py-3" data-testid="host-overview">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-line-2 bg-bg-3 text-cyan-400">
                <Server size={18} aria-hidden />
              </div>
              <div className="min-w-0 flex-1 basis-[260px]">
                <div className="flex flex-wrap items-center gap-2">
                  <h2
                    className="min-w-0 truncate font-mono text-h2 font-semibold text-ink-1"
                    title={host?.hostname ?? undefined}
                  >
                    {host?.hostname || '未知主机'}
                  </h2>
                  <Tag tone="cyan">
                    {host?.os || '未知系统'}
                    {host?.kernel ? ` ${host.kernel}` : ''}
                  </Tag>
                  {host?.arch ? <Tag tone="outline">{host.arch}</Tag> : null}
                  <Tag tone={data.degraded ? 'warn' : 'ok'}>{data.degraded ? '部分指标降级' : '采集正常'}</Tag>
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-small text-ink-3">
                  <span className="min-w-0 truncate" title={host?.cpu_model ?? undefined}>
                    {host?.cpu_model || '处理器型号不可用'}
                  </span>
                  <span className="text-ink-4">·</span>
                  <span className="shrink-0 font-mono">{coresCount ?? '—'} 逻辑核心</span>
                </div>
              </div>
              <div className="ml-auto flex shrink-0 flex-col items-end text-right">
                <div className="text-caption text-ink-4">运行时长</div>
                <div className="font-mono text-h2 font-semibold text-cyan-400" data-testid="host-uptime">
                  {formatHostUptime(host?.uptime_seconds, data.collected_at, nowMs)}
                </div>
              </div>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2.5 border-t border-line-1 pt-3 sm:grid-cols-3 xl:grid-cols-12">
              <MetaItem label="操作系统" value={host?.os ?? '—'} className="xl:col-span-2" />
              <MetaItem label="内核版本" value={host?.kernel ?? '—'} className="xl:col-span-1" />
              <MetaItem label="架构" value={host?.arch ?? '—'} className="xl:col-span-1" />
              <MetaItem
                label="处理器型号"
                value={host?.cpu_model ?? '—'}
                title={host?.cpu_model ?? undefined}
                className="xl:col-span-3"
              />
              <MetaItem label="逻辑核心" value={`${host?.cpu_count ?? cpu?.logical_cores ?? '—'} 核`} className="xl:col-span-1" />
              <MetaItem label="开机时间" value={formatDateTime(host?.boot_time)} className="xl:col-span-2" />
              <MetaItem
                label="采样窗口"
                value={`每 ${data.sample_interval_seconds ?? 2} 秒 · ${windowLabel}`}
                className="xl:col-span-2"
              />
            </div>
          </section>

          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6" data-testid="host-kpi-row">
            <StatCard
              label="CPU 使用率"
              value={percentNumber(cpu?.percent)}
              unit={cpu?.percent == null ? undefined : '%'}
              icon={<Cpu size={16} />}
              tone={cpuMeta.statTone}
              hint={`${coresCount ?? '—'} 逻辑核心 · ${cpuMeta.label}`}
            />
            <StatCard
              label="内存使用率"
              value={percentNumber(memory?.percent)}
              unit={memory?.percent == null ? undefined : '%'}
              icon={<MemoryStick size={16} />}
              tone={memMeta.statTone}
              hint={`${formatBytes(memory?.used)} / ${formatBytes(memory?.total)} · ${memMeta.label}`}
            />
            <StatCard
              label="系统负载"
              value={loadText}
              icon={<Activity size={16} />}
              tone={loadMeta.statTone}
              hint={loadHint}
            />
            <StatCard
              label="进程总数"
              value={formatNumber(processes?.total)}
              unit={processes?.total == null ? undefined : '个'}
              icon={<Database size={16} />}
              tone="cyan"
              hint={`运行中 ${formatNumber(processes?.running)} · Top ${processes?.top?.length ?? 0}`}
            />
            <StatCard
              label="网络吞吐"
              value={formatBitrate(netTotal)}
              icon={<Network size={16} />}
              tone="cyan"
              hint={`↑ ${formatBitrate(network?.total_sent_per_sec)} · ↓ ${formatBitrate(network?.total_recv_per_sec)}`}
            />
            <StatCard
              label="磁盘 IO"
              value={formatBitrate(diskTotal)}
              icon={<HardDrive size={16} />}
              tone="gold"
              hint={`读 ${formatBitrate(diskIo?.read_bytes_per_sec)} · 写 ${formatBitrate(diskIo?.write_bytes_per_sec)}`}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
            <SectionCard
              className="min-w-0 xl:col-span-5"
              title="CPU 实时使用率"
              description={`总体与各逻辑核心 · 阈值 ${HOST_LEVEL_META.ok.label} < ${75}% ≤ ${HOST_LEVEL_META.warn.label} · ≥ ${90}% ${HOST_LEVEL_META.danger.label}`}
              actions={<Tag tone={cpuMeta.tagTone}>{cpuMeta.label}</Tag>}
              padding="md"
            >
              <div className="flex min-w-0 flex-col gap-4 sm:flex-row sm:items-start" data-testid="host-cpu-panel">
                <div className="relative flex h-[156px] w-[156px] shrink-0 items-center justify-center self-center">
                  {cpu?.percent != null && Number.isFinite(Number(cpu.percent)) ? (
                    <>
                      <div className="h-[156px] w-[156px]">
                        <EChart
                          option={cpuRingOption}
                          height={156}
                          ariaLabel="CPU 总体使用率环形图"
                        />
                      </div>
                      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                        <span className="tj-nums font-mono text-[30px] font-semibold leading-none text-ink-1">
                          {percentNumber(cpu.percent)}
                          <span className="ml-0.5 text-body font-normal text-ink-3">%</span>
                        </span>
                        <span className={cn('mt-1.5 text-caption font-medium', cpuMeta.textClass)}>{cpuMeta.label}</span>
                      </div>
                    </>
                  ) : (
                    <div className="flex h-full w-full flex-col items-center justify-center rounded-full border border-dashed border-line-2 text-ink-4">
                      <span className="font-mono text-h2">—</span>
                      <span className="mt-1 text-caption">CPU 不可用</span>
                    </div>
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="mb-1 flex items-center justify-between gap-2 text-caption text-ink-4">
                    <span>各逻辑核心使用率（核心 0 在上）</span>
                    <span className="font-mono">{perCoreCount} 核</span>
                  </div>
                  <EChart
                    option={coreBarOption}
                    height={coreChartHeight}
                    empty={perCoreCount === 0}
                    emptyText="无每核心数据"
                    emptyDescription="当前平台未提供每核心使用率"
                    ariaLabel="各逻辑核心使用率柱状图"
                  />
                </div>
              </div>
            </SectionCard>

            <SectionCard
              className="min-w-0 xl:col-span-7"
              title="CPU / 内存 / Swap 趋势"
              description={`${windowLabel}采样趋势（每 2 秒）· Swap 趋势为本次页面实时采样累积 · 虚线阈值 75% / 90%`}
              actions={<Tag tone="outline">窗口 {windowLabel}</Tag>}
              padding="md"
            >
              <div data-testid="host-trend-panel">
                <EChart
                  option={trendOption}
                  height={286}
                  empty={history.length === 0}
                  emptyText="暂无历史采样"
                  emptyDescription="等待下一个采样周期后显示趋势"
                  ariaLabel="CPU、内存与 Swap 使用率趋势"
                />
                <div
                  className="mt-3 grid grid-cols-1 gap-x-4 gap-y-3 border-t border-line-1 pt-3 sm:grid-cols-2"
                  data-testid="host-memory-swap"
                >
                  <div data-testid="host-memory-usage">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-caption text-ink-3">物理内存</span>
                      <span className={cn('font-mono text-caption', memMeta.textClass)}>
                        {formatPercent(memory?.percent, 1)} · {memMeta.label}
                      </span>
                    </div>
                    <div className="mt-1.5">
                      <Progress
                        value={memory?.percent == null ? 0 : clampPercent(memory.percent)}
                        tone={memMeta.progressTone}
                        size="sm"
                        label="物理内存使用率"
                      />
                    </div>
                    <div className="mt-1 text-caption text-ink-3">
                      已用 <span className="font-mono text-ink-2">{formatBytes(memory?.used)}</span> / 总量
                      <span className="font-mono text-ink-2"> {formatBytes(memory?.total)}</span>
                      {memory?.available != null ? (
                        <> · 可用 <span className="font-mono text-ink-2">{formatBytes(memory.available)}</span></>
                      ) : null}
                    </div>
                  </div>
                  <div data-testid="host-swap-usage">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-caption text-ink-3">交换分区（Swap）</span>
                      {swapAvailable ? (
                        <span className={cn('font-mono text-caption', swapMeta.textClass)}>
                          {formatPercent(swapPercent, 1)} · {swapMeta.label}
                        </span>
                      ) : (
                        <span className="font-mono text-caption text-ink-4">不可用</span>
                      )}
                    </div>
                    <div className="mt-1.5">
                      {swapAvailable ? (
                        <Progress
                          value={clampPercent(swapPercent)}
                          tone={swapMeta.progressTone}
                          size="sm"
                          label="Swap 使用率"
                        />
                      ) : (
                        <div className="h-1.5 rounded-full bg-bg-3" aria-hidden="true" />
                      )}
                    </div>
                    <div className="mt-1 text-caption text-ink-3">
                      {swapAvailable ? (
                        <>
                          已用 <span className="font-mono text-ink-2">{formatBytes(memory?.swap_used)}</span> / 总量
                          <span className="font-mono text-ink-2"> {formatBytes(memory?.swap_total)}</span>
                        </>
                      ) : (
                        swapUnavailableText
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
            <SectionCard
              className="min-w-0 xl:col-span-7"
              title="网络吞吐与网卡"
              description={`上行 ${formatBitrate(network?.total_sent_per_sec)} · 下行 ${formatBitrate(network?.total_recv_per_sec)} · ${upInterfaces}/${interfaces.length} 个网卡启用`}
              actions={<Tag tone="outline">吞吐单位 Mbps</Tag>}
              padding="md"
            >
              <div className="flex min-w-0 flex-col gap-3" data-testid="host-network-panel">
                <EChart
                  option={networkTrendOption}
                  height={190}
                  empty={history.length === 0}
                  emptyText="暂无网络吞吐采样"
                  ariaLabel="网络上下行吞吐趋势"
                />
                <div className="flex items-center justify-between gap-2 text-caption text-ink-4">
                  <span>网卡明细（启用优先，按当前流量降序）</span>
                  <span className="shrink-0 font-mono">共 {interfaces.length} 个</span>
                </div>
                {interfaces.length === 0 ? (
                  <div className="rounded-md border border-line-1">
                    <EmptyState compact title="暂无网卡数据" description="当前主机未返回网络接口信息。" />
                  </div>
                ) : (
                  <ul
                    className="flex max-h-[220px] min-w-0 flex-col divide-y divide-line-1 overflow-y-auto rounded-md border border-line-1"
                    data-testid="host-network-interfaces"
                  >
                    {interfaces.map((iface, idx) => {
                      const errCount = iface.err != null && Number.isFinite(Number(iface.err)) ? Number(iface.err) : 0;
                      const dropCount = iface.drop != null && Number.isFinite(Number(iface.drop)) ? Number(iface.drop) : 0;
                      return (
                        <li key={`${iface.name}-${idx}`} className="flex min-w-0 flex-col gap-1 px-3 py-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                            <span
                              className={cn('h-1.5 w-1.5 shrink-0 rounded-full', iface.is_up ? 'bg-ok' : 'bg-ink-4')}
                              aria-hidden
                            />
                            <span
                              className="min-w-0 max-w-[45%] truncate font-mono text-small font-medium text-ink-1"
                              title={iface.name || undefined}
                            >
                              {iface.name || '未命名网卡'}
                            </span>
                            <Tag tone={iface.is_up ? 'cyan' : 'neutral'}>{iface.is_up ? '启用' : '停用'}</Tag>
                            {iface.speed_mbps != null ? (
                              <Tag tone="outline">{formatNumber(iface.speed_mbps)} Mbps</Tag>
                            ) : null}
                            <span
                              className="min-w-0 flex-1 truncate text-right font-mono text-caption text-ink-4"
                              title={(iface.addresses ?? []).join(' · ')}
                            >
                              {formatInterfaceAddresses(iface.addresses)}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-caption text-ink-3">
                            <span>
                              <span className="text-ink-4">↑</span> {formatBitrate(iface.bytes_sent_per_sec)}
                            </span>
                            <span>
                              <span className="text-ink-4">↓</span> {formatBitrate(iface.bytes_recv_per_sec)}
                            </span>
                            <span>
                              包 {fmtPps(iface.packets_sent_per_sec)} / {fmtPps(iface.packets_recv_per_sec)}
                            </span>
                            <span className={errCount > 0 ? 'text-warn' : undefined}>
                              错误 {formatNumber(iface.err)}
                            </span>
                            <span className={dropCount > 0 ? 'text-cinnabar-400' : undefined}>
                              丢弃 {formatNumber(iface.drop)}
                            </span>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </SectionCard>

            <SectionCard
              className="min-w-0 xl:col-span-5"
              title="磁盘容量与 IO"
              description={`读 ${formatBitrate(diskIo?.read_bytes_per_sec)}（${formatNumber(diskIo?.read_iops, 1)} IOPS）· 写 ${formatBitrate(diskIo?.write_bytes_per_sec)}（${formatNumber(diskIo?.write_iops, 1)} IOPS）`}
              actions={<Tag tone="outline">IO 单位 MB/s</Tag>}
              padding="md"
            >
              <div className="flex min-w-0 flex-col gap-3" data-testid="host-disk-panel">
                <EChart
                  option={diskIoOption}
                  height={150}
                  empty={history.length === 0}
                  emptyText="暂无磁盘 IO 采样"
                  ariaLabel="磁盘读写吞吐趋势"
                />
                {disks.length === 0 ? (
                  <div className="rounded-md border border-line-1">
                    <EmptyState compact title="暂无磁盘挂载信息" description="当前主机未返回磁盘容量数据。" />
                  </div>
                ) : (
                  <ul className="flex min-w-0 flex-col gap-3" data-testid="host-disk-list">
                    {disks.map((disk, idx) => {
                      const level = hostMetricLevel(disk.percent);
                      const meta = HOST_LEVEL_META[level];
                      const mount = disk.mountpoint || disk.device || '未知挂载点';
                      return (
                        <li key={`${disk.mountpoint}-${disk.device}-${idx}`} className="min-w-0">
                          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
                            <div className="flex min-w-0 items-center gap-1.5">
                              <HardDrive size={12} className="shrink-0 text-ink-4" aria-hidden />
                              <span
                                className="truncate font-mono text-small font-medium text-ink-1"
                                title={`${disk.device ?? ''}${disk.fstype ? ' · ' + disk.fstype : ''}`}
                              >
                                {mount}
                              </span>
                              <span className="shrink-0 font-mono text-caption text-ink-4">{disk.fstype ?? '—'}</span>
                            </div>
                            <Tag tone={meta.tagTone}>{formatPercent(disk.percent, 1)} · {meta.label}</Tag>
                          </div>
                          <div className="mt-1.5">
                            <Progress
                              value={clampPercent(disk.percent)}
                              tone={meta.progressTone}
                              size="md"
                              label={`${mount} 使用率`}
                            />
                          </div>
                          <div className="mt-1 flex flex-wrap items-center justify-between gap-x-2 text-caption text-ink-3">
                            <span>
                              已用 <span className="font-mono text-ink-2">{formatBytes(disk.used)}</span> / 总量
                              <span className="font-mono text-ink-2"> {formatBytes(disk.total)}</span>
                            </span>
                            <span>
                              可用 <span className="font-mono text-ink-2">{formatBytes(disk.free)}</span>
                            </span>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
            <SectionCard
              className="min-w-0 xl:col-span-8"
              title="Top 进程"
              description={`按资源占用排序展示前 ${data.top_n ?? HOST_TOP_N} 个进程（已剔除系统空闲进程）· 共 ${formatNumber(processes?.total)} 个进程，运行中 ${formatNumber(processes?.running)} 个`}
              actions={
                <div className="flex items-center gap-2">
                  {processes?.refreshing ? (
                    <span className="inline-flex items-center gap-1 text-caption text-ink-3">
                      <Spinner size={12} />
                      进程刷新中
                    </span>
                  ) : null}
                  <Tag tone="outline">Top {data.top_n ?? HOST_TOP_N}</Tag>
                </div>
              }
              padding="md"
            >
              <div className="flex min-w-0 flex-col gap-2" data-testid="host-process-panel">
                <div className="overflow-x-auto rounded-md border border-line-1" data-testid="host-process-table">
                  {sortedProcesses.length === 0 ? (
                    <EmptyState
                      compact
                      title="暂无进程数据"
                      description="当前平台未返回进程列表（可能缺少权限或 psutil 不可用）。"
                    />
                  ) : (
                    <table className="w-full min-w-[560px] table-fixed border-collapse text-left">
                      <thead>
                        <tr className="bg-bg-3/50 text-caption text-ink-3">
                          <th scope="col" className="w-[72px] px-3 py-2 font-medium">PID</th>
                          <th scope="col" className="px-3 py-2 font-medium">名称</th>
                          <th scope="col" className="w-[104px] px-3 py-2 font-medium">用户</th>
                          <th scope="col" aria-sort={cpuSortState} className="w-[102px] px-3 py-2 text-right font-medium">
                            <button
                              type="button"
                              data-testid="host-sort-cpu"
                              onClick={() => handleSort('cpu')}
                              title="点击按 CPU 使用率排序"
                              className={cn(
                                'ml-auto inline-flex items-center gap-1 rounded-sm px-0.5 py-0.5 text-caption font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                                sortKey === 'cpu' ? 'text-cyan-400' : 'text-ink-3 hover:text-ink-1',
                              )}
                            >
                              CPU%
                              {sortKey === 'cpu' ? (
                                sortDir === 'desc' ? <ArrowDown size={11} aria-hidden /> : <ArrowUp size={11} aria-hidden />
                              ) : (
                                <ArrowUpDown size={11} className="text-ink-4" aria-hidden />
                              )}
                            </button>
                          </th>
                          <th scope="col" aria-sort={memSortState} className="w-[102px] px-3 py-2 text-right font-medium">
                            <button
                              type="button"
                              data-testid="host-sort-memory"
                              onClick={() => handleSort('memory')}
                              title="点击按内存使用率排序"
                              className={cn(
                                'ml-auto inline-flex items-center gap-1 rounded-sm px-0.5 py-0.5 text-caption font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                                sortKey === 'memory' ? 'text-cyan-400' : 'text-ink-3 hover:text-ink-1',
                              )}
                            >
                              内存%
                              {sortKey === 'memory' ? (
                                sortDir === 'desc' ? <ArrowDown size={11} aria-hidden /> : <ArrowUp size={11} aria-hidden />
                              ) : (
                                <ArrowUpDown size={11} className="text-ink-4" aria-hidden />
                              )}
                            </button>
                          </th>
                          <th scope="col" className="w-[92px] px-3 py-2 text-right font-medium">RSS</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sortedProcesses.map((proc, idx) => {
                          const cLevel = hostMetricLevel(proc.cpu_percent);
                          const mLevel = hostMetricLevel(proc.memory_percent);
                          return (
                            <tr
                              key={`${proc.pid}-${proc.name}-${idx}`}
                              className="border-t border-line-1 transition-colors hover:bg-bg-3/50"
                            >
                              <td className="px-3 py-2 font-mono text-small text-ink-3">{proc.pid}</td>
                              <td className="max-w-0 px-3 py-2">
                                <div className="truncate text-small font-medium text-ink-1" title={proc.name || undefined}>
                                  {proc.name || '—'}
                                </div>
                              </td>
                              <td className="max-w-0 px-3 py-2">
                                <div className="truncate font-mono text-caption text-ink-3" title={proc.username ?? undefined}>
                                  {proc.username || '—'}
                                </div>
                              </td>
                              <td
                                className={cn(
                                  'px-3 py-2 text-right font-mono text-small',
                                  cLevel === 'danger' ? 'text-cinnabar-400' : cLevel === 'warn' ? 'text-warn' : 'text-ink-2',
                                )}
                              >
                                {formatPercent(proc.cpu_percent, 1)}
                              </td>
                              <td
                                className={cn(
                                  'px-3 py-2 text-right font-mono text-small',
                                  mLevel === 'danger' ? 'text-cinnabar-400' : mLevel === 'warn' ? 'text-warn' : 'text-ink-2',
                                )}
                              >
                                {formatPercent(proc.memory_percent, 1)}
                              </td>
                              <td className="whitespace-nowrap px-3 py-2 text-right font-mono text-small text-ink-2">
                                {formatBytes(proc.rss_bytes)}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
                <div className="text-caption text-ink-4">
                  点击「CPU%」或「内存%」表头切换排序，默认按资源占用降序；并列时按另一资源、RSS、PID 稳定排序。
                </div>
              </div>
            </SectionCard>

            <div className="min-w-0 xl:col-span-4" data-testid="host-sensor-panel">
              <SectionCard
                className="h-full"
                title="传感器与采集能力"
                description="仅展示当前主机实际提供的传感器；平台不支持或权限不足时如实标注"
                actions={
                  <Tag tone={sensorSummary.hasAny ? 'cyan' : 'neutral'}>
                    {sensorSummary.hasAny ? '传感器部分可用' : '传感器不可用'}
                  </Tag>
                }
                padding="md"
              >
                <div className="flex min-w-0 flex-col gap-3">
                  {!sensorSummary.hasAny ? (
                    <EmptyState
                      compact
                      icon={<Thermometer size={16} />}
                      title="当前主机不支持或不可用"
                      description={sensorSummary.missing.join('；')}
                      className="py-3"
                    />
                  ) : (
                    <div className="flex min-w-0 flex-col gap-2.5">
                      {sensorSummary.temperatures.length > 0 ? (
                        <div>
                          <div className="mb-1 flex items-center gap-1.5 text-caption text-ink-4">
                            <Thermometer size={12} aria-hidden />
                            温度
                          </div>
                          <ul className="flex flex-col gap-1">
                            {sensorSummary.temperatures.map((temp, idx) => {
                              const critical =
                                temp.critical_c != null && temp.current_c != null && Number(temp.current_c) >= Number(temp.critical_c);
                              const high =
                                !critical && temp.high_c != null && temp.current_c != null && Number(temp.current_c) >= Number(temp.high_c);
                              const name = temp.label || temp.chip || `传感器 ${idx + 1}`;
                              return (
                                <li key={`${temp.chip ?? ''}-${temp.label ?? idx}-${idx}`} className="flex items-center justify-between gap-2 text-small">
                                  <span
                                    className="min-w-0 truncate text-ink-2"
                                    title={[temp.chip, temp.label].filter(Boolean).join(' · ')}
                                  >
                                    {name}
                                  </span>
                                  <span
                                    className={cn(
                                      'shrink-0 font-mono',
                                      critical ? 'text-cinnabar-400' : high ? 'text-warn' : 'text-ink-1',
                                    )}
                                  >
                                    {temp.current_c == null ? '—' : `${Number(temp.current_c).toFixed(1)} °C`}
                                    {temp.high_c != null ? (
                                      <span className="ml-1 text-caption text-ink-4">/ 高 {Number(temp.high_c).toFixed(0)}°C</span>
                                    ) : null}
                                  </span>
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      ) : null}
                      {sensorSummary.fans.length > 0 ? (
                        <div>
                          <div className="mb-1 flex items-center gap-1.5 text-caption text-ink-4">
                            <Fan size={12} aria-hidden />
                            风扇
                          </div>
                          <ul className="flex flex-col gap-1">
                            {sensorSummary.fans.map((fan, idx) => (
                              <li key={`${fan.chip ?? ''}-${fan.label ?? idx}-${idx}`} className="flex items-center justify-between gap-2 text-small">
                                <span className="min-w-0 truncate text-ink-2" title={[fan.chip, fan.label].filter(Boolean).join(' · ')}>
                                  {fan.label || fan.chip || `风扇 ${idx + 1}`}
                                </span>
                                <span className="shrink-0 font-mono text-ink-1">
                                  {fan.current_rpm == null ? '—' : `${formatNumber(fan.current_rpm)} RPM`}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      ) : null}
                      {sensorSummary.battery ? (
                        <div>
                          <div className="mb-1 flex items-center gap-1.5 text-caption text-ink-4">
                            <BatteryCharging size={12} aria-hidden />
                            电池
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-mono text-small font-medium text-ink-1">{formatPercent(sensorSummary.battery.percent, 0)}</span>
                            {sensorSummary.battery.power_plugged != null ? (
                              <Tag tone={sensorSummary.battery.power_plugged ? 'ok' : 'neutral'}>
                                {sensorSummary.battery.power_plugged ? '已接通电源' : '电池供电'}
                              </Tag>
                            ) : null}
                            {sensorSummary.battery.secsleft_seconds != null && sensorSummary.battery.secsleft_seconds > 0 ? (
                              <span className="text-caption text-ink-3">预计可用 {formatUptime(sensorSummary.battery.secsleft_seconds)}</span>
                            ) : null}
                          </div>
                          <div className="mt-1.5">
                            <Progress value={clampPercent(sensorSummary.battery.percent)} tone={HOST_LEVEL_META[hostMetricLevel(sensorSummary.battery.percent)].progressTone} size="sm" label="电池电量" />
                          </div>
                        </div>
                      ) : null}
                      {sensorSummary.missing.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {sensorSummary.missing.map((item) => (
                            <span key={item} className="inline-flex max-w-full items-center rounded-sm border border-line-1 bg-bg-3/60 px-1.5 py-0.5 text-caption text-ink-4">{item}</span>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  )}
                  <div className="border-t border-line-1 pt-3" data-testid="host-capability-list">
                    <div className="mb-2 flex items-center justify-between gap-2 text-caption">
                      <span className="inline-flex items-center gap-1 text-ink-4"><ListChecks size={12} aria-hidden />采集能力</span>
                      <span className="font-mono text-ink-3">{availableCapCount}/{capabilityItems.length} 可用</span>
                    </div>
                    <div className="grid grid-cols-2 gap-x-3 gap-y-1.5">
                      {capabilityItems.map((item) => (
                        <div key={item.key} className="flex min-w-0 items-center gap-1.5 text-caption" title={`${item.label}：${item.available ? '可用' : '不可用'}`}>
                          <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', item.available ? 'bg-ok' : 'bg-ink-4/60')} aria-hidden />
                          <span className={cn('truncate', item.available ? 'text-ink-2' : 'text-ink-4')}>{item.label}</span>
                        </div>
                      ))}
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-ink-4">
                      <span className="font-mono">psutil {capabilities?.psutil_available ? capabilities.psutil_version ?? '可用' : '不可用'}</span>
                      <span>采集时刻 <span className="font-mono text-ink-3">{formatTime(data.collected_at)}</span></span>
                      {data.sample_interval_seconds != null ? (
                        <span>采样间隔 <span className="font-mono text-ink-3">{data.sample_interval_seconds} s</span></span>
                      ) : null}
                    </div>
                  </div>
                </div>
              </SectionCard>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-ink-4">
            <span>数据源 <span className="font-mono text-ink-3">GET /api/v1/system/host/metrics</span></span>
            <span>串行轮询间隔 2 秒（上一请求未返回绝不并发）</span>
            <span>{paused ? '自动刷新已暂停，可点击「立即刷新」单次采样' : '切换页面或卸载时自动停止采样'}</span>
          </div>
        </>
      ) : null}
    </div>
  );
}
