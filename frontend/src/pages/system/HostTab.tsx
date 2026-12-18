// 主机监控与运维：CPU/内存/磁盘/网络/进程实时指标、历史曲线与主机重启（确认令牌 + 双重门控）
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Activity, Cpu, Database, HardDrive, MemoryStick, Network, Power, RefreshCw, ShieldAlert, Terminal } from 'lucide-react';
import { Banner, Button, ConfirmDialog, Field, Input, Tag } from '@/components/ui';
import { SectionCard, StatCard } from '@/components/domain';
import { DescriptionList } from '@/components/ui';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { EChart, type TjChartOption } from '@/charts/EChart';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatBitrate, formatBytes, formatDateTime, formatNumber, formatPercent, formatUptime } from '@/lib/format';
import { toast } from '@/stores/toast';

type Rec = Record<string, any>;

const AXIS_COLOR = 'var(--tj-text-3)';
const SPLIT_COLOR = 'var(--tj-chart-grid)';

function num(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function MeterBar({ value, tone = 'cyan' }: { value: number; tone?: 'cyan' | 'gold' | 'cinnabar' }) {
  const pct = Math.max(0, Math.min(100, value));
  const color = tone === 'cinnabar' ? 'var(--tj-danger)' : tone === 'gold' ? 'var(--tj-gold-500)' : 'var(--tj-cyan-500)';
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-bg-4">
      <div className="h-full rounded-full transition-[width] duration-500" style={{ width: `${pct}%`, background: color }} />
    </div>
  );
}

function toneForPercent(p: number): 'cyan' | 'gold' | 'cinnabar' {
  if (p >= 90) return 'cinnabar';
  if (p >= 75) return 'gold';
  return 'cyan';
}

export default function HostTab() {
  const { isAdmin } = useOpsRole();
  const [delay, setDelay] = useState('3');
  const [rebootResult, setRebootResult] = useState<Rec | null>(null);

  const q = useQuery({
    queryKey: ['ops', 'system', 'host-metrics'],
    queryFn: () => systemOpsApi.hostMetrics({ window_seconds: 600, top_n: 10, include_processes: true }),
    refetchInterval: 5_000,
  });
  const m: Rec = q.data ?? {};
  const host: Rec = m.host ?? {};
  const cpu: Rec = m.cpu ?? {};
  const memory: Rec = m.memory ?? {};
  const disks: Rec[] = Array.isArray(m.disks) ? m.disks : [];
  const diskIo: Rec = m.disk_io ?? {};
  const network: Rec = m.network ?? {};
  const ifaces: Rec[] = Array.isArray(network.interfaces) ? network.interfaces : [];
  const processes: Rec = m.processes ?? {};
  const topProcs: Rec[] = Array.isArray(processes.top) ? processes.top : [];
  const sensors: Rec = m.sensors ?? {};
  const temperatures: Rec[] = Array.isArray(sensors.temperatures) ? sensors.temperatures : [];
  const fans: Rec[] = Array.isArray(sensors.fans) ? sensors.fans : [];
  const battery: Rec | null = sensors.battery && typeof sensors.battery === 'object' ? sensors.battery : null;
  const caps: Rec = m.capabilities ?? {};
  const history: Rec[] = Array.isArray(m.history) ? m.history : [];
  const limitations: unknown[] = Array.isArray(m.limitations) ? m.limitations : [];
  const notes: unknown[] = Array.isArray(m.notes) ? m.notes : [];
  const perCore: number[] = Array.isArray(cpu.per_core) ? cpu.per_core.map((v: unknown) => num(v)) : [];
  const loadAvg: number[] | null = Array.isArray(cpu.load_avg) ? cpu.load_avg.map((v: unknown) => num(v)) : null;

  const cpuOpt = useMemo<TjChartOption>(() => ({
    tooltip: { trigger: 'axis' },
    legend: { top: 0, right: 0, textStyle: { color: AXIS_COLOR, fontSize: 11 }, itemWidth: 12, itemHeight: 6 },
    grid: { left: 40, right: 14, top: 28, bottom: 24 },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: history.map((h) => String(h.ts ?? new Date(num(h.ts_epoch) * 1000).toISOString()).slice(11, 19)),
      axisLabel: { color: AXIS_COLOR, fontSize: 10 },
      axisLine: { lineStyle: { color: SPLIT_COLOR } },
    },
    yAxis: {
      type: 'value',
      max: 100,
      axisLabel: { color: AXIS_COLOR, fontSize: 10, formatter: '{value}%' },
      splitLine: { lineStyle: { color: SPLIT_COLOR } },
    },
    series: [
      { name: 'CPU %', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => Number(num(h.cpu_percent).toFixed(1))), lineStyle: { color: 'var(--tj-cyan-500)', width: 2 }, areaStyle: { color: 'color-mix(in srgb, var(--tj-cyan-500) 12%, transparent)' } },
      { name: '内存 %', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => Number(num(h.memory_percent).toFixed(1))), lineStyle: { color: 'var(--tj-gold-500)', width: 2 } },
    ],
  }), [history]);

  const ioOpt = useMemo<TjChartOption>(() => {
    const mbps = (bps: unknown) => Number((num(bps) * 8 / 1e6).toFixed(2));
    return {
      tooltip: { trigger: 'axis', valueFormatter: (v: unknown) => `${String(v)} Mbps` },
      legend: { top: 0, right: 0, textStyle: { color: AXIS_COLOR, fontSize: 11 }, itemWidth: 12, itemHeight: 6 },
      grid: { left: 46, right: 14, top: 28, bottom: 24 },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: history.map((h) => String(h.ts ?? new Date(num(h.ts_epoch) * 1000).toISOString()).slice(11, 19)),
        axisLabel: { color: AXIS_COLOR, fontSize: 10 },
        axisLine: { lineStyle: { color: SPLIT_COLOR } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: AXIS_COLOR, fontSize: 10 },
        splitLine: { lineStyle: { color: SPLIT_COLOR } },
      },
      series: [
        { name: '网络发送', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => mbps(h.net_sent_bps)), lineStyle: { color: 'var(--tj-cyan-500)', width: 2 } },
        { name: '网络接收', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => mbps(h.net_recv_bps)), lineStyle: { color: 'var(--tj-sev-low)', width: 2 } },
        { name: '磁盘读', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => mbps(h.disk_read_bps)), lineStyle: { color: 'var(--tj-gold-500)', width: 1.5 } },
        { name: '磁盘写', type: 'line', smooth: true, symbol: 'none', data: history.map((h) => mbps(h.disk_write_bps)), lineStyle: { color: 'var(--tj-cinnabar-500)', width: 1.5 } },
      ],
    };
  }, [history]);

  const hi = Number(delay);
  const delayValid = Number.isFinite(hi) && Number.isInteger(hi) && hi >= 0 && hi <= 300;

  const reboot = useConfirmedAction<[number], Rec>({
    action: 'host.reboot',
    target: 'host',
    purpose: 'ui:host.reboot',
    execute: (args, token) => systemOpsApi.rebootHost({ delay_seconds: args[0], ...(token ? { confirm_token: token } : {}) }),
    onSuccess: (res) => { setRebootResult(res); },
    onError: (e) => toast.error(errorMessage(e, '主机重启请求失败')),
  });

  const handleReboot = () => {
    if (!delayValid) return;
    setRebootResult(null);
    void reboot.run(hi);
  };

  const hostItems = [
    { label: '主机名', value: host.hostname ?? '—', mono: true },
    { label: '操作系统', value: host.os ?? '—' },
    { label: '内核', value: host.kernel ?? '—', mono: true },
    { label: '架构', value: host.arch ?? '—', mono: true },
    { label: '处理器型号', value: host.cpu_model ?? '—' },
    { label: '逻辑核心数', value: host.cpu_count ?? '—', mono: true },
    { label: '启动时间', value: host.boot_time ? formatDateTime(host.boot_time) : '—' },
    { label: '采样间隔', value: m.sample_interval_seconds ? `${m.sample_interval_seconds} 秒` : '—' },
  ];

  const memPercent = num(memory.percent);
  const swapPercent = num(memory.swap_percent);
  const cpuPercent = num(cpu.percent);
  const navigate = useNavigate();

  return (
    <div className="flex flex-col gap-4" data-testid="system-host-tab">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-small text-ink-3">
          {m.collected_at ? `最近采集：${formatDateTime(m.collected_at)} · 每 5 秒刷新` : '实时主机指标，每 5 秒自动刷新'}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            icon={<Activity size={14} />}
            onClick={() => navigate('/system/host')}
            data-testid="host-open-monitor-page"
          >
            打开实时监控页
          </Button>
          <Button variant="secondary" size="sm" icon={<RefreshCw size={14} className={q.isFetching ? 'animate-spin' : ''} />} onClick={() => void q.refetch()} disabled={q.isFetching}>
            刷新
          </Button>
        </div>
      </div>

      {m.degraded ? (
        <Banner tone="warn">
          指标采集处于降级状态：部分能力在当前平台不可用，缺失项显示为「—」。
        </Banner>
      ) : null}

      {q.isError ? (
        <OpsErrorBanner error={q.error} title="加载主机指标失败" onRetry={() => void q.refetch()} />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6" data-testid="host-tab-kpi-grid">
            <StatCard label="CPU 使用率" value={formatPercent(cpuPercent)} icon={<Cpu size={18} />} tone={toneForPercent(cpuPercent)} hint={cpu.logical_cores ? `${cpu.logical_cores} 逻辑核心` : undefined} loading={q.isLoading} />
            <StatCard label="内存使用率" value={formatPercent(memPercent)} icon={<MemoryStick size={18} />} tone={toneForPercent(memPercent)} hint={`${formatBytes(memory.used)} / ${formatBytes(memory.total)}`} loading={q.isLoading} />
            <StatCard label="系统负载" value={loadAvg ? loadAvg.map((v) => v.toFixed(2)).join(' / ') : '—'} icon={<Terminal size={18} />} tone="neutral" hint="1 / 5 / 15 分钟" loading={q.isLoading} />
            <StatCard label="进程数" value={formatNumber(processes.total)} icon={<Database size={18} />} tone="cyan" hint={`运行中 ${formatNumber(processes.running)}`} loading={q.isLoading} />
            <StatCard label="网络吞吐" value={formatBitrate(num(network.total_sent_per_sec) + num(network.total_recv_per_sec))} icon={<Network size={18} />} tone="cyan" hint={`发送 ${formatBitrate(network.total_sent_per_sec)} · 接收 ${formatBitrate(network.total_recv_per_sec)}`} loading={q.isLoading} />
            <StatCard label="磁盘吞吐" value={formatBitrate(num(diskIo.read_bytes_per_sec) + num(diskIo.write_bytes_per_sec))} icon={<HardDrive size={18} />} tone="gold" hint={`读 ${formatBitrate(diskIo.read_bytes_per_sec)} · 写 ${formatBitrate(diskIo.write_bytes_per_sec)}`} loading={q.isLoading} />
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <SectionCard title="CPU 与内存历史" description="最近约 10 分钟采样趋势（使用率 %）" padding="sm" loading={q.isLoading}>
              <EChart option={cpuOpt} height={220} empty={!q.isLoading && history.length === 0} emptyText="暂无历史采样数据" ariaLabel="CPU 与内存历史趋势" />
            </SectionCard>
            <SectionCard title="网络与磁盘吞吐历史" description="最近约 10 分钟采样趋势（Mbps）" padding="sm" loading={q.isLoading}>
              <EChart option={ioOpt} height={220} empty={!q.isLoading && history.length === 0} emptyText="暂无历史采样数据" ariaLabel="网络与磁盘吞吐历史趋势" />
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <SectionCard title="主机信息" padding="md" loading={q.isLoading}>
              <DescriptionList items={hostItems} columns={2} />
            </SectionCard>
            <SectionCard title="CPU 与负载" description={cpu.cpu_model || '处理器与每核心使用率'} padding="md" loading={q.isLoading}>
              <div className="flex flex-col gap-3">
                <div>
                  <div className="mb-1 flex items-center justify-between text-small">
                    <span className="text-ink-2">总体使用率</span>
                    <span className="font-mono text-ink-1">{formatPercent(cpuPercent)}</span>
                  </div>
                  <MeterBar value={cpuPercent} tone={toneForPercent(cpuPercent)} />
                </div>
                {perCore.length > 0 ? (
                  <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
                    {perCore.map((p, idx) => (
                      <div key={idx}>
                        <div className="mb-1 flex items-center justify-between text-small text-ink-3">
                          <span>核心 {idx}</span>
                          <span className="font-mono text-ink-2">{p.toFixed(1)}%</span>
                        </div>
                        <MeterBar value={p} tone={toneForPercent(p)} />
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-small text-ink-3">当前平台未提供每核心使用率。</div>
                )}
                {loadAvg ? (
                  <div className="flex flex-wrap gap-3 border-t border-line-1 pt-2 text-small text-ink-3">
                    {loadAvg.map((v, i) => (
                      <span key={i}>
                        {['1 分钟', '5 分钟', '15 分钟'][i] ?? `负载 ${i + 1}`}：<span className="font-mono text-ink-1">{v.toFixed(2)}</span>
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <SectionCard title="内存与交换分区" padding="md" loading={q.isLoading}>
              <div className="flex flex-col gap-3">
                <div>
                  <div className="mb-1 flex items-center justify-between text-small">
                    <span className="text-ink-2">物理内存</span>
                    <span className="font-mono text-ink-1">{formatPercent(memPercent)} · {formatBytes(memory.used)} / {formatBytes(memory.total)}</span>
                  </div>
                  <MeterBar value={memPercent} tone={toneForPercent(memPercent)} />
                  <div className="mt-1 text-small text-ink-3">可用：{formatBytes(memory.available)}</div>
                </div>
                <div>
                  <div className="mb-1 flex items-center justify-between text-small">
                    <span className="text-ink-2">交换分区（Swap）</span>
                    <span className="font-mono text-ink-1">{formatPercent(swapPercent)} · {formatBytes(memory.swap_used)} / {formatBytes(memory.swap_total)}</span>
                  </div>
                  <MeterBar value={swapPercent} tone={toneForPercent(swapPercent)} />
                </div>
              </div>
            </SectionCard>
            <SectionCard title="磁盘使用情况" padding="md" loading={q.isLoading}>
              {disks.length === 0 ? (
                <div className="py-4 text-small text-ink-3">未采集到磁盘信息。</div>
              ) : (
                <div className="flex flex-col gap-3">
                  {disks.map((d, idx) => {
                    const p = num(d.percent);
                    return (
                      <div key={`${d.device}-${d.mountpoint}-${idx}`}>
                        <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-small">
                          <span className="min-w-0 truncate text-ink-2">
                            <span className="font-mono text-ink-1">{String(d.mountpoint ?? d.device ?? '—')}</span>
                            {d.fstype ? <span className="ml-1.5 text-ink-4">{String(d.fstype)}</span> : null}
                          </span>
                          <span className="font-mono text-ink-1">{formatPercent(p)} · {formatBytes(d.used)} / {formatBytes(d.total)}</span>
                        </div>
                        <MeterBar value={p} tone={toneForPercent(p)} />
                      </div>
                    );
                  })}
                </div>
              )}
            </SectionCard>
          </div>

          <SectionCard title="网络接口" description="实时速率与累计收发" padding="none" loading={q.isLoading}>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-small">
                <thead>
                  <tr className="border-b border-line-1 text-left text-ink-3">
                    <th className="px-4 py-2 font-medium">接口</th>
                    <th className="px-4 py-2 font-medium">状态</th>
                    <th className="px-4 py-2 font-medium">速率/双工</th>
                    <th className="px-4 py-2 font-medium text-right">发送</th>
                    <th className="px-4 py-2 font-medium text-right">接收</th>
                    <th className="px-4 py-2 font-medium text-right">错误 / 丢弃</th>
                    <th className="px-4 py-2 font-medium">地址</th>
                  </tr>
                </thead>
                <tbody>
                  {ifaces.length === 0 ? (
                    <tr><td colSpan={7} className="px-4 py-6 text-center text-ink-3">未采集到网络接口信息</td></tr>
                  ) : ifaces.map((it) => (
                    <tr key={String(it.name)} className="border-b border-line-1 last:border-b-0">
                      <td className="px-4 py-2 font-mono text-ink-1">{String(it.name ?? '—')}</td>
                      <td className="px-4 py-2"><Tag tone={it.is_up ? 'ok' : 'neutral'}>{it.is_up ? '已启用' : '未启用'}</Tag></td>
                      <td className="px-4 py-2 font-mono text-ink-2">{it.speed_mbps ? `${it.speed_mbps} Mbps` : '—'}</td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{formatBitrate(it.bytes_sent_per_sec)}<div className="text-ink-4">{formatBytes(it.bytes_sent_total)}</div></td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{formatBitrate(it.bytes_recv_per_sec)}<div className="text-ink-4">{formatBytes(it.bytes_recv_total)}</div></td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{formatNumber(it.err)} / {formatNumber(it.drop)}</td>
                      <td className="max-w-[240px] truncate px-4 py-2 font-mono text-ink-3" title={Array.isArray(it.addresses) ? it.addresses.join(', ') : ''}>{Array.isArray(it.addresses) && it.addresses.length > 0 ? it.addresses.join(', ') : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>

          <SectionCard
            title="进程 Top"
            description={processes.collected_at ? `采集时间：${formatDateTime(processes.collected_at)} · 按 CPU 使用率排序` : '按 CPU 使用率排序'}
            padding="none"
            loading={q.isLoading}
          >
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] text-small" data-testid="host-process-table">
                <thead>
                  <tr className="border-b border-line-1 text-left text-ink-3">
                    <th className="px-4 py-2 font-medium">PID</th>
                    <th className="px-4 py-2 font-medium">进程名</th>
                    <th className="px-4 py-2 font-medium">用户</th>
                    <th className="px-4 py-2 font-medium text-right">CPU %</th>
                    <th className="px-4 py-2 font-medium text-right">内存 %</th>
                    <th className="px-4 py-2 font-medium text-right">常驻内存</th>
                  </tr>
                </thead>
                <tbody>
                  {topProcs.length === 0 ? (
                    <tr><td colSpan={6} className="px-4 py-6 text-center text-ink-3">暂无进程数据</td></tr>
                  ) : topProcs.map((p, idx) => (
                    <tr key={`${p.pid}-${idx}`} className="border-b border-line-1 last:border-b-0">
                      <td className="px-4 py-2 font-mono text-ink-3">{String(p.pid ?? '—')}</td>
                      <td className="max-w-[260px] truncate px-4 py-2 font-mono text-ink-1" title={String(p.name ?? '')}>{String(p.name ?? '—')}</td>
                      <td className="px-4 py-2 text-ink-2">{String(p.username ?? '—')}</td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{num(p.cpu_percent).toFixed(1)}</td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{num(p.memory_percent).toFixed(1)}</td>
                      <td className="px-4 py-2 text-right font-mono text-ink-2">{formatBytes(p.rss_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <SectionCard title="传感器" description="温度、风扇与电池（平台支持时采集）" padding="md" loading={q.isLoading}>
              <div className="flex flex-col gap-3">
                {temperatures.length === 0 && fans.length === 0 && !battery ? (
                  <div className="text-small text-ink-3">当前平台未提供传感器数据。</div>
                ) : null}
                {temperatures.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {temperatures.map((t, idx) => {
                      const cur = Number(t.current_c);
                      const tone = Number.isFinite(cur) && t.critical_c != null && cur >= num(t.critical_c) ? 'cinnabar' : Number.isFinite(cur) && t.high_c != null && cur >= num(t.high_c) ? 'gold' : 'cyan';
                      return (
                        <Tag key={`${t.chip}-${t.label}-${idx}`} tone={tone}>
                          {String(t.label ?? t.chip ?? '温度')}：{Number.isFinite(cur) ? `${cur.toFixed(1)}°C` : '—'}
                        </Tag>
                      );
                    })}
                  </div>
                ) : null}
                {fans.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {fans.map((f, idx) => (
                      <Tag key={`${f.chip}-${f.label}-${idx}`} tone="neutral">{String(f.label ?? '风扇')}：{f.current_rpm != null ? `${formatNumber(f.current_rpm)} RPM` : '—'}</Tag>
                    ))}
                  </div>
                ) : null}
                {battery ? (
                  <div className="flex flex-wrap gap-2">
                    <Tag tone={num(battery.percent) <= 20 ? 'cinnabar' : 'ok'}>电池：{num(battery.percent).toFixed(0)}%</Tag>
                    <Tag tone={battery.power_plugged ? 'cyan' : 'neutral'}>{battery.power_plugged ? '已接通电源' : '电池供电'}</Tag>
                  </div>
                ) : null}
              </div>
            </SectionCard>
            <SectionCard title="采集能力与限制" padding="md" loading={q.isLoading}>
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(caps).map(([k, v]) => (
                    k === 'psutil_version' ? null : (
                      <Tag key={k} tone={v ? 'ok' : 'outline'}>{k}：{v ? '可用' : '不可用'}</Tag>
                    )
                  ))}
                </div>
                {caps.psutil_version ? <div className="text-small text-ink-3">psutil 版本：<span className="font-mono text-ink-2">{String(caps.psutil_version)}</span></div> : null}
                {limitations.length > 0 ? (
                  <div>
                    <div className="mb-1 flex items-center gap-1.5 text-small font-medium text-gold-500"><ShieldAlert size={13} />平台限制</div>
                    <ul className="list-inside list-disc space-y-0.5 text-small text-ink-3">
                      {limitations.map((l, i) => <li key={i}>{String(l)}</li>)}
                    </ul>
                  </div>
                ) : null}
                {notes.length > 0 ? (
                  <div>
                    <div className="mb-1 text-small font-medium text-ink-2">说明</div>
                    <ul className="list-inside list-disc space-y-0.5 text-small text-ink-3">
                      {notes.map((n, i) => <li key={i}>{String(n)}</li>)}
                    </ul>
                  </div>
                ) : null}
              </div>
            </SectionCard>
          </div>
        </>
      )}

      <SectionCard
        title="主机级操作"
        description="主机重启受环境变量 NDR_HOST_OPS_ENABLED 与设置 host.ops_enabled 双重门控；非 Linux 平台仅返回模拟结果"
        tone="gold"
        padding="md"
      >
        <div className="flex flex-col gap-3">
          {!isAdmin ? <Banner tone="readonly">只读账号可查看主机监控，主机重启操作需要管理员权限。</Banner> : null}
          {rebootResult ? (
            <Banner tone={rebootResult.simulated || rebootResult.executed === false ? 'warn' : 'info'} onClose={() => setRebootResult(null)}>
              {String(rebootResult.message ?? '主机重启请求已处理')}
              {rebootResult.scheduled_at ? <span>（计划时间：{formatDateTime(rebootResult.scheduled_at)}）</span> : null}
            </Banner>
          ) : null}
          {reboot.error && !reboot.open ? (
            <div role="alert" className="text-small text-cinnabar-400">{reboot.error}</div>
          ) : null}
          <div className="flex flex-wrap items-end gap-3">
            <Field
              label="延迟秒数"
              hint="0–300 秒，默认 3 秒"
              error={!delayValid ? '请输入 0 到 300 之间的整数' : null}
              className="w-[180px]"
            >
              <Input
                type="number"
                min={0}
                max={300}
                step={1}
                value={delay}
                onChange={(e) => setDelay(e.target.value)}
                disabled={!isAdmin}
                invalid={!delayValid}
                aria-label="重启延迟秒数"
              />
            </Field>
            <RoleButton
              minRole="admin"
              variant="danger"
              icon={<Power size={14} />}
              loading={reboot.running}
              disabled={!delayValid}
              deniedTip="主机重启需要管理员权限"
              onClick={handleReboot}
            >
              请求重启主机
            </RoleButton>
          </div>
          <div className="text-small text-ink-3">
            未开启主机级真实操作时后端返回 409 HOST_OPS_DISABLED；Linux 真实重启需要二次确认令牌。
          </div>
        </div>
      </SectionCard>

      <ConfirmDialog
        open={reboot.open}
        onOpenChange={(o) => {
          if (!o) reboot.cancel();
        }}
        title="确认重启主机？"
        target="host"
        impact={`主机将在 ${delayValid ? hi : 3} 秒后重启，期间所有采集与页面访问会中断；需要管理员权限与确认令牌。`}
        confirmLabel="确认重启主机"
        tone="danger"
        loading={reboot.confirming || reboot.running}
        error={reboot.error}
        onConfirm={() => void reboot.confirm()}
      >
        {reboot.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-3 px-3 py-2 text-small text-ink-2">
            <span>确认令牌已过期，需要重新获取。</span>
            <Button variant="secondary" size="sm" loading={reboot.issuing} onClick={() => void reboot.reissue()}>
              重新获取令牌
            </Button>
          </div>
        ) : reboot.token ? (
          <div className="text-small text-ink-3">确认令牌有效期剩余 {reboot.remainingSeconds} 秒。</div>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}
