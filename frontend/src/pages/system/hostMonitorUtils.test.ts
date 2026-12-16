import { describe, expect, it } from 'vitest';
import type { HostHistoryPoint, HostNetworkInterface, HostProcessInfo } from '@/types/system';
import {
  DEFAULT_HOST_WINDOW,
  HOST_CAPABILITY_ITEMS,
  HOST_LEVEL_META,
  HOST_POLL_INTERVAL_MS,
  HOST_TOP_N,
  HOST_WINDOW_OPTIONS,
  clampPercent,
  computeUptime,
  countUpInterfaces,
  filterDisplayProcesses,
  formatHostUptime,
  formatInterfaceAddresses,
  formatLoadAvg,
  hostCapabilityItems,
  hostLoadLevel,
  hostMetricLevel,
  hostWindowLabel,
  isHostForbiddenError,
  normalizeHostWindow,
  sortHostInterfaces,
  sortHostProcesses,
  summarizeHostSensors,
  toMBps,
  toMbps,
} from './hostMonitorUtils';
import {
  buildCoreBarOption,
  buildCpuMemoryTrendOption,
  buildCpuRingOption,
  buildDiskIoTrendOption,
  buildNetworkTrendOption,
} from './hostMonitorCharts';

const proc = (pid: number, cpu: number | null, mem: number | null, rss: number | null = 0): HostProcessInfo => ({
  pid,
  name: `p${pid}`,
  username: 'u',
  cpu_percent: cpu,
  memory_percent: mem,
  rss_bytes: rss,
});

const iface = (name: string, up: boolean, sent: number | null, recv: number | null): HostNetworkInterface => ({
  name,
  is_up: up,
  speed_mbps: null,
  bytes_sent_per_sec: sent,
  bytes_recv_per_sec: recv,
  packets_sent_per_sec: null,
  packets_recv_per_sec: null,
  err: 0,
  drop: 0,
  addresses: [],
});

describe('主机监控常量与时间窗', () => {
  it('默认时间窗、轮询间隔与 TopN 符合需求', () => {
    expect(DEFAULT_HOST_WINDOW).toBe(300);
    expect(HOST_POLL_INTERVAL_MS).toBe(2000);
    expect(HOST_TOP_N).toBe(5);
    expect(HOST_WINDOW_OPTIONS.map((o) => o.value)).toEqual([60, 300, 900]);
  });

  it('normalizeHostWindow 只接受 60/300/900，其余回落 300', () => {
    expect(normalizeHostWindow(60)).toBe(60);
    expect(normalizeHostWindow('900')).toBe(900);
    expect(normalizeHostWindow(300)).toBe(300);
    expect(normalizeHostWindow(120)).toBe(300);
    expect(normalizeHostWindow(null)).toBe(300);
    expect(normalizeHostWindow('abc')).toBe(300);
  });

  it('hostWindowLabel 输出中文窗口名', () => {
    expect(hostWindowLabel(60)).toBe('近 1 分钟');
    expect(hostWindowLabel(300)).toBe('近 5 分钟');
    expect(hostWindowLabel(900)).toBe('近 15 分钟');
  });
});

describe('指标分级与阈值', () => {
  it('hostMetricLevel：75/90 阈值边界与缺失值', () => {
    expect(hostMetricLevel(null)).toBe('unknown');
    expect(hostMetricLevel(undefined)).toBe('unknown');
    expect(hostMetricLevel(Number.NaN)).toBe('unknown');
    expect(hostMetricLevel(0)).toBe('ok');
    expect(hostMetricLevel(74.99)).toBe('ok');
    expect(hostMetricLevel(75)).toBe('warn');
    expect(hostMetricLevel(89.99)).toBe('warn');
    expect(hostMetricLevel(90)).toBe('danger');
    expect(hostMetricLevel(100)).toBe('danger');
    expect(hostMetricLevel(80, { warn: 85, danger: 95 })).toBe('ok');
  });

  it('clampPercent 夹在 [0,100]，非法值归零', () => {
    expect(clampPercent(null)).toBe(0);
    expect(clampPercent(-5)).toBe(0);
    expect(clampPercent(150)).toBe(100);
    expect(clampPercent(42.5)).toBe(42.5);
  });

  it('hostLoadLevel 按逻辑核数归一化后复用阈值', () => {
    expect(hostLoadLevel(2, 4)).toBe('ok');
    expect(hostLoadLevel(3, 4)).toBe('warn');
    expect(hostLoadLevel(4, 4)).toBe('danger');
    expect(hostLoadLevel(1, 0)).toBe('unknown');
    expect(hostLoadLevel(null, 8)).toBe('unknown');
    expect(hostLoadLevel(1, null)).toBe('unknown');
  });

  it('formatLoadAvg 保留两位小数并标注不可用', () => {
    expect(formatLoadAvg(null)).toBe('不可用');
    expect(formatLoadAvg([])).toBe('不可用');
    expect(formatLoadAvg([Number.NaN, undefined as unknown as number])).toBe('不可用');
    expect(formatLoadAvg([1, 0.5, 0.25])).toBe('1.00 / 0.50 / 0.25');
    expect(formatLoadAvg([0.4, Number.NaN])).toBe('0.40 / —');
  });

  it('HOST_LEVEL_META 覆盖四档', () => {
    expect(Object.keys(HOST_LEVEL_META).sort()).toEqual(['danger', 'ok', 'unknown', 'warn']);
    expect(HOST_LEVEL_META.danger.tagTone).toBe('cinnabar');
    expect(HOST_LEVEL_META.ok.progressTone).toBe('ok');
  });
});

describe('进程排序', () => {
  const input = [
    proc(3, 10, 30, 500),
    proc(1, 10, 30, 900),
    proc(2, 40, 5, 100),
    proc(5, 10, 50, 100),
    proc(4, 10, 30, 500),
  ];

  it('CPU 降序，并列按内存降序、RSS 降序、PID 升序', () => {
    const sorted = sortHostProcesses(input, 'cpu', 'desc');
    expect(sorted.map((p) => p.pid)).toEqual([2, 5, 1, 3, 4]);
    expect(input.map((p) => p.pid)).toEqual([3, 1, 2, 5, 4]);
  });

  it('CPU 升序时并列仍按次要资源降序保持确定性', () => {
    const sorted = sortHostProcesses(input, 'cpu', 'asc');
    expect(sorted.map((p) => p.pid)).toEqual([5, 1, 3, 4, 2]);
  });

  it('内存为主列时并列按 CPU 降序', () => {
    const list = [proc(1, 5, 20), proc(2, 50, 20), proc(3, null, 20), proc(4, 10, 99)];
    expect(sortHostProcesses(list, 'memory', 'desc').map((p) => p.pid)).toEqual([4, 2, 1, 3]);
    expect(sortHostProcesses(list, 'memory', 'asc').map((p) => p.pid)).toEqual([2, 1, 3, 4]);
  });

  it('空值输入返回空数组', () => {
    expect(sortHostProcesses(null, 'cpu')).toEqual([]);
    expect(sortHostProcesses(undefined, 'memory', 'asc')).toEqual([]);
  });

  it('filterDisplayProcesses 剔除空闲进程（PID 0 或 System Idle Process）且不改入参', () => {
    const list = [
      proc(0, 1200, 0),
      { ...proc(7, 5, 1), name: 'System Idle Process' },
      proc(9, 3, 1),
    ];
    expect(filterDisplayProcesses(list).map((p) => p.pid)).toEqual([9]);
    expect(list).toHaveLength(3);
    expect(filterDisplayProcesses(null)).toEqual([]);
    expect(filterDisplayProcesses([proc(-1, 0, 0), proc(2, 1, 1)]).map((p) => p.pid)).toEqual([2]);
  });
});

describe('运行时长推算', () => {
  const collected = '2026-01-01T00:00:00Z';
  const base = Date.parse(collected);

  it('computeUptime 在基线基础上累加经过的秒数', () => {
    expect(computeUptime(1000, collected, base + 30_500)).toBe(1030);
    expect(computeUptime(1000, collected, base - 5000)).toBe(1000);
    // 缺少采集时刻时无法推算流逝时间，只返回基线并取整
    expect(computeUptime(1000, null, base + 60_000)).toBe(1000);
    expect(computeUptime(1000, 'not-a-date', base)).toBe(1000);
    expect(computeUptime(null, collected, base)).toBeNull();
    expect(computeUptime(Number.NaN, collected, base)).toBeNull();
    expect(computeUptime(-20, collected, base)).toBe(0);
  });

  it('formatHostUptime 输出可读文本，缺失时为 —', () => {
    expect(formatHostUptime(1000, collected, base)).toBe('16 分 40 秒');
    expect(formatHostUptime(3600, collected, base)).toBe('1 小时');
    expect(formatHostUptime(90000, collected, base + 1_000_000)).toBe('1 天 1 小时 16 分');
    expect(formatHostUptime(null, collected, base)).toBe('—');
  });
});

describe('网卡排序与地址格式', () => {
  const nodes = [
    iface('eth2', false, 1000, 1000),
    iface('eth1', true, 10, 10),
    iface('eth0', true, 50, 100),
    iface('eth3', true, 10, 10),
  ];

  it('启用优先，其次流量降序，最后名称升序', () => {
    expect(sortHostInterfaces(nodes).map((n) => n.name)).toEqual(['eth0', 'eth1', 'eth3', 'eth2']);
    expect(nodes.map((n) => n.name)).toEqual(['eth2', 'eth1', 'eth0', 'eth3']);
    expect(sortHostInterfaces(null)).toEqual([]);
  });

  it('countUpInterfaces 统计启用数量', () => {
    expect(countUpInterfaces(nodes)).toBe(3);
    expect(countUpInterfaces([])).toBe(0);
    expect(countUpInterfaces(null)).toBe(0);
  });

  it('formatInterfaceAddresses 去空、限量并追加剩余数量', () => {
    expect(formatInterfaceAddresses(null)).toBe('—');
    expect(formatInterfaceAddresses([])).toBe('—');
    expect(formatInterfaceAddresses(['  ', ''])).toBe('—');
    expect(formatInterfaceAddresses(['10.0.0.2'])).toBe('10.0.0.2');
    expect(formatInterfaceAddresses(['10.0.0.2', 'fe80::1', '169.254.1.1'])).toBe('10.0.0.2 · fe80::1 +1');
    expect(formatInterfaceAddresses(['a', 'b', 'c'], 1)).toBe('a +2');
    expect(formatInterfaceAddresses(['a', 'b'], 5)).toBe('a · b');
  });

  it('isHostForbiddenError 识别 403 或 FORBIDDEN 错误', () => {
    expect(isHostForbiddenError(null)).toBe(false);
    expect(isHostForbiddenError(undefined)).toBe(false);
    expect(isHostForbiddenError('FORBIDDEN')).toBe(false);
    expect(isHostForbiddenError({ status: 403 })).toBe(true);
    expect(isHostForbiddenError({ code: 'FORBIDDEN' })).toBe(true);
    expect(isHostForbiddenError({ status: 500 })).toBe(false);
  });
});

describe('采集能力与传感器汇总', () => {
  it('hostCapabilityItems 映射全部 15 项能力', () => {
    const items = hostCapabilityItems({ cpu: true, memory: true, sensors_battery: true });
    expect(items).toHaveLength(HOST_CAPABILITY_ITEMS.length);
    expect(items).toHaveLength(15);
    expect(items.find((i) => i.key === 'cpu')?.available).toBe(true);
    expect(items.find((i) => i.key === 'memory')?.available).toBe(true);
    expect(items.find((i) => i.key === 'sensors_battery')?.available).toBe(true);
    expect(items.find((i) => i.key === 'disks')?.available).toBe(false);
    expect(hostCapabilityItems(null).every((i) => !i.available)).toBe(true);
  });

  it('summarizeHostSensors 区分能力不可用与未读到数据', () => {
    const none = summarizeHostSensors(null, { sensors_temperature: false, sensors_fans: true, sensors_battery: false });
    expect(none.hasAny).toBe(false);
    expect(none.missing).toEqual([
      '温度传感器不可用（当前主机不支持或权限不足）',
      '未读取到风扇转速数据',
      '电池状态不可用（当前主机不支持或权限不足）',
    ]);
  });

  it('summarizeHostSensors 返回已有传感器并仅报告缺失项', () => {
    const battery = { percent: 80, power_plugged: true, secsleft_seconds: null };
    const summary = summarizeHostSensors(
      {
        temperatures: [{ chip: 'k10temp', label: 'Tctl', current_c: 55, high_c: 80, critical_c: 100 }],
        fans: [],
        battery,
      },
      { sensors_temperature: true, sensors_fans: false, sensors_battery: true },
    );
    expect(summary.hasAny).toBe(true);
    expect(summary.temperatureAvailable).toBe(true);
    expect(summary.fanAvailable).toBe(false);
    expect(summary.batteryAvailable).toBe(true);
    expect(summary.battery).toEqual(battery);
    expect(summary.temperatures).toHaveLength(1);
    expect(summary.missing).toEqual(['风扇转速不可用（当前主机不支持或权限不足）']);
  });

  it('只有电池时同样视为有传感器数据', () => {
    const summary = summarizeHostSensors(
      { temperatures: [], fans: [], battery: { percent: 50, power_plugged: false, secsleft_seconds: 3600 } },
      { sensors_temperature: false, sensors_fans: false, sensors_battery: true },
    );
    expect(summary.hasAny).toBe(true);
    expect(summary.missing).toHaveLength(2);
  });
});

describe('速率换算', () => {
  it('toMbps 按十进制 1e6 换算并保留小数', () => {
    expect(toMbps(1_000_000)).toBe(8);
    expect(toMbps(125_000)).toBe(1);
    expect(toMbps(123_456, 2)).toBe(0.99);
    expect(toMbps(null)).toBe(0);
    expect(toMbps(1_000_000, 0)).toBe(8);
  });

  it('toMBps 按十进制 1e6 换算并保留小数', () => {
    expect(toMBps(2_000_000)).toBe(2);
    expect(toMBps(1_234_567, 2)).toBe(1.23);
    expect(toMBps(undefined)).toBe(0);
  });
});

describe('图表配置纯函数', () => {
  const history: HostHistoryPoint[] = [
    { ts: '2026-01-01T00:00:00Z', cpu_percent: 12.34, memory_percent: 56.78, net_sent_bps: 1_000_000, net_recv_bps: 2_000_000, disk_read_bps: 500_000, disk_write_bps: null, load_1: 0.5 },
    { ts: '2026-01-01T00:00:02Z', cpu_percent: null, memory_percent: 60, net_sent_bps: null, net_recv_bps: 500_000, disk_read_bps: null, disk_write_bps: 2_000_000, load_1: 0.6 },
  ];

  it('buildCpuRingOption 使用等级颜色并夹取百分比', () => {
    const ok = buildCpuRingOption(50) as any;
    expect(ok.series[1].data[0].value).toBe(50);
    expect(ok.series[1].data[0].itemStyle.color).toBe(HOST_LEVEL_META.ok.hex);
    expect(ok.series[1].data[1].value).toBe(50);
    const over = buildCpuRingOption(150) as any;
    expect(over.series[1].data[0].value).toBe(100);
    expect(over.series[1].data[0].itemStyle.color).toBe(HOST_LEVEL_META.danger.hex);
    const missing = buildCpuRingOption(null) as any;
    expect(missing.series[1].data[0].value).toBe(0);
    expect(missing.series[1].data[0].itemStyle.color).toBe(HOST_LEVEL_META.unknown.hex);
    expect(missing.series[1].data[0].itemStyle.shadowBlur).toBe(0);
  });

  it('buildCoreBarOption 归一化每核心数据并处理密集模式', () => {
    const opt = buildCoreBarOption([20, 150, -5, Number.NaN]) as any;
    expect(opt.yAxis.data).toEqual(['C00', 'C01', 'C02', 'C03']);
    expect(opt.series[0].data.map((d: any) => d.value)).toEqual([20, 100, 0, 0]);
    expect(opt.series[0].data[0].itemStyle.color).toBe(HOST_LEVEL_META.ok.hex);
    expect(opt.series[0].data[1].itemStyle.color).toBe(HOST_LEVEL_META.danger.hex);
    expect(opt.series[0].label.show).toBe(true);
    const dense = buildCoreBarOption(Array.from({ length: 25 }, () => 50)) as any;
    expect(dense.series[0].label.show).toBe(false);
    expect(dense.yAxis.axisLabel.interval).toBe('auto');
    const empty = buildCoreBarOption(null) as any;
    expect(empty.yAxis.data).toEqual([]);
    expect(empty.series[0].data).toEqual([]);
  });

  it('buildCpuMemoryTrendOption 生成双序列与 75/90 阈值线', () => {
    const opt = buildCpuMemoryTrendOption(history) as any;
    expect(opt.xAxis.data).toHaveLength(2);
    expect(opt.series).toHaveLength(2);
    expect(opt.series[0].name).toBe('CPU 使用率');
    expect(opt.series[0].data).toEqual([12.3, null]);
    expect(opt.series[1].data).toEqual([56.8, 60]);
    expect(opt.series[0].markLine.data.map((d: any) => d.yAxis)).toEqual([75, 90]);
    const empty = buildCpuMemoryTrendOption(null) as any;
    expect(empty.xAxis.data).toEqual([]);
    expect(empty.series[0].data).toEqual([]);
  });

  it('buildCpuMemoryTrendOption 追加 Swap 序列并按时间戳对齐采样', () => {
    const samples = [
      { ts: '2026-01-01T00:00:00.500Z', swap_percent: 12.34 },
      { ts: '2026-01-01T00:00:02Z', swap_percent: 20 },
      { ts: '2025-12-31T23:59:50Z', swap_percent: 99 },
    ];
    const opt = buildCpuMemoryTrendOption(history, samples) as any;
    expect(opt.series.map((s: any) => s.name)).toEqual(['CPU 使用率', '内存使用率', 'Swap 使用率']);
    expect(opt.legend.data).toEqual(['CPU 使用率', '内存使用率', 'Swap 使用率']);
    expect(opt.series[2].data).toEqual([12.3, 20]);
    expect(opt.series[2].lineStyle.type).toBe('dashed');
    expect(opt.grid.right).toBeGreaterThanOrEqual(32);
    expect((buildCpuMemoryTrendOption(history, []) as any).series).toHaveLength(2);
    const far = buildCpuMemoryTrendOption(history, [{ ts: '2025-12-31T23:59:50Z', swap_percent: 99 }]) as any;
    expect(far.series).toHaveLength(2);
    const fromHistory = buildCpuMemoryTrendOption([{ ...history[0], swap_percent: 33.33 }, history[1]], []) as any;
    expect(fromHistory.series).toHaveLength(3);
    expect(fromHistory.series[2].data).toEqual([33.3, null]);
  });

  it('buildNetworkTrendOption 将 bytes/s 转为 Mbps', () => {
    const opt = buildNetworkTrendOption(history) as any;
    expect(opt.series.map((s: any) => s.name)).toEqual(['上行', '下行']);
    expect(opt.series[0].data).toEqual([8, null]);
    expect(opt.series[1].data).toEqual([16, 4]);
    expect(opt.grid.right).toBeGreaterThanOrEqual(32);
    expect((buildNetworkTrendOption(undefined) as any).series[0].data).toEqual([]);
  });

  it('buildDiskIoTrendOption 将 bytes/s 转为 MB/s', () => {
    const opt = buildDiskIoTrendOption(history) as any;
    expect(opt.series.map((s: any) => s.name)).toEqual(['读', '写']);
    expect(opt.series[0].data).toEqual([0.5, null]);
    expect(opt.series[1].data).toEqual([null, 2]);
    expect(opt.grid.right).toBeGreaterThanOrEqual(32);
    expect((buildDiskIoTrendOption(null) as any).series[1].data).toEqual([]);
  });
});
