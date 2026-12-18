// 主机实时监控页纯逻辑（可单测，不依赖 React / DOM）
import { formatUptime } from '@/lib/format';
import type {
  HostBatteryInfo,
  HostCapabilities,
  HostFanSensor,
  HostMetricsWindow,
  HostNetworkInterface,
  HostProcessInfo,
  HostSensors,
  HostTemperatureSensor,
} from '@/types/system';

export const HOST_WINDOW_OPTIONS: Array<{ value: HostMetricsWindow; label: string; caption: string }> = [
  { value: 60, label: '近 1 分钟', caption: '1m' },
  { value: 300, label: '近 5 分钟', caption: '5m' },
  { value: 900, label: '近 15 分钟', caption: '15m' },
];

export const DEFAULT_HOST_WINDOW: HostMetricsWindow = 300;
export const HOST_POLL_INTERVAL_MS = 2000;
export const HOST_TOP_N = 5;

/** 归一化趋势时间窗：仅接受 60 / 300 / 900 秒，其余回落 300 */
export function normalizeHostWindow(input: unknown): HostMetricsWindow {
  const n = typeof input === 'number' ? input : Number(input);
  return n === 60 || n === 300 || n === 900 ? n : DEFAULT_HOST_WINDOW;
}

export function hostWindowLabel(seconds: HostMetricsWindow): string {
  return `近 ${seconds / 60} 分钟`;
}

export const HOST_METRIC_THRESHOLDS = { warn: 75, danger: 90 } as const;
export type HostMetricLevel = 'ok' | 'warn' | 'danger' | 'unknown';

/** 百分比指标分级：>=90 危险，>=75 偏高，其余正常；缺失为 unknown */
export function hostMetricLevel(
  percent: number | null | undefined,
  thresholds: { warn: number; danger: number } = HOST_METRIC_THRESHOLDS,
): HostMetricLevel {
  if (percent == null || !Number.isFinite(Number(percent))) return 'unknown';
  const v = Number(percent);
  if (v >= thresholds.danger) return 'danger';
  if (v >= thresholds.warn) return 'warn';
  return 'ok';
}

export interface HostLevelMeta {
  label: string;
  hex: string;
  textClass: string;
  statTone: 'ok' | 'warn' | 'cinnabar' | 'neutral';
  progressTone: 'ok' | 'warn' | 'danger' | 'cyan';
  tagTone: 'ok' | 'warn' | 'cinnabar' | 'neutral';
}

export const HOST_LEVEL_META: Record<HostMetricLevel, HostLevelMeta> = {
  ok: { label: '正常', hex: 'var(--tj-ok)', textClass: 'text-ok', statTone: 'ok', progressTone: 'ok', tagTone: 'ok' },
  warn: { label: '偏高', hex: 'var(--tj-warn)', textClass: 'text-warn', statTone: 'warn', progressTone: 'warn', tagTone: 'warn' },
  danger: { label: '告警', hex: 'var(--tj-cinnabar-500)', textClass: 'text-cinnabar-400', statTone: 'cinnabar', progressTone: 'danger', tagTone: 'cinnabar' },
  unknown: { label: '不可用', hex: 'var(--tj-sev-info)', textClass: 'text-ink-3', statTone: 'neutral', progressTone: 'cyan', tagTone: 'neutral' },
};

export function clampPercent(value: number | null | undefined): number {
  if (value == null || !Number.isFinite(Number(value))) return 0;
  return Math.max(0, Math.min(100, Number(value)));
}

/** 负载按逻辑核数归一化为百分比后复用同一分级阈值 */
export function hostLoadLevel(load1: number | null | undefined, cores: number | null | undefined): HostMetricLevel {
  if (load1 == null || !Number.isFinite(Number(load1))) return 'unknown';
  const c = cores != null && Number.isFinite(Number(cores)) ? Number(cores) : 0;
  if (c <= 0) return 'unknown';
  return hostMetricLevel((Number(load1) / c) * 100);
}

export function formatLoadAvg(loadAvg: number[] | null | undefined): string {
  if (!Array.isArray(loadAvg) || loadAvg.length === 0) return '不可用';
  if (!loadAvg.some((v) => Number.isFinite(Number(v)))) return '不可用';
  return loadAvg.map((v) => (Number.isFinite(Number(v)) ? Number(v).toFixed(2) : '—')).join(' / ');
}

export type HostProcessSortKey = 'cpu' | 'memory';
export type HostProcessSortDirection = 'asc' | 'desc';

/** 系统空闲进程不代表真实资源占用（Windows PID 0 的 CPU% 为各核累加），展示 Top 进程时剔除 */
export function isIdleProcess(p: HostProcessInfo): boolean {
  const pid = safeNumber(p.pid, -1);
  if (pid <= 0) return true;
  return /^system idle process$/i.test(String(p.name ?? '').trim());
}

/** 过滤掉空闲进程后返回新数组，不修改入参 */
export function filterDisplayProcesses(
  processes: HostProcessInfo[] | null | undefined,
): HostProcessInfo[] {
  if (!Array.isArray(processes)) return [];
  return processes.filter((p) => !isIdleProcess(p));
}

function safeNumber(v: unknown, fallback = -1): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

/** 进程排序：主列按方向（默认降序）；并列时按另一资源列降序、RSS 降序、PID 升序，保证确定性 */
export function sortHostProcesses(
  processes: HostProcessInfo[] | null | undefined,
  key: HostProcessSortKey,
  direction: HostProcessSortDirection = 'desc',
): HostProcessInfo[] {
  const list = Array.isArray(processes) ? [...processes] : [];
  const sign = direction === 'desc' ? -1 : 1;
  const primary = (p: HostProcessInfo) => safeNumber(key === 'memory' ? p.memory_percent : p.cpu_percent);
  const secondary = (p: HostProcessInfo) => safeNumber(key === 'memory' ? p.cpu_percent : p.memory_percent);
  list.sort((a, b) => {
    const d = sign * (primary(a) - primary(b));
    if (d !== 0) return d;
    const s = -(secondary(a) - secondary(b));
    if (s !== 0) return s;
    const r = -(safeNumber(a.rss_bytes) - safeNumber(b.rss_bytes));
    if (r !== 0) return r;
    return safeNumber(a.pid) - safeNumber(b.pid);
  });
  return list;
}

/** 按采集时刻的 uptime 推算当前运行时长（秒）；无基线返回 null */
export function computeUptime(
  baseUptimeSeconds: number | null | undefined,
  collectedAt: string | null | undefined,
  nowMs: number,
): number | null {
  if (baseUptimeSeconds == null || !Number.isFinite(Number(baseUptimeSeconds))) return null;
  const base = Math.max(0, Number(baseUptimeSeconds));
  if (!Number.isFinite(nowMs)) return Math.floor(base);
  const collectedMs = collectedAt ? Date.parse(collectedAt) : NaN;
  if (!Number.isFinite(collectedMs)) return Math.floor(base);
  const deltaSeconds = Math.max(0, (nowMs - collectedMs) / 1000);
  return Math.floor(base + deltaSeconds);
}

export function formatHostUptime(
  baseUptimeSeconds: number | null | undefined,
  collectedAt: string | null | undefined,
  nowMs: number,
): string {
  const seconds = computeUptime(baseUptimeSeconds, collectedAt, nowMs);
  return seconds == null ? '—' : formatUptime(seconds);
}

export const HOST_CAPABILITY_ITEMS = [
  { key: 'cpu', label: 'CPU 使用率' },
  { key: 'cpu_per_core', label: '每核心使用率' },
  { key: 'load_avg', label: '系统负载' },
  { key: 'memory', label: '内存' },
  { key: 'swap', label: 'Swap 交换分区' },
  { key: 'disks', label: '磁盘容量' },
  { key: 'disk_io', label: '磁盘 IO' },
  { key: 'network', label: '网络接口' },
  { key: 'network_speed', label: '网卡速率' },
  { key: 'processes', label: '进程列表' },
  { key: 'process_username', label: '进程用户' },
  { key: 'sensors_temperature', label: '温度传感器' },
  { key: 'sensors_fans', label: '风扇转速' },
  { key: 'sensors_battery', label: '电池状态' },
  { key: 'rates_available', label: '实时速率' },
] as const;

export type HostCapabilityKey = (typeof HOST_CAPABILITY_ITEMS)[number]['key'];

export interface HostCapabilityItem {
  key: HostCapabilityKey;
  label: string;
  available: boolean;
}

export function hostCapabilityItems(caps: Partial<HostCapabilities> | null | undefined): HostCapabilityItem[] {
  return HOST_CAPABILITY_ITEMS.map((item) => ({
    key: item.key,
    label: item.label,
    available: Boolean(caps?.[item.key]),
  }));
}

export interface HostSensorSummary {
  temperatures: HostTemperatureSensor[];
  fans: HostFanSensor[];
  battery: HostBatteryInfo | null;
  temperatureAvailable: boolean;
  fanAvailable: boolean;
  batteryAvailable: boolean;
  hasAny: boolean;
  missing: string[];
}

/** 传感器汇总：如实区分「平台不支持/权限不足」与「能力存在但未读到数据」 */
export function summarizeHostSensors(
  sensors: Partial<HostSensors> | null | undefined,
  caps: Partial<HostCapabilities> | null | undefined,
): HostSensorSummary {
  const temperatures = Array.isArray(sensors?.temperatures) ? (sensors!.temperatures as HostTemperatureSensor[]) : [];
  const fans = Array.isArray(sensors?.fans) ? (sensors!.fans as HostFanSensor[]) : [];
  const battery = sensors?.battery && typeof sensors.battery === 'object' ? (sensors.battery as HostBatteryInfo) : null;
  const temperatureAvailable = temperatures.length > 0;
  const fanAvailable = fans.length > 0;
  const batteryAvailable = battery != null;
  const missing: string[] = [];
  if (!temperatureAvailable) {
    missing.push(caps?.sensors_temperature ? '未读取到温度传感器数据' : '温度传感器不可用（当前主机不支持或权限不足）');
  }
  if (!fanAvailable) {
    missing.push(caps?.sensors_fans ? '未读取到风扇转速数据' : '风扇转速不可用（当前主机不支持或权限不足）');
  }
  if (!batteryAvailable) {
    missing.push(caps?.sensors_battery ? '未读取到电池状态数据' : '电池状态不可用（当前主机不支持或权限不足）');
  }
  return {
    temperatures,
    fans,
    battery,
    temperatureAvailable,
    fanAvailable,
    batteryAvailable,
    hasAny: temperatureAvailable || fanAvailable || batteryAvailable,
    missing,
  };
}

function ifaceTraffic(i: HostNetworkInterface): number {
  return Math.max(0, safeNumber(i.bytes_sent_per_sec, 0)) + Math.max(0, safeNumber(i.bytes_recv_per_sec, 0));
}

/** 网卡排序：启用在前，其次流量降序，最后名称升序 */
export function sortHostInterfaces(ifaces: HostNetworkInterface[] | null | undefined): HostNetworkInterface[] {
  const list = Array.isArray(ifaces) ? [...ifaces] : [];
  list.sort((a, b) => {
    const up = Number(Boolean(b.is_up)) - Number(Boolean(a.is_up));
    if (up !== 0) return up;
    const traffic = ifaceTraffic(b) - ifaceTraffic(a);
    if (traffic !== 0) return traffic;
    const an = String(a.name ?? '');
    const bn = String(b.name ?? '');
    return an < bn ? -1 : an > bn ? 1 : 0;
  });
  return list;
}

export function countUpInterfaces(ifaces: HostNetworkInterface[] | null | undefined): number {
  if (!Array.isArray(ifaces)) return 0;
  return ifaces.filter((i) => Boolean(i?.is_up)).length;
}

export function formatInterfaceAddresses(addresses: string[] | null | undefined, max = 2): string {
  const list = Array.isArray(addresses) ? addresses.filter((a) => typeof a === 'string' && a.trim() !== '') : [];
  if (list.length === 0) return '—';
  const shown = list.slice(0, Math.max(1, max)).join(' · ');
  return list.length > max ? `${shown} +${list.length - max}` : shown;
}

/** 错误是否为权限不足（403 / FORBIDDEN） */
export function isHostForbiddenError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { status?: unknown; code?: unknown };
  return e.status === 403 || e.code === 'FORBIDDEN';
}

/** bytes/s → Mbps（保留 digits 位小数） */
export function toMbps(bytesPerSec: number | null | undefined, digits = 2): number {
  const v = safeNumber(bytesPerSec, 0) * 8 / 1_000_000;
  return Number(v.toFixed(digits));
}

/** bytes/s → MB/s（十进制，保留 digits 位小数） */
export function toMBps(bytesPerSec: number | null | undefined, digits = 2): number {
  const v = safeNumber(bytesPerSec, 0) / 1_000_000;
  return Number(v.toFixed(digits));
}
