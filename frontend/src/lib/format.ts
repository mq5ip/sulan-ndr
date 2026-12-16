// 展示层格式化工具（全部纯函数，UTC ISO-8601 输入按本地时区展示）。

function toDate(input: string | number | Date | null | undefined): Date | null {
  if (input == null || input === '') return null;
  const d = input instanceof Date ? input : new Date(input);
  return Number.isNaN(d.getTime()) ? null : d;
}

const pad = (n: number): string => String(n).padStart(2, '0');

/** 'YYYY-MM-DD HH:mm:ss'（本地时区）；无秒时 withSeconds=false */
export function formatDateTime(input: string | number | Date | null | undefined, withSeconds = true): string {
  const d = toDate(input);
  if (!d) return '—';
  const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}${withSeconds ? ':' + pad(d.getSeconds()) : ''}`;
  return `${date} ${time}`;
}

export function formatDate(input: string | number | Date | null | undefined): string {
  const d = toDate(input);
  if (!d) return '—';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** 'HH:mm:ss' */
export function formatTime(input: string | number | Date | null | undefined, withSeconds = true): string {
  const d = toDate(input);
  if (!d) return '—';
  return `${pad(d.getHours())}:${pad(d.getMinutes())}${withSeconds ? ':' + pad(d.getSeconds()) : ''}`;
}

/** 相对时间：刚刚 / N 秒前 / N 分钟前 / N 小时前 / N 天前；超过 30 天显示日期 */
export function formatRelativeTime(input: string | number | Date | null | undefined, now: number | Date = Date.now()): string {
  const d = toDate(input);
  if (!d) return '—';
  const nowMs = now instanceof Date ? now.getTime() : now;
  const diff = nowMs - d.getTime();
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? '前' : '后';
  if (abs < 10_000) return '刚刚';
  if (abs < 60_000) return `${Math.floor(abs / 1000)} 秒${suffix}`;
  if (abs < 3_600_000) return `${Math.floor(abs / 60_000)} 分钟${suffix}`;
  if (abs < 86_400_000) return `${Math.floor(abs / 3_600_000)} 小时${suffix}`;
  if (abs < 30 * 86_400_000) return `${Math.floor(abs / 86_400_000)} 天${suffix}`;
  return formatDate(d);
}

/** 千分位数字；digits 为小数位 */
export function formatNumber(n: number | null | undefined, digits = 0): string {
  if (n == null || !Number.isFinite(Number(n))) return '—';
  return Number(n).toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** 紧凑数字：1.2万 / 3.4亿（中文大屏用）；小于 10000 原样 */
export function formatCompactNumber(n: number | null | undefined, digits = 1): string {
  if (n == null || !Number.isFinite(Number(n))) return '—';
  const v = Number(n);
  const abs = Math.abs(v);
  if (abs < 10_000) return formatNumber(v, abs % 1 === 0 ? 0 : digits);
  if (abs < 100_000_000) return `${(v / 10_000).toFixed(digits).replace(/\.0+$/, '')}万`;
  return `${(v / 100_000_000).toFixed(digits).replace(/\.0+$/, '')}亿`;
}

/** 字节 → B / KB / MB / GB / TB */
export function formatBytes(bytes: number | null | undefined, digits = 1): string {
  if (bytes == null || !Number.isFinite(Number(bytes))) return '—';
  let v = Number(bytes);
  const sign = v < 0 ? '-' : '';
  v = Math.abs(v);
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  const fixed = i === 0 ? String(Math.round(v)) : v.toFixed(digits).replace(/\.0+$/, '');
  return `${sign}${fixed} ${units[i]}`;
}

/** 速率：bytes/s → KB/s… */
export function formatBitrate(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec == null || !Number.isFinite(Number(bytesPerSec))) return '—';
  return `${formatBytes(Number(bytesPerSec))}/s`;
}

/** 运行时长：3天 4小时 5分 / 2小时 5分 12秒 */
export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(Number(seconds)) || Number(seconds) < 0) return '—';
  let s = Math.floor(Number(seconds));
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  const parts: string[] = [];
  if (d) parts.push(`${d} 天`);
  if (h) parts.push(`${h} 小时`);
  if (m) parts.push(`${m} 分`);
  if (!d && (s || parts.length === 0)) parts.push(`${s} 秒`);
  return parts.join(' ');
}

/** 毫秒时长：850 ms / 2.3 s / 3 分 12 秒 */
export function formatDuration(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(Number(ms)) || Number(ms) < 0) return '—';
  const v = Number(ms);
  if (v < 1000) return `${Math.round(v)} ms`;
  if (v < 60_000) return `${(v / 1000).toFixed(1).replace(/\.0$/, '')} s`;
  const s = Math.floor(v / 1000);
  const m = Math.floor(s / 60);
  return `${m} 分 ${s % 60} 秒`;
}

export function formatPercent(v: number | null | undefined, digits = 1): string {
  if (v == null || !Number.isFinite(Number(v))) return '—';
  return `${Number(v).toFixed(digits)}%`;
}

/** 中间截断长标识（UID / hash / 文件名） */
export function truncateMiddle(text: string, max = 24): string {
  if (!text) return '—';
  if (text.length <= max) return text;
  const half = Math.floor((max - 1) / 2);
  return `${text.slice(0, half)}…${text.slice(-half)}`;
}

/** 日期范围快捷项 → UTC ISO 时间范围；结束时间固定为 now（end 不含） */
export type QuickRangeKey = '1h' | '6h' | '24h' | '7d' | '30d' | '90d';
export const QUICK_RANGES: Array<{ key: QuickRangeKey; label: string; hours: number }> = [
  { key: '1h', label: '最近 1 小时', hours: 1 },
  { key: '6h', label: '最近 6 小时', hours: 6 },
  { key: '24h', label: '最近 24 小时', hours: 24 },
  { key: '7d', label: '最近 7 天', hours: 24 * 7 },
  { key: '30d', label: '最近 30 天', hours: 24 * 30 },
  { key: '90d', label: '最近 90 天', hours: 24 * 90 },
];

export function quickRangeToIso(key: QuickRangeKey, now: Date = new Date()): { start: string; end: string } {
  const item = QUICK_RANGES.find((r) => r.key === key) ?? QUICK_RANGES[2];
  const end = now.getTime();
  const start = end - item.hours * 3_600_000;
  return { start: new Date(start).toISOString(), end: new Date(end).toISOString() };
}
