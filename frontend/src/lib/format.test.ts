import { describe, expect, it } from 'vitest';
import {
  QUICK_RANGES,
  formatBitrate,
  formatBytes,
  formatCompactNumber,
  formatDate,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatPercent,
  formatRelativeTime,
  formatTime,
  formatUptime,
  quickRangeToIso,
  truncateMiddle,
} from './format';

describe('format 纯函数', () => {
  it('日期时间按本地时区格式化，非法输入为破折号', () => {
    const d = new Date(2026, 0, 2, 3, 4, 5);
    expect(formatDateTime(d)).toBe('2026-01-02 03:04:05');
    expect(formatDateTime(d, false)).toBe('2026-01-02 03:04');
    expect(formatDate(d)).toBe('2026-01-02');
    expect(formatTime(d)).toBe('03:04:05');
    expect(formatTime(d, false)).toBe('03:04');
    expect(formatDateTime('not-a-date')).toBe('—');
    expect(formatDateTime(null)).toBe('—');
  });

  it('相对时间', () => {
    const now = new Date(2026, 5, 1, 12, 0, 0).getTime();
    const iso = (msAgo: number) => new Date(now - msAgo).toISOString();
    expect(formatRelativeTime(iso(5_000), now)).toBe('刚刚');
    expect(formatRelativeTime(iso(45_000), now)).toBe('45 秒前');
    expect(formatRelativeTime(iso(5 * 60_000), now)).toBe('5 分钟前');
    expect(formatRelativeTime(iso(2 * 3_600_000), now)).toBe('2 小时前');
    expect(formatRelativeTime(iso(3 * 86_400_000), now)).toBe('3 天前');
    expect(formatRelativeTime(new Date(now + 2 * 60_000).toISOString(), now)).toBe('2 分钟后');
    expect(formatRelativeTime(null, now)).toBe('—');
  });

  it('数字/紧凑数字/百分比', () => {
    expect(formatNumber(1234567)).toBe('1,234,567');
    expect(formatNumber(1.5, 2)).toBe('1.50');
    expect(formatNumber(null)).toBe('—');
    expect(formatCompactNumber(9999)).toBe('9,999');
    expect(formatCompactNumber(10000)).toBe('1万');
    expect(formatCompactNumber(12345)).toBe('1.2万');
    expect(formatCompactNumber(150_000_000)).toBe('1.5亿');
    expect(formatPercent(12.34)).toBe('12.3%');
    expect(formatPercent(null)).toBe('—');
  });

  it('字节与速率', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1 KB');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(1024 * 1024)).toBe('1 MB');
    expect(formatBytes(-2048)).toBe('-2 KB');
    expect(formatBytes(null)).toBe('—');
    expect(formatBitrate(1024)).toBe('1 KB/s');
    expect(formatBitrate(null)).toBe('—');
  });

  it('运行时长与毫秒时长', () => {
    expect(formatUptime(0)).toBe('0 秒');
    expect(formatUptime(3661)).toBe('1 小时 1 分 1 秒');
    expect(formatUptime(90061)).toBe('1 天 1 小时 1 分');
    expect(formatUptime(null)).toBe('—');
    expect(formatDuration(850)).toBe('850 ms');
    expect(formatDuration(2300)).toBe('2.3 s');
    expect(formatDuration(192_000)).toBe('3 分 12 秒');
    expect(formatDuration(-1)).toBe('—');
  });

  it('中间截断', () => {
    expect(truncateMiddle('abcdefghijklmnopqrstuvwxyz', 11)).toBe('abcde…vwxyz');
    expect(truncateMiddle('short', 11)).toBe('short');
    expect(truncateMiddle('', 11)).toBe('—');
  });

  it('快捷时间范围 1h/6h/24h/7d/30d/90d 输出 UTC ISO Z 且 end=now', () => {
    expect(QUICK_RANGES.map((r) => r.key)).toEqual(['1h', '6h', '24h', '7d', '30d', '90d']);
    const now = new Date('2026-06-01T12:00:00.000Z');
    const { start, end } = quickRangeToIso('24h', now);
    expect(end).toBe('2026-06-01T12:00:00.000Z');
    expect(start).toBe('2026-05-31T12:00:00.000Z');
    expect(quickRangeToIso('90d', now).start).toBe(new Date(now.getTime() - 90 * 86_400_000).toISOString());
  });
});
