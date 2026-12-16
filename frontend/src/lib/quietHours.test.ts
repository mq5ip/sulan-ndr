import { describe, expect, it } from 'vitest';
import {
  DEFAULT_QUIET_HOURS, allowPriorityLabel, hasQuietErrors, isCrossMidnight, isInQuietWindow, isValidTimeZone,
  localMinutesInZone, normalizeQuietHours, priorityBypassesQuiet, priorityToSelect, quietSuppressionHint,
  quietWindowSummary, selectToPriority, timeToMinutes, toQuietHoursPayload, validateQuietHoursDraft,
} from './quietHours';

const base = { enabled: true, start: '22:00', end: '07:00', timezone: 'UTC', allow_priority: 'urgent' as const };

describe('静默时段模型归一化', () => {
  it('空值/非法输入回退默认值', () => {
    expect(normalizeQuietHours(null)).toEqual(DEFAULT_QUIET_HOURS);
    expect(normalizeQuietHours('not-json')).toEqual(DEFAULT_QUIET_HOURS);
    expect(normalizeQuietHours([])).toEqual(DEFAULT_QUIET_HOURS);
  });
  it('接受 JSON 字符串并保留合法字段', () => {
    const r = normalizeQuietHours('{"enabled":true,"start":"23:10","end":"06:30","timezone":"Asia/Shanghai","allow_priority":"high"}');
    expect(r).toEqual({ enabled: true, start: '23:10', end: '06:30', timezone: 'Asia/Shanghai', allow_priority: 'high' });
  });
  it('强制启用/禁用不保留异常空优先级', () => {
    const r = normalizeQuietHours({ enabled: 'yes', start: '25:00', end: 'bad', timezone: '  ', allow_priority: 'normal' });
    expect(r.start).toBe(DEFAULT_QUIET_HOURS.start);
    expect(r.end).toBe(DEFAULT_QUIET_HOURS.end);
    expect(r.timezone).toBe(DEFAULT_QUIET_HOURS.timezone);
    expect(r.enabled).toBe(true);
  });
  it('allow_priority 为 null/空时映射为不例外', () => {
    expect(normalizeQuietHours({ enabled: true, allow_priority: null }).allow_priority).toBeNull();
    expect(normalizeQuietHours({ enabled: true, allow_priority: '' }).allow_priority).toBeNull();
  });
  it('priority <-> select 映射', () => {
    expect(priorityToSelect('urgent')).toBe('urgent');
    expect(priorityToSelect('high')).toBe('high');
    expect(priorityToSelect(null)).toBe('');
    expect(selectToPriority('urgent')).toBe('urgent');
    expect(selectToPriority('')).toBeNull();
    expect(selectToPriority('weird')).toBeNull();
  });
});

describe('静默时段校验', () => {
  it('非法时间、相同起止、非法时区均报错', () => {
    const e1 = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, start: '24:00' });
    expect(e1.start).toBeTruthy();
    expect(hasQuietErrors(e1)).toBe(true);
    const e2 = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, start: '07:00', end: '07:00' });
    expect(e2.end).toContain('相同');
    const e3 = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, timezone: 'Mars/Olympus' });
    expect(e3.timezone).toContain('有效的 IANA 时区');
    const e4 = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, timezone: '   ' });
    expect(e4.timezone).toBeTruthy();
    const e5 = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, timezone: 'A'.repeat(65) });
    expect(e5.timezone).toContain('64');
  });
  it('合法值无错误（含跨午夜）', () => {
    const e = validateQuietHoursDraft({ ...DEFAULT_QUIET_HOURS, enabled: true, start: '22:00', end: '07:00', timezone: 'Asia/Shanghai' });
    expect(hasQuietErrors(e)).toBe(false);
    expect(isValidTimeZone('Asia/Shanghai')).toBe(true);
    expect(isValidTimeZone('UTC')).toBe(true);
    expect(isValidTimeZone('Not/AZone')).toBe(false);
  });
  it('提交载荷仅保留 5 个白名单键并 trim 时区', () => {
    const p = toQuietHoursPayload({ enabled: true, start: '22:00', end: '07:00', timezone: ' Asia/Shanghai ', allow_priority: 'high' });
    expect(Object.keys(p).sort()).toEqual(['allow_priority', 'enabled', 'end', 'start', 'timezone']);
    expect(p.timezone).toBe('Asia/Shanghai');
    expect(p.allow_priority).toBe('high');
  });
});

describe('静默时段跨午夜/时区判定', () => {
  it('timeToMinutes 与跨午夜判断', () => {
    expect(timeToMinutes('00:00')).toBe(0);
    expect(timeToMinutes('23:59')).toBe(1439);
    expect(timeToMinutes('24:00')).toBeNull();
    expect(isCrossMidnight({ start: '22:00', end: '07:00' })).toBe(true);
    expect(isCrossMidnight({ start: '09:00', end: '17:00' })).toBe(false);
  });
  it('未启用/起止相同/非法时区一律不在静默时段', () => {
    const now = new Date('2026-01-01T23:00:00Z');
    expect(isInQuietWindow({ ...base, enabled: false }, now)).toBe(false);
    expect(isInQuietWindow({ ...base, start: '07:00', end: '07:00' }, now)).toBe(false);
    expect(isInQuietWindow({ ...base, timezone: 'Bad/Zone' }, now)).toBe(false);
    expect(localMinutesInZone(now, 'Bad/Zone')).toBeNull();
  });
  it('同日时段按 [start, end) 判定', () => {
    const qh = { enabled: true, start: '09:00', end: '17:00', timezone: 'UTC' };
    expect(isInQuietWindow(qh, new Date('2026-01-01T09:00:00Z'))).toBe(true);
    expect(isInQuietWindow(qh, new Date('2026-01-01T16:59:00Z'))).toBe(true);
    expect(isInQuietWindow(qh, new Date('2026-01-01T17:00:00Z'))).toBe(false);
    expect(isInQuietWindow(qh, new Date('2026-01-01T08:59:00Z'))).toBe(false);
  });
  it('跨午夜时段覆盖 [start, 24:00) 与 [00:00, end)', () => {
    expect(isInQuietWindow(base, new Date('2026-01-01T22:00:00Z'))).toBe(true);
    expect(isInQuietWindow(base, new Date('2026-01-01T23:59:00Z'))).toBe(true);
    expect(isInQuietWindow(base, new Date('2026-01-02T00:00:00Z'))).toBe(true);
    expect(isInQuietWindow(base, new Date('2026-01-02T06:59:00Z'))).toBe(true);
    expect(isInQuietWindow(base, new Date('2026-01-02T07:00:00Z'))).toBe(false);
    expect(isInQuietWindow(base, new Date('2026-01-02T12:00:00Z'))).toBe(false);
  });
  it('不同时区按对应本地时间判定', () => {
    const instant = new Date('2026-01-01T15:30:00Z'); // 上海 23:30，UTC 15:30
    expect(localMinutesInZone(instant, 'Asia/Shanghai')).toBe(23 * 60 + 30);
    expect(isInQuietWindow({ ...base, timezone: 'Asia/Shanghai' }, instant)).toBe(true);
    expect(isInQuietWindow({ ...base, timezone: 'UTC' }, instant)).toBe(false);
  });
});

describe('放行优先级与摘要', () => {
  it('urgent 仅放行 urgent；high 放行 high 与 urgent；null 全抑制（大小写不敏感）', () => {
    expect(priorityBypassesQuiet('urgent', 'urgent')).toBe(true);
    expect(priorityBypassesQuiet('high', 'urgent')).toBe(false);
    expect(priorityBypassesQuiet('URGENT', 'urgent')).toBe(true);
    expect(priorityBypassesQuiet('high', 'high')).toBe(true);
    expect(priorityBypassesQuiet('urgent', 'high')).toBe(true);
    expect(priorityBypassesQuiet('normal', 'high')).toBe(false);
    expect(priorityBypassesQuiet('urgent', null)).toBe(false);
    expect(allowPriorityLabel(null)).toContain('全部');
  });
  it('摘要正确区分跨午夜、同日与未启用', () => {
    expect(quietWindowSummary({ ...base, enabled: false })).toContain('未启用');
    expect(quietWindowSummary({ ...base, start: '22:00', end: '07:00' })).toContain('跨午夜');
    expect(quietWindowSummary({ ...base, start: '09:00', end: '17:00' })).toBe('每日 09:00 至 17:00，时区 UTC；仅放行紧急（urgent）广播。');
    expect(quietWindowSummary({ ...base, allow_priority: null })).toContain('全部优先级');
    expect(quietSuppressionHint({ ...base, enabled: false })).toContain('未启用');
    expect(quietSuppressionHint({ ...base, allow_priority: 'high' })).toContain('high 与 urgent');
    expect(quietSuppressionHint({ ...base, allow_priority: null })).toContain('包括 urgent');
  });
});
