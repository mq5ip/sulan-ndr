// 静默时段（broadcast.quiet_hours / notification route quiet_hours）共享模型、校验与时区摘要
export type QuietAllowPriority = 'urgent' | 'high' | null;

export interface QuietHoursValues {
  enabled: boolean;
  start: string;
  end: string;
  timezone: string;
  allow_priority: QuietAllowPriority;
}

/** 与后端 settings_registry broadcast.quiet_hours 默认值保持一致 */
export const DEFAULT_QUIET_HOURS: QuietHoursValues = {
  enabled: false,
  start: '22:00',
  end: '07:00',
  timezone: 'Asia/Shanghai',
  allow_priority: 'urgent',
};

export const QUIET_TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

export const QUIET_TIMEZONES: { value: string; label: string }[] = [
  { value: 'Asia/Shanghai', label: 'Asia/Shanghai（中国标准时间 UTC+8）' },
  { value: 'Asia/Hong_Kong', label: 'Asia/Hong_Kong（香港 UTC+8）' },
  { value: 'Asia/Taipei', label: 'Asia/Taipei（台北 UTC+8）' },
  { value: 'Asia/Tokyo', label: 'Asia/Tokyo（东京 UTC+9）' },
  { value: 'Asia/Seoul', label: 'Asia/Seoul（首尔 UTC+9）' },
  { value: 'Asia/Singapore', label: 'Asia/Singapore（新加坡 UTC+8）' },
  { value: 'Asia/Kolkata', label: 'Asia/Kolkata（印度 UTC+5:30）' },
  { value: 'Asia/Dubai', label: 'Asia/Dubai（迪拜 UTC+4）' },
  { value: 'Europe/London', label: 'Europe/London（伦敦）' },
  { value: 'Europe/Paris', label: 'Europe/Paris（巴黎）' },
  { value: 'Europe/Berlin', label: 'Europe/Berlin（柏林）' },
  { value: 'Europe/Moscow', label: 'Europe/Moscow（莫斯科）' },
  { value: 'America/New_York', label: 'America/New_York（纽约）' },
  { value: 'America/Chicago', label: 'America/Chicago（芝加哥）' },
  { value: 'America/Denver', label: 'America/Denver（丹佛）' },
  { value: 'America/Los_Angeles', label: 'America/Los_Angeles（洛杉矶）' },
  { value: 'America/Sao_Paulo', label: 'America/Sao_Paulo（圣保罗）' },
  { value: 'Australia/Sydney', label: 'Australia/Sydney（悉尼）' },
  { value: 'Pacific/Auckland', label: 'Pacific/Auckland（奥克兰）' },
  { value: 'UTC', label: 'UTC（协调世界时）' },
];

export const QUIET_PRIORITY_OPTIONS: { value: '' | 'urgent' | 'high'; label: string; hint: string }[] = [
  { value: '', label: '不例外（全部抑制）', hint: '静默时段内所有优先级的广播都会被抑制（allow_priority = null）' },
  { value: 'urgent', label: '仅放行紧急（urgent）', hint: '仅 priority=urgent 的广播可穿透静默时段，high/normal/low 仍被抑制' },
  { value: 'high', label: '放行高及以上（high / urgent）', hint: 'priority=high 与 urgent 的广播可穿透静默时段，normal/low 仍被抑制' },
];

export function priorityToSelect(p: QuietAllowPriority): '' | 'urgent' | 'high' {
  return p === 'urgent' || p === 'high' ? p : '';
}
export function selectToPriority(v: string): QuietAllowPriority {
  return v === 'urgent' || v === 'high' ? v : null;
}

/** 从服务端/未知输入归一化为编辑器模型（非法字段回退默认值） */
export function normalizeQuietHours(value: unknown): QuietHoursValues {
  let src: Record<string, unknown> = {};
  if (value && typeof value === 'object' && !Array.isArray(value)) src = value as Record<string, unknown>;
  else if (typeof value === 'string') {
    try { const parsed = JSON.parse(value); if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) src = parsed as Record<string, unknown>; } catch { /* ignore */ }
  }
  const start = typeof src.start === 'string' && QUIET_TIME_RE.test(src.start) ? src.start : DEFAULT_QUIET_HOURS.start;
  const end = typeof src.end === 'string' && QUIET_TIME_RE.test(src.end) ? src.end : DEFAULT_QUIET_HOURS.end;
  const timezone = typeof src.timezone === 'string' && src.timezone.trim() ? src.timezone.trim().slice(0, 64) : DEFAULT_QUIET_HOURS.timezone;
  let allow: QuietAllowPriority;
  if (src.allow_priority === 'urgent' || src.allow_priority === 'high') allow = src.allow_priority;
  else if (Object.prototype.hasOwnProperty.call(src, 'allow_priority') && (src.allow_priority === null || src.allow_priority === '')) allow = null;
  else allow = DEFAULT_QUIET_HOURS.allow_priority;
  return {
    enabled: typeof src.enabled === 'boolean' ? src.enabled : Boolean(src.enabled),
    start,
    end,
    timezone,
    allow_priority: allow,
  };
}

export function isValidTimeZone(tz: string): boolean {
  if (!tz || tz.length > 64 || tz !== tz.trim()) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz }).format(new Date(0));
    return true;
  } catch { return false; }
}

export interface QuietHoursErrors {
  start?: string;
  end?: string;
  timezone?: string;
}

export function validateQuietHoursDraft(draft: QuietHoursValues): QuietHoursErrors {
  const errors: QuietHoursErrors = {};
  if (!draft.start || !QUIET_TIME_RE.test(draft.start)) errors.start = '开始时间格式应为 HH:MM（00:00–23:59）';
  if (!draft.end || !QUIET_TIME_RE.test(draft.end)) errors.end = '结束时间格式应为 HH:MM（00:00–23:59）';
  if (!errors.start && !errors.end && draft.start === draft.end) {
    errors.end = '开始时间与结束时间相同，静默时段不会生效';
  }
  if (!draft.timezone || !draft.timezone.trim()) errors.timezone = '请选择或填写时区（IANA 名称，如 Asia/Shanghai）';
  else if (draft.timezone.length > 64) errors.timezone = '时区名称不能超过 64 个字符';
  else if (!isValidTimeZone(draft.timezone.trim())) errors.timezone = `「${draft.timezone}」不是有效的 IANA 时区（例如 Asia/Shanghai）`;
  return errors;
}

export function hasQuietErrors(errors: QuietHoursErrors): boolean {
  return Boolean(errors.start || errors.end || errors.timezone);
}

/** 构造提交给后端的 JSON 结构（仅 5 个白名单键；与 settings/broadcast/route 契约一致） */
export function toQuietHoursPayload(draft: QuietHoursValues): QuietHoursValues {
  return {
    enabled: Boolean(draft.enabled),
    start: draft.start,
    end: draft.end,
    timezone: draft.timezone.trim(),
    allow_priority: draft.allow_priority === 'urgent' || draft.allow_priority === 'high' ? draft.allow_priority : null,
  };
}

/** 文本时间转分钟；非法返回 null */
export function timeToMinutes(hhmm: string): number | null {
  if (!QUIET_TIME_RE.test(hhmm)) return null;
  const [h, m] = hhmm.split(':').map(Number);
  return h * 60 + m;
}

/** 取指定时区当前的“分钟数(0-1439)”与日期键；非法时区返回 null */
export function localMinutesInZone(now: Date, timezone: string): number | null {
  if (!isValidTimeZone(timezone)) return null;
  try {
    const parts = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(now);
    const hour = Number(parts.find((p) => p.type === 'hour')?.value ?? 'NaN');
    const minute = Number(parts.find((p) => p.type === 'minute')?.value ?? 'NaN');
    if (!Number.isFinite(hour) || !Number.isFinite(minute)) return null;
    return (hour % 24) * 60 + minute;
  } catch { return null; }
}

export function isCrossMidnight(qh: Pick<QuietHoursValues, 'start' | 'end'>): boolean {
  const s = timeToMinutes(qh.start); const e = timeToMinutes(qh.end);
  return s != null && e != null && s > e;
}

/**
 * 判断给定时刻是否落在静默时段：
 * - 未启用 / 起止非法或相同 → false
 * - start < end：start <= now < end
 * - start > end（跨午夜）：now >= start || now < end
 */
export function isInQuietWindow(qh: Pick<QuietHoursValues, 'enabled' | 'start' | 'end' | 'timezone'>, now: Date = new Date()): boolean {
  if (!qh.enabled) return false;
  const s = timeToMinutes(qh.start); const e = timeToMinutes(qh.end);
  if (s == null || e == null || s === e) return false;
  const cur = localMinutesInZone(now, qh.timezone);
  if (cur == null) return false;
  return s < e ? cur >= s && cur < e : cur >= s || cur < e;
}

/** 放行优先级是否可穿透静默时段（与后端 _priority_bypasses 语义一致：high 还放行 urgent） */
export function priorityBypassesQuiet(priority: string, allow: QuietAllowPriority): boolean {
  const p = String(priority ?? '').toLowerCase();
  if (allow === 'urgent') return p === 'urgent';
  if (allow === 'high') return p === 'high' || p === 'urgent';
  return false;
}

export function allowPriorityLabel(allow: QuietAllowPriority): string {
  if (allow === 'urgent') return '仅放行紧急（urgent）广播';
  if (allow === 'high') return '放行高（high）及以上优先级广播';
  return '不设例外（全部优先级均被抑制）';
}

/** 人类可读的静默时段摘要（跨午夜/同日/未启用/无效） */
export function quietWindowSummary(qh: Pick<QuietHoursValues, 'enabled' | 'start' | 'end' | 'timezone' | 'allow_priority'>): string {
  if (!qh.enabled) return '静默时段未启用：广播按正常流程排队/朗读。';
  const s = timeToMinutes(qh.start); const e = timeToMinutes(qh.end);
  if (s == null || e == null) return '起止时间不完整：保存有效时间后才会生效。';
  if (s === e) return '开始与结束时间相同：静默时段不会生效。';
  const window = s > e
    ? `每日 ${qh.start} 至次日 ${qh.end}（跨午夜）`
    : `每日 ${qh.start} 至 ${qh.end}`;
  return `${window}，时区 ${qh.timezone || '—'}；${allowPriorityLabel(qh.allow_priority)}。`;
}

/** 静默时段内的抑制行为说明（用于提示） */
export function quietSuppressionHint(qh: Pick<QuietHoursValues, 'enabled' | 'start' | 'end' | 'timezone' | 'allow_priority'>): string {
  if (!qh.enabled) return '未启用静默时段：新建广播默认进入待播队列。';
  return `静默时段内新建的广播会被直接标记为「已抑制（quiet_hours）」；${qh.allow_priority === 'urgent' ? 'urgent 广播可放行。' : qh.allow_priority === 'high' ? 'high 与 urgent 广播可放行，normal/low 会被抑制。' : '包括 urgent 在内的所有广播都会被抑制。'}`;
}
