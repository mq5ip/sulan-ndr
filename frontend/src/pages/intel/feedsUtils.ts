// IOC 情报订阅源：纯函数辅助（排序 / 表单校验 / 摘要 / 错误脱敏）
import type { TagTone } from '@/components/ui';
import type { IocSource, IocSourceSyncCounts, IocSourceSyncStatus } from '@/types/ops';

export const FEED_FORMATS = ['lines', 'hosts', 'ips', 'domains', 'urls'] as const;
export const FEED_FORMAT_LABEL: Record<string, string> = {
  lines: '逐行文本',
  hosts: 'hosts 文件',
  ips: 'IP 列表',
  domains: '域名列表',
  urls: 'URL 列表',
};
export const FEED_THREAT_LEVELS = ['malicious', 'suspicious', 'benign', 'unknown'] as const;
export const FEED_THREAT_LEVEL_LABEL: Record<string, string> = {
  malicious: '恶意',
  suspicious: '可疑',
  benign: '良性',
  unknown: '未知',
};
export const FEED_TLP_LEVELS = ['clear', 'white', 'green', 'amber', 'amber+strict', 'red'] as const;
export const FEED_TLP_LABEL: Record<string, string> = {
  clear: 'TLP:CLEAR',
  white: 'TLP:WHITE',
  green: 'TLP:GREEN',
  amber: 'TLP:AMBER',
  'amber+strict': 'TLP:AMBER+STRICT',
  red: 'TLP:RED',
};

export const FEED_COUNT_FIELDS: { key: keyof IocSourceSyncCounts; label: string }[] = [
  { key: 'parsed', label: '解析' },
  { key: 'created', label: '新增' },
  { key: 'updated', label: '更新' },
  { key: 'reactivated', label: '重新启用' },
  { key: 'deactivated', label: '停用' },
  { key: 'conflicts', label: '保留冲突' },
  { key: 'invalid_lines', label: '非法行' },
  { key: 'banned_lines', label: '跳过' },
  { key: 'comments', label: '注释' },
  { key: 'duplicates', label: '重复' },
];

export function isBuiltinSource(source: IocSource | null | undefined): boolean {
  if (!source) return false;
  return source.builtin === true || source.kind === 'builtin' || Boolean(source.builtin_key);
}

/** 内置源置顶，其余保持稳定顺序（按 id 升序）。 */
export function sortFeedSources(items: IocSource[] | null | undefined): IocSource[] {
  const list = Array.isArray(items) ? items.filter((x): x is IocSource => Boolean(x)) : [];
  return list
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      const ab = isBuiltinSource(a.item) ? 0 : 1;
      const bb = isBuiltinSource(b.item) ? 0 : 1;
      if (ab !== bb) return ab - bb;
      const ida = Number.isFinite(Number(a.item.id)) ? Number(a.item.id) : 0;
      const idb = Number.isFinite(Number(b.item.id)) ? Number(b.item.id) : 0;
      if (ida !== idb) return ida - idb;
      return a.idx - b.idx;
    })
    .map((x) => x.item);
}

export function feedFormatLabel(format: string | null | undefined): string {
  if (!format) return '—';
  return FEED_FORMAT_LABEL[format] ?? format;
}

export function feedSyncMeta(status: string | null | undefined): { label: string; tone: TagTone } {
  const s = (status ?? 'never') as IocSourceSyncStatus | string;
  if (s === 'success') return { label: '同步成功', tone: 'ok' };
  if (s === 'failed') return { label: '同步失败', tone: 'cinnabar' };
  return { label: '尚未同步', tone: 'neutral' };
}

export function syncCountsObject(value: unknown): IocSourceSyncCounts {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  return value as IocSourceSyncCounts;
}

/** 缺失/非法显示 —，真实 0 显示 0。 */
export function formatFeedCount(counts: IocSourceSyncCounts | null | undefined, key: string): string {
  if (!counts || typeof counts !== 'object') return '—';
  const raw = (counts as Record<string, unknown>)[key];
  if (raw === null || raw === undefined || raw === '') return '—';
  const n = Number(raw);
  if (!Number.isFinite(n)) return '—';
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function feedCountRows(counts: IocSourceSyncCounts | null | undefined): { key: string; label: string; value: string }[] {
  const obj = syncCountsObject(counts);
  return FEED_COUNT_FIELDS.map(({ key, label }) => ({
    key: String(key),
    label,
    value: formatFeedCount(obj, String(key)),
  }));
}

export function formatFeedInterval(minutes: number | null | undefined): string {
  if (minutes === null || minutes === undefined) return '—';
  const m = Number(minutes);
  if (!Number.isFinite(m) || m <= 0) return '—';
  const total = Math.round(m);
  if (total < 60) return total + ' 分钟';
  const h = Math.floor(total / 60);
  const rem = total % 60;
  if (rem === 0) return h + ' 小时';
  return h + ' 小时 ' + rem + ' 分钟';
}

export function parseFeedTags(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of String(text ?? '').split(/[,，\n]/)) {
    const t = part.trim();
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
  }
  return out;
}

/** 仅做前端基础校验（服务端还会做统一出站 SSRF 校验）。 */
export function validateFeedUrl(raw: string | null | undefined): string | null {
  const value = String(raw ?? '').trim();
  if (!value) return '请输入订阅源 URL';
  try {
    const u = new URL(value);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'URL 仅支持 http:// 或 https://';
    if (!u.hostname) return 'URL 缺少主机名';
  } catch {
    return 'URL 格式不正确，请输入完整的 http(s) 地址';
  }
  return null;
}

export interface FeedFormState {
  name: string;
  url: string;
  format: string;
  enabled: boolean;
  auto_sync: boolean;
  interval_minutes: string;
  threat_type: string;
  threat_level: string;
  confidence: string;
  tlp: string;
  tags: string;
  description: string;
  homepage: string;
  license: string;
  attribution: string;
  parser_config: string;
}

export function emptyFeedForm(): FeedFormState {
  return {
    name: '',
    url: '',
    format: 'lines',
    enabled: true,
    auto_sync: true,
    interval_minutes: '360',
    threat_type: 'unknown',
    threat_level: 'malicious',
    confidence: '80',
    tlp: 'amber',
    tags: '',
    description: '',
    homepage: '',
    license: '',
    attribution: '',
    parser_config: '',
  };
}

export function sourceToFeedForm(source: IocSource): FeedFormState {
  const base = emptyFeedForm();
  let parserConfig = '';
  if (source.parser_config && typeof source.parser_config === 'object') {
    try {
      parserConfig = JSON.stringify(source.parser_config, null, 2);
    } catch {
      parserConfig = '';
    }
  }
  return {
    ...base,
    name: source.name ?? '',
    url: source.url ?? '',
    format: source.format ?? 'lines',
    enabled: source.enabled !== false,
    auto_sync: source.auto_sync !== false,
    interval_minutes: source.interval_minutes != null ? String(source.interval_minutes) : base.interval_minutes,
    threat_type: source.threat_type ?? base.threat_type,
    threat_level: source.threat_level ?? base.threat_level,
    confidence: source.confidence != null ? String(source.confidence) : base.confidence,
    tlp: source.tlp ?? base.tlp,
    tags: Array.isArray(source.tags) ? source.tags.filter((t) => typeof t === 'string').join(', ') : '',
    description: source.description ?? '',
    homepage: source.homepage ?? '',
    license: source.license ?? '',
    attribution: source.attribution ?? '',
    parser_config: parserConfig,
  };
}

export function validateFeedForm(form: FeedFormState, builtin: boolean): Record<string, string> {
  const errors: Record<string, string> = {};
  const name = form.name.trim();
  if (!name) errors.name = '请输入订阅源名称';
  else if (name.length > 128) errors.name = '名称不能超过 128 个字符';

  if (!builtin) {
    const urlErr = validateFeedUrl(form.url);
    if (urlErr) errors.url = urlErr;
    if (!FEED_FORMATS.includes(form.format as (typeof FEED_FORMATS)[number])) {
      errors.format = '请选择支持的订阅源格式';
    }
  }

  const interval = Number(form.interval_minutes);
  if (!form.interval_minutes.trim() || !Number.isInteger(interval)) {
    errors.interval_minutes = '同步间隔须为整数分钟';
  } else if (interval < 5 || interval > 10080) {
    errors.interval_minutes = '同步间隔须在 5 – 10080 分钟之间';
  }

  if (form.threat_type.trim().length > 64) errors.threat_type = '威胁类型不能超过 64 个字符';
  if (!FEED_THREAT_LEVELS.includes(form.threat_level as (typeof FEED_THREAT_LEVELS)[number])) {
    errors.threat_level = '请选择威胁等级';
  }
  const confText = form.confidence.trim();
  const conf = Number(confText);
  if (!confText || !Number.isFinite(conf) || conf < 0 || conf > 100) {
    errors.confidence = '置信度须在 0 – 100 之间';
  }
  if (!FEED_TLP_LEVELS.includes(form.tlp as (typeof FEED_TLP_LEVELS)[number])) {
    errors.tlp = '请选择 TLP 级别';
  }
  if (form.homepage.trim()) {
    const h = validateFeedUrl(form.homepage);
    if (h) errors.homepage = '主页地址须为 http(s) 完整 URL';
  }
  if (form.description.length > 4000) errors.description = '说明不能超过 4000 个字符';
  if (form.license.trim().length > 128) errors.license = '许可证不能超过 128 个字符';
  if (form.attribution.trim().length > 512) errors.attribution = '归属说明不能超过 512 个字符';

  const parser = parseParserConfig(form.parser_config);
  if (parser.error) errors.parser_config = parser.error;
  return errors;
}

export function parseParserConfig(text: string): { value: Record<string, unknown> | null; error: string | null } {
  const raw = String(text ?? '').trim();
  if (!raw) return { value: null, error: null };
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { value: null, error: '解析器配置须为 JSON 对象（或留空）' };
    }
    return { value: parsed as Record<string, unknown>, error: null };
  } catch {
    return { value: null, error: '解析器配置不是合法 JSON' };
  }
}

/**
 * 生成 POST/PATCH 载荷。内置源仅提交运营字段，绝不发送 url/format/kind/builtin_key。
 */
export function buildFeedPayload(
  form: FeedFormState,
  opts: { builtin: boolean; mode: 'create' | 'edit' },
): { payload: Record<string, unknown>; error: string | null } {
  const errors = validateFeedForm(form, opts.builtin);
  const firstError = Object.values(errors)[0] ?? null;
  if (firstError) return { payload: {}, error: firstError };

  const parser = parseParserConfig(form.parser_config);
  if (parser.error) return { payload: {}, error: parser.error };

  const normalized: Record<string, unknown> = {
    name: form.name.trim(),
    enabled: Boolean(form.enabled),
    auto_sync: Boolean(form.auto_sync),
    interval_minutes: Math.round(Number(form.interval_minutes)),
    threat_type: form.threat_type.trim() || 'unknown',
    threat_level: form.threat_level,
    confidence: Number(form.confidence),
    tlp: form.tlp,
    tags: parseFeedTags(form.tags),
    description: form.description.trim() || null,
    homepage: form.homepage.trim() || null,
    license: form.license.trim() || null,
    attribution: form.attribution.trim() || null,
    parser_config: parser.value,
  };

  if (!opts.builtin) {
    normalized.url = form.url.trim();
    normalized.format = form.format;
  }
  return { payload: normalized, error: null };
}

/** 对 last_error / 失败原因做凭据脱敏并截断。 */
export function redactFeedError(raw: string | null | undefined, max = 240): string {
  if (!raw) return '';
  let text = String(raw).replace(/\s+/g, ' ').trim();
  text = text.replace(/(\/\/)[^/@\s]+@/g, '$1***@');
  text = text.replace(/(\bBearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1***');
  text = text.replace(/(\bBasic\s+)[A-Za-z0-9+/=]+/gi, '$1***');
  text = text.replace(/((?:token|api[_-]?key|password|passwd|secret|authorization)\s*[=:]\s*)[^\s&;,"']+/gi, '$1***');
  if (text.length > max) text = text.slice(0, max - 1) + '…';
  return text;
}

export function feedSyncWarningText(warning: string | null | undefined): string {
  if (!warning) return '';
  if (warning === 'empty_feed_no_deactivation') return '订阅源为空：未停用已有 IOC（防止空源误停用）';
  return redactFeedError(warning, 160);
}

export function formatSyncOutcome(result: {
  ok?: boolean;
  status?: string | null;
  not_modified?: boolean;
  parsed?: number;
  created?: number;
  updated?: number;
  reactivated?: number;
  deactivated?: number;
  conflicts?: number;
  invalid_lines?: number;
  banned_lines?: number;
  comments?: number;
  duplicates?: number;
  http_status?: number | null;
  error_code?: string | null;
  error?: string | null;
  warning?: string | null;
}): { ok: boolean; lines: string[]; summary: string } {
  const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  const ok = result.ok === true;
  const lines: string[] = [];
  const http = result.http_status != null ? 'HTTP ' + result.http_status : '';
  if (result.not_modified) lines.push('远端内容未变更（304 Not Modified）');
  lines.push(
    '解析 ' + num(result.parsed) + ' · 新增 ' + num(result.created) + ' · 更新 ' + num(result.updated) +
      ' · 重新启用 ' + num(result.reactivated) + ' · 停用 ' + num(result.deactivated) + ' · 保留冲突 ' + num(result.conflicts),
  );
  lines.push(
    '非法行 ' + num(result.invalid_lines) + ' · 跳过 ' + num(result.banned_lines) + ' · 注释 ' + num(result.comments) + ' · 重复 ' + num(result.duplicates) +
      (http ? ' · ' + http : ''),
  );
  if (result.warning) lines.push(feedSyncWarningText(result.warning));
  if (!ok) {
    const reason = redactFeedError(result.error || result.error_code || '同步失败');
    lines.push('失败原因：' + reason);
  }
  const summary = ok
    ? '解析 ' + num(result.parsed) + ' 条 · 新增 ' + num(result.created) + ' · 更新 ' + num(result.updated) + ' · 停用 ' + num(result.deactivated)
    : '同步失败：' + redactFeedError(result.error || result.error_code || '未知错误', 120);
  return { ok, lines, summary };
}