import { describe, expect, it } from 'vitest';
import {
  buildFeedPayload,
  emptyFeedForm,
  feedCountRows,
  feedFormatLabel,
  feedSyncMeta,
  feedSyncWarningText,
  formatFeedCount,
  formatFeedInterval,
  formatSyncOutcome,
  isBuiltinSource,
  parseFeedTags,
  parseParserConfig,
  redactFeedError,
  sortFeedSources,
  sourceToFeedForm,
  syncCountsObject,
  validateFeedForm,
  validateFeedUrl,
} from './feedsUtils';
import type { IocSource } from '@/types/ops';

function src(over: Partial<IocSource>): IocSource {
  return {
    id: 1,
    builtin_key: null,
    name: 'raw',
    kind: 'custom',
    builtin: false,
    url: 'https://example.com/feed.txt',
    format: 'lines',
    enabled: true,
    auto_sync: true,
    interval_minutes: 360,
    threat_type: 'unknown',
    threat_level: 'malicious',
    confidence: 80,
    tlp: 'amber',
    tags: [],
    description: null,
    homepage: null,
    license: null,
    attribution: null,
    parser_config: {},
    last_sync_at: null,
    last_sync_status: 'never',
    last_sync_counts: {},
    last_http_status: null,
    last_error: null,
    last_duration_ms: null,
    next_due_at: null,
    etag: null,
    last_modified: null,
    created_by: null,
    created_at: null,
    updated_at: null,
    ...over,
  };
}

describe('feedsUtils', () => {
  it('sorts builtin sources first, stable by id, and tolerates empty/nullish items', () => {
    const a = src({ id: 9, name: 'custom-a' });
    const b = src({ id: 2, name: 'builtin-b', builtin: true, kind: 'builtin', builtin_key: 'b' });
    const c = src({ id: 1, name: 'builtin-a', kind: 'builtin' });
    const d = src({ id: 5, name: 'custom-b', builtin_key: 'legacy-builtin' });
    expect(sortFeedSources([a, b, c, d]).map((x) => x.id)).toEqual([1, 2, 5, 9]);
    expect(sortFeedSources(undefined)).toEqual([]);
    expect(sortFeedSources(null)).toEqual([]);
    expect(isBuiltinSource(c)).toBe(true);
    expect(isBuiltinSource(d)).toBe(true);
    expect(isBuiltinSource(a)).toBe(false);
    expect(isBuiltinSource(null)).toBe(false);
  });

  it('formats sync status, intervals, formats and 0 vs missing counts', () => {
    expect(feedSyncMeta('success')).toEqual({ label: '同步成功', tone: 'ok' });
    expect(feedSyncMeta('failed').tone).toBe('cinnabar');
    expect(feedSyncMeta('never')).toEqual({ label: '尚未同步', tone: 'neutral' });
    expect(feedSyncMeta(undefined).label).toBe('尚未同步');
    expect(formatFeedInterval(30)).toBe('30 分钟');
    expect(formatFeedInterval(360)).toBe('6 小时');
    expect(formatFeedInterval(null)).toBe('—');
    expect(feedFormatLabel('ips')).toContain('IP');
    expect(feedFormatLabel('custom')).toBe('custom');
    const counts = syncCountsObject({ parsed: 0, created: 2, updated: 0 });
    expect(formatFeedCount(counts, 'parsed')).toBe('0');
    expect(formatFeedCount(counts, 'created')).toBe('2');
    expect(formatFeedCount(counts, 'deactivated')).toBe('—');
    expect(formatFeedCount(undefined, 'created')).toBe('—');
    expect(syncCountsObject(null)).toEqual({});
    expect(feedCountRows({ parsed: 3, created: 0, invalid_lines: 1 }).map((r) => r.key)).toContain('duplicates');
    expect(feedCountRows({}).length).toBe(10);
  });

  it('validates URLs, tags and parser_config JSON', () => {
    expect(validateFeedUrl('https://example.com/a.txt')).toBeNull();
    expect(validateFeedUrl('http://example.com/a.txt')).toBeNull();
    expect(validateFeedUrl('')).not.toBeNull();
    expect(validateFeedUrl('ftp://example.com/a.txt')).not.toBeNull();
    expect(validateFeedUrl('not a url')).not.toBeNull();
    expect(parseFeedTags(' Phishing , malware\nmalware,  C2 ')).toEqual(['Phishing', 'malware', 'C2']);
    expect(parseParserConfig('')).toEqual({ value: null, error: null });
    expect(parseParserConfig('{}')).toEqual({ value: {}, error: null });
    expect(parseParserConfig('{"max_entries": 10}')).toEqual({ value: { max_entries: 10 }, error: null });
    expect(parseParserConfig('[]').error).not.toBeNull();
    expect(parseParserConfig('{broken').error).not.toBeNull();
  });

  it('builds builtin payload without url/format/kind/builtin_key and trims/coerces fields', () => {
    const form = emptyFeedForm();
    form.name = '  Builtin Name  ';
    form.url = 'https://example.com/x.txt';
    form.format = 'hosts';
    form.interval_minutes = '720';
    form.confidence = '90';
    form.tags = 'a, b, a';
    form.description = '  desc  ';
    form.homepage = '';
    form.parser_config = '{"max_entries": 100}';
    const built = buildFeedPayload(form, { builtin: true, mode: 'edit' });
    expect(built.error).toBeNull();
    const bp = built.payload as Record<string, unknown>;
    expect(bp.name).toBe('Builtin Name');
    expect(bp.interval_minutes).toBe(720);
    expect(bp.confidence).toBe(90);
    expect(bp.tags).toEqual(['a', 'b']);
    expect(bp.description).toBe('desc');
    expect(bp.homepage).toBeNull();
    expect(bp.parser_config).toEqual({ max_entries: 100 });
    expect('url' in bp).toBe(false);
    expect('format' in bp).toBe(false);
    expect('kind' in bp).toBe(false);
    expect('builtin_key' in bp).toBe(false);

    const customForm = emptyFeedForm();
    customForm.name = 'Custom';
    customForm.url = 'https://example.com/feed.txt';
    customForm.format = 'domains';
    const custom = buildFeedPayload(customForm, { builtin: false, mode: 'create' });
    expect(custom.error).toBeNull();
    expect(custom.payload).toMatchObject({
      name: 'Custom',
      url: 'https://example.com/feed.txt',
      format: 'domains',
      enabled: true,
      auto_sync: true,
      interval_minutes: 360,
      threat_type: 'unknown',
      threat_level: 'malicious',
      confidence: 80,
      tlp: 'amber',
      tags: [],
      parser_config: null,
    });

    form.interval_minutes = '2';
    expect(buildFeedPayload(form, { builtin: true, mode: 'edit' }).error).not.toBeNull();
  });

  it('validates form fields and converts API source to form state', () => {
    const bad = emptyFeedForm();
    bad.name = '';
    bad.url = 'ftp://bad';
    bad.interval_minutes = '2';
    bad.confidence = '101';
    bad.threat_level = 'weird';
    bad.tlp = 'weird';
    bad.parser_config = '[]';
    const errs = validateFeedForm(bad, false);
    expect(errs.name).toBeTruthy();
    expect(errs.url).toBeTruthy();
    expect(errs.interval_minutes).toBeTruthy();
    expect(errs.confidence).toBeTruthy();
    expect(errs.threat_level).toBeTruthy();
    expect(errs.tlp).toBeTruthy();
    expect(errs.parser_config).toBeTruthy();

    const builtinForm = emptyFeedForm();
    builtinForm.name = 'B';
    builtinForm.url = '';
    builtinForm.interval_minutes = '360';
    expect(validateFeedForm(builtinForm, true)).toEqual({});

    const s = src({
      id: 7,
      name: 'Feed',
      url: 'https://example.com/f.txt',
      format: 'ips',
      tags: ['x', 'y'],
      description: 'hello',
      homepage: null,
      parser_config: { max_entries: 5 },
      interval_minutes: 120,
      confidence: 55,
    });
    const f = sourceToFeedForm(s);
    expect(f.name).toBe('Feed');
    expect(f.tags).toBe('x, y');
    expect(f.description).toBe('hello');
    expect(f.homepage).toBe('');
    expect(JSON.parse(f.parser_config)).toEqual({ max_entries: 5 });
    expect(f.interval_minutes).toBe('120');
    expect(f.confidence).toBe('55');
  });

  it('redacts credentials and truncates feed error text', () => {
    const raw = 'GET https://user:pass@example.com/feed.txt?token=abc123&api_key=SECRET failed Authorization: Bearer xyz.123 password=hunter2';
    const out = redactFeedError(raw, 400);
    expect(out).not.toContain('pass@');
    expect(out).not.toContain('abc123');
    expect(out).not.toContain('SECRET');
    expect(out).not.toContain('xyz.123');
    expect(out).not.toContain('hunter2');
    expect(redactFeedError('x'.repeat(500), 20).length).toBeLessThanOrEqual(21);
    expect(redactFeedError('')).toBe('');
    expect(feedSyncWarningText('empty_feed_no_deactivation')).toContain('未停用');
    expect(feedSyncWarningText('other')).toBe('other');
  });

  it('formats sync outcomes with zero vs missing and success/failure differences', () => {
    const ok = formatSyncOutcome({
      ok: true,
      status: 'success',
      http_status: 200,
      not_modified: false,
      parsed: 3,
      created: 2,
      updated: 1,
      reactivated: 0,
      deactivated: 0,
      conflicts: 0,
      invalid_lines: 0,
      banned_lines: 0,
      comments: 0,
      duplicates: 0,
    });
    expect(ok.ok).toBe(true);
    expect(ok.summary).toContain('新增 2');
    expect(ok.summary).toContain('更新 1');
    expect(ok.lines.join('；')).toContain('停用 0');
    const failed = formatSyncOutcome({
      ok: false,
      status: 'failed',
      http_status: 500,
      not_modified: false,
      parsed: 0,
      created: 0,
      updated: 0,
      reactivated: 0,
      deactivated: 0,
      conflicts: 0,
      invalid_lines: 0,
      banned_lines: 0,
      comments: 0,
      duplicates: 0,
      error_code: 'HTTP_ERROR',
      error: 'token=abc failed',
    });
    expect(failed.ok).toBe(false);
    expect(failed.summary).not.toContain('abc');
    expect(failed.lines.join(' | ')).toContain('HTTP 500');
  });
});