// 威胁情报 · IOC 订阅源（批量订阅入库）管理页签
import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  ExternalLink,
  FlaskConical,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Rss,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  FilterBar,
  Input,
  Modal,
  Select,
  Switch,
  Tag,
  Textarea,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, TagList, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import { toast } from '@/stores/toast';
import type {
  IocSource,
  IocSourceSyncAllResult,
  IocSourceSyncResult,
  IocSourceTestResult,
} from '@/types/ops';
import {
  FEED_FORMATS,
  FEED_FORMAT_LABEL,
  FEED_THREAT_LEVELS,
  FEED_THREAT_LEVEL_LABEL,
  FEED_TLP_LEVELS,
  FEED_TLP_LABEL,
  buildFeedPayload,
  emptyFeedForm,
  feedCountRows,
  feedFormatLabel,
  feedSyncMeta,
  formatFeedInterval,
  formatSyncOutcome,
  isBuiltinSource,
  redactFeedError,
  sortFeedSources,
  sourceToFeedForm,
  syncCountsObject,
  validateFeedForm,
  type FeedFormState,
} from './feedsUtils';

const FEED_DEFAULTS = { q: '', kind: '', enabled: '' };

function isSafeHttpUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const value = String(raw).trim();
  return /^https?:\/\//i.test(value) ? value : null;
}

function sourceTitle(source: IocSource, index: number): string {
  return source.name || source.builtin_key || '订阅源 #' + source.id + ' (' + index + ')';
}

function externalLink(raw: string | null | undefined, label?: string) {
  if (!raw) return <Dash />;
  const href = isSafeHttpUrl(raw);
  if (!href) return <span className="font-mono break-all text-caption text-ink-2">{raw}</span>;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex min-w-0 items-center gap-1 font-mono text-caption text-cyan-400 hover:underline"
      title={href}
    >
      {label ? <span className="shrink-0 font-sans text-ink-4">{label}</span> : null}
      <span className="break-all">{href.replace(/^https?:\/\//i, '').replace(/\/$/, '')}</span>
      <ExternalLink size={11} aria-hidden className="shrink-0" />
    </a>
  );
}

function testResultSummary(result: IocSourceTestResult): string {
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  const parts = [
    result.http_status != null ? 'HTTP ' + result.http_status : null,
    '解析 ' + num(result.parsed) + ' 条',
    '非法行 ' + num(result.invalid_lines),
    '跳过 ' + num(result.banned_lines),
    '注释 ' + num(result.comments),
    '重复 ' + num(result.duplicates),
    result.duration_ms != null ? '耗时 ' + Math.round(Number(result.duration_ms)) + ' ms' : null,
  ].filter(Boolean);
  const msg = redactFeedError(result.message || result.error_code || '');
  return parts.join(' · ') + (msg ? ' · ' + msg : '');
}

/* ------------------------------ 新建/编辑弹窗 ------------------------------ */
interface FeedFormModalProps {
  open: boolean;
  source: IocSource | null;
  onOpenChange: (open: boolean) => void;
  onSaved: () => Promise<void> | void;
}

function FeedFormModal({ open, source, onOpenChange, onSaved }: FeedFormModalProps) {
  const editing = source !== null;
  const builtin = editing && isBuiltinSource(source);
  const [form, setForm] = useState<FeedFormState>(emptyFeedForm);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [inited, setInited] = useState(false);

  useEffect(() => {
    if (open && !inited) {
      setForm(source ? sourceToFeedForm(source) : emptyFeedForm());
      setErrors({});
      setSubmitError(null);
      setSaving(false);
      setInited(true);
    } else if (!open && inited) {
      setInited(false);
    }
  }, [open, source, inited]);

  const set = <K extends keyof FeedFormState>(key: K, value: FeedFormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const submit = async () => {
    if (saving) return;
    const nextErrors = validateFeedForm(form, builtin);
    if (Object.keys(nextErrors).length > 0) {
      setErrors(nextErrors);
      setSubmitError('请修正表单中标出的问题后再保存');
      return;
    }
    const built = buildFeedPayload(form, { builtin, mode: editing ? 'edit' : 'create' });
    if (built.error || !built.payload) {
      setSubmitError(built.error || '表单校验失败');
      return;
    }
    setSaving(true);
    setSubmitError(null);
    setErrors({});
    try {
      if (editing && source) {
        await intelApi.updateIocSource(source.id, built.payload);
        toast.success('订阅源已更新：' + (form.name.trim() || String(source.id)));
      } else {
        await intelApi.createIocSource(built.payload);
        toast.success('自定义订阅源已创建：' + form.name.trim());
      }
      await onSaved();
      onOpenChange(false);
    } catch (err) {
      const apiErr = err instanceof ApiError ? err : null;
      const fe = apiErr?.fieldErrors ?? {};
      if (Object.keys(fe).length > 0) setErrors(fe);
      let msg: string;
      if (apiErr?.code === 'BUILTIN_SOURCE') {
        msg = '内置订阅源的 URL、格式与内置标识不可修改，仅可调整运营配置。';
      } else {
        msg = errorMessage(err, '保存订阅源失败');
      }
      setSubmitError(msg);
      toast.error(msg);
    } finally {
      setSaving(false);
    }
  };

  const title = editing ? (builtin ? '编辑内置订阅源' : '编辑自定义订阅源') : '新建自定义订阅源';

  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!saving) onOpenChange(next);
      }}
      title={title}
      description={
        builtin
          ? '内置订阅源由产品预置：URL、格式与内置标识已锁定，仅可调整启用/自动同步/间隔等运营配置。'
          : '自定义订阅源需通过服务端统一出站校验（仅允许公网 http/https，禁止私网、回环与元数据地址）。保存后将写入审计日志。'
      }
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button variant="primary" loading={saving} disabled={saving} onClick={() => void submit()}>
            {editing ? '保存修改' : '创建订阅源'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {submitError ? (
          <div data-testid="feed-form-error">
            <Banner tone="danger" inline>
              {submitError}
            </Banner>
          </div>
        ) : null}
        {builtin ? (
          <div data-testid="feed-form-builtin-lock">
            <Banner tone="info" title="内置订阅源" inline>
              URL / 格式 / 内置标识不可编辑；下方禁用字段仅作展示，提交时不会包含 url、format、kind、builtin_key。
            </Banner>
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="名称" htmlFor="feed-form-name" required error={errors.name}>
            <Input
              id="feed-form-name"
              value={form.name}
              onChange={(e) => set('name', e.target.value)}
              placeholder="例如 自建恶意域名订阅源"
              invalid={Boolean(errors.name)}
              maxLength={128}
            />
          </Field>
          <Field
            label="订阅源格式"
            htmlFor="feed-form-format"
            required={!builtin}
            error={errors.format}
            hint={builtin ? '内置源格式由安装包定义，不可修改。' : '服务端按所选格式解析文本（lines/hosts/ips/domains/urls）。'}
          >
            <Select
              id="feed-form-format"
              value={form.format}
              onChange={(e) => set('format', e.target.value)}
              disabled={builtin}
              invalid={Boolean(errors.format)}
            >
              {FEED_FORMATS.map((f) => (
                <option key={f} value={f}>
                  {f} · {FEED_FORMAT_LABEL[f]}
                </option>
              ))}
            </Select>
          </Field>
          <div className="sm:col-span-2">
            <Field
              label="订阅源 URL"
              htmlFor="feed-form-url"
              required={!builtin}
              error={errors.url}
              hint={
                builtin
                  ? '内置源 URL 固定为产品内置地址，不可修改。'
                  : '须为 http(s) 完整地址；服务端会拒绝私网、回环、链路本地与云元数据地址。'
              }
            >
              <Input
                id="feed-form-url"
                value={form.url}
                onChange={(e) => set('url', e.target.value)}
                placeholder="https://example.com/feeds/malicious-domains.txt"
                disabled={builtin}
                invalid={Boolean(errors.url)}
                spellCheck={false}
                className="font-mono text-small"
              />
            </Field>
          </div>
          <Field label="同步间隔（分钟）" htmlFor="feed-form-interval" required error={errors.interval_minutes} hint="范围 5 – 10080 分钟（默认 360 分钟）。">
            <Input
              id="feed-form-interval"
              type="number"
              inputMode="numeric"
              min={5}
              max={10080}
              step={1}
              value={form.interval_minutes}
              onChange={(e) => set('interval_minutes', e.target.value)}
              invalid={Boolean(errors.interval_minutes)}
            />
          </Field>
          <div className="grid grid-cols-2 gap-2 self-start pt-[22px]">
            <div className="flex items-center justify-between gap-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2">
              <span className="text-small text-ink-2">启用</span>
              <Switch
                checked={form.enabled}
                onCheckedChange={(v) => set('enabled', v)}
                aria-label="启用该订阅源"
                data-testid="feed-form-enabled"
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2">
              <span className="text-small text-ink-2">自动同步</span>
              <Switch
                checked={form.auto_sync}
                onCheckedChange={(v) => set('auto_sync', v)}
                aria-label="自动同步该订阅源"
                data-testid="feed-form-auto-sync"
              />
            </div>
          </div>
          <Field label="威胁类型" htmlFor="feed-form-threat-type" error={errors.threat_type} hint="例如 malware / phishing / c2 / compromised。">
            <Input
              id="feed-form-threat-type"
              value={form.threat_type}
              onChange={(e) => set('threat_type', e.target.value)}
              maxLength={64}
              invalid={Boolean(errors.threat_type)}
            />
          </Field>
          <Field label="威胁等级" htmlFor="feed-form-threat-level" error={errors.threat_level}>
            <Select
              id="feed-form-threat-level"
              value={form.threat_level}
              onChange={(e) => set('threat_level', e.target.value)}
              invalid={Boolean(errors.threat_level)}
            >
              {FEED_THREAT_LEVELS.map((l) => (
                <option key={l} value={l}>
                  {l} · {FEED_THREAT_LEVEL_LABEL[l]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="置信度（0–100）" htmlFor="feed-form-confidence" error={errors.confidence}>
            <Input
              id="feed-form-confidence"
              type="number"
              inputMode="decimal"
              min={0}
              max={100}
              step="any"
              value={form.confidence}
              onChange={(e) => set('confidence', e.target.value)}
              invalid={Boolean(errors.confidence)}
            />
          </Field>
          <Field label="TLP 级别" htmlFor="feed-form-tlp" error={errors.tlp}>
            <Select id="feed-form-tlp" value={form.tlp} onChange={(e) => set('tlp', e.target.value)} invalid={Boolean(errors.tlp)}>
              {FEED_TLP_LEVELS.map((l) => (
                <option key={l} value={l}>
                  {FEED_TLP_LABEL[l]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="标签" htmlFor="feed-form-tags" hint="逗号分隔，例如 feed, malware。">
            <Input
              id="feed-form-tags"
              value={form.tags}
              onChange={(e) => set('tags', e.target.value)}
              placeholder="feed, malware"
            />
          </Field>
          <Field label="许可证" htmlFor="feed-form-license" error={errors.license}>
            <Input
              id="feed-form-license"
              value={form.license}
              onChange={(e) => set('license', e.target.value)}
              placeholder="例如 MIT / CC BY 4.0"
              maxLength={128}
              invalid={Boolean(errors.license)}
            />
          </Field>
          <Field label="主页" htmlFor="feed-form-homepage" error={errors.homepage}>
            <Input
              id="feed-form-homepage"
              value={form.homepage}
              onChange={(e) => set('homepage', e.target.value)}
              placeholder="https://example.com/feed"
              invalid={Boolean(errors.homepage)}
              spellCheck={false}
              className="font-mono text-small"
            />
          </Field>
          <Field label="归属说明 / 署名" htmlFor="feed-form-attribution" error={errors.attribution}>
            <Input
              id="feed-form-attribution"
              value={form.attribution}
              onChange={(e) => set('attribution', e.target.value)}
              placeholder="来源机构与许可证署名"
              maxLength={512}
              invalid={Boolean(errors.attribution)}
            />
          </Field>
          <div className="sm:col-span-2">
            <Field label="说明" htmlFor="feed-form-description" error={errors.description}>
              <Textarea
                id="feed-form-description"
                rows={3}
                value={form.description}
                onChange={(e) => set('description', e.target.value)}
                maxLength={4000}
                placeholder="订阅源内容、用途与数据来源说明"
                invalid={Boolean(errors.description)}
              />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <Field
              label="解析器配置（JSON 对象，可选）"
              htmlFor="feed-form-parser"
              error={errors.parser_config}
              hint="可包含 comment_prefixes、sinkhole_ips、max_entries 等；留空使用默认配置。"
            >
              <Textarea
                id="feed-form-parser"
                rows={4}
                value={form.parser_config}
                onChange={(e) => set('parser_config', e.target.value)}
                placeholder={'{\n  "comment_prefixes": ["#"],\n  "max_entries": 50000\n}'}
                invalid={Boolean(errors.parser_config)}
                className="font-mono text-small"
                spellCheck={false}
              />
            </Field>
          </div>
        </div>
      </div>
    </Modal>
  );
}

/* ------------------------------ 订阅源卡片 ------------------------------ */
interface FeedCardProps {
  source: IocSource;
  index: number;
  isAdmin: boolean;
  syncing: boolean;
  testing: boolean;
  busyKey: string | null;
  actionLocked: boolean;
  testResult?: IocSourceTestResult;
  syncResult?: IocSourceSyncResult;
  rowError?: string;
  onToggle: (source: IocSource, field: 'enabled' | 'auto_sync', next: boolean) => void;
  onTest: (source: IocSource) => void;
  onSync: (source: IocSource) => void;
  onEdit: (source: IocSource) => void;
  onDelete: (source: IocSource) => void;
  onViewIocs: () => void;
  selected?: boolean;
  onSelect?: (source: IocSource, checked: boolean) => void;
}

function FeedCard({
  source,
  index,
  isAdmin,
  syncing,
  testing,
  busyKey,
  actionLocked,
  testResult,
  syncResult,
  rowError,
  onToggle,
  onTest,
  onSync,
  onEdit,
  onDelete,
  onViewIocs,
  selected = false,
  onSelect,
}: FeedCardProps) {
  const builtin = isBuiltinSource(source);
  const title = sourceTitle(source, index);
  const statusMeta = feedSyncMeta(source.last_sync_status);
  const counts = syncCountsObject(source.last_sync_counts);
  const hasCounts = Object.keys(counts).length > 0;
  const countRows = feedCountRows(counts);
  const enabled = source.enabled !== false;
  const autoSync = source.auto_sync !== false;
  const togglingEnabled = busyKey === source.id + ':enabled';
  const togglingAuto = busyKey === source.id + ':auto_sync';
  const errText = redactFeedError(source.last_error);
  const tags = Array.isArray(source.tags) ? source.tags.filter((t): t is string => typeof t === 'string') : [];
  const syncOutcome = syncResult ? formatSyncOutcome(syncResult) : null;
  const dueText = source.next_due_at
    ? formatDateTime(source.next_due_at)
    : enabled && autoSync
      ? '等待调度'
      : '—';

  return (
    <article
      data-testid={'feed-card-' + source.id}
      aria-labelledby={'feed-title-' + source.id}
      className="rounded-md border border-line-1 bg-bg-1 p-3 transition-colors hover:border-line-2"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 basis-[420px] items-start gap-2.5">
          {onSelect ? (
            <span className="mt-0.5 inline-flex h-5 items-center" onClick={(e) => e.stopPropagation()}>
              <Checkbox checked={selected} disabled={builtin} onCheckedChange={(v) => onSelect(source, v === true)} aria-label={`选择订阅源 ${title}`} />
            </span>
          ) : null}
          <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            {builtin ? (
              <Tag tone="cyan" icon={<ShieldCheck size={11} aria-hidden />}>
                内置
              </Tag>
            ) : (
              <Tag tone="outline">自定义</Tag>
            )}
            <Tag tone={enabled ? 'ok' : 'neutral'}>{enabled ? '已启用' : '已停用'}</Tag>
            <Tag tone={autoSync ? 'cyan' : 'neutral'}>{autoSync ? '自动同步' : '仅手动'}</Tag>
            <Tag tone="outline">{feedFormatLabel(source.format)}</Tag>
            <Tag tone={statusMeta.tone}>{statusMeta.label}</Tag>
            {source.last_http_status != null ? <Tag tone="neutral">HTTP {source.last_http_status}</Tag> : null}
            {syncing ? (
              <Tag tone="gold" icon={<RefreshCw size={11} className="animate-spin" aria-hidden />}>
                同步中…
              </Tag>
            ) : null}
          </div>
          <div className="mt-1.5 flex flex-wrap items-baseline gap-2">
            <h3 id={'feed-title-' + source.id} className="break-words text-body font-semibold text-ink-1">
              {title}
            </h3>
            {source.builtin_key ? (
              <span className="break-all font-mono text-[11px] text-ink-4">{source.builtin_key}</span>
            ) : null}
          </div>
          {source.description ? (
            <p className="mt-1 whitespace-pre-wrap break-words text-small text-ink-2">{source.description}</p>
          ) : (
            <p className="mt-1 text-small text-ink-4">暂无说明</p>
          )}
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-caption text-ink-3">
            <span>威胁类型 <span className="font-mono text-ink-2">{source.threat_type || '—'}</span></span>
            <span aria-hidden>·</span>
            <span>等级 <span className="text-ink-2">{FEED_THREAT_LEVEL_LABEL[source.threat_level ?? ''] ?? source.threat_level ?? '—'}</span></span>
            <span aria-hidden>·</span>
            <span>置信度 <span className="tj-nums font-mono text-ink-2">{source.confidence != null ? source.confidence : '—'}</span></span>
            <span aria-hidden>·</span>
            <span>{FEED_TLP_LABEL[source.tlp ?? ''] ?? source.tlp ?? '—'}</span>
          </div>
          {tags.length > 0 ? (
            <div className="mt-1.5">
              <TagList values={tags} max={8} />
            </div>
          ) : null}
          <div className="mt-2 flex flex-col gap-0.5 text-caption">
            <div className="flex flex-wrap items-baseline gap-x-2">
              <span className="text-ink-4">订阅地址</span>
              {externalLink(source.url)}
            </div>
            {source.homepage ? (
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="text-ink-4">主页</span>
                {externalLink(source.homepage)}
              </div>
            ) : null}
            {source.license || source.attribution ? (
              <div className="flex flex-wrap items-baseline gap-x-2 text-caption text-ink-3">
                {source.license ? (
                  <span>
                    许可证 <span className="text-ink-2">{source.license}</span>
                  </span>
                ) : null}
                {source.attribution ? (
                  <span className="break-words">
                    归属 <span className="text-ink-2">{source.attribution}</span>
                  </span>
                ) : null}
              </div>
            ) : null}
          </div>
          </div>
        </div>

        {isAdmin ? (
          <div className="flex shrink-0 flex-wrap items-center gap-3" data-testid={'feed-toggles-' + source.id}>
            <label className="flex items-center gap-1.5 text-caption text-ink-3">
              <Switch
                checked={enabled}
                disabled={togglingEnabled || actionLocked}
                onCheckedChange={(v) => onToggle(source, 'enabled', v)}
                aria-label={title + ' 启用开关'}
                data-testid={'feed-enabled-' + source.id}
              />
              启用
            </label>
            <label className="flex items-center gap-1.5 text-caption text-ink-3">
              <Switch
                checked={autoSync}
                disabled={togglingAuto || actionLocked}
                onCheckedChange={(v) => onToggle(source, 'auto_sync', v)}
                aria-label={title + ' 自动同步开关'}
                data-testid={'feed-auto-' + source.id}
              />
              自动同步
            </label>
          </div>
        ) : null}
      </div>

      <div className="mt-3 grid gap-2 rounded-md border border-line-1 bg-bg-2 p-2.5 text-caption sm:grid-cols-3">
        <div className="min-w-0">
          <div className="text-ink-4">最近同步</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
            {source.last_sync_at ? (
              <span className="text-ink-2" title={formatDateTime(source.last_sync_at)}>
                {formatRelativeTime(source.last_sync_at)} · <span className="font-mono">{formatDateTime(source.last_sync_at)}</span>
              </span>
            ) : (
              <span className="text-ink-3">尚未同步</span>
            )}
          </div>
        </div>
        <div className="min-w-0">
          <div className="text-ink-4">下次同步</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-ink-2">
            <Clock size={12} aria-hidden className="text-ink-4" />
            <span title={source.next_due_at ? formatDateTime(source.next_due_at) : undefined}>{dueText}</span>
          </div>
        </div>
        <div className="min-w-0">
          <div className="text-ink-4">同步间隔</div>
          <div className="mt-0.5 text-ink-2">
            <span className="font-mono">{formatFeedInterval(source.interval_minutes)}</span>
            {source.last_duration_ms != null ? (
              <span className="text-ink-4"> · 上次耗时 {Math.round(Number(source.last_duration_ms))} ms</span>
            ) : null}
          </div>
        </div>
      </div>

      <div className="mt-2.5" data-testid={'feed-counts-' + source.id}>
        <div className="text-caption text-ink-4">上次同步统计{hasCounts && counts.error_code ? ' · 错误码 ' + redactFeedError(String(counts.error_code), 40) : ''}</div>
        {hasCounts ? (
          <div className="mt-1 grid grid-cols-2 gap-x-3 gap-y-1 text-caption sm:grid-cols-5">
            {countRows.map((c) => (
              <div key={c.key} className="flex items-baseline justify-between gap-2 rounded-sm bg-bg-2 px-2 py-1">
                <span className="truncate text-ink-4">{c.label}</span>
                <span className="tj-nums shrink-0 font-mono text-ink-2">{c.value}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="mt-1 text-caption text-ink-4">尚无同步统计（首次同步后显示）</div>
        )}
      </div>

      {errText ? (
        <div
          data-testid={'feed-last-error-' + source.id}
          role="note"
          className="mt-2 flex items-start gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_30%,transparent)] bg-cinnabar-soft px-2.5 py-2 text-caption text-cinnabar-400"
        >
          <AlertTriangle size={13} aria-hidden className="mt-0.5 shrink-0" />
          <div className="min-w-0">
            <div className="font-medium">最近一次同步失败</div>
            <div className="break-words text-ink-2">{errText}</div>
          </div>
        </div>
      ) : null}

      {rowError ? (
        <div data-testid={'feed-row-error-' + source.id} className="mt-2">
          <Banner tone="danger" inline>
            {rowError}
          </Banner>
        </div>
      ) : null}

      {testResult ? (
        <div data-testid={'feed-test-result-' + source.id} className="mt-2">
          <Banner
            tone={testResult.ok ? 'info' : 'danger'}
            title={testResult.ok ? '连通性与解析测试通过（只读探测，未写入 IOC）' : '连通性或解析测试未通过（只读探测，未写入 IOC）'}
            inline
          >
            <span className="break-words">{testResultSummary(testResult)}</span>
          </Banner>
        </div>
      ) : null}

      {syncOutcome ? (
        <div data-testid={'feed-sync-result-' + source.id} className="mt-2">
          <Banner
            tone={syncOutcome.ok ? 'info' : 'danger'}
            title={syncOutcome.ok ? '立即同步完成，IOC 库已刷新' : '立即同步失败'}
            inline
          >
            <div className="flex flex-col gap-1">
              {syncOutcome.lines.map((line, i) => (
                <span key={i} className="break-words">
                  {line}
                </span>
              ))}
              {syncOutcome.ok ? (
                <span className="text-caption text-ink-3">本次同步写入本地 IOC 库（source=feed）；可点击「查看入库 IOC」核对新增或停用状态。</span>
              ) : null}
            </div>
          </Banner>
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-line-1 pt-2.5">
        {isAdmin ? (
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<FlaskConical size={12} />}
              loading={testing}
              disabled={actionLocked || testing || syncing}
              onClick={() => onTest(source)}
              title="只读探测订阅源连通性与解析结果，不写入 IOC、不修改源状态"
            >
              测试
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Play size={12} />}
              loading={syncing}
              disabled={actionLocked || testing}
              onClick={() => onSync(source)}
            >
              立即同步
            </Button>
            <Button
              variant="ghost"
              size="sm"
              icon={<Pencil size={12} />}
              disabled={actionLocked || testing || syncing}
              onClick={() => onEdit(source)}
            >
              编辑
            </Button>
            {builtin ? (
              <span
                data-testid={'feed-builtin-nodelete-' + source.id}
                className="ml-1 inline-flex items-center gap-1 text-caption text-ink-4"
                title="内置订阅源由产品预置，不可删除"
              >
                <ShieldCheck size={12} aria-hidden />
                内置源不可删除
              </span>
            ) : (
              <Button
                variant="outline-danger"
                size="sm"
                icon={<Trash2 size={12} />}
                disabled={actionLocked || testing || syncing}
                onClick={() => onDelete(source)}
              >
                删除
              </Button>
            )}
          </>
        ) : null}
        <Button
          variant="ghost"
          size="sm"
          icon={<ExternalLink size={12} />}
          onClick={onViewIocs}
          className="ml-auto"
          title="前往 IOC 库并筛选批量订阅入库（source=feed）"
        >
          查看入库 IOC
        </Button>
      </div>
    </article>
  );
}

/* ------------------------------ 主组件 ------------------------------ */
export function IocFeedsTab() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { isAdmin } = useOpsRole();
  const LQ = useListQuery(FEED_DEFAULTS, { defaultSort: '-created_at' });
  const qDeb = useDebouncedValue(LQ.filters.q, 350);

  const params = useMemo(() => {
    const p: Record<string, string | number> = {
      page: LQ.page,
      page_size: LQ.pageSize,
      sort: LQ.sort,
    };
    if (qDeb) p.q = qDeb;
    if (LQ.filters.kind) p.kind = LQ.filters.kind;
    if (LQ.filters.enabled) p.enabled = LQ.filters.enabled;
    return p;
  }, [LQ.page, LQ.pageSize, LQ.sort, qDeb, LQ.filters.kind, LQ.filters.enabled]);

  const listQuery = useQuery({
    queryKey: ['ops', 'intel', 'ioc-sources', params],
    queryFn: () => intelApi.listIocSources(params),
    placeholderData: (prev) => prev,
    retry: 0,
  });

  const items = useMemo(() => sortFeedSources(listQuery.data?.items), [listQuery.data]);
  const total = typeof listQuery.data?.total === 'number' ? listQuery.data.total : items.length;
  const pages = typeof listQuery.data?.pages === 'number' ? listQuery.data.pages : 1;
  const autoSyncEnabled = listQuery.data?.auto_sync_enabled !== false;

  const stats = useMemo(() => {
    const builtin = items.filter((s) => isBuiltinSource(s)).length;
    return {
      builtin,
      custom: Math.max(0, items.length - builtin),
      enabled: items.filter((s) => s.enabled !== false).length,
      auto: items.filter((s) => s.enabled !== false && s.auto_sync !== false).length,
      failed: items.filter((s) => s.last_sync_status === 'failed').length,
    };
  }, [items]);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<IocSource | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<IocSource | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [syncId, setSyncId] = useState<number | null>(null);
  const [testId, setTestId] = useState<number | null>(null);
  const [syncAllBusy, setSyncAllBusy] = useState(false);
  const [syncAllResult, setSyncAllResult] = useState<IocSourceSyncAllResult | null>(null);
  const [pageActionError, setPageActionError] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<Record<number, string>>({});
  const batch = useBatchDelete({
    remove: (ids) => intelApi.batchDeleteIocSources(ids),
    onDeleted: () => void invalidateSources(),
    entityLabel: 'IOC 订阅源',
  });
  const [tests, setTests] = useState<Record<number, IocSourceTestResult>>({});
  const [syncs, setSyncs] = useState<Record<number, IocSourceSyncResult>>({});

  const invalidateSources = () =>
    qc.invalidateQueries({ queryKey: ['ops', 'intel', 'ioc-sources'] });

  const refreshAfterSync = async () => {
    await Promise.all([
      qc.invalidateQueries({ queryKey: ['ops', 'intel', 'ioc-sources'] }),
      qc.invalidateQueries({ queryKey: ['ops', 'intel', 'iocs'] }),
      qc.invalidateQueries({ queryKey: ['ops', 'intel', 'stats'] }),
    ]);
  };

  const setRowError = (id: number, message: string | null) => {
    setRowErrors((prev) => {
      const next = { ...prev };
      if (message) next[id] = message;
      else delete next[id];
      return next;
    });
  };

  const openCreate = () => {
    setEditing(null);
    setFormOpen(true);
  };

  const openEdit = (source: IocSource) => {
    setEditing(source);
    setFormOpen(true);
  };

  const toggleField = async (source: IocSource, field: 'enabled' | 'auto_sync', next: boolean) => {
    if (!isAdmin) return;
    const key = source.id + ':' + field;
    if (busyKey) return;
    setBusyKey(key);
    setRowError(source.id, null);
    try {
      await intelApi.updateIocSource(source.id, { [field]: next } as Record<string, unknown>);
      const label = field === 'enabled' ? '启用状态' : '自动同步';
      toast.success(sourceTitle(source, 0) + ' 已更新' + label + '：' + (next ? '开启' : '关闭'));
      await invalidateSources();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.code === 'BUILTIN_SOURCE'
          ? '内置订阅源不支持该修改，仅可调整运营配置。'
          : errorMessage(err, '更新订阅源失败');
      setRowError(source.id, msg);
      toast.error(msg);
    } finally {
      setBusyKey(null);
    }
  };

  const testSource = async (source: IocSource) => {
    if (!isAdmin) return;
    if (testId !== null) return;
    setTestId(source.id);
    setRowError(source.id, null);
    setSyncs((prev) => {
      const next = { ...prev };
      delete next[source.id];
      return next;
    });
    try {
      const result = await intelApi.testIocSource(source.id);
      setTests((prev) => ({ ...prev, [source.id]: result }));
      if (result.ok) toast.success('测试通过：' + testResultSummary(result));
      else toast.warning('测试未通过：' + testResultSummary(result));
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? '当前账号无权测试订阅源（需要管理员权限）'
          : errorMessage(err, '测试订阅源失败');
      setRowError(source.id, msg);
      toast.error(msg);
    } finally {
      setTestId(null);
    }
  };

  const syncSource = async (source: IocSource) => {
    if (!isAdmin) return;
    if (syncId !== null || syncAllBusy) return;
    setSyncId(source.id);
    setRowError(source.id, null);
    setTests((prev) => {
      const next = { ...prev };
      delete next[source.id];
      return next;
    });
    try {
      const result = await intelApi.syncIocSource(source.id);
      setSyncs((prev) => ({ ...prev, [source.id]: result }));
      if (result.ok) {
        const outcome = formatSyncOutcome(result);
        toast.success('同步完成：' + outcome.summary);
      } else {
        toast.error('同步失败：' + redactFeedError(result.error || result.error_code || '未知错误', 120));
      }
      await refreshAfterSync();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.code === 'SYNC_IN_PROGRESS') {
        const msg = '该订阅源正在同步中，请稍后重试。';
        setRowError(source.id, msg);
        toast.warning(msg);
      } else {
        const msg =
          err instanceof ApiError && err.status === 403
            ? '当前账号无权同步订阅源（需要管理员权限）'
            : errorMessage(err, '立即同步失败');
        setRowError(source.id, msg);
        toast.error(msg);
      }
    } finally {
      setSyncId(null);
    }
  };

  const syncAll = async () => {
    if (!isAdmin) return;
    if (syncAllBusy || syncId !== null) return;
    setSyncAllBusy(true);
    setPageActionError(null);
    setSyncAllResult(null);
    try {
      const result = await intelApi.syncAllIocSources(false);
      setSyncAllResult(result);
      const failed = typeof result.failed === 'number' ? result.failed : 0;
      const succeeded = typeof result.succeeded === 'number' ? result.succeeded : 0;
      if (failed > 0) toast.warning('同步全部完成：成功 ' + succeeded + ' · 失败 ' + failed);
      else toast.success('同步全部完成：成功 ' + succeeded + ' 个订阅源');
      await refreshAfterSync();
    } catch (err) {
      const msg = errorMessage(err, '同步全部启用源失败');
      setPageActionError(msg);
      toast.error(msg);
    } finally {
      setSyncAllBusy(false);
    }
  };

  const doDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await intelApi.deleteIocSource(deleteTarget.id);
      toast.success('自定义订阅源已删除：' + sourceTitle(deleteTarget, 0));
      setDeleteTarget(null);
      await invalidateSources();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.code === 'BUILTIN_SOURCE'
          ? '内置订阅源不可删除。'
          : errorMessage(err, '删除订阅源失败');
      setDeleteError(msg);
    } finally {
      setDeleteBusy(false);
    }
  };

  const actionLocked = syncAllBusy || syncId !== null || busyKey !== null;
  const goIocs = () => navigate('/intel?tab=iocs&source=feed');

  return (
    <div className="flex flex-col gap-4" data-testid="intel-feeds-tab" aria-busy={listQuery.isFetching ? true : undefined}>
      <Banner tone="info" title="内置 IOC 订阅源（批量入库）与「情报源配置」的区别">
        本页订阅源按计划批量拉取公开 IOC 列表并写入本地 IOC 库（来源标记 <span className="font-mono">source=feed</span>），同步后可跳转「IOC 库」按来源筛选查看；「情报源配置」用于查询单个指标时按需实时调用外部情报源，两者数据与用途相互独立。
      </Banner>

      {!autoSyncEnabled && !listQuery.isLoading ? (
        <div data-testid="feeds-auto-sync-off">
          <Banner tone="warn" title="后台自动同步调度已关闭">
            服务端环境变量 <span className="font-mono">NDR_INTEL_FEED_AUTO=0</span> 已关闭自动拉取调度器；订阅源仍可手动点击「立即同步」或「同步全部启用源」。
          </Banner>
        </div>
      ) : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-md border border-line-1 bg-bg-2 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 text-small text-ink-3">
            <span>IOC 订阅源</span>
            <Rss size={15} className="text-cyan-400" aria-hidden />
          </div>
          <div className="mt-1.5 font-mono text-kpi font-semibold text-ink-1" data-testid="feed-stat-total">
            {listQuery.isLoading || listQuery.isError ? '—' : total}
          </div>
          <div className="mt-1 text-small text-ink-3">内置 {listQuery.isLoading ? '—' : stats.builtin} · 自定义 {listQuery.isLoading ? '—' : stats.custom}</div>
        </div>
        <div className="rounded-md border border-line-1 bg-bg-2 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 text-small text-ink-3">
            <span>已启用</span>
            <CheckCircle2 size={15} className="text-ok" aria-hidden />
          </div>
          <div className="mt-1.5 font-mono text-kpi font-semibold text-ink-1">{listQuery.isLoading || listQuery.isError ? '—' : stats.enabled}</div>
          <div className="mt-1 text-small text-ink-3">参与手动与自动同步</div>
        </div>
        <div className="rounded-md border border-line-1 bg-bg-2 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 text-small text-ink-3">
            <span>自动同步</span>
            <Database size={15} className="text-cyan-400" aria-hidden />
          </div>
          <div className="mt-1.5 font-mono text-kpi font-semibold text-ink-1">{listQuery.isLoading || listQuery.isError ? '—' : stats.auto}</div>
          <div className="mt-1 text-small text-ink-3">已启用且开启自动同步</div>
        </div>
        <div className="rounded-md border border-line-1 bg-bg-2 px-4 py-3.5">
          <div className="flex items-center justify-between gap-2 text-small text-ink-3">
            <span>最近同步失败</span>
            <AlertTriangle size={15} className={stats.failed > 0 ? 'text-cinnabar-400' : 'text-ink-4'} aria-hidden />
          </div>
          <div className="mt-1.5 font-mono text-kpi font-semibold text-ink-1">{listQuery.isLoading || listQuery.isError ? '—' : stats.failed}</div>
          <div className="mt-1 text-small text-ink-3">需检查订阅源 URL / 出站网络 / 格式</div>
        </div>
      </div>

      <SectionCard
        title="IOC 订阅源"
        description="内置源置顶且不可删除；同步结果、失败原因与上次统计均来自服务端。"
        padding="none"
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={13} className={listQuery.isFetching ? 'animate-spin' : undefined} />}
              onClick={() => void listQuery.refetch()}
              loading={listQuery.isFetching}
            >
              刷新
            </Button>
            {isAdmin ? (
              <>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<Play size={13} />}
                  loading={syncAllBusy}
                  disabled={syncAllBusy || syncId !== null || listQuery.isLoading}
                  onClick={() => void syncAll()}
                >
                  同步全部启用源
                </Button>
                <Button variant="primary" size="sm" icon={<Plus size={13} />} onClick={openCreate}>
                  新建自定义源
                </Button>
              </>
            ) : null}
          </div>
        }
      >
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => void listQuery.refetch()}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 个订阅源
              {pages > 1 ? <span> · 第 {LQ.page} / {pages} 页</span> : null}
            </span>
          }
          actions={
            pages > 1 ? (
              <div className="flex items-center gap-1.5 text-caption text-ink-3">
                <Button size="sm" variant="ghost" disabled={LQ.page <= 1} onClick={() => LQ.setPage(LQ.page - 1)}>
                  上一页
                </Button>
                <Button size="sm" variant="ghost" disabled={LQ.page >= pages} onClick={() => LQ.setPage(LQ.page + 1)}>
                  下一页
                </Button>
              </div>
            ) : undefined
          }
        >
          <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索名称 / 说明 / 订阅地址…" />
          <Select
            aria-label="订阅源类型"
            selectSize="sm"
            value={LQ.filters.kind}
            onChange={(e) => LQ.setFilter('kind', e.target.value)}
            wrapperClassName="w-[118px]"
          >
            <option value="">全部类型</option>
            <option value="builtin">内置源</option>
            <option value="custom">自定义源</option>
          </Select>
          <Select
            aria-label="启用状态"
            selectSize="sm"
            value={LQ.filters.enabled}
            onChange={(e) => LQ.setFilter('enabled', e.target.value)}
            wrapperClassName="w-[100px]"
          >
            <option value="">全部状态</option>
            <option value="true">已启用</option>
            <option value="false">已停用</option>
          </Select>
          {LQ.activeCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>

        {!isAdmin ? (
          <div className="border-b border-line-1 p-3" data-testid="feeds-readonly-note">
            <Banner tone="readonly">当前账号为只读角色，仅可查看订阅源与同步统计；启停、测试、立即同步与自定义源管理需管理员操作。</Banner>
          </div>
        ) : null}

        {pageActionError ? (
          <div className="border-b border-line-1 p-3" data-testid="feeds-page-error">
            <Banner
              tone="danger"
              inline
              action={
                <Button size="sm" variant="ghost" onClick={() => setPageActionError(null)}>
                  关闭
                </Button>
              }
            >
              {pageActionError}
            </Banner>
          </div>
        ) : null}

        {syncAllResult ? (
          <div className="border-b border-line-1 p-3" data-testid="feed-sync-all-result">
            <Banner
              tone={(syncAllResult.failed ?? 0) > 0 ? 'warn' : 'info'}
              inline
              title={
                '同步全部完成：成功 ' + (syncAllResult.succeeded ?? 0) + ' · 失败 ' + (syncAllResult.failed ?? 0) +
                ' · 共 ' + (syncAllResult.total ?? 0) + ' 个' +
                (syncAllResult.duration_ms != null ? ' · 耗时 ' + Math.round(Number(syncAllResult.duration_ms)) + ' ms' : '')
              }
              action={
                <Button size="sm" variant="ghost" onClick={() => setSyncAllResult(null)}>
                  关闭
                </Button>
              }
            >
              {Array.isArray(syncAllResult.results) && syncAllResult.results.length > 0 ? (
                <ul className="flex flex-col gap-1">
                  {syncAllResult.results.map((r, i) => {
                    const out = formatSyncOutcome(r);
                    return (
                      <li key={r.source_id + '-' + i} className="break-words">
                        <span className="font-medium">{r.name || '订阅源 #' + r.source_id}</span>：{out.summary}
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <span>本次没有需要同步的启用源。</span>
              )}
            </Banner>
          </div>
        ) : null}

        {listQuery.isError ? (
          <div className="p-3" data-testid="feeds-error">
            <OpsErrorBanner
              error={listQuery.error}
              fallback="IOC 订阅源加载失败"
              onRetry={() => void listQuery.refetch()}
            />
          </div>
        ) : listQuery.isLoading ? (
          <div className="flex flex-col gap-3 p-3" data-testid="feeds-loading" aria-label="正在加载 IOC 订阅源">
            {[0, 1, 2].map((i) => (
              <div key={i} className="rounded-md border border-line-1 bg-bg-1 p-3">
                <div className="flex items-center gap-2">
                  <div className="h-5 w-14 animate-pulse rounded-sm bg-bg-3" />
                  <div className="h-5 w-16 animate-pulse rounded-sm bg-bg-3" />
                  <div className="h-5 w-20 animate-pulse rounded-sm bg-bg-3" />
                </div>
                <div className="mt-2.5 h-5 w-1/3 animate-pulse rounded-sm bg-bg-3" />
                <div className="mt-2 h-4 w-2/3 animate-pulse rounded-sm bg-bg-3" />
                <div className="mt-3 h-16 w-full animate-pulse rounded-md bg-bg-2" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<Rss size={20} />}
            title={LQ.activeCount > 0 ? '没有匹配筛选条件的订阅源' : '暂无 IOC 订阅源'}
            description={
              LQ.activeCount > 0
                ? '请调整搜索关键词或筛选条件，或点击「重置筛选」查看全部订阅源。'
                : isAdmin
                  ? '内置订阅源可能尚未播种（演示/测试环境不播种）；可点击「新建自定义源」添加批量订阅源。'
                  : '当前没有可查看的订阅源；如需添加请联系管理员。'
            }
            action={
              isAdmin && LQ.activeCount === 0 ? (
                <Button variant="primary" size="sm" icon={<Plus size={13} />} onClick={openCreate}>
                  新建自定义源
                </Button>
              ) : undefined
            }
          />
        ) : (
          <>
          <BatchDeleteBar
            count={batch.count}
            entityLabel="IOC 订阅源"
            minRole="admin"
            busy={batch.busy}
            deniedTip="批量删除 IOC 订阅源需要管理员权限"
            onDelete={batch.ask}
            onClear={batch.clear}
          />
          <div className="flex flex-col gap-3 p-3">
            {items.map((source, index) => (
              <FeedCard
                key={source.id}
                source={source}
                index={index}
                isAdmin={isAdmin}
                syncing={syncId === source.id}
                testing={testId === source.id}
                busyKey={busyKey}
                actionLocked={actionLocked}
                testResult={tests[source.id]}
                syncResult={syncs[source.id]}
                rowError={rowErrors[source.id]}
                onToggle={(s, field, next) => void toggleField(s, field, next)}
                onTest={(s) => void testSource(s)}
                onSync={(s) => void syncSource(s)}
                onEdit={openEdit}
                onDelete={(s) => {
                  setDeleteError(null);
                  setDeleteTarget(s);
                }}
                onViewIocs={goIocs}
                selected={batch.selected.has(String(source.id))}
                onSelect={(s, checked) => batch.setSelected((prev) => {
                  const next = new Set(prev);
                  if (checked) next.add(String(s.id)); else next.delete(String(s.id));
                  return next;
                })}
              />
            ))}
          </div>
          </>
        )}
      </SectionCard>

      <FeedFormModal
        open={formOpen}
        source={editing}
        onOpenChange={(next) => {
          setFormOpen(next);
          if (!next) setEditing(null);
        }}
        onSaved={async () => {
          await invalidateSources();
        }}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(next) => {
          if (!next) {
            setDeleteTarget(null);
            setDeleteError(null);
          }
        }}
        title="删除自定义订阅源？"
        target={deleteTarget ? sourceTitle(deleteTarget, 0) : ''}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>删除后不再自动或手动同步该订阅源。</li>
            <li>已入库的 IOC 不会被删除，仍保留在 IOC 库中（source=feed）。</li>
            <li>内置订阅源不可删除；本操作仅适用于自定义源。</li>
          </ul>
        }
        confirmLabel="删除订阅源"
        tone="danger"
        loading={deleteBusy}
        error={deleteError}
        onConfirm={() => void doDelete()}
      />

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量删除 IOC 订阅源（${batch.count} 个）？`}
        target={batch.ids.length > 0 ? `订阅源 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认删除"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">内置订阅源会自动跳过，仅删除自定义订阅源；已入库的 IOC 保留。该操作写入审计日志（intel.ioc_source.batch_delete）。</p>
      </ConfirmDialog>
    </div>
  );
}

export default IocFeedsTab;
