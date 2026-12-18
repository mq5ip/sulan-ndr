// 静默时段可视化编辑器：系统设置 / 播报页 / 通知路由复用；支持跨午夜摘要、时区校验与优先级放行
import { useEffect, useMemo, useRef, useState } from 'react';
import { Clock, Globe2, Info, Moon, RotateCcw, Save, ShieldCheck } from 'lucide-react';
import { Banner, Button, Select, Switch, Tag } from '@/components/ui';
import { cn } from '@/lib/cn';
import { errorMessage } from '@/api/client';
import {
  QUIET_PRIORITY_OPTIONS, QUIET_TIMEZONES, hasQuietErrors, isInQuietWindow, normalizeQuietHours, priorityToSelect,
  quietSuppressionHint, quietWindowSummary, selectToPriority, toQuietHoursPayload, validateQuietHoursDraft,
  type QuietHoursValues,
} from '@/lib/quietHours';

export interface QuietHoursEditorProps {
  /** 服务端值（任意 JSON），归一化后作为基线 */
  value: unknown;
  /** 保存回调；抛出错误时编辑器会展示错误信息 */
  onSave?: (payload: QuietHoursValues) => Promise<void> | void;
  readOnly?: boolean;
  saving?: boolean;
  /** testid 前缀：根节点为 ${testId}-editor */
  testId?: string;
  className?: string;
  /** 是否显示“当前是否处于静默时段”的实时状态（默认 true） */
  showLiveState?: boolean;
}

function sameValues(a: QuietHoursValues, b: QuietHoursValues): boolean {
  return a.enabled === b.enabled && a.start === b.start && a.end === b.end && a.timezone === b.timezone && a.allow_priority === b.allow_priority;
}

export default function QuietHoursEditor({
  value, onSave, readOnly = false, saving = false, testId = 'quiet-hours', className, showLiveState = true,
}: QuietHoursEditorProps) {
  const baseline = useMemo(() => normalizeQuietHours(value), [value]);
  const baselineKey = JSON.stringify(baseline);
  const [draft, setDraft] = useState<QuietHoursValues>(baseline);
  const [saveError, setSaveError] = useState<string | null>(null);
  const lastServerKey = useRef(baselineKey);
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    if (baselineKey !== lastServerKey.current) {
      lastServerKey.current = baselineKey;
      setDraft(baseline);
      setSaveError(null);
    }
  }, [baselineKey, baseline]);

  useEffect(() => {
    if (!showLiveState) return;
    const timer = window.setInterval(() => setNow(new Date()), 30_000);
    return () => window.clearInterval(timer);
  }, [showLiveState]);

  const errors = useMemo(() => validateQuietHoursDraft(draft), [draft]);
  const invalid = hasQuietErrors(errors);
  const dirty = !sameValues(draft, baseline);
  const disabled = readOnly || saving;
  const payload = useMemo(() => toQuietHoursPayload(draft), [draft]);
  const summary = useMemo(() => quietWindowSummary(draft), [draft]);
  const hint = useMemo(() => quietSuppressionHint(draft), [draft]);
  const inWindow = useMemo(() => (showLiveState ? isInQuietWindow(draft, now) : false), [draft, now, showLiveState]);
  const tzOptions = useMemo(() => {
    const list = QUIET_TIMEZONES.slice();
    const cur = draft.timezone.trim();
    if (cur && !list.some((z) => z.value === cur)) list.unshift({ value: cur, label: `${cur}（当前值）` });
    return list;
  }, [draft.timezone]);

  const patch = (p: Partial<QuietHoursValues>) => {
    setDraft((prev) => ({ ...prev, ...p }));
    setSaveError(null);
  };
  const handleReset = () => {
    setDraft(baseline);
    setSaveError(null);
  };
  const handleSave = async () => {
    if (disabled || invalid || !dirty || !onSave) return;
    setSaveError(null);
    try {
      await onSave(payload);
    } catch (e) {
      setSaveError(errorMessage(e, '保存静默时段失败'));
    }
  };

  const summaryLine = showLiveState
    ? (draft.enabled
      ? (inWindow ? `当前（${draft.timezone}）处于静默时段：新广播将被抑制。` : `当前（${draft.timezone}）不在静默时段内。`)
      : '当前未启用静默时段。')
    : '';

  return (
    <div className={cn('flex min-w-0 flex-col gap-3', className)} data-testid={`${testId}-editor`}>
      {readOnly ? (
        <Banner tone="readonly" icon={<Info size={13} />}>
          只读：仅管理员可修改静默时段。{readOnly ? '' : ''}
        </Banner>
      ) : null}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="flex min-w-0 flex-col gap-1.5 rounded-md border border-line-1 bg-bg-inset/60 px-3 py-2.5 sm:col-span-2 lg:col-span-1">
          <span className="flex items-center gap-1.5 text-caption font-medium text-ink-2"><Moon size={13} aria-hidden />启用静默时段</span>
          <div className="flex items-center gap-2">
            <Switch
              checked={draft.enabled}
              onCheckedChange={(v) => patch({ enabled: v })}
              disabled={disabled}
              aria-label="启用静默时段"
              data-testid={`${testId}-enabled`}
            />
            <span className="text-small text-ink-2">{draft.enabled ? '已启用' : '未启用'}</span>
            {draft.enabled && isInQuietWindow(draft, now) ? <Tag tone="gold">静默中</Tag> : null}
          </div>
        </div>

        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={`${testId}-start`} className="flex items-center gap-1.5 text-caption font-medium text-ink-2"><Clock size={13} aria-hidden />开始时间（本地时区）</label>
          <input
            id={`${testId}-start`}
            data-testid={`${testId}-start`}
            type="time"
            value={draft.start}
            step={60}
            disabled={disabled}
            onChange={(e) => patch({ start: e.target.value })}
            aria-invalid={Boolean(errors.start)}
            className="tj-input h-9 w-full rounded-md border border-line-2 bg-bg-inset px-2.5 font-mono text-small text-ink-1 outline-none focus-visible:border-cyan-400 focus-visible:ring-2 focus-visible:ring-[color:var(--tj-focus-ring)] disabled:cursor-not-allowed disabled:bg-bg-3 disabled:text-ink-3"
          />
        </div>

        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={`${testId}-end`} className="flex items-center gap-1.5 text-caption font-medium text-ink-2"><Clock size={13} aria-hidden />结束时间（本地时区）</label>
          <input
            id={`${testId}-end`}
            data-testid={`${testId}-end`}
            type="time"
            value={draft.end}
            step={60}
            disabled={disabled}
            onChange={(e) => patch({ end: e.target.value })}
            aria-invalid={Boolean(errors.end)}
            className="tj-input h-9 w-full rounded-md border border-line-2 bg-bg-inset px-2.5 font-mono text-small text-ink-1 outline-none focus-visible:border-cyan-400 focus-visible:ring-2 focus-visible:ring-[color:var(--tj-focus-ring)] disabled:cursor-not-allowed disabled:bg-bg-3 disabled:text-ink-3"
          />
        </div>

        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={`${testId}-timezone`} className="flex items-center gap-1.5 text-caption font-medium text-ink-2"><Globe2 size={13} aria-hidden />时区（IANA）</label>
          <Select
            id={`${testId}-timezone`}
            data-testid={`${testId}-timezone`}
            value={draft.timezone}
            disabled={disabled}
            onChange={(e) => patch({ timezone: e.target.value })}
            aria-label="静默时段时区"
            aria-invalid={Boolean(errors.timezone)}
          >
            {tzOptions.map((z) => <option key={z.value} value={z.value}>{z.label}</option>)}
          </Select>
        </div>

        <div className="flex min-w-0 flex-col gap-1.5 sm:col-span-2 lg:col-span-4">
          <label htmlFor={`${testId}-priority`} className="flex items-center gap-1.5 text-caption font-medium text-ink-2"><ShieldCheck size={13} aria-hidden />静默时段内放行的优先级</label>
          <Select
            id={`${testId}-priority`}
            data-testid={`${testId}-priority`}
            value={priorityToSelect(draft.allow_priority)}
            disabled={disabled}
            onChange={(e) => patch({ allow_priority: selectToPriority(e.target.value) })}
            aria-label="静默时段放行优先级"
            className="max-w-full sm:max-w-[420px]"
          >
            {QUIET_PRIORITY_OPTIONS.map((o) => <option key={o.value || 'none'} value={o.value}>{o.label}</option>)}
          </Select>
          <div className="text-[11px] text-ink-3">{QUIET_PRIORITY_OPTIONS.find((o) => o.value === priorityToSelect(draft.allow_priority))?.hint}</div>
        </div>
      </div>

      {invalid ? (
        <div data-testid={`${testId}-errors`} role="alert" className="flex flex-col gap-1 rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_8%,transparent)] px-3 py-2 text-small text-cinnabar-400">
          {errors.start ? <div>开始时间：{errors.start}</div> : null}
          {errors.end ? <div>结束时间：{errors.end}</div> : null}
          {errors.timezone ? <div>时区：{errors.timezone}</div> : null}
        </div>
      ) : null}

      {saveError ? (
        <Banner tone="danger" onClose={() => setSaveError(null)}>
          保存失败：{saveError}
        </Banner>
      ) : null}

      <div className="rounded-md border border-line-1 bg-bg-inset/50 px-3 py-2.5" data-testid={`${testId}-summary`}>
        <div className="flex flex-wrap items-start gap-x-2 gap-y-1 text-small text-ink-2">
          <Info size={14} className="mt-0.5 shrink-0 text-cyan-400" aria-hidden />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="font-medium text-ink-1">{summary}</div>
            {showLiveState ? <div className="text-caption text-ink-3">{summaryLine}</div> : null}
            <div className="text-[11px] text-ink-3">{hint} 跨午夜时段（结束时间早于开始时间）按「开始 → 次日结束」计算；起止相同则不生效。</div>
          </div>
        </div>
      </div>

      {!readOnly ? (
        <div className="flex flex-wrap items-center gap-2">
          {onSave ? (
            <Button
              size="sm"
              icon={<Save size={13} />}
              loading={saving}
              disabled={saving || invalid || !dirty}
              onClick={() => void handleSave()}
              data-testid={`${testId}-save`}
            >
              保存静默时段
            </Button>
          ) : null}
          <Button size="sm" variant="secondary" icon={<RotateCcw size={13} />} disabled={disabled || !dirty} onClick={handleReset} data-testid={`${testId}-reset`}>
            重置
          </Button>
          {dirty && !invalid ? <Tag tone="gold">已修改，尚未保存</Tag> : null}
          {!dirty ? <span className="text-[11px] text-ink-3">当前显示服务端已保存配置</span> : null}
        </div>
      ) : (
        <div className="text-[11px] text-ink-3" data-testid={`${testId}-readonly`}>只读视图：静默时段配置需由管理员修改并保存。</div>
      )}
    </div>
  );
}
