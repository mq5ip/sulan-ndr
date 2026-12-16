// 系统设置：按注册表分类编辑站点、安全、保留、采集、检测、AI、升级、响应、主机、播报、GeoIP 等配置
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RotateCcw, Save, Settings2 } from 'lucide-react';
import { Banner, Button, Field, Input, Select, Switch, Tag, Textarea } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import QuietHoursEditor from '@/components/ops/QuietHoursEditor';
import { useUrlParam } from '@/hooks/useUrlParam';
import { useIsReleaseEdition } from '@/lib/edition';
import {
  ENV_GATE_DEFAULTS,
  EnvGateGuidePanel,
  extractEnvGateError,
  findGateForSettingKey,
  gateForKey,
  normalizeEnvGates,
  type EnvGateGuideState,
} from './EnvGateGuide';
import type { QuietHoursValues } from '@/lib/quietHours';
import type { EnvGate, SettingItem } from '@/types/api';

type SettingRow = SettingItem & {
  is_set?: boolean;
  masked?: string | null;
  readonly?: boolean;
  options?: Array<string | { value: string; label?: string }> | null;
  default?: unknown;
};

function gateNoteId(key: string): string {
  return `setting-gate-note-${key}`;
}

const CATEGORY_LABEL: Record<string, string> = {
  site: '站点与品牌',
  security: '安全与会话',
  retention: '数据保留',
  network: '网络',
  capture: '采集解析',
  detection: '检测引擎',
  analytics: '分析引擎',
  ai: 'AI 研判',
  upgrade: '升级与特征库',
  response: '响应处置',
  host: '主机运维',
  notification: '通知渠道',
  broadcast: '告警播报',
  probe: '分布式探针',
  geo: '地理信息',
  demo: '演示模式',
  signature: '特征库',
};

const CATEGORY_DESC: Record<string, string> = {
  site: '平台名称、标语等展示信息。',
  security: '登录策略、会话与访问控制相关参数。',
  retention: '流量、告警、事件、日志等数据的保留与清理策略。',
  network: '采集网卡、管理网段与静态路由相关设置。',
  capture: '旁路镜像流量采集与协议解析参数。',
  detection: '多引擎检测管线与规则命中相关参数。',
  analytics: '行为基线、异常检测等分析参数。',
  ai: 'AI 研判服务与降级策略（建议永不自动执行）。',
  upgrade: '特征库在线升级与自动更新策略。',
  response: '防火墙联动与响应处置安全边界（受保护目标、live 开关等）。',
  host: '主机级运维动作的门控与保护策略。',
  notification: '通知渠道投递、重试与限流参数。',
  broadcast: '告警播报队列、语音与抑制策略。',
  probe: '分布式探针接入、心跳与续传相关设置。',
  geo: 'GeoIP 归属地数据源与展示策略。',
  demo: '演示模式与合成数据开关。',
  signature: '特征包导入、导出与回滚策略。',
};

function optionList(options: SettingRow['options']): { value: string; label: string }[] {
  if (!Array.isArray(options)) return [];
  return options.map((o) => (typeof o === 'string' ? { value: o, label: o } : { value: String(o.value), label: String(o.label ?? o.value) }));
}

export default function SystemSettingsTab() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const [urlCat, setCat] = useUrlParam('category', 'site');
  // 正式版（release）不提供演示模式分类；geo 分类原先只有演示种子开关，正式版
  // 同样没有可配置项（GeoIP 管理在独立页签）。直接访问这些分类时回退到站点与品牌。
  const cat = isReleaseEdition && (urlCat === 'demo' || urlCat === 'geo') ? 'site' : urlCat;
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [raw, setRaw] = useState<Record<string, string>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState<string | null>(null);
  const [gateGuide, setGateGuide] = useState<EnvGateGuideState | null>(null);

  const q = useQuery({
    queryKey: ['ops', 'system', 'settings', cat],
    queryFn: () => systemOpsApi.settings(cat),
    staleTime: 15_000,
  });
  const items: SettingRow[] = (q.data?.items ?? []) as SettingRow[];
  const categories: string[] = (Array.isArray(q.data?.categories)
    ? q.data.categories
    : Object.keys(CATEGORY_LABEL).filter((c) => !isReleaseEdition || (c !== 'demo' && c !== 'geo'))
  ).filter((c) => !isReleaseEdition || c !== 'demo');
  const gates = normalizeEnvGates(q.data?.env_gates);

  const gateForItem = (it: SettingRow): EnvGate | undefined =>
    findGateForSettingKey(gates, it.key, it.env_gate) ?? (it.env_gate ? gateForKey(ENV_GATE_DEFAULTS, it.env_gate) : undefined);

  const isGateLocked = (it: SettingRow): boolean => {
    if (!it.env_gate) return false;
    const known = findGateForSettingKey(gates, it.key, it.env_gate);
    // env_gate 指针存在但门控数据缺失时按锁定处理，避免在无法确认环境变量状态时误保存
    return known ? !known.env_enabled : true;
  };

  const selectCat = (c: string) => {
    if (c === cat) return;
    setCat(c);
    setDraft({});
    setRaw({});
    setErrors({});
    setSaveError(null);
    setGateGuide(null);
  };

  const isDirty = (it: SettingRow): boolean => {
    if (isGateLocked(it)) return false;
    if (!(it.key in draft)) return false;
    if (it.is_secret) return String(draft[it.key] ?? '').length > 0;
    if (it.type === 'json') return JSON.stringify(draft[it.key]) !== JSON.stringify(it.value);
    return draft[it.key] !== it.value;
  };

  const clearError = (key: string) => {
    setErrors((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const setVal = (key: string, value: unknown) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    clearError(key);
  };

  const clearKey = (key: string) => {
    setDraft((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
    clearError(key);
  };

  const setRawText = (key: string, text: string) => {
    setRaw((prev) => ({ ...prev, [key]: text }));
  };

  const currentValue = (it: SettingRow): unknown => (it.key in draft ? draft[it.key] : it.value);

  const dirtyItems = items.filter(isDirty);
  const hasErrors = Object.keys(errors).length > 0;

  const save = useMutation({
    mutationFn: (payload: { key: string; value: unknown }[]) => systemOpsApi.updateSettings(payload),
    onSuccess: (res) => {
      toast.success(`已保存 ${res.updated ?? dirtyItems.length} 项设置`);
      setDraft({});
      setRaw({});
      setErrors({});
      setSaveError(null);
      setGateGuide(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'system', 'settings'] });
      void qc.invalidateQueries({ queryKey: ['ops', 'system', 'info'] });
    },
    onError: (e) => {
      const gateErr = extractEnvGateError(e, gates);
      if (gateErr) {
        setGateGuide(gateErr);
        setSaveError(null);
        toast.error(gateErr.message || gateForKey(gates, gateErr.gate)?.error_message || '需要先启用环境变量与设置项双重门控');
        void qc.invalidateQueries({ queryKey: ['ops', 'system', 'settings'] });
        void qc.invalidateQueries({ queryKey: ['ops', 'system', 'info'] });
        return;
      }
      const msg = errorMessage(e, '保存设置失败');
      setSaveError(msg);
      toast.error(msg);
    },
  });

  const handleSave = () => {
    if (!isAdmin || dirtyItems.length === 0 || hasErrors || save.isPending) return;
    save.mutate(
      dirtyItems.map((it) => ({
        key: it.key,
        value: it.is_secret ? String(draft[it.key] ?? '') : draft[it.key],
      })),
    );
  };

  const handleNumber = (it: SettingRow, text: string) => {
    setRawText(it.key, text);
    if (text.trim() === '') {
      setErrors((prev) => ({ ...prev, [it.key]: '请输入数值' }));
      return;
    }
    const n = Number(text);
    if (!Number.isFinite(n)) {
      setErrors((prev) => ({ ...prev, [it.key]: '必须为合法数字' }));
      return;
    }
    if (it.type === 'int' && !Number.isInteger(n)) {
      setErrors((prev) => ({ ...prev, [it.key]: '必须为整数' }));
      return;
    }
    if (typeof it.min === 'number' && n < it.min) {
      setErrors((prev) => ({ ...prev, [it.key]: `不能小于 ${it.min}` }));
      return;
    }
    if (typeof it.max === 'number' && n > it.max) {
      setErrors((prev) => ({ ...prev, [it.key]: `不能大于 ${it.max}` }));
      return;
    }
    setVal(it.key, n);
  };

  const handleJson = (it: SettingRow, text: string) => {
    setRawText(it.key, text);
    try {
      const parsed = JSON.parse(text);
      setVal(it.key, parsed);
    } catch (e) {
      setErrors((prev) => ({ ...prev, [it.key]: `JSON 格式错误：${errorMessage(e, '解析失败')}` }));
    }
  };

  const resetAll = () => {
    setDraft({});
    setRaw({});
    setErrors({});
    setSaveError(null);
    setGateGuide(null);
  };

  const refreshGates = () => {
    void q.refetch();
    void qc.invalidateQueries({ queryKey: ['ops', 'system', 'info'] });
  };

  const saveQuietHours = async (payload: QuietHoursValues) => {
    try {
      await systemOpsApi.updateSettings([{ key: 'broadcast.quiet_hours', value: payload }]);
      toast.success('静默时段配置已保存');
      await qc.invalidateQueries({ queryKey: ['ops', 'system', 'settings'] });
      void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] });
    } catch (e) {
      toast.error(errorMessage(e, '保存静默时段失败'));
      throw e;
    }
  };

  const renderControl = (it: SettingRow) => {
    const locked = isGateLocked(it);
    const disabled = !isAdmin || Boolean(it.readonly) || locked;
    const describedBy = locked ? gateNoteId(it.key) : undefined;
    const cur = currentValue(it);
    if (it.key === 'broadcast.quiet_hours') {
      // 静默时段使用专用可视化编辑器（与通知路由的 quiet_hours 同一 JSON 契约），不走主表单草稿
      return <QuietHoursEditor value={cur} onSave={saveQuietHours} readOnly={disabled} testId="quiet-hours" />;
    }
    if (it.type === 'bool') {
      return (
        <Switch
          checked={Boolean(cur)}
          onCheckedChange={(v) => setVal(it.key, v)}
          disabled={disabled}
          aria-label={it.description || it.key}
          aria-describedby={describedBy}
        />
      );
    }
    if (it.type === 'select') {
      const opts = optionList(it.options);
      const curStr = cur === null || cur === undefined ? '' : String(cur);
      const hasCur = opts.some((o) => o.value === curStr);
      return (
        <Select
          value={curStr}
          onChange={(e) => setVal(it.key, e.target.value)}
          disabled={disabled}
          aria-label={it.description || it.key}
          aria-describedby={describedBy}
        >
          {!hasCur ? <option value={curStr}>{curStr || '（未设置）'}</option> : null}
          {opts.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </Select>
      );
    }
    if (it.type === 'int' || it.type === 'float') {
      const text = raw[it.key] !== undefined ? raw[it.key] : cur === null || cur === undefined ? '' : String(cur);
      return (
        <Input
          type="number"
          inputMode={it.type === 'int' ? 'numeric' : 'decimal'}
          value={text}
          min={typeof it.min === 'number' ? it.min : undefined}
          max={typeof it.max === 'number' ? it.max : undefined}
          step={it.type === 'int' ? 1 : 'any'}
          onChange={(e) => handleNumber(it, e.target.value)}
          disabled={disabled}
          invalid={Boolean(errors[it.key])}
          aria-label={it.description || it.key}
          aria-describedby={describedBy}
        />
      );
    }
    if (it.type === 'json') {
      const text = raw[it.key] !== undefined ? raw[it.key] : JSON.stringify(cur ?? {}, null, 2);
      return (
        <Textarea
          rows={5}
          value={text}
          onChange={(e) => handleJson(it, e.target.value)}
          disabled={disabled}
          invalid={Boolean(errors[it.key])}
          className="font-mono text-small"
          spellCheck={false}
          aria-label={it.description || it.key}
          aria-describedby={describedBy}
        />
      );
    }
    if (it.is_secret) {
      const val = typeof draft[it.key] === 'string' ? String(draft[it.key]) : '';
      return (
        <Input
          type="password"
          autoComplete="new-password"
          value={val}
          placeholder={it.is_set ? `已设置（${it.masked || '已脱敏'}），留空保持不变` : '未设置，输入后保存'}
          onChange={(e) => (e.target.value === '' ? clearKey(it.key) : setVal(it.key, e.target.value))}
          disabled={disabled}
          aria-label={it.description || it.key}
          aria-describedby={describedBy}
        />
      );
    }
    const text = cur === null || cur === undefined ? '' : String(cur);
    return (
      <Input
        value={raw[it.key] !== undefined ? raw[it.key] : text}
        onChange={(e) => { setRawText(it.key, e.target.value); setVal(it.key, e.target.value); }}
        disabled={disabled}
        aria-label={it.description || it.key}
        aria-describedby={describedBy}
      />
    );
  };

  const inactiveGateKeys = Array.from(
    new Set(
      items
        .map((it) => gateForItem(it))
        .filter((g): g is EnvGate => Boolean(g))
        .filter((g) => !g.effective)
        .map((g) => g.gate),
    ),
  );
  const extraGateKeys = gateGuide?.gate ? inactiveGateKeys.filter((k) => k !== gateGuide.gate) : inactiveGateKeys;

  return (
    <div className="flex flex-col gap-4" data-testid="system-settings-tab">
      <Banner tone={isAdmin ? 'info' : 'readonly'}>
        {isAdmin
          ? '修改设置项后点击「保存变更」才会生效；密钥类设置值不回显，留空表示保持原值不变。所有变更都会写入审计日志。'
          : '只读账号可查看设置项但不能修改；如需调整请联系管理员。'}
      </Banner>

      <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="设置分类">
        {categories.map((c) => {
          const active = c === cat;
          return (
            <button
              key={c}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => selectCat(c)}
              className={
                'rounded-md border px-2.5 py-1 text-small transition-colors ' +
                (active
                  ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_14%,transparent)] text-cyan-300'
                  : 'border-line-2 bg-bg-2 text-ink-3 hover:border-line-3 hover:text-ink-1')
              }
            >
              {CATEGORY_LABEL[c] ?? c}
            </button>
          );
        })}
      </div>

      {q.isError ? (
        <OpsErrorBanner error={q.error} title="加载系统设置失败" onRetry={() => void q.refetch()} />
      ) : (
        <SectionCard
          title={CATEGORY_LABEL[cat] ?? cat}
          description={CATEGORY_DESC[cat] ?? `设置分类：${cat}`}
          padding="none"
          loading={q.isLoading}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {dirtyItems.length > 0 ? <Tag tone="gold">已修改 {dirtyItems.length} 项</Tag> : <Tag tone="neutral">未修改</Tag>}
              <Button variant="ghost" size="sm" icon={<RotateCcw size={14} />} onClick={resetAll} disabled={dirtyItems.length === 0 && Object.keys(raw).length === 0 && !hasErrors}>
                重置
              </Button>
              <RoleButton
                minRole="admin"
                size="sm"
                icon={<Save size={14} />}
                loading={save.isPending}
                disabled={dirtyItems.length === 0 || hasErrors}
                deniedTip="保存系统设置需要管理员权限"
                onClick={handleSave}
              >
                保存变更
              </RoleButton>
            </div>
          }
        >
          {saveError ? (
            <div className="border-b border-line-1 px-4 py-3">
              <Banner tone="danger" onClose={() => setSaveError(null)}>
                保存失败：{saveError}
              </Banner>
            </div>
          ) : null}
          {gateGuide ? (
            <div className="border-b border-line-1 px-4 py-3">
              <EnvGateGuidePanel
                gateKey={gateGuide.gate}
                gates={gates}
                code={gateGuide.code}
                message={gateGuide.message}
                details={gateGuide.details}
                onRefresh={refreshGates}
                refreshing={q.isFetching}
                showSettingsLink={false}
                testId="settings-env-gate-409"
              />
            </div>
          ) : null}
          {extraGateKeys.map((gateKey) => (
            <div key={gateKey} className="border-b border-line-1 px-4 py-3">
              <EnvGateGuidePanel
                gateKey={gateKey}
                gates={gates}
                onRefresh={refreshGates}
                refreshing={q.isFetching}
                showSettingsLink={false}
                testId={`settings-env-gate-guide-${gateKey}`}
                compact
              />
            </div>
          ))}
          {items.length === 0 && !q.isLoading ? (
            <div className="flex flex-col items-center gap-2 px-4 py-10 text-center text-small text-ink-3">
              <Settings2 size={20} />
              <div>该分类暂无可配置项。</div>
            </div>
          ) : (
            <ul className="divide-y divide-line-1">
              {items.map((it) => {
                const dirty = isDirty(it);
                const gate = gateForItem(it);
                const locked = isGateLocked(it);
                const wide = it.type === 'json';
                const fullWidth = it.key === 'broadcast.quiet_hours';
                return (
                  <li
                    key={it.key}
                    data-testid={`setting-row-${it.key}`}
                    className={
                      fullWidth
                        ? 'flex flex-col gap-3 px-4 py-3.5'
                        : 'flex flex-col gap-3 px-4 py-3.5 md:flex-row md:items-start md:justify-between'
                    }
                  >
                    <div className="min-w-0 md:max-w-[46%] md:flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-body font-medium text-ink-1">{it.description || it.key}</span>
                        {dirty ? <Tag tone="gold">已修改</Tag> : null}
                        {locked ? <Tag tone="gold">环境门控 · 未启用</Tag> : null}
                        {gate && !locked ? (gate.effective ? <Tag tone="ok">双门控已生效</Tag> : <Tag tone="gold">双门控待生效</Tag>) : null}
                        {it.is_secret ? <Tag tone="purple">密钥</Tag> : null}
                        {it.readonly ? <Tag tone="neutral">只读</Tag> : null}
                        {it.is_secret && it.is_set ? <Tag tone="ok">已设置</Tag> : null}
                      </div>
                      <div className="mt-1 break-all font-mono text-small text-ink-4">{it.key}</div>
                      <div className="mt-1 text-small text-ink-3">
                        {it.updated_at ? `最近更新：${formatDateTime(it.updated_at)}${it.updated_by ? ` · ${it.updated_by}` : ''}` : '使用默认值'}
                        {it.type === 'int' || it.type === 'float' ? (
                          <span>
                            {' · 范围：'}
                            {typeof it.min === 'number' ? it.min : '-∞'} ~ {typeof it.max === 'number' ? it.max : '+∞'}
                          </span>
                        ) : null}
                      </div>
                      {gate && locked ? (
                        <div id={gateNoteId(it.key)} data-testid={gateNoteId(it.key)} className="mt-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-gold-500)_28%,transparent)] bg-gold-soft/50 px-2 py-1.5 text-caption leading-4 text-ink-2">
                          需先启用环境变量 <span className="font-mono text-warn">{gate.env_name}=true</span> 并重启服务；当前设置已锁定且不会进入保存草稿（其他设置不受影响）。启用步骤见上方环境门控指引，完成后点击「刷新门控状态」。
                        </div>
                      ) : null}
                      {gate && !locked && !gate.effective ? (
                        <div id={gateNoteId(it.key)} data-testid={gateNoteId(it.key)} className="mt-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-gold-500)_28%,transparent)] bg-gold-soft/50 px-2 py-1.5 text-caption leading-4 text-ink-2">
                          环境变量 <span className="font-mono">{gate.env_name}=true</span> 已启用，但设置项 <span className="font-mono">{gate.setting_key}</span> 尚未开启：可正常修改并保存，保存后双门控才会生效。
                        </div>
                      ) : null}
                    </div>
                    <div className={fullWidth ? 'w-full' : wide ? 'w-full md:w-[52%] md:shrink-0' : 'w-full md:w-[320px] md:shrink-0'}>
                      <Field error={errors[it.key] || null}>
                        {renderControl(it)}
                      </Field>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </SectionCard>
      )}
    </div>
  );
}
