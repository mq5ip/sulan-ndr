// 威胁情报 · 情报查询（本地 IOC 优先 + 外部情报源，降级显式标注）
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { BookOpen, CircleOff, Globe2, Radar, Search, ShieldCheck, TriangleAlert } from 'lucide-react';
import { Banner, Button, Field, Input, Select, Tag } from '@/components/ui';
import { IocChip, RiskScore, SectionCard, StatCard } from '@/components/domain';
import { Dash, OpsErrorBanner, useOpsRole } from '@/components/ops/common';
import { formatDateTime, formatNumber } from '@/lib/format';
import { asArray, asText } from '@/lib/arrays';
import { ApiError, errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import { toast } from '@/stores/toast';
import type { IocRecord, IntelLookupResult, IntelLookupSource } from '@/types/ops';

const INDICATOR_TYPES = ['', 'ip', 'domain', 'url', 'md5', 'sha1', 'sha256', 'ja3', 'email'];
const TYPE_LABEL: Record<string, string> = { '': '自动识别', ip: 'IP 地址', domain: '域名', url: 'URL', md5: 'MD5', sha1: 'SHA1', sha256: 'SHA256', ja3: 'JA3 指纹', email: '邮箱' };

const VERDICT_META: Record<string, { label: string; tone: 'cinnabar' | 'warn' | 'ok' | 'neutral'; text: string }> = {
  malicious: { label: '恶意', tone: 'cinnabar', text: 'text-cinnabar-500' },
  suspicious: { label: '可疑', tone: 'warn', text: 'text-warn' },
  benign: { label: '良性', tone: 'ok', text: 'text-ok' },
  unknown: { label: '未知', tone: 'neutral', text: 'text-ink-2' },
};

const EXAMPLE_INDICATORS = ['8.8.8.8', 'evil.example.com', '203.0.113.66'];

function verdictMeta(v?: string | null) {
  return VERDICT_META[v ?? ''] ?? VERDICT_META.unknown;
}

export function LookupTab() {
  const qc = useQueryClient();
  const { canWrite } = useOpsRole();
  const [indicator, setIndicator] = useState('');
  const [indicatorType, setIndicatorType] = useState('');
  const [inputError, setInputError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<IntelLookupResult | null>(null);
  const [createBusy, setCreateBusy] = useState(false);

  const submit = async (indicatorOverride?: string) => {
    const value = (indicatorOverride ?? indicator).trim();
    if (!value) {
      setInputError('请输入要查询的 IP / 域名 / URL / 哈希等指标');
      return;
    }
    if (value.length > 300) {
      setInputError('指标长度不能超过 300 个字符');
      return;
    }
    setInputError(null);
    setBusy(true);
    setError(null);
    try {
      const body: { indicator: string; indicator_type?: string } = { indicator: value };
      if (indicatorType) body.indicator_type = indicatorType;
      const res = await intelApi.lookup(body);
      setResult(res);
      setIndicator(value);
      void qc.invalidateQueries({ queryKey: ['ops', 'intel', 'queries'] });
    } catch (err) {
      setResult(null);
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const saveAsIoc = async () => {
    if (!result) return;
    setCreateBusy(true);
    try {
      await intelApi.createIoc({
        ioc_type: result.indicator_type || 'domain',
        value: result.indicator,
        threat_level: result.verdict === 'malicious' || result.verdict === 'suspicious' ? result.verdict : 'unknown',
        confidence: result.score != null ? Math.max(0, Math.min(100, Math.round(result.score > 1 ? result.score : result.score * 100))) : 60,
        source: result.sources?.[0]?.provider || 'lookup',
        description: '来自情报查询沉淀：' + result.indicator,
        is_active: true,
      });
      toast.success('已沉淀为本地 IOC：' + result.indicator, { title: '已加入情报库' });
      void qc.invalidateQueries({ queryKey: ['ops', 'intel'] });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const eid = (err.details as { existing_id?: number } | null)?.existing_id;
        toast.warning('该指标已存在于本地情报库' + (eid != null ? '（#' + eid + '）' : '') + '，无需重复创建。');
      } else {
        toast.error(errorMessage(err, '加入本地情报库失败'));
      }
    } finally {
      setCreateBusy(false);
    }
  };

  const localMatched = result?.local?.matched === true;
  const localIoc = result?.local as { ioc_id?: number; threat_type?: string; threat_level?: string; hit_count?: number } | undefined;

  return (
    <div className="space-y-4">
      <SectionCard
        tone="gold"
        title="情报查询台"
        description="输入单个指标，系统先查本地 IOC 库，再按配置的情报源查询（微步在线 / OTX / abuse.ch / 通用源）；外部源不可用时自动降级并显式标注。"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <Field label="指标（IP / 域名 / URL / 哈希 / JA3 / 邮箱）" htmlFor="lookup-indicator" required error={inputError} className="flex-1">
            <Input
              id="lookup-indicator"
              value={indicator}
              onChange={(e) => {
                setIndicator(e.target.value);
                if (inputError) setInputError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void submit();
              }}
              placeholder="例如 203.0.113.66、evil.example.com、https://…"
              invalid={Boolean(inputError)}
              maxLength={300}
            />
          </Field>
          <Field label="指标类型" htmlFor="lookup-type" className="lg:w-[150px]">
            <Select id="lookup-type" value={indicatorType} onChange={(e) => setIndicatorType(e.target.value)}>
              {INDICATOR_TYPES.map((t) => (
                <option key={t} value={t}>
                  {TYPE_LABEL[t]}
                </option>
              ))}
            </Select>
          </Field>
          <Button variant="primary" size="md" icon={<Search size={14} />} loading={busy} onClick={() => void submit()}>
            开始查询
          </Button>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-caption text-ink-3">
          <span>示例：</span>
          {EXAMPLE_INDICATORS.map((ex) => (
            <button
              key={ex}
              type="button"
              className="rounded-sm border border-line-1 bg-bg-3 px-2 py-0.5 font-mono text-caption text-ink-2 hover:border-line-2 hover:text-cyan-400"
              onClick={() => {
                setIndicator(ex);
                void submit(ex);
              }}
            >
              {ex}
            </button>
          ))}
        </div>
      </SectionCard>

      {error ? <OpsErrorBanner error={error} fallback="情报查询失败" title="情报查询失败" onRetry={() => void submit()} /> : null}

      {!result && !error && !busy ? (
        <SectionCard>
          <div className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <div className="flex h-14 w-14 items-center justify-center rounded-full border border-line-1 bg-bg-1 text-cyan-400">
              <Radar size={26} />
            </div>
            <div className="text-h2 font-semibold text-ink-1">尚未发起查询</div>
            <p className="max-w-[560px] text-body text-ink-3">
              查询结果会汇总每个情报源的判定与本地 IOC 命中情况。离线或未配置外部源时，结果会标记为「降级：仅本地情报」，不会编造外部结论。
            </p>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-caption text-ink-3">
              <Tag tone="outline">本地优先</Tag>
              <Tag tone="outline">外部源可插拔</Tag>
              <Tag tone="outline">查询留痕</Tag>
              <Link to="?tab=iocs" className="text-cyan-400 hover:underline">
                管理本地 IOC 库 →
              </Link>
            </div>
          </div>
        </SectionCard>
      ) : null}

      {result ? (
        <div className="space-y-4">
          {result.degraded ? (
            <Banner tone="warn" inline>
              离线 / 降级模式：本次查询未能访问部分或全部外部情报源，结果仅基于本地情报与可用数据，可能不完整。
            </Banner>
          ) : null}

          <div className="grid grid-cols-1 gap-3 lg:grid-cols-4">
            <SectionCard tone="gold" className="lg:col-span-2" title="综合研判" description={'指标：' + result.indicator}>
              <div className="flex flex-wrap items-center gap-4">
                <div className="flex items-center gap-3">
                  <div
                    className={
                      'flex h-16 w-16 shrink-0 items-center justify-center rounded-full border ' +
                      (verdictMeta(result.verdict).tone === 'cinnabar'
                        ? 'border-cinnabar-500 bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_14%,transparent)] text-cinnabar-500'
                        : verdictMeta(result.verdict).tone === 'warn'
                          ? 'border-warn bg-[color-mix(in_srgb,var(--tj-warn)_14%,transparent)] text-warn'
                          : verdictMeta(result.verdict).tone === 'ok'
                            ? 'border-ok bg-[color-mix(in_srgb,var(--tj-ok)_14%,transparent)] text-ok'
                            : 'border-line-2 bg-bg-3 text-ink-2')
                    }
                  >
                    {result.verdict === 'malicious' || result.verdict === 'suspicious' ? <TriangleAlert size={26} /> : <ShieldCheck size={26} />}
                  </div>
                  <div>
                    <div className="text-caption text-ink-3">判定结果</div>
                    <div className={'font-display text-h1 font-semibold ' + verdictMeta(result.verdict).text}>{verdictMeta(result.verdict).label}</div>
                    <div className="mt-1 flex items-center gap-2 text-caption text-ink-3">
                      <span>类型：{TYPE_LABEL[result.indicator_type ?? ''] ?? result.indicator_type ?? '未知'}</span>
                      {result.query_id ? <span className="font-mono">· 查询 #{result.query_id}</span> : null}
                    </div>
                  </div>
                </div>
                <div className="min-w-[140px] flex-1">
                  <div className="mb-1 flex items-center justify-between text-caption text-ink-3">
                    <span>威胁评分</span>
                    <span className="font-mono text-ink-2">{result.score != null ? result.score : '—'}</span>
                  </div>
                  <RiskScore score={result.score != null ? (result.score > 1 ? result.score : result.score * 100) : 0} size="md" />
                  <div className="mt-1 text-caption text-ink-4">分值 0–100，由本地情报与外部源综合得出</div>
                </div>
              </div>
              <div className="mt-3 break-all rounded-sm border border-line-1 bg-bg-3 px-2.5 py-2">
                <IocChip
                  type={result.indicator_type || 'other'}
                  value={result.indicator}
                  size="md"
                  to={asText(result.indicator) ? '/intel?tab=iocs&q=' + encodeURIComponent(asText(result.indicator)) : undefined}
                />
              </div>
              {asArray<string>(result.notes).length > 0 ? (
                <ul className="mt-3 space-y-1 text-small text-ink-2">
                  {asArray<string>(result.notes).map((n, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-cyan-500" />
                      <span>{n}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
              <div className="mt-2 flex flex-wrap items-center gap-3 text-caption text-ink-4">
                <span>耗时 {result.duration_ms != null ? result.duration_ms + ' ms' : '—'}</span>
                {result.sources ? <span>外部源 {result.sources.length} 个</span> : null}
              </div>
            </SectionCard>

            <StatCard label="本地情报命中" value={localMatched ? '命中' : '未命中'} tone={localMatched ? 'cinnabar' : 'neutral'} icon={localMatched ? <TriangleAlert size={15} /> : <CircleOff size={15} />} hint={localMatched ? (localIoc?.threat_type || '—') + ' · 等级 ' + (localIoc?.threat_level || '—') : '本地 IOC 库中无此指标'} />
            <StatCard label="外部情报源" value={result.sources?.length ?? 0} unit="个" icon={<Globe2 size={15} />} tone="cyan" hint={result.degraded ? '存在降级/不可用源' : '全部查询完成'} />
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <SectionCard title="本地情报" description="来自本地 IOC 库的命中详情" className="lg:col-span-1">
              {localMatched && localIoc ? (
                <dl className="space-y-2 text-body">
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-ink-3">IOC 记录</dt>
                    <dd className="font-mono text-ink-1">#{localIoc.ioc_id ?? '—'}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-ink-3">威胁类型</dt>
                    <dd className="text-ink-1">{localIoc.threat_type || '—'}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-ink-3">威胁等级</dt>
                    <dd>
                      <Tag tone={localIoc.threat_level === 'malicious' ? 'cinnabar' : localIoc.threat_level === 'suspicious' ? 'warn' : localIoc.threat_level === 'benign' ? 'ok' : 'neutral'}>
                        {({ malicious: '恶意', suspicious: '可疑', benign: '良性', unknown: '未知' } as Record<string, string>)[localIoc.threat_level ?? ''] ?? '未知'}
                      </Tag>
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-ink-3">命中次数</dt>
                    <dd className="font-mono text-ink-1">{formatNumber(localIoc.hit_count ?? 0)}</dd>
                  </div>
                  <div className="pt-2">
                    <Link to={'/intel?tab=iocs&q=' + encodeURIComponent(result.indicator)} className="text-small text-cyan-400 hover:underline">
                      在 IOC 库中查看 →
                    </Link>
                  </div>
                </dl>
              ) : (
                <div className="space-y-2 text-body text-ink-3">
                  <p>本地 IOC 库未命中该指标。</p>
                  {canWrite ? (
                    <div>
                      <Button variant="secondary" size="sm" loading={createBusy} onClick={() => void saveAsIoc()}>
                        将查询结果加入本地情报库
                      </Button>
                      <p className="mt-1 text-caption text-ink-4">以查询判定作为威胁等级，来源记为 {result.sources?.[0]?.provider || 'lookup'}；已存在的指标不会重复创建。</p>
                    </div>
                  ) : (
                    <p className="text-caption text-ink-4">当前角色为只读用户，如需沉淀情报请联系分析员或管理员。</p>
                  )}
                </div>
              )}
            </SectionCard>

            <SectionCard title="外部情报源结果" description="按情报源逐条展示判定、评分与错误信息" className="lg:col-span-2">
              {result.sources && result.sources.length > 0 ? (
                <ul className="divide-y divide-line-1">
                  {result.sources.map((s: IntelLookupSource, idx: number) => {
                    const vm = verdictMeta(s.verdict);
                    return (
                      <li key={(s.provider || 'source') + '-' + idx} className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-body font-semibold text-ink-1">{s.provider || '未知来源'}</span>
                            {s.error ? (
                              <Tag tone="warn">不可用</Tag>
                            ) : (
                              <Tag tone={vm.tone}>{vm.label}</Tag>
                            )}
                            {s.cached ? <Tag tone="outline">缓存</Tag> : null}
                            {s.threat_type ? <Tag tone="outline">{s.threat_type}</Tag> : null}
                            {s.score != null ? <span className="font-mono text-caption text-ink-3">评分 {s.score}</span> : null}
                            {s.latency_ms != null ? <span className="font-mono text-caption text-ink-4">{s.latency_ms} ms</span> : null}
                          </div>
                          {s.description ? <p className="mt-1 text-small text-ink-2">{s.description}</p> : null}
                          {s.error ? <p className="mt-1 text-caption text-cinnabar-500">{s.error}</p> : null}
                          {s.tags && s.tags.length > 0 ? (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {s.tags.slice(0, 8).map((t, i) => (
                                <Tag key={i} tone="outline">
                                  {t}
                                </Tag>
                              ))}
                            </div>
                          ) : null}
                        </div>
                        <div className="shrink-0 text-caption text-ink-4">
                          {s.last_seen ? (
                            <span title={formatDateTime(s.last_seen)}>最近活跃 {formatDateTime(s.last_seen)}</span>
                          ) : (
                            <Dash />
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <div className="flex flex-col items-center gap-2 py-6 text-center text-body text-ink-3">
                  <BookOpen size={22} className="text-ink-4" />
                  <span>没有外部情报源返回结果（可能未配置或处于离线模式）。</span>
                  <Link to="?tab=providers" className="text-small text-cyan-400 hover:underline">
                    配置情报源 →
                  </Link>
                </div>
              )}
            </SectionCard>
          </div>
        </div>
      ) : null}
    </div>
  );
}
