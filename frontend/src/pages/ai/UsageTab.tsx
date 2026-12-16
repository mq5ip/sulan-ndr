// AI 用量统计：请求量、成功率、降级次数、Token 消耗与平均耗时
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, BarChart3, Clock, Coins, RefreshCw, Sparkles } from 'lucide-react';
import { Button, DateRangePicker, EmptyState, Select, Tag, type TimeRangeValue } from '@/components/ui';
import { SectionCard, StatCard } from '@/components/domain';
import { EChart, type TjChartOption } from '@/charts/EChart';
import { OpsErrorBanner } from '@/components/ops/common';
import { aiApi, type Rec } from '@/api/ops/ai';
import { errorMessage } from '@/api/client';
import { quickRangeToIso, type QuickRangeKey } from '@/lib/format';

const GROUP_OPTIONS: { value: string; label: string }[] = [
  { value: 'day', label: '按天' },
  { value: 'provider', label: '按服务商' },
  { value: 'model', label: '按模型' },
  { value: 'user', label: '按用户' },
];
const PROVIDER_LABEL: Record<string, string> = { fallback: '本地降级' };

function pct(part: number, total: number): string {
  if (!total) return '0%';
  return `${((part / total) * 100).toFixed(1)}%`;
}

export default function UsageTab() {
  const [range, setRange] = useState<TimeRangeValue>(() => quickRangeToIso('30d' as QuickRangeKey));
  const [groupBy, setGroupBy] = useState('day');
  const [provider, setProvider] = useState('');

  const params = useMemo(() => {
    const p: Record<string, string> = { start: range.start, end: range.end, group_by: groupBy };
    if (provider.trim()) p.provider = provider.trim();
    return p;
  }, [range.start, range.end, groupBy, provider]);

  const query = useQuery({
    queryKey: ['ops', 'ai', 'usage', params],
    queryFn: () => aiApi.usage(params),
    retry: 1,
  });
  const data: Rec = query.data ?? {};
  const totals: Rec = data.totals ?? {};
  const items: Rec[] = Array.isArray(data.items) ? data.items : [];

  const labelOf = (it: Rec): string => {
    if (groupBy === 'provider') { const k = String(it.key ?? ''); return PROVIDER_LABEL[k] ?? (k || '未知'); }
    if (groupBy === 'user') return String(it.label ?? it.key ?? '未知');
    if (groupBy === 'model') return String(it.key ?? '未知');
    return String(it.key ?? '');
  };

  const chartOption = useMemo<TjChartOption>(() => {
    const labels = items.map(labelOf);
    return {
      tooltip: { trigger: 'axis' },
      legend: { data: ['请求数', '成功数', '降级数'] },
      grid: { left: 48, right: 24, top: 40, bottom: 40, containLabel: true },
      xAxis: { type: 'category', data: labels, axisLabel: { color: 'var(--tj-text-3)', fontSize: 11 } },
      yAxis: { type: 'value', axisLabel: { color: 'var(--tj-text-3)', fontSize: 11 }, splitLine: { lineStyle: { color: 'var(--tj-chart-grid)' } } },
      series: [
        { name: '请求数', type: 'bar', data: items.map((i) => Number(i.requests ?? 0)), barMaxWidth: 28, itemStyle: { color: 'var(--tj-cyan-500)', borderRadius: [3, 3, 0, 0] } },
        { name: '成功数', type: 'bar', data: items.map((i) => Number(i.success ?? 0)), barMaxWidth: 28, itemStyle: { color: 'var(--tj-ok)', borderRadius: [3, 3, 0, 0] } },
        { name: '降级数', type: 'bar', data: items.map((i) => Number(i.fallback ?? 0)), barMaxWidth: 28, itemStyle: { color: 'var(--tj-gold-500)', borderRadius: [3, 3, 0, 0] } },
      ],
    };
  }, [items, groupBy]);

  const tokenOption = useMemo<TjChartOption>(() => {
    const labels = items.map(labelOf);
    return {
      tooltip: { trigger: 'axis' },
      legend: { data: ['提示 Tokens', '生成 Tokens'] },
      grid: { left: 56, right: 24, top: 40, bottom: 40, containLabel: true },
      xAxis: { type: 'category', data: labels, axisLabel: { color: 'var(--tj-text-3)', fontSize: 11 } },
      yAxis: { type: 'value', axisLabel: { color: 'var(--tj-text-3)', fontSize: 11 }, splitLine: { lineStyle: { color: 'var(--tj-chart-grid)' } } },
      series: [
        { name: '提示 Tokens', type: 'bar', stack: 'tok', data: items.map((i) => Number(i.prompt_tokens ?? 0)), barMaxWidth: 28, itemStyle: { color: 'var(--tj-sev-low)' } },
        { name: '生成 Tokens', type: 'bar', stack: 'tok', data: items.map((i) => Number(i.completion_tokens ?? 0)), barMaxWidth: 28, itemStyle: { color: 'var(--tj-simulated)', borderRadius: [3, 3, 0, 0] } },
      ],
    };
  }, [items, groupBy]);

  const totalRequests = Number(totals.requests ?? 0);
  const success = Number(totals.success ?? 0);
  const failed = Number(totals.failed ?? 0);
  const fallback = Number(totals.fallback ?? 0);
  const totalTokens = Number(totals.total_tokens ?? 0);
  const avgLatency = Number(totals.avg_latency_ms ?? 0);

  return (
    <div className="space-y-4" data-testid="ai-usage-tab">
      <div className="flex flex-wrap items-center gap-2">
        <DateRangePicker start={range.start} end={range.end} onChange={setRange} quickOnly disabled={query.isFetching} />
        <Select aria-label="分组方式" className="w-32" value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>{GROUP_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</Select>
        <Select aria-label="服务商筛选" className="w-36" value={provider} onChange={(e) => setProvider(e.target.value)}>
          <option value="">全部服务商</option><option value="fallback">本地降级</option>
        </Select>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-caption text-ink-3">统计范围：{query.data?.start ? String(query.data.start).slice(0, 10) : '—'} ~ {query.data?.end ? String(query.data.end).slice(0, 10) : '—'}</span>
          <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
        </div>
      </div>

      {query.error ? <OpsErrorBanner error={query.error} title="AI 用量加载失败" onRetry={() => void query.refetch()} /> : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <StatCard label="请求总数" value={totalRequests} unit="次" icon={<Activity size={16} />} hint={`成功 ${success} · 失败 ${failed}`} tone="cyan" loading={query.isLoading} />
        <StatCard label="成功率" value={pct(success, totalRequests)} icon={<Sparkles size={16} />} hint={`失败率 ${pct(failed, totalRequests)}`} tone={totalRequests && failed / totalRequests > 0.2 ? 'gold' : 'ok'} loading={query.isLoading} />
        <StatCard label="降级次数" value={fallback} unit="次" icon={<BarChart3 size={16} />} hint={`占总请求 ${pct(fallback, totalRequests)}`} tone={fallback > 0 ? 'gold' : 'neutral'} loading={query.isLoading} />
        <StatCard label="Token 总量" value={totalTokens} icon={<Coins size={16} />} hint={`提示 ${Number(totals.prompt_tokens ?? 0)} · 生成 ${Number(totals.completion_tokens ?? 0)}`} tone="gold" loading={query.isLoading} />
        <StatCard label="平均耗时" value={avgLatency ? `${avgLatency.toFixed(0)} ms` : '—'} icon={<Clock size={16} />} hint="按成功与失败请求平均" tone="neutral" loading={query.isLoading} />
        <StatCard label="分组项" value={items.length} unit="组" icon={<BarChart3 size={16} />} hint={GROUP_OPTIONS.find((o) => o.value === groupBy)?.label ?? groupBy} tone="cyan" loading={query.isLoading} />
      </div>

      {items.length === 0 && !query.isLoading ? (
        <SectionCard>
          <EmptyState icon={<BarChart3 size={28} />} title="所选时间范围内暂无 AI 用量" description="发起 AI 对话、生成研判洞察或报告后，请求量、Token 与耗时将在此统计；降级调用同样计入。" />
        </SectionCard>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <SectionCard title="请求量分布" description={groupBy === 'day' ? '每日请求 / 成功 / 降级次数' : `${GROUP_OPTIONS.find((o) => o.value === groupBy)?.label ?? ''}请求统计`} padding="sm">
              <EChart option={chartOption} height={260} loading={query.isLoading} empty={items.length === 0} emptyText="暂无请求数据" ariaLabel="AI 请求量分布" />
            </SectionCard>
            <SectionCard title="Token 消耗分布" description="提示 Tokens 与生成 Tokens 堆叠" padding="sm">
              <EChart option={tokenOption} height={260} loading={query.isLoading} empty={items.length === 0} emptyText="暂无 Token 数据" ariaLabel="AI Token 消耗分布" />
            </SectionCard>
          </div>

          <SectionCard title="明细统计" description="按请求数、总 Token 降序；失败与降级次数用于评估模型服务稳定性与离线可用性。" padding="none">
            <div className="overflow-x-auto">
              <table className="w-full text-small">
                <thead>
                  <tr className="border-b border-line-2 text-left text-caption text-ink-3">
                    <th className="px-4 py-2.5 font-medium">{GROUP_OPTIONS.find((o) => o.value === groupBy)?.label.replace('按', '') ?? '分组'}</th>
                    <th className="px-3 py-2.5 text-right font-medium">请求数</th>
                    <th className="px-3 py-2.5 text-right font-medium">成功</th>
                    <th className="px-3 py-2.5 text-right font-medium">失败</th>
                    <th className="px-3 py-2.5 text-right font-medium">降级</th>
                    <th className="px-3 py-2.5 text-right font-medium">提示 Tokens</th>
                    <th className="px-3 py-2.5 text-right font-medium">生成 Tokens</th>
                    <th className="px-3 py-2.5 text-right font-medium">总 Tokens</th>
                    <th className="px-4 py-2.5 text-right font-medium">平均耗时</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((it) => (
                    <tr key={String(it.key)} className="border-b border-line-1 last:border-0 hover:bg-bg-hover/50">
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[12px] text-ink-1">{labelOf(it)}</span>
                          {it.key === 'fallback' ? <Tag tone="gold">降级</Tag> : null}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink-1">{Number(it.requests ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-[--tj-ok]">{Number(it.success ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono" style={{ color: Number(it.failed ?? 0) > 0 ? 'var(--tj-cinnabar)' : undefined }}>{Number(it.failed ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono" style={{ color: Number(it.fallback ?? 0) > 0 ? 'var(--tj-gold)' : undefined }}>{Number(it.fallback ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink-2">{Number(it.prompt_tokens ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink-2">{Number(it.completion_tokens ?? 0)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink-1">{Number(it.total_tokens ?? 0)}</td>
                      <td className="px-4 py-2.5 text-right font-mono text-ink-2">{it.avg_latency_ms != null ? `${Number(it.avg_latency_ms).toFixed(0)} ms` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </>
      )}
    </div>
  );
}
