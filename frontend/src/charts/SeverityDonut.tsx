import { useMemo, type KeyboardEvent } from 'react';
import type { CSSProperties } from 'react';
import { cn } from '@/lib/cn';
import { asArray, asRecord, asText } from '@/lib/arrays';
import { normalizeSeverity, SEVERITY_LABEL, SEVERITY_ORDER, SEVERITY_VAR } from '@/components/domain/SeverityBadge';
import { formatNumber, formatPercent } from '@/lib/format';
import { EChart } from './EChart';
import type { TjChartOption } from './EChart';
import { CHART_BG_1, CHART_CYAN, CHART_FONT_MONO, CHART_FONT_SANS, CHART_SEVERITY_COLORS, CHART_TEXT, CHART_TEXT_1, chartAnimation, tjTooltip } from './theme';

export interface SeverityDatum {
  severity: string;
  count: number;
}

export interface SeverityDonutProps {
  data: SeverityDatum[];
  height?: number | string;
  loading?: boolean;
  empty?: boolean;
  emptyText?: string;
  /** 中心小字（默认 "告警"） */
  centerLabel?: string;
  /** 中心总数（默认取 data 求和） */
  total?: number;
  /** 点击扇区/图例 */
  onSelect?: (severity: string) => void;
  selected?: string | null;
  className?: string;
  animate?: boolean;
  /** 右侧图例宽度（px） */
  legendWidth?: number;
}

/** SeverityDonut：严重级分布环形图（内外径 62%/82%，中心总数 + 右侧图例带数量与百分比） */
export function SeverityDonut({
  data,
  height = 220,
  loading = false,
  empty,
  emptyText = '暂无数据',
  centerLabel = '告警',
  total,
  onSelect,
  selected = null,
  className,
  animate = false,
  legendWidth = 168,
}: SeverityDonutProps) {
  const rows = useMemo(
    () =>
      asArray<SeverityDatum>(data)
        .map((item) => {
          const d = asRecord(item);
          return { severity: normalizeSeverity(asText(d.severity)), count: Math.max(0, Number(d.count) || 0) };
        })
        .filter((d) => d.count > 0)
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)),
    [data],
  );
  const sum = useMemo(() => rows.reduce((acc, r) => acc + r.count, 0), [rows]);
  const totalValue = total ?? sum;
  const isEmpty = empty ?? rows.length === 0;

  const option = useMemo<TjChartOption>(() => {
    return {
      ...chartAnimation(animate),
      tooltip: {
        ...tjTooltip,
        trigger: 'item',
        formatter: (p: { name?: string; value?: number; percent?: number }) =>
          `${p.name ?? ''}：${formatNumber(Number(p.value ?? 0))} 条（${Number(p.percent ?? 0).toFixed(1)}%）`,
      },
      title: {
        text: formatNumber(totalValue),
        subtext: centerLabel,
        left: 'center',
        top: '37%',
        itemGap: 2,
        textStyle: { color: CHART_TEXT_1, fontSize: 24, fontWeight: 600, fontFamily: CHART_FONT_MONO },
        subtextStyle: { color: CHART_TEXT, fontSize: 11, fontFamily: CHART_FONT_SANS },
      },
      series: [
        {
          type: 'pie',
          radius: ['62%', '82%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: false,
          label: { show: false },
          labelLine: { show: false },
          itemStyle: { borderColor: CHART_BG_1, borderWidth: 2, borderRadius: 2 },
          emphasis: { scale: true, scaleSize: 4, label: { show: false } },
          data: rows.map((r) => ({
            name: SEVERITY_LABEL[r.severity],
            value: r.count,
            severity: r.severity,
            itemStyle: {
              color: CHART_SEVERITY_COLORS[r.severity],
              opacity: selected && selected !== r.severity ? 0.28 : 1,
            },
          })),
        },
      ],
    };
  }, [rows, totalValue, centerLabel, selected, animate]);

  const handleClick = (params: { name?: string; data?: unknown }) => {
    if (!onSelect) return;
    const d = params.data as { severity?: string } | undefined;
    const sev = d?.severity;
    if (sev) onSelect(sev);
  };

  const handleLegendKey = (e: KeyboardEvent<HTMLButtonElement>, sev: string) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelect?.(sev);
    }
  };

  return (
    <div className={cn('flex min-w-0 items-center gap-2', className)} style={{ minHeight: height }}>
      <div className="min-w-0 flex-1">
        <EChart
          option={option}
          height={height}
          loading={loading}
          empty={isEmpty}
          emptyText={emptyText}
          ariaLabel="严重级分布环形图"
          onClick={handleClick}
        />
      </div>
      {!isEmpty && !loading ? (
        <ul className="flex shrink-0 flex-col justify-center gap-1.5 pr-1" style={{ width: legendWidth }}>
          {rows.map((r) => {
            const pct = sum > 0 ? r.count / sum : 0;
            const style = { '--sev': `var(${SEVERITY_VAR[r.severity]})` } as CSSProperties;
            const active = selected === r.severity;
            return (
              <li key={r.severity}>
                <button
                  type="button"
                  style={style}
                  disabled={!onSelect}
                  onClick={() => onSelect?.(r.severity)}
                  onKeyDown={(e) => handleLegendKey(e, r.severity)}
                  aria-pressed={onSelect ? active : undefined}
                  className={cn(
                    'flex w-full items-center gap-2 rounded-sm px-1.5 py-1 text-left text-small transition-colors',
                    onSelect && 'cursor-pointer hover:bg-bg-3',
                    !onSelect && 'cursor-default',
                    active && 'bg-cyan-soft',
                  )}
                >
                  <span className="h-2 w-2 shrink-0 rounded-[2px] bg-[color:var(--sev)]" aria-hidden />
                  <span className="w-8 shrink-0 text-ink-2">{SEVERITY_LABEL[r.severity]}</span>
                  <span className="tj-nums min-w-0 flex-1 text-right font-mono text-ink-1">{formatNumber(r.count)}</span>
                  <span className="tj-nums w-11 shrink-0 text-right font-mono text-caption text-ink-3">{formatPercent(pct * 100, 1)}</span>
                </button>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}

// 保留常量引用，避免未使用导入告警（供调用方复用色值）
export const DONUT_CYAN = CHART_CYAN;
