import { formatDateTime } from '@/lib/format';
import { cn } from '@/lib/cn';
import { useNowTick } from '../hooks';
import { ScreenFreshness } from './ScreenUI';
import { backendFreshnessState, deriveBackendFreshness, formatFreshnessAge, type BackendFreshnessSource } from '../backendFreshness';

export interface BackendFreshnessProps {
  sources: readonly (BackendFreshnessSource | null | undefined)[];
  /** 仅当响应完全不带后端 generated_at 时，才回落到旧的客户端更新时间展示。 */
  fallbackUpdatedAt: number | null;
  isError?: boolean;
  loading?: boolean;
  className?: string;
}

/**
 * 后端生成时间 + 快照新鲜度标记。数据来自 /dashboards/* 的真实字段：
 * generated_at、snapshot_stale、snapshot_age_ms、computing、degraded。
 * 无 generated_at 时沿用旧 ScreenFreshness，绝不拿 dataUpdatedAt 改写成生成时间。
 */
export function BackendFreshness({ sources, fallbackUpdatedAt, isError = false, loading = false, className }: BackendFreshnessProps) {
  const now = useNowTick(1000);
  const freshness = deriveBackendFreshness(sources, now);
  if (!freshness || freshness.generatedAt === null) {
    return <ScreenFreshness updatedAt={fallbackUpdatedAt} isError={isError} loading={loading} />;
  }
  const state = backendFreshnessState(freshness);
  const statuses: string[] = [];
  if (isError) statuses.push('刷新失败');
  if (freshness.snapshotStale) statuses.push('数据陈旧', '后台重建中');
  else if (freshness.computing) statuses.push('数据重建中');
  if (freshness.degraded) statuses.push('降级');
  if (statuses.length === 0) statuses.push('后端数据');
  const generated = formatDateTime(freshness.generatedIso);
  const age = freshness.ageMs === null ? null : formatFreshnessAge(freshness.ageMs);
  const windowText = freshness.windowStart !== null && freshness.windowEnd !== null
    ? '计算窗口：' + formatDateTime(new Date(freshness.windowStart).toISOString()) + ' 至 ' + formatDateTime(new Date(freshness.windowEnd).toISOString())
    : null;
  const reasons: string[] = [
    '生成时间取自后端响应的 generated_at，不是客户端请求完成时间。',
    freshness.snapshotStale
      ? '后端标记 snapshot_stale=true：已超过快照有效期并请求后台重建，当前仍展示上一次完整快照。'
      : freshness.computing
        ? '后端标记 computing=true：当前为重建中的占位响应，完整快照尚未生成。'
        : null,
    freshness.degraded ? '后端标记 degraded=true：数据处于降级状态，请结合页面降级/未定位提示判断。' : null,
    isError ? '最近一次刷新失败，当前仍显示上次成功的响应。' : null,
    age !== null ? '数据年龄 ' + age + '（后端快照年龄与生成时间推算）。' : null,
    windowText,
  ].filter((x): x is string => Boolean(x));
  const title = ['后端生成：' + generated, ...reasons].join('\n');
  return (
    <details
      className={cn('tj-backend-freshness', 'tj-backend-freshness--' + state, isError && 'is-error', className)}
      data-testid="backend-freshness"
      data-state={state}
      data-stale={freshness.snapshotStale || freshness.computing ? 'true' : 'false'}
      data-degraded={freshness.degraded ? 'true' : 'false'}
      data-error={isError ? 'true' : 'false'}
      data-generated-at={freshness.generatedIso ?? undefined}
      data-age-ms={freshness.ageMs ?? undefined}
      title={title}
    >
      <summary
        className="tj-backend-freshness__summary flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5"
        aria-label={statuses.join(' · ') + '，后端生成 ' + generated + (age ? '，距今 ' + age : '')}
      >
        <span className="tj-backend-freshness__dot" aria-hidden />
        <span className="tj-backend-freshness__status font-medium">{statuses.join(' · ')}</span>
        <span className="tj-backend-freshness__time font-mono text-[10px]">后端生成 <span className="tj-nums">{generated}</span></span>
        {age ? <span className="tj-backend-freshness__age font-mono text-[10px]">距今 <span className="tj-nums">{age}</span></span> : null}
      </summary>
      <div className="tj-backend-freshness__details" role="note">
        <div className="font-medium">后端快照说明</div>
        {reasons.map((line) => <p key={line}>{line}</p>)}
      </div>
    </details>
  );
}
