// 后端快照新鲜度：仅消费响应中的真实字段，绝不用客户端 dataUpdatedAt 冒充数据生成时间。
// 后端 dashboards/service.py 的长快照会附带 snapshot_stale / snapshot_age_ms / computing；
// _window_meta 提供 generated_at 与计算窗口 start/end；攻击链额外使用 window_start/window_end。
export interface BackendFreshnessSource {
  generated_at?: string | null;
  snapshot_stale?: boolean;
  snapshot_age_ms?: number | null;
  computing?: boolean;
  degraded?: boolean;
  start?: string | null;
  end?: string | null;
  window_start?: string | null;
  window_end?: string | null;
}

export interface BackendFreshness {
  /** 后端 generated_at，Unix 毫秒；缺失或非法时 null。 */
  generatedAt: number | null;
  /** 最早（最旧）的后端生成时间，供绝对时间展示与 hover 说明。 */
  generatedIso: string | null;
  snapshotStale: boolean;
  computing: boolean;
  degraded: boolean;
  /** 后端自报的快照年龄与应用内经过时间取较大值；无法可靠计算时为 null。 */
  ageMs: number | null;
  windowStart: number | null;
  windowEnd: number | null;
}

function validTime(value: unknown): number | null {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

function validAge(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

/**
 * 合并同一页面的多个响应。generated_at 取最旧的有效值；任一来源为 stale/computing/degraded 即显式标注。
 * 没有任何有效 generated_at 时返回 null，页面应保持旧的客户端新鲜度逻辑，不伪造后端生成时间。
 */
export function deriveBackendFreshness(
  sources: readonly (BackendFreshnessSource | null | undefined)[],
  now: number = Date.now(),
): BackendFreshness | null {
  let generatedAt: number | null = null;
  let generatedIso: string | null = null;
  let snapshotStale = false;
  let computing = false;
  let degraded = false;
  let reportedAge: number | null = null;
  // 窗口跟随生成时间最旧的那份快照，避免把旧链内容和本次索引请求的窗口拼接在一起。
  let oldestSource: BackendFreshnessSource | null = null;
  for (const source of sources) {
    if (!source || typeof source !== 'object') continue;
    const at = validTime(source.generated_at);
    if (at !== null && (generatedAt === null || at < generatedAt)) {
      generatedAt = at;
      generatedIso = source.generated_at ?? null;
      oldestSource = source;
    }
    if (source.snapshot_stale === true) snapshotStale = true;
    if (source.computing === true) computing = true;
    if (source.degraded === true) degraded = true;
    const age = validAge(source.snapshot_age_ms);
    if (age !== null) reportedAge = reportedAge === null ? age : Math.max(reportedAge, age);
  }
  if (generatedAt === null) return null;
  const windowStart = validTime(oldestSource?.window_start) ?? validTime(oldestSource?.start);
  const windowEnd = validTime(oldestSource?.window_end) ?? validTime(oldestSource?.end);
  const elapsed = Math.max(0, now - generatedAt);
  const ageMs = reportedAge === null ? elapsed : Math.max(reportedAge, elapsed);
  return { generatedAt, generatedIso, snapshotStale, computing, degraded, ageMs, windowStart, windowEnd };
}

/** 仅保留紧凑、无歧义的时长描述；不输出负值。 */
export function formatFreshnessAge(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return seconds + ' 秒';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return minutes + ' 分 ' + (seconds % 60) + ' 秒';
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return hours + ' 小时 ' + (minutes % 60) + ' 分';
  return Math.floor(hours / 24) + ' 天 ' + (hours % 24) + ' 小时';
}

/** 后端状态优先级：stale > computing > degraded > fresh；与视觉状态/测试属性共用。 */
export type BackendFreshnessState = 'stale' | 'computing' | 'degraded' | 'fresh';
export function backendFreshnessState(f: Pick<BackendFreshness, 'snapshotStale' | 'computing' | 'degraded'>): BackendFreshnessState {
  if (f.snapshotStale) return 'stale';
  if (f.computing) return 'computing';
  if (f.degraded) return 'degraded';
  return 'fresh';
}
