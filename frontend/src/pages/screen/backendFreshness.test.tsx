import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BackendFreshness } from './components/BackendFreshness';
import { backendFreshnessState, deriveBackendFreshness, formatFreshnessAge } from './backendFreshness';

const NOW = Date.parse('2026-12-18T10:00:00.000Z');

afterEach(() => { cleanup(); vi.useRealTimers(); });

describe('backendFreshness 纯函数', () => {
  it('缺少有效 generated_at 时返回 null，不用客户端时间伪造后端生成时间', () => {
    expect(deriveBackendFreshness([null, undefined, {}, { generated_at: 'not-a-date' }], NOW)).toBeNull();
    expect(deriveBackendFreshness([{ generated_at: '', snapshot_stale: true }], NOW)).toBeNull();
  });

  it('合并多来源取最旧 generated_at、最大数据年龄与最旧快照的窗口，并汇合所有降级标记', () => {
    const oldest = {
      generated_at: '2026-12-18T09:59:40.000Z',
      computing: true,
      start: '2026-12-18T09:00:00.000Z',
      end: '2026-12-18T09:59:40.000Z',
    };
    const newer = {
      generated_at: '2026-12-18T09:59:55.000Z',
      snapshot_stale: true,
      snapshot_age_ms: 90_000,
      degraded: true,
      start: '2026-12-18T09:50:00.000Z',
      end: '2026-12-18T10:00:00.000Z',
    };
    const f = deriveBackendFreshness([newer, oldest], NOW)!;
    expect(f.generatedAt).toBe(Date.parse(oldest.generated_at));
    expect(f.generatedIso).toBe(oldest.generated_at);
    expect(f.windowStart).toBe(Date.parse(oldest.start));
    expect(f.windowEnd).toBe(Date.parse(oldest.end));
    // 后端自报 90s，比 generated_at 推算的 20s 更保守，取更大值。
    expect(f.ageMs).toBe(90_000);
    expect(f.snapshotStale).toBe(true);
    expect(f.computing).toBe(true);
    expect(f.degraded).toBe(true);
    expect(backendFreshnessState(f)).toBe('stale');
  });

  it('状态优先级 stale > computing > degraded > fresh，窗口字段可回退 window_start/window_end', () => {
    expect(backendFreshnessState({ snapshotStale: false, computing: false, degraded: false })).toBe('fresh');
    expect(backendFreshnessState({ snapshotStale: false, computing: false, degraded: true })).toBe('degraded');
    expect(backendFreshnessState({ snapshotStale: false, computing: true, degraded: true })).toBe('computing');
    expect(backendFreshnessState({ snapshotStale: true, computing: true, degraded: true })).toBe('stale');
    const f = deriveBackendFreshness([{
      generated_at: '2026-12-18T09:59:40.000Z',
      window_start: '2026-12-15T00:00:00.000Z',
      window_end: '2026-12-18T00:00:00.000Z',
    }], NOW)!;
    expect(f.windowStart).toBe(Date.parse('2026-12-15T00:00:00.000Z'));
    expect(f.windowEnd).toBe(Date.parse('2026-12-18T00:00:00.000Z'));
    expect(f.ageMs).toBe(20_000);
  });

  it('年龄格式紧凑且对负数/非法值输出占位符', () => {
    expect(formatFreshnessAge(-1)).toBe('—');
    expect(formatFreshnessAge(Number.NaN)).toBe('—');
    expect(formatFreshnessAge(59_999)).toBe('59 秒');
    expect(formatFreshnessAge(61_000)).toBe('1 分 1 秒');
    expect(formatFreshnessAge(3_660_000)).toBe('1 小时 1 分');
    expect(formatFreshnessAge(90_000_000)).toBe('1 天 1 小时');
  });
});

describe('BackendFreshness 后端时间与状态徽章', () => {
  it('stale 时显式显示数据陈旧/后台重建和绝对后端生成时间，不冒充最后更新', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const iso = new Date(NOW - 300_000).toISOString();
    render(<BackendFreshness sources={[{
      generated_at: iso,
      snapshot_stale: true,
      snapshot_age_ms: 95_000,
      window_start: '2026-12-18T09:00:00.000Z',
      window_end: '2026-12-18T09:55:00.000Z',
    }]} fallbackUpdatedAt={NOW} />);
    const badge = screen.getByTestId('backend-freshness');
    expect(badge.getAttribute('data-state')).toBe('stale');
    expect(badge.getAttribute('data-stale')).toBe('true');
    expect(badge.getAttribute('data-generated-at')).toBe(iso);
    expect(badge.getAttribute('data-age-ms')).toBe('300000');
    const summary = badge.querySelector('summary')!.textContent ?? '';
    expect(summary).toContain('数据陈旧 · 后台重建中');
    expect(summary).toContain('后端生成');
    expect(summary).toContain('距今 5 分 0 秒');
    expect(badge.textContent).not.toContain('最后更新');
    expect(badge.textContent).toContain('generated_at，不是客户端请求完成时间');
    expect(badge.textContent).toContain('snapshot_stale=true');
    expect(badge.textContent).toContain('计算窗口：');
    expect(badge.textContent).toContain('数据年龄 5 分 0 秒');
  });

  it('computing/degraded/isError 同时显式标注，不因失败隐藏上次成功响应', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const iso = new Date(NOW - 20_000).toISOString();
    const { rerender } = render(<BackendFreshness sources={[{ generated_at: iso, computing: true, degraded: true }]} fallbackUpdatedAt={null} isError />);
    const badge = screen.getByTestId('backend-freshness');
    expect(badge.getAttribute('data-state')).toBe('computing');
    expect(badge.getAttribute('data-degraded')).toBe('true');
    expect(badge.getAttribute('data-error')).toBe('true');
    const summary = badge.querySelector('summary')!.textContent ?? '';
    expect(summary).toContain('刷新失败');
    expect(summary).toContain('数据重建中');
    expect(summary).toContain('降级');
    expect(badge.textContent).toContain('computing=true');
    expect(badge.textContent).toContain('最近一次刷新失败');
    rerender(<BackendFreshness sources={[{ generated_at: iso }]} fallbackUpdatedAt={null} />);
    const fresh = screen.getByTestId('backend-freshness');
    expect(fresh.getAttribute('data-state')).toBe('fresh');
    expect(fresh.querySelector('summary')!.textContent).toContain('后端数据');
    expect(fresh.getAttribute('data-error')).toBe('false');
  });

  it('完全没有 generated_at 时回退旧 ScreenFreshness，不渲染后端时间徽章', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    render(<BackendFreshness sources={[{ snapshot_stale: true, degraded: true }]} fallbackUpdatedAt={NOW - 33_000} />);
    expect(screen.queryByTestId('backend-freshness')).toBeNull();
    expect(screen.getByTestId('screen-freshness')).not.toBeNull();
  });
});
