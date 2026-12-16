import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  UPGRADE_ACTIVE_POLL_MS,
  UPGRADE_RESTART_GRACE_MS,
  isRestartFailure,
  jobPollInterval,
  restartBackoffMs,
  useUpgradeJob,
} from './upgradePolling';
import { systemOpsApi } from '@/api/ops/system';
import type { OfflineUpgradeJob } from '@/types/system';

vi.mock('@/api/ops/system', () => ({
  systemOpsApi: { offlineUpgradeJob: vi.fn() },
}));

function makeJob(overrides: Partial<OfflineUpgradeJob> = {}): OfflineUpgradeJob {
  return {
    job_id: 'upg-1',
    status: 'upgrading',
    stage: 'install',
    progress: 50,
    message: '安装中',
    error: null,
    active: true,
    terminal: false,
    created_at: '2026-12-16T09:00:00Z',
    updated_at: '2026-12-16T09:00:10Z',
    finished_at: null,
    filename: 'bundle.zip',
    zip_sha256: 'a'.repeat(64),
    target: null,
    current: null,
    backup_name: null,
    exit_code: null,
    log_tail: null,
    ...overrides,
  };
}

function flush() {
  return act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

function setHidden(value: boolean) {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => value });
}

describe('升级轮询纯函数', () => {
  it('isRestartFailure 仅将网络错误与 5xx/0 视为服务重启瞬态故障', () => {
    expect(isRestartFailure(null)).toBe(false);
    expect(isRestartFailure(Object.assign(new Error('abort'), { name: 'AbortError' }))).toBe(false);
    expect(isRestartFailure({ status: 0 })).toBe(true);
    expect(isRestartFailure({ status: 500 })).toBe(true);
    expect(isRestartFailure({ status: 503 })).toBe(true);
    expect(isRestartFailure({ status: 409 })).toBe(false);
    expect(isRestartFailure({ status: 404 })).toBe(false);
    expect(isRestartFailure({ code: 'NETWORK_ERROR' })).toBe(true);
    expect(isRestartFailure(new Error('plain'))).toBe(false);
  });

  it('restartBackoffMs 按 2s→4s→8s→16s→30s 封顶且非法输入安全', () => {
    expect(restartBackoffMs(1)).toBe(2000);
    expect(restartBackoffMs(2)).toBe(4000);
    expect(restartBackoffMs(3)).toBe(8000);
    expect(restartBackoffMs(4)).toBe(16000);
    expect(restartBackoffMs(5)).toBe(30000);
    expect(restartBackoffMs(6)).toBe(30000);
    expect(restartBackoffMs(0)).toBe(2000);
    expect(restartBackoffMs(Number.NaN)).toBe(2000);
  });

  it('jobPollInterval：隐藏暂停、终态停止、活跃 2s、重启退避、10 分钟宽限、非瞬态错误停止', () => {
    const active = makeJob({ active: true, terminal: false });
    expect(jobPollInterval({ data: active, now: 0 })).toBe(UPGRADE_ACTIVE_POLL_MS);
    expect(jobPollInterval({ data: active, now: 0, hidden: true })).toBe(false);
    expect(jobPollInterval({ data: makeJob({ terminal: true, active: false }), now: 0 })).toBe(false);
    const err503 = { status: 503 };
    expect(jobPollInterval({ error: err503, failureCount: 1, now: 1000, restartSince: 1000 })).toBe(2000);
    expect(jobPollInterval({ error: err503, failureCount: 3, now: 1000, restartSince: 1000 })).toBe(8000);
    expect(jobPollInterval({ error: err503, failureCount: 9, now: 1000, restartSince: 1000 })).toBe(30000);
    expect(jobPollInterval({ error: err503, failureCount: 1, now: 1000 + UPGRADE_RESTART_GRACE_MS - 1, restartSince: 1000 })).toBe(2000);
    expect(jobPollInterval({ error: err503, failureCount: 1, now: 1000 + UPGRADE_RESTART_GRACE_MS, restartSince: 1000 })).toBe(false);
    expect(jobPollInterval({ error: { status: 409 }, failureCount: 1, now: 1000, restartSince: 1000 })).toBe(false);
    expect(jobPollInterval({ data: active, error: err503, failureCount: 2, now: 5000, lastSuccessAt: 1000 })).toBe(4000);
  });
});

describe('useUpgradeJob', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockReset();
    setHidden(false);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    setHidden(false);
  });

  it('活跃作业每 2s 轮询，终态停止并回调 onTerminal', async () => {
    const active = makeJob();
    const done = makeJob({ status: 'succeeded', terminal: true, active: false, progress: 100, message: '升级成功' });
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValueOnce(active).mockResolvedValue(done);
    const onTerminal = vi.fn();
    const { result, unmount } = renderHook(() => useUpgradeJob('upg-1', { onTerminal }));
    await flush();
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);
    expect(result.current.job?.status).toBe('upgrading');
    expect(result.current.loading).toBe(false);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(UPGRADE_ACTIVE_POLL_MS);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(2);
    expect(result.current.job?.status).toBe('succeeded');
    expect(onTerminal).toHaveBeenCalledTimes(1);
    expect(onTerminal.mock.calls[0][0].status).toBe('succeeded');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(2);
    unmount();
  });

  it('页面隐藏时暂停轮询，恢复可见立即继续', async () => {
    setHidden(true);
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(makeJob());
    const { unmount } = renderHook(() => useUpgradeJob('upg-hidden'));
    await flush();
    expect(systemOpsApi.offlineUpgradeJob).not.toHaveBeenCalled();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    expect(systemOpsApi.offlineUpgradeJob).not.toHaveBeenCalled();

    setHidden(false);
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(UPGRADE_ACTIVE_POLL_MS);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(2);
    unmount();
  });

  it('服务重启（5xx/网络）按退避重试，恢复后回调 onRecovered 并继续直到终态', async () => {
    const down = Object.assign(new Error('service unavailable'), { status: 503 });
    const active = makeJob({ job_id: 'upg-restart' });
    const done = makeJob({ status: 'succeeded', terminal: true, active: false });
    vi.mocked(systemOpsApi.offlineUpgradeJob)
      .mockRejectedValueOnce(down)
      .mockResolvedValueOnce(active)
      .mockResolvedValueOnce(done);
    const onRecovered = vi.fn();
    const onTerminal = vi.fn();
    const { result, unmount } = renderHook(() => useUpgradeJob('upg-restart', { onRecovered, onTerminal }));
    await flush();
    expect(result.current.restarting).toBe(true);
    expect(result.current.error).toBe(down);
    expect(result.current.failureCount).toBe(1);
    expect(result.current.restartTimedOut).toBe(false);
    expect(onRecovered).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1999);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(2);
    expect(onRecovered).toHaveBeenCalledTimes(1);
    expect(onRecovered.mock.calls[0][0].job_id).toBe('upg-restart');
    expect(result.current.restarting).toBe(false);
    expect(result.current.job?.status).toBe('upgrading');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(UPGRADE_ACTIVE_POLL_MS);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(3);
    expect(onTerminal).toHaveBeenCalledTimes(1);
    unmount();
  });

  it('非瞬态错误（403/404/409）停止自动轮询并可由 retry 手动重试', async () => {
    const forbidden = Object.assign(new Error('forbidden'), { status: 403 });
    const done = makeJob({ status: 'failed', terminal: true, active: false });
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockRejectedValueOnce(forbidden).mockResolvedValue(done);
    const { result, unmount } = renderHook(() => useUpgradeJob('upg-403'));
    await flush();
    expect(result.current.error).toBe(forbidden);
    expect(result.current.restarting).toBe(false);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);

    await act(async () => {
      result.current.retry();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(2);
    expect(result.current.job?.status).toBe('failed');
    unmount();
  });

  it('卸载时中止在途请求并清理定时器', async () => {
    let capturedSignal: AbortSignal | null = null;
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockImplementation((_id: string, opts?: { signal?: AbortSignal }) => {
      capturedSignal = opts?.signal ?? null;
      return new Promise((_resolve, reject) => {
        opts?.signal?.addEventListener('abort', () => {
          reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
        });
      });
    });
    const { unmount } = renderHook(() => useUpgradeJob('upg-pending'));
    await flush();
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);
    expect(capturedSignal).not.toBeNull();
    expect(capturedSignal!.aborted).toBe(false);
    unmount();
    expect(capturedSignal!.aborted).toBe(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(systemOpsApi.offlineUpgradeJob).toHaveBeenCalledTimes(1);
  });

  it('jobId 为空或 enabled=false 时不请求', async () => {
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(makeJob());
    const a = renderHook(() => useUpgradeJob(null));
    const b = renderHook(() => useUpgradeJob('upg-off', { enabled: false }));
    await flush();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(systemOpsApi.offlineUpgradeJob).not.toHaveBeenCalled();
    expect(a.result.current.job).toBeNull();
    expect(b.result.current.job).toBeNull();
    a.unmount();
    b.unmount();
  });
});
