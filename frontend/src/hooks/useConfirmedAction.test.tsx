import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useConfirmedAction } from './useConfirmedAction';
import { systemApi } from '@/api/system';
import { ApiError } from '@/api/client';
import { useToastStore } from '@/stores/toast';
import type { ConfirmationTokenResponse } from '@/types/api';

function confirmationRequired(): ApiError {
  return new ApiError({ status: 428, code: 'CONFIRMATION_REQUIRED', message: '该操作需要二次确认', details: { reason: 'missing' } });
}

function tokenResponse(overrides: Partial<ConfirmationTokenResponse> = {}): ConfirmationTokenResponse {
  return {
    token: 'tok-1',
    token_type: 'X-Confirm-Token',
    action: 'service.restart',
    target: 'ndr-core',
    purpose: 'ui:service.restart',
    expires_at: new Date(Date.now() + 120_000).toISOString(),
    expires_in_seconds: 120,
    ...overrides,
  };
}

const toasts = () => useToastStore.getState().toasts;

beforeEach(() => {
  useToastStore.getState().clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('useConfirmedAction', () => {
  it('428 → 打开确认弹窗并申请令牌 → confirm 携带令牌重放并 toast.success', async () => {
    const issue = vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(tokenResponse());
    const execute = vi.fn(async (_args: [string], token: string | null) => {
      if (token === null) throw confirmationRequired();
      return { ok: true, simulated: false };
    });
    const { result } = renderHook(() =>
      useConfirmedAction<[string], { ok: boolean; simulated: boolean }>({
        action: 'service.restart',
        target: 'ndr-core',
        execute,
        successMessage: '服务已重启',
      }),
    );

    await act(async () => {
      await result.current.run('svc-restart');
    });
    expect(result.current.open).toBe(true);
    expect(result.current.token).toBe('tok-1');
    expect(result.current.remainingSeconds).toBeGreaterThan(100);
    expect(issue).toHaveBeenCalledWith({ action: 'service.restart', target: 'ndr-core', purpose: 'ui:service.restart' });
    expect(execute).toHaveBeenLastCalledWith(['svc-restart'], null);

    await act(async () => {
      await result.current.confirm();
    });
    expect(execute).toHaveBeenLastCalledWith(['svc-restart'], 'tok-1');
    expect(result.current.open).toBe(false);
    expect(result.current.token).toBeNull();
    expect(toasts().some((t) => t.kind === 'success' && t.message === '服务已重启')).toBe(true);
  });

  it('模拟结果（simulated:true）使用 info 提示而不是成功绿条', async () => {
    vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(tokenResponse());
    const execute = vi.fn(async (_args: [], token: string | null) => {
      if (token === null) throw confirmationRequired();
      return { simulated: true, executed: false };
    });
    const { result } = renderHook(() =>
      useConfirmedAction<[], { simulated: boolean; executed: boolean }>({
        action: 'host.reboot',
        target: 'host-01',
        execute,
        successMessage: '已提交重启（模拟）',
      }),
    );
    await act(async () => {
      await result.current.run();
    });
    await act(async () => {
      await result.current.confirm();
    });
    const t = toasts().find((x) => x.message === '已提交重启（模拟）');
    expect(t?.kind).toBe('info');
    expect(t?.kind).not.toBe('success');
  });

  it('令牌过期后 confirm 不调用 execute 并给出错误', async () => {
    vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(
      tokenResponse({ expires_at: new Date(Date.now() - 1000).toISOString(), expires_in_seconds: -1 }),
    );
    const execute = vi.fn(async (_args: [], token: string | null) => {
      if (token === null) throw confirmationRequired();
      return { ok: true };
    });
    const { result } = renderHook(() =>
      useConfirmedAction<[], { ok: boolean }>({ action: 'host.isolate', target: '10.0.0.5', execute }),
    );
    await act(async () => {
      await result.current.run();
    });
    expect(result.current.open).toBe(true);
    await act(async () => {
      await result.current.confirm();
    });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(result.current.error).toContain('过期');
    expect(result.current.open).toBe(true);
  });

  it('获取令牌失败：保留弹窗并展示错误，confirm 提示令牌未就绪', async () => {
    vi.spyOn(systemApi, 'issueConfirmation').mockRejectedValue(
      new ApiError({ status: 500, code: 'INTERNAL_ERROR', message: '签发确认令牌失败' }),
    );
    const execute = vi.fn(async (_args: [], _token: string | null) => {
      throw confirmationRequired();
    });
    const { result } = renderHook(() => useConfirmedAction<[], never>({ action: 'dns.apply', target: 'dns-1', execute }));
    await act(async () => {
      await result.current.run();
    });
    expect(result.current.open).toBe(true);
    expect(result.current.token).toBeNull();
    expect(result.current.error).toBeTruthy();
    await act(async () => {
      await result.current.confirm();
    });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(result.current.error).toContain('尚未就绪');
  });

  it('普通业务失败直接 toast.error，不打开确认弹窗', async () => {
    const issue = vi.spyOn(systemApi, 'issueConfirmation');
    const execute = vi.fn(async () => {
      throw new ApiError({ status: 409, code: 'CONFLICT', message: '目标服务不存在' });
    });
    const { result } = renderHook(() => useConfirmedAction<[], never>({ action: 'service.restart', target: 'ghost', execute }));
    await act(async () => {
      await result.current.run();
    });
    expect(result.current.open).toBe(false);
    expect(issue).not.toHaveBeenCalled();
    expect(result.current.error).toBe('目标服务不存在');
    expect(toasts().some((t) => t.kind === 'error' && t.message === '目标服务不存在')).toBe(true);
  });

  it('confirm 再次遇到 428 → 提示令牌失效，保留弹窗可重新获取', async () => {
    vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(tokenResponse());
    const execute = vi.fn(async (_args: [], _token: string | null) => {
      throw confirmationRequired();
    });
    const { result } = renderHook(() => useConfirmedAction<[], never>({ action: 'service.restart', target: 'ndr-core', execute }));
    await act(async () => {
      await result.current.run();
    });
    await act(async () => {
      await result.current.confirm();
    });
    expect(result.current.open).toBe(true);
    expect(result.current.error).toContain('已失效');
  });

  it('cancel 关闭并清空待执行参数', async () => {
    vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(tokenResponse());
    const execute = vi.fn(async () => {
      throw confirmationRequired();
    });
    const { result } = renderHook(() => useConfirmedAction<[], never>({ action: 'service.restart', target: 'ndr-core', execute }));
    await act(async () => {
      await result.current.run();
    });
    expect(result.current.open).toBe(true);
    act(() => {
      result.current.cancel();
    });
    expect(result.current.open).toBe(false);
    expect(result.current.token).toBeNull();
    expect(result.current.pendingArgs).toBeNull();
  });

  it('resolveTarget 在 run() 时锁定目标：state 尚未渲染也不申请到旧 target 的令牌', async () => {
    const issue = vi.spyOn(systemApi, 'issueConfirmation').mockResolvedValue(tokenResponse());
    const execute = vi.fn(async (_args: [string], token: string | null) => {
      if (token === null) throw confirmationRequired();
      return { ok: true };
    });
    const { result, rerender } = renderHook(
      ({ target }) => useConfirmedAction<[string], { ok: boolean }>({
        action: 'service.restart',
        target,
        purpose: 'ui:service.restart',
        resolveTarget: (args) => args[0] || target,
        execute,
      }),
      { initialProps: { target: '' } },
    );
    await act(async () => {
      await result.current.run('ndr-api');
    });
    expect(issue).toHaveBeenCalledWith({ action: 'service.restart', target: 'ndr-api', purpose: 'ui:service.restart' });
    expect(result.current.pendingTarget).toBe('ndr-api');
    rerender({ target: 'ndr-api' });
    await act(async () => {
      await result.current.confirm();
    });
    expect(execute).toHaveBeenLastCalledWith(['ndr-api'], 'tok-1');
    expect(result.current.open).toBe(false);
  });
});
