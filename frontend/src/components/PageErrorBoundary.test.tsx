import { useEffect } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { PageErrorBoundary } from './PageErrorBoundary';

let fail = false;
let committedMounts = 0;
let activeEffects = 0;
let effectCleanups = 0;

/** 抛错渲染不会提交 effect；只有真正挂载成功才计数，可区分“重挂载”与“保留旧树”。 */
function Flaky({ epoch }: { epoch: number }) {
  useEffect(() => {
    committedMounts += 1;
    activeEffects += 1;
    return () => {
      activeEffects -= 1;
      effectCleanups += 1;
    };
  }, []);
  if (fail) throw new Error('boom-detail-secret');
  return <div data-testid="recovered">恢复成功 e{epoch}</div>;
}

let errorSpy: ReturnType<typeof vi.spyOn>;

function renderBoundary(resetKey: string, epoch: number, showDetails?: boolean) {
  return (
    <PageErrorBoundary resetKey={resetKey} showDetails={showDetails}>
      <Flaky epoch={epoch} />
    </PageErrorBoundary>
  );
}

beforeEach(() => {
  fail = false;
  committedMounts = 0;
  activeEffects = 0;
  effectCleanups = 0;
  errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  cleanup();
  errorSpy.mockRestore();
});

describe('PageErrorBoundary', () => {
  it('捕获渲染异常，保留错误面板；重试渲染会真正卸载并重新挂载子树', async () => {
    const { rerender } = render(renderBoundary('/dashboard', 1));
    expect(screen.getByTestId('recovered').textContent).toBe('恢复成功 e1');
    expect(committedMounts).toBe(1);
    expect(activeEffects).toBe(1);

    // 子树在后续更新中抛错：错误边界隔离并卸载原内容
    fail = true;
    rerender(renderBoundary('/dashboard', 2));
    expect(screen.getByTestId('page-error-boundary')).toBeTruthy();
    expect(screen.getByRole('heading', { name: '页面内容渲染出错' })).toBeTruthy();
    expect(screen.getByTestId('page-error-message').textContent).toContain('boom-detail-secret');
    expect(activeEffects).toBe(0);
    expect(effectCleanups).toBe(1);
    expect(committedMounts).toBe(1);

    // 修复触发条件后点击重试：renderKey 递增，子树重新挂载（effect 再次提交）
    fail = false;
    fireEvent.click(screen.getByRole('button', { name: /重试渲染/ }));
    await waitFor(() => expect(screen.getByTestId('recovered').textContent).toBe('恢复成功 e2'));
    expect(committedMounts).toBe(2);
    expect(activeEffects).toBe(1);
    expect(screen.queryByTestId('page-error-boundary')).toBeNull();
  });

  it('resetKey 变化（路由切换）自动清除错误并重新挂载内容', async () => {
    const { rerender } = render(renderBoundary('/dashboard', 1));
    fail = true;
    rerender(renderBoundary('/dashboard', 2));
    expect(screen.getByTestId('page-error-boundary')).toBeTruthy();
    expect(activeEffects).toBe(0);
    expect(committedMounts).toBe(1);

    fail = false;
    rerender(renderBoundary('/events', 3));
    await waitFor(() => expect(screen.getByTestId('recovered').textContent).toBe('恢复成功 e3'));
    expect(committedMounts).toBe(2);
    expect(activeEffects).toBe(1);
    expect(screen.queryByTestId('page-error-boundary')).toBeNull();
  });

  it('resetKey 未变化时保留错误状态，不静默吞掉故障', () => {
    const { rerender } = render(renderBoundary('/dashboard', 1));
    fail = true;
    rerender(renderBoundary('/dashboard', 2));
    rerender(renderBoundary('/dashboard', 3));
    expect(screen.getByTestId('page-error-boundary')).toBeTruthy();
    expect(committedMounts).toBe(1);
    expect(activeEffects).toBe(0);
  });

  it('开发详情可折叠展示错误类型、消息与组件栈', async () => {
    fail = true;
    render(renderBoundary('/dashboard', 1, true));
    expect(screen.getByTestId('page-error-details').tagName).toBe('DETAILS');
    expect(screen.getByTestId('page-error-name').textContent).toContain('Error');
    expect(screen.getByTestId('page-error-message').textContent).toContain('boom-detail-secret');
    await waitFor(() => expect(screen.getByTestId('page-error-stack').textContent).toContain('Flaky'));
    expect(screen.getByText('错误详情（仅开发环境）')).toBeTruthy();
  });

  it('生产模式（showDetails=false）不展示内部错误信息与堆栈', () => {
    fail = true;
    render(renderBoundary('/dashboard', 1, false));
    expect(screen.getByTestId('page-error-boundary').textContent).not.toContain('boom-detail-secret');
    expect(screen.queryByTestId('page-error-details')).toBeNull();
    expect(screen.queryByTestId('page-error-message')).toBeNull();
    expect(screen.queryByTestId('page-error-stack')).toBeNull();
    expect(screen.getByText(/请联系管理员查看服务端日志/)).toBeTruthy();
  });
});
