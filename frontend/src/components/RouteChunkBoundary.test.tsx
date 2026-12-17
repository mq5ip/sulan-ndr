import { Component, type ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { RouteChunkErrorBoundary, RouteLoading, isChunkLoadError } from './RouteChunkBoundary';

class OuterBoundary extends Component<{ children: ReactNode }, { message: string | null }> {
  state: { message: string | null } = { message: null };
  static getDerivedStateFromError(error: unknown) {
    return { message: error instanceof Error ? error.message : String(error) };
  }
  render() {
    return this.state.message ? <div data-testid="outer-error">{this.state.message}</div> : this.props.children;
  }
}

describe('RouteChunkBoundary：路由懒加载兜底', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => vi.restoreAllMocks());

  it('isChunkLoadError 识别各浏览器 dynamic import / CSS 预加载失败文案', () => {
    const chunkMessages = [
      'Failed to fetch dynamically imported module: http://x/assets/a.js',
      'error loading dynamically imported module: http://x/assets/a.js',
      'Importing a module script failed.',
      'Unable to preload CSS for /assets/a.css',
      'Loading chunk 12 failed',
      'ChunkLoadError: Loading chunk abc failed',
    ];
    for (const message of chunkMessages) expect(isChunkLoadError(new Error(message))).toBe(true);
    expect(isChunkLoadError('Failed to fetch dynamically imported module')).toBe(true);
    for (const value of [new Error('boom'), 'network down', null, undefined, { message: 'chunk' }, 12]) {
      expect(isChunkLoadError(value)).toBe(false);
    }
  });

  it('RouteLoading 渲染不遮挡布局的占位内容', () => {
    render(<RouteLoading />);
    const status = screen.getByTestId('route-loading');
    expect(status.getAttribute('role')).toBe('status');
    expect(status.textContent).toContain('页面加载中…');
  });

  it('chunk 加载失败显示可恢复兜底，点击重新加载调用 onReload', async () => {
    const onReload = vi.fn();
    function Broken(): ReactNode {
      throw new Error('Failed to fetch dynamically imported module: /assets/OverviewPage-old.js');
    }
    render(
      <RouteChunkErrorBoundary onReload={onReload}>
        <Broken />
      </RouteChunkErrorBoundary>,
    );
    const fallback = await screen.findByTestId('route-chunk-error');
    expect(fallback.textContent).toContain('页面资源加载失败');
    expect(screen.queryByTestId('outer-error')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /重新加载/ }));
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it('非 chunk 错误原样抛给上层错误区域，不改变既有错误页契约', async () => {
    function Broken(): ReactNode {
      throw new Error('页面内部渲染错误');
    }
    render(
      <OuterBoundary>
        <RouteChunkErrorBoundary>
          <Broken />
        </RouteChunkErrorBoundary>
      </OuterBoundary>,
    );
    const outer = await screen.findByTestId('outer-error');
    expect(outer.textContent).toBe('页面内部渲染错误');
    expect(screen.queryByTestId('route-chunk-error')).toBeNull();
  });

  it('路由切换（resetKey 变化）清除错误态并重新渲染子内容', async () => {
    let fail = true;
    function Flaky(): ReactNode {
      if (fail) throw new Error('error loading dynamically imported module');
      return <p>已恢复到新页面</p>;
    }
    const { rerender } = render(
      <RouteChunkErrorBoundary resetKey="/a">
        <Flaky />
      </RouteChunkErrorBoundary>,
    );
    await screen.findByTestId('route-chunk-error');
    fail = false;
    rerender(
      <RouteChunkErrorBoundary resetKey="/b">
        <Flaky />
      </RouteChunkErrorBoundary>,
    );
    expect(await screen.findByText('已恢复到新页面')).toBeTruthy();
    expect(screen.queryByTestId('route-chunk-error')).toBeNull();
  });
});