import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ViewportControls } from './ViewportControls';

describe('ViewportControls', () => {
  it('渲染缩放比例并派发放大/缩小/复位', () => {
    const onZoomIn = vi.fn();
    const onZoomOut = vi.fn();
    const onReset = vi.fn();
    render(
      <ViewportControls
        percent={125}
        onZoomIn={onZoomIn}
        onZoomOut={onZoomOut}
        onReset={onReset}
        testIdPrefix="geo"
      />
    );
    expect(screen.getByTestId('geo-controls')).toBeTruthy();
    expect(screen.getByTestId('geo-zoom-percent').textContent).toBe('125%');
    expect(screen.getByTestId('geo-zoom-percent').getAttribute('aria-live')).toBe('polite');
    fireEvent.click(screen.getByTestId('geo-zoom-in'));
    fireEvent.click(screen.getByTestId('geo-zoom-out'));
    fireEvent.click(screen.getByTestId('geo-zoom-reset'));
    expect(onZoomIn).toHaveBeenCalledTimes(1);
    expect(onZoomOut).toHaveBeenCalledTimes(1);
    expect(onReset).toHaveBeenCalledTimes(1);
  });

  it('到达边界时禁用按钮，可关闭 aria-live 以免与轮播播报冲突', () => {
    render(
      <ViewportControls
        percent={400}
        canZoomIn={false}
        canZoomOut
        canReset={false}
        live={false}
        onZoomIn={vi.fn()}
        onZoomOut={vi.fn()}
        onReset={vi.fn()}
      />
    );
    expect((screen.getByTestId('screen-viewport-zoom-in') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('screen-viewport-zoom-reset') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('screen-viewport-zoom-out') as HTMLButtonElement).disabled).toBe(false);
    expect(screen.getByTestId('screen-viewport-zoom-percent').getAttribute('aria-live')).toBeNull();
  });

  it('工具条自身的双击不会冒泡到画布缩放手势', () => {
    const onParentDoubleClick = vi.fn();
    render(
      <div onDoubleClick={onParentDoubleClick}>
        <ViewportControls percent={100} onZoomIn={vi.fn()} onZoomOut={vi.fn()} onReset={vi.fn()} />
      </div>
    );
    fireEvent.doubleClick(screen.getByTestId('screen-viewport-controls'));
    expect(onParentDoubleClick).not.toHaveBeenCalled();
  });
});
