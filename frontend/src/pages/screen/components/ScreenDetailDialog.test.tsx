import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScreenDetailDialog } from './ScreenDetailDialog';

describe('ScreenDetailDialog', () => {
  it('关闭时不渲染任何节点', () => {
    const { container } = render(
      <ScreenDetailDialog open={false} title="流量趋势详细" onClose={vi.fn()}>内容</ScreenDetailDialog>
    );
    expect(container.firstChild).toBeNull();
  });

  it('打开时提供 dialog 语义、标题与关闭按钮', () => {
    render(
      <ScreenDetailDialog open title="流量趋势详细" eyebrow="SCREEN / DETAIL" onClose={vi.fn()} testId="overview-traffic-detail">
        <div>大幅图表</div>
      </ScreenDetailDialog>
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(dialog.getAttribute('aria-label')).toBe('流量趋势详细');
    expect(screen.getByText('大幅图表')).toBeTruthy();
    expect(screen.getByTestId('overview-traffic-detail-close')).toBeTruthy();
  });

  it('关闭按钮、Escape 与遮罩点击均能关闭，面板内点击不关闭', () => {
    const onClose = vi.fn();
    const { rerender } = render(
      <ScreenDetailDialog open title="详细" onClose={onClose} testId="detail">内容</ScreenDetailDialog>
    );
    fireEvent.mouseDown(screen.getByTestId('detail-panel'));
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
    fireEvent.mouseDown(screen.getByTestId('detail'));
    expect(onClose).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByTestId('detail-close'));
    expect(onClose).toHaveBeenCalledTimes(3);
    rerender(<ScreenDetailDialog open={false} title="详细" onClose={onClose} testId="detail">内容</ScreenDetailDialog>);
    expect(screen.queryByTestId('detail')).toBeNull();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(3);
  });
});
