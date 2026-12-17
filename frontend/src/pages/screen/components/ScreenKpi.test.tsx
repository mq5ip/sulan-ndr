import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScreenKpi } from './ScreenUI';

describe('ScreenKpi', () => {
  it('无 onClick 时渲染为普通卡片', () => {
    render(<ScreenKpi data-testid="kpi-static" label="总流量" value="1.2 GB" />);
    const card = screen.getByTestId('kpi-static');
    expect(card.tagName).toBe('DIV');
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('提供 onClick 时渲染为可键盘操作按钮并在点击时触发', () => {
    const onClick = vi.fn();
    render(<ScreenKpi data-testid="kpi-alerts" label="告警总数" value="42" onClick={onClick} />);
    const card = screen.getByTestId('kpi-alerts');
    expect(card.tagName).toBe('BUTTON');
    expect(card.getAttribute('type')).toBe('button');
    fireEvent.click(card);
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: /告警总数/ })).toBe(card);
  });
});
