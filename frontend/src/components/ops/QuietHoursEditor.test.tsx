import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import QuietHoursEditor from './QuietHoursEditor';
import { DEFAULT_QUIET_HOURS } from '@/lib/quietHours';

describe('QuietHoursEditor', () => {
  it('展示跨午夜摘要并可保存规范化载荷', async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(<QuietHoursEditor value={{ ...DEFAULT_QUIET_HOURS, enabled: false }} onSave={onSave} showLiveState={false} />);
    expect(screen.getByTestId('quiet-hours-summary').textContent).toContain('静默时段未启用');
    fireEvent.click(screen.getByTestId('quiet-hours-enabled'));
    expect(screen.getByTestId('quiet-hours-summary').textContent).toContain('次日 07:00');
    expect(screen.getByTestId('quiet-hours-summary').textContent).toContain('跨午夜');
    fireEvent.change(screen.getByTestId('quiet-hours-end'), { target: { value: '06:30' } });
    fireEvent.change(screen.getByTestId('quiet-hours-priority'), { target: { value: 'high' } });
    const save = screen.getByTestId('quiet-hours-save') as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith({
      enabled: true, start: '22:00', end: '06:30', timezone: 'Asia/Shanghai', allow_priority: 'high',
    });
  });

  it('起止时间相同显示校验错误且禁止保存', () => {
    const onSave = vi.fn();
    render(<QuietHoursEditor value={{ ...DEFAULT_QUIET_HOURS, enabled: true }} onSave={onSave} showLiveState={false} />);
    fireEvent.change(screen.getByTestId('quiet-hours-end'), { target: { value: '22:00' } });
    expect(screen.getByTestId('quiet-hours-errors').textContent).toContain('开始时间与结束时间相同');
    expect((screen.getByTestId('quiet-hours-save') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByTestId('quiet-hours-save'));
    expect(onSave).not.toHaveBeenCalled();
  });

  it('保存抛出错误时展示错误信息', async () => {
    const onSave = vi.fn().mockRejectedValue(new Error('后端拒绝'));
    render(<QuietHoursEditor value={{ ...DEFAULT_QUIET_HOURS, enabled: false }} onSave={onSave} showLiveState={false} />);
    fireEvent.click(screen.getByTestId('quiet-hours-enabled'));
    fireEvent.click(screen.getByTestId('quiet-hours-save'));
    await waitFor(() => expect(screen.getByText(/保存失败：/)).toBeTruthy());
  });

  it('只读模式禁用全部控件且不提供保存按钮', () => {
    render(<QuietHoursEditor value={DEFAULT_QUIET_HOURS} readOnly showLiveState={false} />);
    expect(screen.getByTestId('quiet-hours-readonly')).toBeTruthy();
    expect((screen.getByTestId('quiet-hours-start') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByTestId('quiet-hours-end') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByTestId('quiet-hours-timezone') as HTMLSelectElement).disabled).toBe(true);
    expect(screen.queryByTestId('quiet-hours-save')).toBeNull();
  });
});
