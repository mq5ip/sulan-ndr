import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { ScreenWsIssue } from './ScreenLayout';

afterEach(cleanup);

describe('ScreenWsIssue 实时推送降级提示', () => {
  it('ticket 失败可解释且声明轮询保持可用，使用 alert 角色', () => {
    render(<ScreenWsIssue status="reconnecting" issue="ticket" />);
    const alert = screen.getByTestId('screen-ws-issue');
    expect(alert.getAttribute('role')).toBe('alert');
    expect(alert.textContent).toContain('无法获取连接票据');
    expect(alert.textContent).toContain('轮询保持可用');
    expect(alert.getAttribute('title')).toContain('页面轮询仍保持数据更新');
  });
  it('auth/connection 原因明确且不误报', () => {
    const { rerender } = render(<ScreenWsIssue status="disconnected" issue="auth" />);
    expect(screen.getByTestId('screen-ws-issue').textContent).toContain('登录状态失效');
    rerender(<ScreenWsIssue status="reconnecting" issue="connection" />);
    expect(screen.getByTestId('screen-ws-issue').textContent).toContain('实时通道中断');
    rerender(<ScreenWsIssue status="connected" issue="connection" />);
    expect(screen.queryByTestId('screen-ws-issue')).toBeNull();
    rerender(<ScreenWsIssue status="reconnecting" issue={null} />);
    expect(screen.queryByTestId('screen-ws-issue')).toBeNull();
  });
});
