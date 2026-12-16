import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CaptureHealthPanel } from './CaptureHealthPanel';
import { systemApi } from '@/api/system';
import { useAuthStore } from '@/stores/auth';
import type { HealthStatus, UserOut } from '@/types/api';

vi.mock('@/api/system', () => ({
  systemApi: { health: vi.fn(), version: vi.fn() },
}));

const healthMock = vi.mocked(systemApi.health);

const analyst: UserOut = {
  id: 1, username: 'tester', role: 'analyst', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function renderPanel(props: { onCreateTask?: () => void; onGoTasks?: () => void; onGoInterfaces?: () => void } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: 1, retryDelay: 5, gcTime: 0 } } });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <CaptureHealthPanel {...props} />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

function healthWithCapture(capture: Record<string, unknown>): HealthStatus {
  return {
    status: 'ok',
    version: '1.0.0',
    uptime_seconds: 10,
    components: { capture: capture as HealthStatus['components']['capture'] },
  };
}

beforeEach(() => {
  healthMock.mockReset();
  useAuthStore.setState({ user: analyst });
});

describe('CaptureHealthPanel', () => {
  it('shows ready state only when status=ready and ready=true', async () => {
    healthMock.mockResolvedValue(healthWithCapture({
      status: 'ready', ready: true, mode: 'live', raw_capture: true, simulated: false,
      recent_packets: 42, recent_window_seconds: 60, receiving: true, runner_alive: true,
      active_tasks: 1, running_live_tasks: 1, interface: 'eth0',
      capability: { available: true, platform: 'linux' },
      active_task: { id: 3, name: '边界镜像采集', mode: 'live', status: 'running', interface: 'eth0' },
      degraded_reasons: [], evaluated_at: '2026-12-15T04:00:00Z',
    }));
    renderPanel();
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('ready'));
    expect(screen.getByTestId('capture-health-status').getAttribute('data-status')).toBe('ready');
    expect(screen.getByText(/实时采集正常/)).toBeTruthy();
    expect(panel.textContent).toContain('42');
    expect(screen.getByText(/边界镜像采集/)).toBeTruthy();
    expect(screen.queryByTestId('capture-health-guidance')).toBeNull();
    expect(screen.queryByTestId('capture-health-stale')).toBeNull();
  });

  it('treats status=ready without ready=true as degraded (never shows normal)', async () => {
    healthMock.mockResolvedValue(healthWithCapture({ status: 'ready', mode: 'live' }));
    renderPanel();
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('degraded'));
    expect(screen.getByTestId('capture-health-status').getAttribute('data-status')).toBe('degraded');
    expect(screen.getByTestId('capture-health-guidance').textContent).toContain('采集健康降级');
    expect(screen.queryByText(/实时采集正常/)).toBeNull();
  });

  it('shows degraded reasons, Chinese labels and triggers create-task guidance', async () => {
    const onCreateTask = vi.fn();
    healthMock.mockResolvedValue(healthWithCapture({
      status: 'degraded', ready: false, mode: 'idle', reason: 'no_live_task',
      degraded_reasons: ['no_live_task', 'non_linux_platform'],
      capability: { available: false, reason: 'non_linux_platform', platform: 'windows' },
      active_tasks: 0, running_live_tasks: 0, evaluated_at: '2026-12-15T04:00:00Z',
    }));
    const onGoTasks = vi.fn();
    renderPanel({ onCreateTask, onGoTasks });
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('degraded'));
    const reasons = screen.getByTestId('capture-health-reasons');
    expect(reasons.textContent).toContain('未运行实时采集任务');
    expect(reasons.textContent).toContain('当前平台不支持 AF_PACKET 实时抓包');
    const guidance = screen.getByTestId('capture-health-guidance');
    expect(guidance.textContent).toContain('未运行实时采集任务');
    expect(guidance.textContent).toContain('仅 Linux 支持旁路实时抓包');
    const createBtn = screen.getByTestId('capture-health-create-task');
    expect((createBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(createBtn);
    expect(onCreateTask).toHaveBeenCalledTimes(1);
    expect(screen.getByText('前往 PCAP 回放')).toBeTruthy();
    fireEvent.click(screen.getByText('前往 PCAP 回放'));
    expect(onGoTasks).toHaveBeenCalledTimes(1);
  });

  it('shows an error state and does not pretend to be normal when /health fails without snapshot', async () => {
    healthMock.mockRejectedValue(new Error('network down'));
    renderPanel();
    expect(await screen.findByTestId('capture-health-error', {}, { timeout: 4000 })).toBeTruthy();
    const panel = screen.getByTestId('capture-health-panel');
    expect(panel.getAttribute('data-health-status')).toBe('unavailable');
    expect(screen.getByText(/采集健康状态获取失败/)).toBeTruthy();
    expect(screen.queryByText(/实时采集正常/)).toBeNull();
  });

  it('keeps the last successful snapshot on refresh failure and marks it stale', async () => {
    healthMock.mockResolvedValueOnce(healthWithCapture({
      status: 'degraded', ready: false, mode: 'idle', degraded_reasons: ['no_live_task'],
      active_tasks: 0, evaluated_at: '2026-12-15T04:00:00Z',
    }));
    renderPanel();
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('degraded'));
    healthMock.mockRejectedValue(new Error('timeout'));
    fireEvent.click(screen.getByTestId('capture-health-refresh'));
    expect(await screen.findByTestId('capture-health-stale', {}, { timeout: 4000 })).toBeTruthy();
    expect(screen.getByText(/保留上次成功快照/)).toBeTruthy();
    expect(screen.getByText(/请勿视为当前正常状态/)).toBeTruthy();
    expect(screen.getByTestId('capture-health-reasons').textContent).toContain('未运行实时采集任务');
  });

  it('does not trust legacy string capture summaries', async () => {
    healthMock.mockResolvedValue({
      status: 'ok', version: '1.0.0', uptime_seconds: 1,
      components: { capture: 'ok' } as unknown as HealthStatus['components'],
    });
    renderPanel();
    expect(await screen.findByText(/未包含可识别的 components.capture 明细/)).toBeTruthy();
    expect(screen.queryByText(/实时采集正常/)).toBeNull();
    expect(screen.getByTestId('capture-health-panel').getAttribute('data-health-status')).toBe('unknown');
  });

  it('surfaces CAP_NET_RAW guidance for raw-socket permission failures', async () => {
    healthMock.mockResolvedValue(healthWithCapture({
      status: 'degraded', ready: false, mode: 'idle',
      degraded_reasons: ['no_raw_socket_permission'],
      capability: { available: true, platform: 'linux' },
      active_tasks: 0, evaluated_at: '2026-12-15T04:00:00Z',
    }));
    renderPanel();
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('degraded'));
    expect(screen.getByTestId('capture-health-guidance').textContent).toContain('CAP_NET_RAW');
  });
});
