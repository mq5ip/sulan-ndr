import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CaptureHealthPanel, displayHealthNote } from './CaptureHealthPanel';
import { captureHealthGuidance, describeCaptureReason } from './captureHealth';
import { systemApi } from '@/api/system';
import { useAuthStore } from '@/stores/auth';
import { useEditionStore } from '@/lib/edition';
import type { CaptureHealth, HealthStatus, UserOut } from '@/types/api';

vi.mock('@/api/system', () => ({
  systemApi: { health: vi.fn(), version: vi.fn() },
}));

const healthMock = vi.mocked(systemApi.health);
const analyst: UserOut = {
  id: 1, username: 'tester', role: 'analyst', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const degradedDemo = {
  status: 'degraded', ready: false, mode: 'demo', simulated: true,
  note: 'Windows 平台不支持 Linux AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式',
  degraded_reasons: ['demo_mode', 'non_linux_platform', 'no_live_task'],
  capability: { available: false, reason: 'non_linux_platform', demo_mode: true, platform: 'windows', note: 'Windows 平台不支持 Linux AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式' },
  active_tasks: 0, running_live_tasks: 0, recent_packets: 0,
  evaluated_at: '2026-12-16T00:00:00Z',
} as unknown as CaptureHealth;

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <CaptureHealthPanel />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  healthMock.mockReset();
  useAuthStore.setState({ user: analyst });
  useEditionStore.setState({ edition: 'release', serverEdition: 'release', loaded: true });
});

afterEach(() => {
  cleanup();
  useEditionStore.setState({ edition: 'standard', serverEdition: null, loaded: false });
});

describe('release 版采集健康文案', () => {
  it('describeCaptureReason 在 release 版移除演示/模拟引导，standard 保持旧文案', () => {
    const rel = describeCaptureReason('non_linux_platform', 'release');
    expect(rel.advice).toBe('仅 Linux 支持旁路实时抓包；当前环境可使用 PCAP 回放验证解析链路。');
    expect(rel.advice).not.toContain('演示');
    expect(describeCaptureReason('no_live_task', 'release').advice).not.toContain('演示');
    expect(describeCaptureReason('capability_unavailable', 'release').advice).not.toContain('演示');
    expect(describeCaptureReason('no_live_task', 'standard').advice).toContain('演示模式');
  });

  it('captureHealthGuidance 在 release 版跳过 demo_mode 原因，standard 保留', () => {
    const rel = captureHealthGuidance(degradedDemo, 'release');
    expect(rel.map((g) => g.code)).toEqual(['non_linux_platform', 'no_live_task']);
    expect(rel.every((g) => !g.advice.includes('演示') && g.code !== 'demo_mode')).toBe(true);
    const std = captureHealthGuidance(degradedDemo, 'standard');
    expect(std.map((g) => g.code)).toContain('demo_mode');
  });

  it('displayHealthNote 在 release 版改写后端演示口径，standard 保留原文', () => {
    const raw = 'Windows 平台不支持 Linux AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式';
    const rel = displayHealthNote(raw, true);
    expect(rel).toContain('PCAP 回放');
    expect(rel).not.toContain('演示');
    expect(displayHealthNote(raw, false)).toBe(raw);
    expect(displayHealthNote(null, true)).toBe('');
  });

  it('CaptureHealthPanel 在 release 版不渲染演示/模拟入口与 demo_mode 原因', async () => {
    healthMock.mockResolvedValue({
      status: 'ok', version: '1.0.0', uptime_seconds: 10,
      components: { capture: degradedDemo },
    } as unknown as HealthStatus);
    const { container } = renderPanel();
    const panel = screen.getByTestId('capture-health-panel');
    await waitFor(() => expect(panel.getAttribute('data-health-status')).toBe('degraded'));
    const text = container.textContent ?? '';
    expect(text).not.toContain('演示');
    expect(text).not.toContain('模拟');
    expect(text).toContain('内置回放');
    expect(text).toContain('PCAP 回放');
    expect(text).not.toContain('演示模式');
    const reasons = screen.getByTestId('capture-health-reasons').textContent ?? '';
    expect(reasons).not.toContain('演示模式已启用');
    expect(reasons).toContain('当前平台不支持 AF_PACKET 实时抓包');
    expect(reasons).toContain('未运行实时采集任务');
    const guidance = screen.getByTestId('capture-health-guidance').textContent ?? '';
    expect(guidance).toContain('仅 Linux 支持旁路实时抓包；当前环境可使用 PCAP 回放验证解析链路。');
  });
});