import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { SandboxTab } from './SandboxTab';
import { intelApi } from '@/api/ops/intel';
import { useAuthStore } from '@/stores/auth';
import { useEditionStore } from '@/lib/edition';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/intel', () => ({
  intelApi: {
    listSubmissions: vi.fn(),
    getSubmission: vi.fn(),
    submitSandbox: vi.fn(),
  },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function makeSubmission(overrides: Record<string, unknown>) {
  return {
    id: 5, file_id: 9, filename: 'malware.bin', sha256: 'ab'.repeat(32), md5: null,
    engine: 'local_static', is_simulated: false, status: 'completed', verdict: 'malicious',
    score: 80, threat_family: 'trojan', created_at: '2026-12-15T00:00:00Z', completed_at: '2026-12-15T00:00:05Z',
    submission_uid: 'SBX-5', threat_family_label: '木马', timeline: [], report: { summary: 'ok' },
    network_indicators: {}, ...overrides,
  };
}

function renderTab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <SandboxTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(intelApi.listSubmissions).mockReset();
  vi.mocked(intelApi.getSubmission).mockReset();
  vi.mocked(intelApi.submitSandbox).mockReset();
  const simulated = makeSubmission({ id: 6, filename: 'sim.bin', engine: 'simulated', is_simulated: true, submission_uid: 'SBX-6' });
  const real = makeSubmission({});
  vi.mocked(intelApi.listSubmissions).mockResolvedValue({ items: [real, simulated], total: 2, page: 1, page_size: 20, pages: 1 } as never);
  vi.mocked(intelApi.getSubmission).mockResolvedValue(simulated as never);
  useAuthStore.setState({ user: admin });
  useEditionStore.setState({ edition: 'release', serverEdition: 'release', loaded: true });
});

afterEach(() => {
  cleanup();
  useEditionStore.setState({ edition: 'standard', serverEdition: null, loaded: false });
});

describe('SandboxTab release 版隐藏演示/模拟入口', () => {
  it('不渲染模拟引擎选项、是否模拟筛选与演示文案；模拟结果以兼容分析引擎展示', async () => {
    renderTab();
    expect(await screen.findByText('sim.bin')).toBeTruthy();
    const text = document.body.textContent ?? '';
    expect(text).not.toContain('演示');
    expect(text).not.toContain('模拟');
    expect(document.querySelectorAll('option[value="simulated"]').length).toBe(0);
    expect(screen.queryByLabelText('是否模拟')).toBeNull();
    expect(screen.getAllByText('兼容分析引擎').length).toBeGreaterThanOrEqual(1);
  });

  it('打开降级分析结果详情时使用正式文案而非模拟徽标', async () => {
    renderTab();
    (await screen.findByText('sim.bin')).click();
    expect(await screen.findByText('沙箱分析报告')).toBeTruthy();
    await waitFor(() => expect(document.body.textContent ?? '').toContain('本结果由降级分析引擎生成，仅供辅助研判参考。'));
    const text = document.body.textContent ?? '';
    expect(text).not.toContain('模拟引擎');
    expect(text).not.toContain('仅用于流程演示');
    expect(screen.queryByText(/演示/)).toBeNull();
  });
});