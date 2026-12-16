import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { SandboxTab } from './SandboxTab';
import { intelApi } from '@/api/ops/intel';
import { useAuthStore } from '@/stores/auth';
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

const submission = {
  id: 5, file_id: 9, filename: 'malware.bin', sha256: 'ab'.repeat(32), md5: null,
  engine: 'local_static', is_simulated: false, status: 'completed', verdict: 'malicious',
  score: 80, threat_family: 'trojan', created_at: '2026-12-15T00:00:00Z', completed_at: '2026-12-15T00:00:05Z',
  submission_uid: 'SBX-5', threat_family_label: '木马',
  timeline: [{ time: '2026-12-15T00:00:01Z', title: '静态分析完成', description: '提取 IOC' }, null],
  report: {
    limitations: '静态分析，未执行样本',
    summary: '发现可疑哈希常量',
    static_analysis: {
      file_type: 'PE32', entropy: 6.2, strings_count: 12,
      heuristics_hits: undefined,
      suspicious_strings: undefined,
      av_matches: undefined,
      embedded_iocs: {
        ips: ['1.2.3.4', null, { x: 1 }],
        domains: undefined,
        urls: [],
        hashes: [null, { bad: true }, 'deadbeef', 12345, 'a'.repeat(64)],
      },
    },
  },
  network_indicators: { ips: null, domains: [null, 'evil.example', { y: 2 }], urls: undefined },
};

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
  vi.mocked(intelApi.listSubmissions).mockResolvedValue({
    items: [submission], total: 1, page: 1, page_size: 20, pages: 1,
  } as never);
  vi.mocked(intelApi.getSubmission).mockResolvedValue(submission as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('SandboxTab 报告字段缺失兜底', () => {
  it('embedded.hashes 混入 null/对象/数字时过滤并转字符串展示，不崩溃', async () => {
    renderTab();
    fireEvent.click(await screen.findByText('malware.bin'));
    expect(await screen.findByText('沙箱分析报告')).toBeTruthy();
    expect(await screen.findByText('deadbeef')).toBeTruthy();
    expect(screen.getAllByText('12345').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('evil.example')).toBeTruthy();
    expect(screen.getByText('提取的 IOC')).toBeTruthy();
    expect(screen.queryByText(/\[object Object\]/)).toBeNull();
    expect(vi.mocked(intelApi.getSubmission)).toHaveBeenCalledWith(5);
  });
});
