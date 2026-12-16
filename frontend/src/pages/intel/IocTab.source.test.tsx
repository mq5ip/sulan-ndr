import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { IocTab } from './IocTab';
import { intelApi } from '@/api/ops/intel';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/intel', () => ({
  intelApi: {
    listIocs: vi.fn(),
    stats: vi.fn(),
    getIoc: vi.fn(),
    updateIoc: vi.fn(),
    createIoc: vi.fn(),
    deleteIoc: vi.fn(),
    exportIocs: vi.fn(),
    importIocs: vi.fn(),
    batchIocs: vi.fn(),
  },
}));

vi.mock('@/stores/toast', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function renderTab(entry: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[entry]}>
          <IocTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(intelApi.listIocs).mockReset();
  vi.mocked(intelApi.stats).mockReset();
  vi.mocked(intelApi.listIocs).mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, pages: 0 } as never);
  vi.mocked(intelApi.stats).mockResolvedValue({
    total: 0, active: 0, expired: 0, hits_total: 0, by_level: {}, by_threat_type: [], top_hit: [],
  } as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('IocTab 来源筛选联动', () => {
  it('URL source=feed 传入 listIocs 查询参数并显示来源筛选标签，可一键清除', async () => {
    renderTab('/intel?tab=iocs&source=feed');
    await waitFor(() => expect(intelApi.listIocs).toHaveBeenCalled());
    const firstArgs = vi.mocked(intelApi.listIocs).mock.calls[0][0] as Record<string, unknown>;
    expect(firstArgs.source).toBe('feed');
    const chip = await screen.findByTestId('ioc-source-chip');
    expect(chip.textContent).toContain('feed（批量订阅入库）');
    fireEvent.click(screen.getByRole('button', { name: '清除来源筛选' }));
    await waitFor(() => {
      const calls = vi.mocked(intelApi.listIocs).mock.calls;
      const last = calls[calls.length - 1][0] as Record<string, unknown>;
      expect(last.source).toBeUndefined();
    });
    await waitFor(() => expect(screen.queryByTestId('ioc-source-chip')).toBeNull());
  });

  it('未指定来源时不显示来源筛选标签，查询不带 source', async () => {
    renderTab('/intel?tab=iocs');
    await waitFor(() => expect(intelApi.listIocs).toHaveBeenCalled());
    const args = vi.mocked(intelApi.listIocs).mock.calls[0][0] as Record<string, unknown>;
    expect(args.source).toBeUndefined();
    expect(screen.queryByTestId('ioc-source-chip')).toBeNull();
  });
});
