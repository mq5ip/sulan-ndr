import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import type { ReactNode } from 'react';
import { TooltipProvider } from '@/components/ui';
import AuditPage from './AuditPage';
import { auditApi } from '@/api/ops/users';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/users', () => ({
  auditApi: { list: vi.fn(), export: vi.fn() },
}));
vi.mock('@/stores/toast', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function row(id: number) {
  return {
    id, request_id: `req-${id}`, user_id: 1, username: 'admin', actor_type: 'user',
    action: `audit.action.${id}`, resource_type: 'system', resource_id: 'x', method: 'GET',
    path: `/api/v1/audit/${id}`, status_code: 200, ip: '10.0.0.1', user_agent: 'vitest',
    outcome: 'success', detail: null, created_at: '2026-12-17T00:00:00Z',
  };
}

function wrap(node: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return (
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/system/audit']}>{node}</MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: admin } as never);
  vi.mocked(auditApi.list).mockImplementation(async (params?: Record<string, any>) => {
    const p = params ?? {};
    const page = Number(p.page ?? 1);
    const pageSize = Number(p.page_size ?? 20);
    return { items: [row(page * 100)], total: 45, page, page_size: pageSize, pages: 3 } as never;
  });
});

afterEach(() => cleanup());

describe('AuditPage 服务端分页', () => {
  it('首次请求携带分页与排序参数，并展示服务端分页条', async () => {
    render(wrap(<AuditPage />));
    expect(await screen.findByText('audit.action.100')).toBeTruthy();
    const first = vi.mocked(auditApi.list).mock.calls[0][0] as Record<string, any>;
    expect(first).toMatchObject({ page: 1, page_size: 20, sort: '-created_at' });
    expect(screen.getByText('1 / 3')).toBeTruthy();
    expect(screen.getByText('45')).toBeTruthy();
  });

  it('点击下一页重新请求第 2 页并更新页码', async () => {
    render(wrap(<AuditPage />));
    expect(await screen.findByText('audit.action.100')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(screen.getByText('audit.action.200')).toBeTruthy());
    expect(screen.getByText('2 / 3')).toBeTruthy();
    const calls = vi.mocked(auditApi.list).mock.calls.map((c) => c[0] as Record<string, any>);
    expect(calls.some((p) => p.page === 2 && p.page_size === 20)).toBe(true);
  });

  it('切换每页条数后回到第 1 页并带上新 page_size', async () => {
    render(wrap(<AuditPage />));
    expect(await screen.findByText('audit.action.100')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(screen.getByText('2 / 3')).toBeTruthy());
    fireEvent.change(screen.getByLabelText('每页条数'), { target: { value: '50' } });
    await waitFor(() => {
      const calls = vi.mocked(auditApi.list).mock.calls.map((c) => c[0] as Record<string, any>);
      expect(calls, JSON.stringify(calls)).toEqual(expect.arrayContaining([expect.objectContaining({ page: 1, page_size: 50 })]));
    });
  });
});
