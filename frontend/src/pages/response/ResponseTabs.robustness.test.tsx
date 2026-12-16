import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { FirewallsTab } from './FirewallsTab';
import { VendorsTab } from './VendorsTab';
import { responseApi } from '@/api/ops/response';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/response', () => ({
  responseApi: {
    vendors: vi.fn(),
    firewalls: vi.fn(),
    createFirewall: vi.fn(),
    updateFirewall: vi.fn(),
    deleteFirewall: vi.fn(),
    testFirewall: vi.fn(),
  },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function wrap(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return (
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>
  );
}

beforeEach(() => {
  Object.values(responseApi).forEach((fn) => {
    if (typeof fn === 'function') vi.mocked(fn).mockReset();
  });
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('响应处置厂商/设备字段缺失兜底', () => {
  it('VendorsTab：supported_actions 混入非字符串/缺失时过滤，空能力回落完整动作默认集', async () => {
    vi.mocked(responseApi.vendors).mockResolvedValue({
      items: [
        {
          vendor: 'huawei_usg', display_name: '华为 USG', adapter_type: 'rest', default_port: 443,
          live_supported: true, verified_on_device: false, preset_version: '2026.12',
          supported_actions: ['block_ip', null, { bad: 1 }, 123, '  '],
          unsupported_actions: 'bad',
          config_fields: null,
          capabilities: { auth_fields: undefined, supported_actions: undefined, field_mapping: null },
        },
        {
          vendor: 'h3c', display_name: '华三 H3C', adapter_type: 'rest', default_port: 443,
          supported_actions: undefined,
          capabilities: {},
        },
      ],
    } as never);
    render(wrap(<VendorsTab onPickVendor={() => {}} />));
    expect(await screen.findByTestId('response-vendors-grid')).toBeTruthy();
    const huawei = screen.getByTestId('response-vendor-huawei_usg');
    expect(huawei.textContent).toContain('封禁 IP');
    expect(huawei.textContent).toContain('支持动作（2）');
    const h3c = screen.getByTestId('response-vendor-h3c');
    expect(h3c.textContent).toContain('支持动作（9）');
    expect(h3c.textContent).toContain('封禁 IP');
    expect(h3c.textContent).not.toContain('不支持动作');
  });

  it('FirewallsTab：编辑设备时 field_mapping 为数组、command_templates 为 null 仍安全打开弹窗', async () => {
    vi.mocked(responseApi.vendors).mockResolvedValue({ items: [] } as never);
    vi.mocked(responseApi.firewalls).mockResolvedValue({
      items: [{
        id: 41, name: '坏映射设备', vendor: 'huawei_usg', model: null, adapter_type: 'rest',
        mode: 'simulated', base_url: null, host: null, port: 443, username: null,
        verify_tls: true, timeout_seconds: 10, device_group: null, enabled: true,
        has_password: false, has_api_key: false, last_test_at: null, last_test_status: null,
        last_test_message: null, field_mapping: [1, 2], command_templates: null,
      }],
      total: 1, page: 1, page_size: 20, pages: 1,
    } as never);
    render(wrap(<FirewallsTab />));
    expect(await screen.findByText('坏映射设备')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '编辑' }));
    await waitFor(() => expect(screen.getByText(/编辑响应设备 · 坏映射设备/)).toBeTruthy());
    const textareas = Array.from(document.querySelectorAll('textarea')) as HTMLTextAreaElement[];
    expect(textareas.length).toBeGreaterThanOrEqual(2);
    expect(textareas[0].value).toBe('');
    expect(textareas[1].value).toBe('');
  });
});
