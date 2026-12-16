import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { SignatureUpgradeTab } from './SignatureUpgradeTab';
import { signaturesApi } from '@/api/ops/signatures';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/signatures', () => ({
  signaturesApi: {
    status: vi.fn(),
    upgradeSummary: vi.fn(),
    packages: vi.fn(),
    packageDetail: vi.fn(),
    sources: vi.fn(),
    upgradeHistory: vi.fn(),
    upgradeHistoryDetail: vi.fn(),
    updateSource: vi.fn(),
    createSource: vi.fn(),
    testSource: vi.fn(),
    checkUpgrade: vi.fn(),
    restoreBuiltin: vi.fn(),
    activate: vi.fn(),
    rollback: vi.fn(),
    removePackage: vi.fn(),
    runUpgrade: vi.fn(),
    importPackage: vi.fn(),
    exportPackage: vi.fn(),
    deleteSource: vi.fn(),
  },
}));
vi.mock('@/api/ops/system', () => ({ systemOpsApi: { updateSettings: vi.fn() } }));
vi.mock('@/stores/toast', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const builtinSource = {
  id: 1, name: '内置升级源', kind: 'all', url: 'https://builtin.example/manifest.json',
  is_builtin: true, builtin_key: 'default', enabled: true, auto_update: false, interval_minutes: 360,
  auth_type: 'none', verify_tls: true, has_auth_token: false,
};

function emptyPage() {
  return { items: [], total: 0, page: 1, page_size: 20, pages: 1 };
}

function renderTab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <SignatureUpgradeTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(signaturesApi.status).mockReset().mockResolvedValue({ auto_enabled: false, interval_minutes: 360 } as never);
  vi.mocked(signaturesApi.upgradeSummary).mockReset().mockResolvedValue({
    ok: true, status: 'no_sources', can_upgrade: false,
    builtin_source_count: 1, custom_source_count: 0, source_count: 1, enabled_source_count: 1, auto_source_count: 0,
    auto_enabled: false, interval_minutes: 360, message: '未配置可用升级源',
  } as never);
  vi.mocked(signaturesApi.packages).mockReset().mockResolvedValue(emptyPage() as never);
  vi.mocked(signaturesApi.sources).mockReset().mockResolvedValue({ items: [builtinSource], total: 1, page: 1, page_size: 100, pages: 1 } as never);
  vi.mocked(signaturesApi.upgradeHistory).mockReset().mockResolvedValue(emptyPage() as never);
  vi.mocked(signaturesApi.updateSource).mockReset().mockResolvedValue({ ...builtinSource, interval_minutes: 720 } as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('SignatureUpgradeTab 内置升级源展示', () => {
  it('summary 识别内置源，不再提示未配置升级源；来源行展示内置源且不提供删除', async () => {
    renderTab();
    expect(await screen.findByText('内置升级源已就绪')).toBeTruthy();
    await screen.findByText('内置升级源');
    const summary = screen.getByTestId('sig-upgrade-summary');
    expect(summary.textContent).toContain('内置升级源已就绪');
    expect(summary.textContent).toContain('安装包已内置升级源（不可删除）');
    expect(summary.textContent).not.toContain('未配置可用的升级源');
    expect(await screen.findByText('内置升级源')).toBeTruthy();
    expect(screen.getByText('内置源')).toBeTruthy();
    expect(screen.getByText('https://builtin.example/manifest.json')).toBeTruthy();
    expect(screen.getByText('编辑')).toBeTruthy();
    expect(screen.queryByText('删除')).toBeNull();
  });

  it('编辑内置源：只允许改启用/自动/间隔，地址等字段锁定，保存仅提交三字段', async () => {
    renderTab();
    await screen.findByText('内置升级源');
    fireEvent.click(screen.getByText('编辑'));
    expect(await screen.findByText('编辑内置升级源 · 内置升级源')).toBeTruthy();
    expect(screen.getByTestId('source-builtin-lock-note')).toBeTruthy();
    for (const id of ['src-name', 'src-kind', 'src-url', 'src-mirror', 'src-auth', 'src-proxy']) {
      expect((document.querySelector('#' + id) as HTMLInputElement | HTMLSelectElement).disabled).toBe(true);
    }
    const interval = document.querySelector('#src-interval') as HTMLInputElement;
    expect(interval.disabled).toBe(false);
    fireEvent.change(interval, { target: { value: '720' } });
    fireEvent.click(screen.getByText('保存修改'));
    await waitFor(() => expect(vi.mocked(signaturesApi.updateSource)).toHaveBeenCalledWith(1, {
      enabled: true, auto_update: false, interval_minutes: 720,
    }));
    expect(vi.mocked(signaturesApi.deleteSource)).not.toHaveBeenCalled();
  });
});