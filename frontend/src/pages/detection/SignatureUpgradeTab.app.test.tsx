import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { SignatureUpgradeTab } from './SignatureUpgradeTab';
import { signaturesApi } from '@/api/ops/signatures';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/signatures', () => ({
  signaturesApi: {
    status: vi.fn(), upgradeSummary: vi.fn(), packages: vi.fn(), packageDetail: vi.fn(), sources: vi.fn(),
    upgradeHistory: vi.fn(), upgradeHistoryDetail: vi.fn(), updateSource: vi.fn(), createSource: vi.fn(),
    testSource: vi.fn(), checkUpgrade: vi.fn(), restoreBuiltin: vi.fn(), activate: vi.fn(), rollback: vi.fn(),
    removePackage: vi.fn(), runUpgrade: vi.fn(), importPackage: vi.fn(), exportPackage: vi.fn(), deleteSource: vi.fn(),
  },
}));
vi.mock('@/api/ops/system', () => ({ systemOpsApi: { updateSettings: vi.fn() } }));
vi.mock('@/stores/toast', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};
const appBuiltin = {
  kind: 'app', version: '1.0.0-builtin', rule_count: 93, checksum_sha256: 'e222a439', description: '应用指纹内置离线库',
  available: true, active: true, status: 'active', installed: true,
};
const appSource = {
  id: 2, name: 'Abuse.ch JA3 应用指纹', kind: 'app', url: 'https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv',
  is_builtin: true, builtin_key: 'abusech_ja3_app', enabled: true, auto_update: false, interval_minutes: 360,
  auth_type: 'none', verify_tls: true, has_auth_token: false,
};
const appPackage = {
  id: 7, kind: 'app', version: '1.0.0-builtin', checksum_sha256: 'e222a439', status: 'active', source: 'builtin',
  notes: '应用指纹内置离线库', rule_count: 93, imported_by: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z', activated_at: '2026-12-15T00:00:00Z',
};
const status = {
  auto_enabled: false, interval_minutes: 360,
  ids: { version: '1.0.0-builtin', package_id: 1, rule_count: 20, activated_at: '2026-12-15T00:00:00Z' },
  av: { version: '1.0.0-builtin', package_id: 2, rule_count: 30, activated_at: '2026-12-15T00:00:00Z' },
  app: { version: '1.0.0-builtin', package_id: 7, rule_count: 93, activated_at: '2026-12-15T00:00:00Z' },
  builtin: {
    ips: { ...appBuiltin, kind: 'ips', rule_count: 20, description: 'IPS 内置离线库' },
    av: { ...appBuiltin, kind: 'av', rule_count: 30, description: 'AV 内置离线库' },
    app: appBuiltin,
  },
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
  vi.clearAllMocks();
  vi.mocked(signaturesApi.status).mockReset().mockResolvedValue(status as never);
  vi.mocked(signaturesApi.upgradeSummary).mockReset().mockResolvedValue({
    ok: true, status: 'ok', can_upgrade: true, builtin_source_count: 1, custom_source_count: 0, source_count: 1,
    enabled_source_count: 1, auto_source_count: 1, auto_enabled: false, interval_minutes: 360, message: '升级源可用',
    builtin: { ips: status.builtin.ips, av: status.builtin.av, app: appBuiltin }, sources: [appSource],
  } as never);
  vi.mocked(signaturesApi.packages).mockReset().mockResolvedValue(emptyPage() as never);
  vi.mocked(signaturesApi.sources).mockReset().mockResolvedValue({ items: [appSource], total: 1, page: 1, page_size: 100, pages: 1 } as never);
  vi.mocked(signaturesApi.upgradeHistory).mockReset().mockResolvedValue(emptyPage() as never);
  vi.mocked(signaturesApi.upgradeHistoryDetail).mockReset().mockResolvedValue({ id: 99, kind: 'app', action: 'download', status: 'running', detail: {}, steps: [] } as never);
  vi.mocked(signaturesApi.runUpgrade).mockReset().mockResolvedValue({ history_id: 99 } as never);
  vi.mocked(signaturesApi.rollback).mockReset().mockResolvedValue({} as never);
  vi.mocked(signaturesApi.createSource).mockReset().mockResolvedValue({ ...appSource, id: 8, name: 'JA3 应用升级源', is_builtin: false } as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('SignatureUpgradeTab 应用特征升级链路', () => {
  it('展示应用特征库版本/规则数与内置状态卡', async () => {
    renderTab();
    const card = await screen.findByTestId('sig-kind-state-app');
    expect(card.textContent).toContain('1.0.0-builtin');
    expect(card.textContent).toContain('93');
    const builtin = await screen.findByTestId('sig-builtin-state-app');
    expect(builtin.textContent).toContain('应用指纹内置离线库');
    expect(screen.getByTestId('sig-kind-state-ips')).toBeTruthy();
    expect(screen.getByTestId('sig-kind-state-av')).toBeTruthy();
  });

  it('应用特征库状态卡立即升级以 kind=app 发起升级并只展示 app 升级源', async () => {
    renderTab();
    const card = (await screen.findByTestId('sig-kind-state-app'));
    const section = card.closest('section') as HTMLElement;
    expect(within(section).getByText('应用特征库')).toBeTruthy();
    fireEvent.click(within(section).getByText('立即升级'));
    expect(await screen.findByText('立即升级特征库')).toBeTruthy();
    await waitFor(() => expect((document.querySelector('#up-kind') as HTMLSelectElement).value).toBe('app'));
    const sourceSelect = document.querySelector('#up-source') as HTMLSelectElement;
    expect(Array.from(sourceSelect.options).map((o) => o.value)).toContain('2');
    fireEvent.click(screen.getByText('开始升级'));
    await waitFor(() => expect(signaturesApi.runUpgrade).toHaveBeenCalledWith({ kind: 'app' }));
  });

  it('离线包列表把应用特征标记为 APP 且支持回滚当前生效应用特征包', async () => {
    vi.mocked(signaturesApi.packages).mockResolvedValue({ items: [appPackage], total: 1, page: 1, page_size: 20, pages: 1 } as never);
    renderTab();
    expect(await screen.findByText('APP')).toBeTruthy();
    fireEvent.click(await screen.findByText('回滚'));
    expect(await screen.findByText('回滚当前生效特征包？')).toBeTruthy();
    fireEvent.click(screen.getByText('回滚特征包'));
    await waitFor(() => expect(signaturesApi.rollback).toHaveBeenCalledWith(7));
  });

  it('升级源类型包含 app，可创建应用特征升级源', async () => {
    renderTab();
    await screen.findAllByText('Abuse.ch JA3 应用指纹');
    fireEvent.click(screen.getAllByText('新建升级源')[0]);
    expect(await screen.findByText('新建特征库升级源')).toBeTruthy();
    const kind = document.querySelector('#src-kind') as HTMLSelectElement;
    expect(Array.from(kind.options).map((o) => o.value)).toContain('app');
    fireEvent.change(document.querySelector('#src-name') as HTMLInputElement, { target: { value: 'JA3 应用升级源' } });
    fireEvent.change(kind, { target: { value: 'app' } });
    fireEvent.change(document.querySelector('#src-url') as HTMLInputElement, { target: { value: 'https://feeds.example/ja3.csv' } });
    fireEvent.click(screen.getByText('创建升级源'));
    await waitFor(() => expect(signaturesApi.createSource).toHaveBeenCalledWith({
      name: 'JA3 应用升级源', kind: 'app', url: 'https://feeds.example/ja3.csv', mirror_url: null,
      enabled: true, auto_update: false, interval_minutes: 1440, auth_type: 'none', proxy: null, verify_tls: true,
    }));
  });
});