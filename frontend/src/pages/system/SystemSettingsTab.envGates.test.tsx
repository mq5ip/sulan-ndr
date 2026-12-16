import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import SystemSettingsTab from './SystemSettingsTab';
import { systemOpsApi } from '@/api/ops/system';
import { useAuthStore } from '@/stores/auth';
import type { EnvGate, SettingListResponse, UserOut } from '@/types/api';

vi.mock('@/api/ops/system', () => ({
  systemOpsApi: { settings: vi.fn(), updateSettings: vi.fn(), info: vi.fn() },
}));
vi.mock('@/stores/toast', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function gate(over: Partial<EnvGate> = {}): EnvGate {
  return {
    gate: 'response_live_enabled',
    env_name: 'NDR_RESPONSE_LIVE_ENABLED',
    env_enabled: false,
    setting_key: 'response.live_enabled',
    setting_value: false,
    effective: false,
    required_for: '真实响应（响应动作真实执行与防火墙 real 模式）',
    how_to_enable: '1) 设置环境变量；2) 重启服务；3) 在系统设置中开启并保存。',
    error_code: 'LIVE_MODE_DISABLED',
    error_message: '真实响应功能未启用（需要环境变量 NDR_RESPONSE_LIVE_ENABLED=true）',
    ...over,
  };
}

function makeList(g: EnvGate): SettingListResponse {
  return {
    items: [
      {
        key: 'response.live_enabled', value: false, type: 'bool', category: 'response',
        description: '允许真实响应与防火墙实时联动', env_gate: 'response_live_enabled',
      },
      {
        key: 'response.max_actions', value: 10, type: 'int', category: 'response',
        description: '单次响应动作上限', min: 1, max: 100,
      },
    ],
    total: 2,
    categories: ['site', 'response'],
    env_gates: { response_live_enabled: g },
  } as unknown as SettingListResponse;
}

function wrap() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return (
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/system?tab=settings&category=response']}>
          <SystemSettingsTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>
  );
}

function saveBtn(): HTMLButtonElement {
  return screen.getByRole('button', { name: '保存变更' }) as HTMLButtonElement;
}

beforeEach(() => {
  vi.mocked(systemOpsApi.settings).mockReset();
  vi.mocked(systemOpsApi.updateSettings).mockReset();
  vi.mocked(systemOpsApi.info).mockReset();
  useAuthStore.setState({ user: admin });
});

afterEach(() => cleanup());

describe('SystemSettingsTab 环境门控', () => {
  it('env 关闭时锁定受门控项、显示指引与 aria 关联，其他设置可保存且 payload 不含锁定键', async () => {
    vi.mocked(systemOpsApi.settings).mockResolvedValue(makeList(gate()));
    vi.mocked(systemOpsApi.updateSettings).mockResolvedValue({ updated: 1 });
    render(wrap());
    const row = await screen.findByTestId('setting-row-response.live_enabled');
    expect(screen.getByTestId('settings-env-gate-guide-response_live_enabled')).toBeTruthy();
    expect(within(row).getByText('环境门控 · 未启用')).toBeTruthy();
    expect(within(row).getByTestId('setting-gate-note-response.live_enabled').textContent).toContain('NDR_RESPONSE_LIVE_ENABLED=true');
    const sw = within(row).getByRole('switch') as HTMLButtonElement;
    expect(sw.disabled).toBe(true);
    expect(sw.getAttribute('aria-checked')).toBe('false');
    expect(sw.getAttribute('aria-describedby')).toBe('setting-gate-note-response.live_enabled');
    fireEvent.click(sw);
    expect(screen.getByText('未修改')).toBeTruthy();
    expect(saveBtn().disabled).toBe(true);
    const otherRow = screen.getByTestId('setting-row-response.max_actions');
    const num = within(otherRow).getByLabelText('单次响应动作上限') as HTMLInputElement;
    fireEvent.change(num, { target: { value: '25' } });
    expect(await screen.findByText('已修改 1 项')).toBeTruthy();
    expect(saveBtn().disabled).toBe(false);
    fireEvent.click(saveBtn());
    await waitFor(() => expect(systemOpsApi.updateSettings).toHaveBeenCalledTimes(1));
    expect(systemOpsApi.updateSettings).toHaveBeenCalledWith([{ key: 'response.max_actions', value: 25 }]);
    await waitFor(() => expect(screen.getByText('未修改')).toBeTruthy());
  });

  it('env 开启而设置未开启时允许编辑并提示双门控待生效；刷新门控后解除锁定', async () => {
    vi.mocked(systemOpsApi.settings)
      .mockResolvedValueOnce(makeList(gate()))
      .mockResolvedValue(makeList(gate({ env_enabled: true, setting_value: false, effective: false })));
    render(wrap());
    const guide = await screen.findByTestId('settings-env-gate-guide-response_live_enabled');
    const row = screen.getByTestId('setting-row-response.live_enabled');
    expect((within(row).getByRole('switch') as HTMLButtonElement).disabled).toBe(true);
    expect(guide.textContent).toContain('未启用');
    fireEvent.click(screen.getByTestId('settings-env-gate-guide-response_live_enabled-refresh'));
    await waitFor(() => expect((within(screen.getByTestId('setting-row-response.live_enabled')).getByRole('switch') as HTMLButtonElement).disabled).toBe(false));
    const unlocked = screen.getByTestId('setting-row-response.live_enabled');
    expect(within(unlocked).getByText('双门控待生效')).toBeTruthy();
    expect(within(unlocked).getByTestId('setting-gate-note-response.live_enabled').textContent).toContain('可正常修改并保存');
    expect(screen.getByTestId('settings-env-gate-guide-response_live_enabled').textContent).toContain('设置项 response.live_enabled：未开启');
  });

  it('env 开启时可编辑并保存；409 LIVE_MODE_DISABLED 转为友好引导、保留草稿并重取门控', async () => {
    const g = gate({ env_enabled: true, setting_value: false, effective: false });
    vi.mocked(systemOpsApi.settings).mockResolvedValue(makeList(g));
    const conflict = Object.assign(new Error('实时响应未启用：需同时设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置 response.live_enabled=true'), {
      code: 'LIVE_MODE_DISABLED', status: 409, details: { reason: 'live_disabled' },
    });
    vi.mocked(systemOpsApi.updateSettings)
      .mockRejectedValueOnce(conflict)
      .mockResolvedValueOnce({ updated: 1 });
    render(wrap());
    const row = await screen.findByTestId('setting-row-response.live_enabled');
    const sw = within(row).getByRole('switch') as HTMLButtonElement;
    expect(sw.disabled).toBe(false);
    expect(within(row).getByText('双门控待生效')).toBeTruthy();
    fireEvent.click(sw);
    expect(await screen.findByText('已修改 1 项')).toBeTruthy();
    expect(sw.getAttribute('aria-checked')).toBe('true');
    const beforeCalls = vi.mocked(systemOpsApi.settings).mock.calls.length;
    fireEvent.click(saveBtn());
    await waitFor(() => expect(systemOpsApi.updateSettings).toHaveBeenCalledWith([{ key: 'response.live_enabled', value: true }]));
    const panel = await screen.findByTestId('settings-env-gate-409');
    expect(panel.getAttribute('role')).toBe('alert');
    expect(panel.textContent).toContain('服务端返回门控未启用（LIVE_MODE_DISABLED）');
    expect(panel.textContent).toContain('NDR_RESPONSE_LIVE_ENABLED=true');
    expect(screen.queryByText(/^保存失败：/)).toBeNull();
    await waitFor(() => expect(vi.mocked(systemOpsApi.settings).mock.calls.length).toBeGreaterThan(beforeCalls));
    const still = screen.getByTestId('setting-row-response.live_enabled');
    expect(within(still).getByText('已修改')).toBeTruthy();
    expect((within(still).getByRole('switch') as HTMLButtonElement).getAttribute('aria-checked')).toBe('true');
    fireEvent.click(saveBtn());
    await waitFor(() => expect(systemOpsApi.updateSettings).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByTestId('settings-env-gate-409')).toBeNull());
    expect(screen.getByText('未修改')).toBeTruthy();
  });

  it('双门控已生效时不再显示锁定指引并标记已生效', async () => {
    vi.mocked(systemOpsApi.settings).mockResolvedValue(makeList(gate({ env_enabled: true, setting_value: true, effective: true })));
    render(wrap());
    const row = await screen.findByTestId('setting-row-response.live_enabled');
    expect(within(row).getByText('双门控已生效')).toBeTruthy();
    expect((within(row).getByRole('switch') as HTMLButtonElement).disabled).toBe(false);
    expect(screen.queryByTestId('settings-env-gate-guide-response_live_enabled')).toBeNull();
    expect(screen.queryByTestId('setting-gate-note-response.live_enabled')).toBeNull();
  });

  it('非门控保存错误仍显示普通保存失败横幅且不显示门控引导', async () => {
    vi.mocked(systemOpsApi.settings).mockResolvedValue(makeList(gate({ env_enabled: true })));
    vi.mocked(systemOpsApi.updateSettings).mockRejectedValue(Object.assign(new Error('内部错误，请稍后重试'), {
      code: 'INTERNAL_ERROR', status: 500,
    }));
    render(wrap());
    const row = await screen.findByTestId('setting-row-response.live_enabled');
    fireEvent.click(within(row).getByRole('switch'));
    await screen.findByText('已修改 1 项');
    fireEvent.click(saveBtn());
    expect(await screen.findByText(/保存失败：/)).toBeTruthy();
    expect(screen.queryByTestId('settings-env-gate-409')).toBeNull();
    expect(within(screen.getByTestId('setting-row-response.live_enabled')).getByText('已修改')).toBeTruthy();
  });

  it('env_gate 指针存在但 env_gates 数据缺失时保守锁定并禁止保存该键', async () => {
    const list = makeList(gate());
    delete (list as unknown as { env_gates?: unknown }).env_gates;
    vi.mocked(systemOpsApi.settings).mockResolvedValue(list);
    render(wrap());
    const row = await screen.findByTestId('setting-row-response.live_enabled');
    expect(within(row).getByText('环境门控 · 未启用')).toBeTruthy();
    expect((within(row).getByRole('switch') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('settings-env-gate-guide-response_live_enabled').textContent).toContain('读取中');
  });
});