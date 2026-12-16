import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { FirewallsTab } from './FirewallsTab';
import { VendorsTab } from './VendorsTab';
import { ActionsTab } from './ActionsTab';
import { PoliciesTab } from './PoliciesTab';
import { responseApi } from '@/api/ops/response';
import { systemOpsApi } from '@/api/ops/system';
import { useAuthStore } from '@/stores/auth';
import type { EnvGate, UserOut } from '@/types/api';

vi.mock('@/api/ops/response', () => ({
  responseApi: {
    vendors: vi.fn(), firewalls: vi.fn(), createFirewall: vi.fn(), updateFirewall: vi.fn(), deleteFirewall: vi.fn(), testFirewall: vi.fn(),
    actions: vi.fn(), action: vi.fn(), actionLogs: vi.fn(), createAction: vi.fn(), approveAction: vi.fn(), rejectAction: vi.fn(),
    cancelAction: vi.fn(), retryAction: vi.fn(), rollbackAction: vi.fn(),
    policies: vi.fn(), policy: vi.fn(), createPolicy: vi.fn(), updatePolicy: vi.fn(), deletePolicy: vi.fn(), stats: vi.fn(),
  },
}));
vi.mock('@/api/ops/system', () => ({
  systemOpsApi: { info: vi.fn(), issueConfirmation: vi.fn() },
}));
vi.mock('@/stores/toast', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function gatesFor(env: boolean, setting: boolean) {
  const mk = (gate: string, envName: string, settingKey: string): EnvGate => ({
    gate, env_name: envName, env_enabled: env, setting_key: settingKey, setting_value: setting,
    effective: env && setting, required_for: gate, how_to_enable: '服务端步骤',
  });
  return {
    response_live_enabled: mk('response_live_enabled', 'NDR_RESPONSE_LIVE_ENABLED', 'response.live_enabled'),
    host_ops_enabled: mk('host_ops_enabled', 'NDR_HOST_OPS_ENABLED', 'host.ops_enabled'),
  };
}

function mockGates(env: boolean, setting: boolean) {
  vi.mocked(systemOpsApi.info).mockResolvedValue({ features: { env_gates: gatesFor(env, setting) } } as never);
}

const firewallRows = [
  {
    id: 1, name: '模拟设备 A', vendor: 'huawei_usg', model: null, adapter_type: 'rest', mode: 'simulated',
    base_url: 'https://10.0.0.20', host: null, port: 443, username: null, verify_tls: true, timeout_seconds: 10,
    device_group: null, enabled: true, has_password: false, has_api_key: false, last_test_at: null,
    last_test_status: null, last_test_message: null, field_mapping: {}, command_templates: {},
  },
  {
    id: 2, name: '实时设备 B', vendor: 'h3c', model: null, adapter_type: 'rest', mode: 'live',
    base_url: 'https://10.0.0.30', host: null, port: 443, username: null, verify_tls: true, timeout_seconds: 10,
    device_group: null, enabled: true, has_password: false, has_api_key: false, last_test_at: null,
    last_test_status: null, last_test_message: null, field_mapping: {}, command_templates: {},
  },
];
const policyRows = [
  { id: 1, name: '绑定实时策略', description: null, enabled: true, mode: 'approval', action_type: 'block_ip', device_id: 2, firewall_device_id: null, dry_run: false, priority: 100, conditions: { operator: 'and', items: [] }, updated_at: null },
];
function page<T>(items: T[]) { return { items, total: items.length, page: 1, page_size: 20, pages: 1 }; }
function emptyPage() { return { items: [], total: 0, page: 1, page_size: 20, pages: 1 }; }

function mockLists() {
  vi.mocked(responseApi.vendors).mockResolvedValue({ items: [
    { vendor: 'huawei_usg', display_name: '华为 USG', adapter_type: 'rest', default_port: 443, live_supported: true, supported_actions: ['block_ip', 'unblock_ip'], capabilities: {} },
    { vendor: 'h3c', display_name: '华三 H3C', adapter_type: 'rest', default_port: 443, live_supported: true, supported_actions: ['block_ip'], capabilities: {} },
  ] } as never);
  vi.mocked(responseApi.firewalls).mockResolvedValue(page(firewallRows) as never);
  vi.mocked(responseApi.policies).mockResolvedValue(page(policyRows) as never);
  vi.mocked(responseApi.actions).mockResolvedValue(emptyPage() as never);
}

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

function optionByValue(root: HTMLElement, value: string): HTMLOptionElement {
  const opt = Array.from(root.querySelectorAll('option')).find((o) => o.value === value);
  if (!opt) throw new Error(`未找到选项 ${value}`);
  return opt as HTMLOptionElement;
}
function selectOf(opt: HTMLOptionElement): HTMLSelectElement {
  const sel = opt.closest('select');
  if (!sel) throw new Error('未找到 select');
  return sel as HTMLSelectElement;
}

beforeEach(() => {
  Object.values(responseApi).forEach((fn) => { if (typeof fn === 'function') vi.mocked(fn).mockReset(); });
  vi.mocked(systemOpsApi.info).mockReset();
  vi.mocked(systemOpsApi.issueConfirmation).mockReset();
  mockLists();
  mockGates(false, false);
  useAuthStore.setState({ user: admin });
});
afterEach(() => cleanup());

describe('t70 响应处置环境门控', () => {
  it('VendorsTab：门控未生效显示指引，已生效替换为状态说明且支持动作计数正确', async () => {
    render(wrap(<VendorsTab onPickVendor={() => {}} />));
    expect(await screen.findByTestId('response-vendors-grid')).toBeTruthy();
    expect(screen.getByTestId('vendors-env-gate-guide').textContent).toContain('NDR_RESPONSE_LIVE_ENABLED');
    expect(screen.getByTestId('response-vendor-huawei_usg').textContent).toContain('支持动作（2）');
    expect(screen.getByTestId('response-vendor-huawei_usg').textContent).toContain('封禁 IP');
    cleanUpAndRerender();
    mockGates(true, true);
    render(wrap(<VendorsTab onPickVendor={() => {}} />));
    expect(await screen.findByText(/实时联动双门控已生效/)).toBeTruthy();
    expect(screen.queryByTestId('vendors-env-gate-guide')).toBeNull();
  });

  it('FirewallsTab：门控未生效时禁用 live 选项并阻止保存，模拟设备不受影响', async () => {
    render(wrap(<FirewallsTab />));
    expect(await screen.findByText('模拟设备 A')).toBeTruthy();
    expect(screen.getByTestId('firewalls-env-gate-guide').textContent).toContain('NDR_RESPONSE_LIVE_ENABLED');
    fireEvent.click(screen.getByRole('button', { name: /新建设备/ }));
    const dialog = await screen.findByRole('dialog');
    const liveOpt = optionByValue(dialog, 'live');
    const simOpt = optionByValue(dialog, 'simulated');
    expect(liveOpt.disabled).toBe(true);
    expect(liveOpt.textContent).toContain('需先启用双门控');
    expect(simOpt.disabled).toBe(false);
    expect(within(dialog).queryByTestId('firewalls-modal-env-gate-guide')).toBeNull();
    fireEvent.change(selectOf(liveOpt), { target: { value: 'live' } });
    expect(within(dialog).getByTestId('firewalls-modal-env-gate-guide')).toBeTruthy();
    expect(within(dialog).getByTestId('firewall-live-blocked-note')).toBeTruthy();
    expect((within(dialog).getByRole('button', { name: '创建设备' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('FirewallsTab：门控生效后 live 可编辑，保存遇 409 LIVE_MODE_DISABLED 转友好引导并保留表单', async () => {
    mockGates(true, true);
    vi.mocked(responseApi.createFirewall).mockRejectedValue(Object.assign(new Error('实时响应未启用：需同时设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置 response.live_enabled=true'), {
      code: 'LIVE_MODE_DISABLED', status: 409, details: { reason: 'live_disabled' },
    }));
    render(wrap(<FirewallsTab />));
    await screen.findByText('模拟设备 A');
    expect(screen.queryByTestId('firewalls-env-gate-guide')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /新建设备/ }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByTestId('firewalls-modal-env-gate-guide')).toBeNull();
    const liveOpt = optionByValue(dialog, 'live');
    expect(liveOpt.disabled).toBe(false);
    fireEvent.change(selectOf(liveOpt), { target: { value: 'live' } });
    expect(dialog.textContent).toContain('双门控已生效');
    const nameInput = within(dialog).getByPlaceholderText('例如 边界华为 USG-01') as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: '卡点创建的实时设备' } });
    fireEvent.change(within(dialog).getByPlaceholderText('https://10.0.0.1'), { target: { value: 'https://10.0.0.99' } });
    const createBtn = within(dialog).getByRole('button', { name: '创建设备' }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(false);
    fireEvent.click(createBtn);
    expect(await within(dialog).findByTestId('firewalls-env-gate-409')).toBeTruthy();
    expect(dialog.textContent).toContain('服务端返回门控未启用（LIVE_MODE_DISABLED）');
    expect(nameInput.value).toBe('卡点创建的实时设备');
    expect(vi.mocked(responseApi.createFirewall)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(responseApi.createFirewall).mock.calls[0][0]).toMatchObject({ name: '卡点创建的实时设备', mode: 'live' });
  });

  it('ActionsTab：门控未生效时禁用 live 设备/主机动作/绑定实时设备的策略，并显示指示', async () => {
    render(wrap(<ActionsTab />));
    await screen.findByText('暂无响应动作');
    fireEvent.click(screen.getAllByRole('button', { name: /新建动作/ })[0]);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByTestId('actions-live-gate-guide')).toBeTruthy();
    const liveDevice = optionByValue(dialog, '2');
    expect(liveDevice.disabled).toBe(true);
    expect(liveDevice.textContent).toContain('实时 · 双门控未生效，已禁用');
    expect(optionByValue(dialog, '1').disabled).toBe(false);
    const hostOpt = optionByValue(dialog, 'isolate_host');
    expect(hostOpt.disabled).toBe(true);
    expect(hostOpt.textContent).toContain('需启用主机运维双门控');
    expect(optionByValue(dialog, 'restore_host').disabled).toBe(true);
    const policyOpt = Array.from(dialog.querySelectorAll('option')).find((o) => o.textContent?.includes('绑定实时设备')) as HTMLOptionElement | undefined;
    expect(policyOpt).toBeTruthy();
    expect(policyOpt!.disabled).toBe(true);
    expect(policyOpt!.textContent).toContain('绑定实时设备，双门控未生效');
    const execSelect = selectOf(Array.from(dialog.querySelectorAll('option')).find((o) => o.textContent === '按设备 / 策略模式') as HTMLOptionElement);
    fireEvent.change(execSelect, { target: { value: 'false' } });
    fireEvent.change(selectOf(liveDevice), { target: { value: '2' } });
    expect(within(dialog).getByTestId('action-live-blocked-note')).toBeTruthy();
    const createBtn = within(dialog).getByRole('button', { name: '创建动作' }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(true);
    fireEvent.change(selectOf(hostOpt), { target: { value: 'isolate_host' } });
    expect(within(dialog).getByTestId('actions-host-gate-guide').textContent).toContain('NDR_HOST_OPS_ENABLED');
    expect(within(dialog).getByTestId('action-host-blocked-note')).toBeTruthy();
    expect(createBtn.disabled).toBe(true);
    expect(vi.mocked(responseApi.createAction)).not.toHaveBeenCalled();
  });

  it('ActionsTab：双门控生效时创建动作遇 409 转友好引导并保留已填目标值', async () => {
    mockGates(true, true);
    vi.mocked(responseApi.createAction).mockRejectedValue(Object.assign(new Error('实时响应未启用：需同时设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置 response.live_enabled=true'), {
      code: 'LIVE_MODE_DISABLED', status: 409, details: { reason: 'live_disabled' },
    }));
    render(wrap(<ActionsTab />));
    await screen.findByText('暂无响应动作');
    fireEvent.click(screen.getAllByRole('button', { name: /新建动作/ })[0]);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByTestId('actions-live-gate-guide')).toBeNull();
    const targetInput = dialog.querySelector('input.font-mono') as HTMLInputElement;
    expect(targetInput).toBeTruthy();
    fireEvent.change(targetInput, { target: { value: '10.70.0.9' } });
    const createBtn = within(dialog).getByRole('button', { name: '创建动作' }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(false);
    fireEvent.click(createBtn);
    expect(await within(dialog).findByTestId('actions-env-gate-409')).toBeTruthy();
    expect(dialog.textContent).toContain('服务端返回门控未启用（LIVE_MODE_DISABLED）');
    expect(targetInput.value).toBe('10.70.0.9');
    expect(vi.mocked(responseApi.createAction)).toHaveBeenCalledTimes(1);
  });

  it('PoliciesTab：门控未生效时禁用 live 设备/主机动作并阻止绑定实时设备的策略保存', async () => {
    render(wrap(<PoliciesTab />));
    await screen.findByText('绑定实时策略');
    fireEvent.click(screen.getAllByRole('button', { name: /新建策略/ })[0]);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByTestId('policies-live-gate-guide')).toBeTruthy();
    const liveDevice = optionByValue(dialog, '2');
    expect(liveDevice.disabled).toBe(true);
    expect(liveDevice.textContent).toContain('实时 · 双门控未生效，已禁用');
    const simDevice = optionByValue(dialog, '1');
    expect(simDevice.disabled).toBe(false);
    const hostOpt = optionByValue(dialog, 'isolate_host');
    expect(hostOpt.disabled).toBe(true);
    expect(hostOpt.textContent).toContain('需启用主机运维双门控');
    const saveBtn = within(dialog).getByRole('button', { name: '创建策略' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(false);
    fireEvent.change(selectOf(liveDevice), { target: { value: '2' } });
    expect(within(dialog).getByTestId('policy-live-blocked-note')).toBeTruthy();
    expect(saveBtn.disabled).toBe(true);
    fireEvent.change(selectOf(hostOpt), { target: { value: 'isolate_host' } });
    expect(within(dialog).getByTestId('policies-host-gate-guide').textContent).toContain('NDR_HOST_OPS_ENABLED');
    expect(within(dialog).getByTestId('policy-host-blocked-note')).toBeTruthy();
    expect(saveBtn.disabled).toBe(true);
    expect(vi.mocked(responseApi.createPolicy)).not.toHaveBeenCalled();
  });

  it('PoliciesTab：双门控生效后保存遇 409 LIVE_MODE_DISABLED 展示友好引导并保留名称', async () => {
    mockGates(true, true);
    const liveFirst = [firewallRows[1], firewallRows[0]];
    vi.mocked(responseApi.firewalls).mockResolvedValue(page(liveFirst) as never);
    vi.mocked(responseApi.createPolicy).mockRejectedValue(Object.assign(new Error('实时响应未启用：需同时设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置 response.live_enabled=true'), {
      code: 'LIVE_MODE_DISABLED', status: 409, details: { reason: 'live_disabled' },
    }));
    render(wrap(<PoliciesTab />));
    await screen.findByText('绑定实时策略');
    fireEvent.click(screen.getAllByRole('button', { name: /新建策略/ })[0]);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByTestId('policies-live-gate-guide')).toBeNull();
    const nameInput = within(dialog).getByPlaceholderText('例如 高危告警自动封禁源 IP') as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: '卡点实时策略' } });
    const saveBtn = within(dialog).getByRole('button', { name: '创建策略' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(false);
    fireEvent.click(saveBtn);
    expect(await within(dialog).findByTestId('policies-env-gate-409')).toBeTruthy();
    expect(dialog.textContent).toContain('服务端返回门控未启用（LIVE_MODE_DISABLED）');
    expect(nameInput.value).toBe('卡点实时策略');
    expect(vi.mocked(responseApi.createPolicy)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(responseApi.createPolicy).mock.calls[0][0]).toMatchObject({ name: '卡点实时策略', device_id: 2, mode: 'approval' });
  });
});

function cleanUpAndRerender() {
  cleanup();
  useAuthStore.setState({ user: admin });
}