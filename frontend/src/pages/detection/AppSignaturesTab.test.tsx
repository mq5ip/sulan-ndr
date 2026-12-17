import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { AppSignaturesTab } from './AppSignaturesTab';
import { detectionApi } from '@/api/ops/detection';
import { saveBlob } from '@/api/ops/download';
import { useAuthStore } from '@/stores/auth';
import type { AppSignature } from '@/types/ops';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/detection', () => ({
  detectionApi: {
    listAppSignatures: vi.fn(),
    getAppSignature: vi.fn(),
    createAppSignature: vi.fn(),
    updateAppSignature: vi.fn(),
    deleteAppSignature: vi.fn(),
    importAppSignatures: vi.fn(),
    exportAppSignatures: vi.fn(),
  },
}));
vi.mock('@/api/ops/download', () => ({ saveBlob: vi.fn() }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const builtin: AppSignature = {
  id: 1, app_id: 'app-0001', name: 'HTTP 通用', description: 'HTTP 服务指纹', category: 'web', protocol: 'http',
  severity: 'medium', enabled: true, confidence: 80, match: { protocols: ['http'], http_server_contains: ['nginx'] },
  tags: ['web'], is_builtin: true, source: 'builtin', version: 1,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};
const custom: AppSignature = {
  id: 2, app_id: 'app-100001', name: '自建管理台', description: '自建 Web 控制台', category: 'web', protocol: 'http',
  severity: 'low', enabled: true, confidence: 75,
  match: { protocols: ['http'], http_host_suffixes: ['console.example.internal'] },
  tags: ['custom'], is_builtin: false, source: 'custom', version: 1,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function renderTab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <AppSignaturesTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(detectionApi.listAppSignatures).mockResolvedValue({ items: [builtin, custom], total: 2, page: 1, page_size: 20, pages: 1 } as never);
  vi.mocked(detectionApi.getAppSignature).mockResolvedValue(builtin as never);
  vi.mocked(detectionApi.updateAppSignature).mockResolvedValue({ ...builtin, severity: 'high', confidence: 93 } as never);
  vi.mocked(detectionApi.createAppSignature).mockResolvedValue({ ...custom, id: 3, app_id: 'app-100003' } as never);
  vi.mocked(detectionApi.deleteAppSignature).mockResolvedValue(undefined as never);
  vi.mocked(detectionApi.exportAppSignatures).mockResolvedValue({ items: [builtin, custom], total: 2 } as never);
  vi.mocked(detectionApi.importAppSignatures).mockResolvedValue({ total: 1, created: 1, updated: 0, skipped: 0, failed: 0, errors: [] } as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('AppSignaturesTab 应用特征管理', () => {
  it('展示内置与自定义应用特征、匹配条件；内置只读仅显示调整入口且不可删除', async () => {
    renderTab();
    expect(await screen.findByText('HTTP 通用')).toBeTruthy();
    const builtinRow = screen.getByText('HTTP 通用').closest('tr') as HTMLElement;
    expect(builtinRow.textContent).toContain('app-0001');
    expect(builtinRow.textContent).toContain('内置');
    expect(builtinRow.textContent).toContain('nginx');
    expect(screen.getByLabelText('编辑应用特征 app-0001').textContent).toContain('调整');
    expect(screen.queryByLabelText('删除应用特征 app-0001')).toBeNull();
    const customRow = screen.getByText('自建管理台').closest('tr') as HTMLElement;
    expect(customRow.textContent).toContain('console.example.internal');
    expect(screen.getByLabelText('删除应用特征 app-100001')).toBeTruthy();
    expect(screen.queryByText('undefined')).toBeNull();
  });

  it('编辑内置应用特征只允许启用状态、严重级、置信度；保存仅提交这三个字段', async () => {
    renderTab();
    fireEvent.click(await screen.findByLabelText('编辑应用特征 app-0001'));
    expect(await screen.findByText('编辑应用特征 app-0001')).toBeTruthy();
    expect((document.querySelector('#app-name') as HTMLInputElement).disabled).toBe(true);
    expect((document.querySelector('#app-category') as HTMLInputElement).disabled).toBe(true);
    expect((document.querySelector('#app-protocol') as HTMLSelectElement).disabled).toBe(true);
    expect(document.querySelector('#app-match-http_server_contains')).toBeNull();
    expect(screen.getByText('内置应用特征受保护：仅可调整启用状态、严重级与置信度；匹配条件只读。')).toBeTruthy();
    expect((document.querySelector('#app-severity') as HTMLSelectElement).disabled).toBe(false);
    fireEvent.change(document.querySelector('#app-severity') as HTMLSelectElement, { target: { value: 'high' } });
    fireEvent.change(document.querySelector('#app-confidence') as HTMLInputElement, { target: { value: '93' } });
    fireEvent.click(screen.getByText('保存修改'));
    await waitFor(() => expect(detectionApi.updateAppSignature).toHaveBeenCalledWith(1, { enabled: true, severity: 'high', confidence: 93 }));
    expect(detectionApi.createAppSignature).not.toHaveBeenCalled();
  });

  it('新建自定义应用特征：校验辅助端口后提交协议与 HTTP Host 后缀条件', async () => {
    renderTab();
    await screen.findByText('HTTP 通用');
    fireEvent.click(screen.getByText('新建特征'));
    expect(await screen.findByText('新建应用特征')).toBeTruthy();
    fireEvent.change(document.querySelector('#app-name') as HTMLInputElement, { target: { value: '自建管理台' } });
    fireEvent.change(document.querySelector('#app-category') as HTMLInputElement, { target: { value: 'web' } });
    fireEvent.change(document.querySelector('#app-protocol') as HTMLSelectElement, { target: { value: 'http' } });
    fireEvent.change(document.querySelector('#app-match-http_host_suffixes') as HTMLInputElement, { target: { value: 'console.example.internal, admin.example.internal' } });
    fireEvent.change(document.querySelector('#app-ports') as HTMLInputElement, { target: { value: '0' } });
    fireEvent.change(document.querySelector('#app-tags') as HTMLInputElement, { target: { value: 'web, custom' } });
    fireEvent.click(screen.getByText('创建特征'));
    expect(await screen.findByText('端口应为 1–65535 的整数，逗号或换行分隔')).toBeTruthy();
    expect(detectionApi.createAppSignature).not.toHaveBeenCalled();
    fireEvent.change(document.querySelector('#app-ports') as HTMLInputElement, { target: { value: '8443' } });
    fireEvent.click(screen.getByText('创建特征'));
    await waitFor(() => expect(detectionApi.createAppSignature).toHaveBeenCalledWith({
      name: '自建管理台', description: null, category: 'web', protocol: 'http', severity: 'medium', enabled: true,
      confidence: 80,
      match: { protocols: ['http'], http_host_suffixes: ['console.example.internal', 'admin.example.internal'], dst_ports: [8443] },
      tags: ['web', 'custom'],
    }));
  });

  it('启停内置特征调用 PATCH；管理员可确认删除自定义特征', async () => {
    renderTab();
    fireEvent.click(await screen.findByLabelText('停用应用特征 app-0001'));
    await waitFor(() => expect(detectionApi.updateAppSignature).toHaveBeenCalledWith(1, { enabled: false }));
    fireEvent.click(screen.getByLabelText('删除应用特征 app-100001'));
    expect(await screen.findByText('删除该自定义应用特征？')).toBeTruthy();
    fireEvent.click(screen.getByText('删除特征'));
    await waitFor(() => expect(detectionApi.deleteAppSignature).toHaveBeenCalledWith(2));
  });

  it('导出应用特征调用专用导出接口并保存 JSON Blob', async () => {
    renderTab();
    await screen.findByText('HTTP 通用');
    fireEvent.click(screen.getByText('导出'));
    await waitFor(() => expect(detectionApi.exportAppSignatures).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    const call = vi.mocked(saveBlob).mock.calls[0];
    expect(call[0]).toBeInstanceOf(Blob);
    expect(call[1]).toMatch(/^app-signatures-\d{4}-\d{2}-\d{2}\.json$/);
  });

  it('导入应用特征 JSON 调用 importAppSignatures 并传规则与 mode', async () => {
    renderTab();
    await screen.findByText('HTTP 通用');
    fireEvent.click(screen.getByText('导入'));
    expect(await screen.findByText('导入应用特征（JSON）')).toBeTruthy();
    const textarea = document.querySelector('#import-content') as HTMLTextAreaElement;
    expect(textarea).toBeTruthy();
    fireEvent.change(textarea, { target: { value: JSON.stringify({ rules: [{ name: '导入应用', category: 'web', protocol: 'http', severity: 'low', match: { http_host_suffixes: ['example.internal'] } }] }) } });
    fireEvent.click(screen.getByText('导入特征'));
    await waitFor(() => expect(detectionApi.importAppSignatures).toHaveBeenCalledWith({
      rules: [{ name: '导入应用', category: 'web', protocol: 'http', severity: 'low', match: { http_host_suffixes: ['example.internal'] } }],
      mode: 'skip',
      dry_run: false,
    }));
  });
});