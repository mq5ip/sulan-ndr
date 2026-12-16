import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { IocFeedsTab } from './IocFeedsTab';
import { intelApi } from '@/api/ops/intel';
import { ApiError } from '@/api/client';
import { useAuthStore } from '@/stores/auth';
import { toast } from '@/stores/toast';
import type { IocSource, IocSourceListResponse, IocSourceSyncResult, IocSourceTestResult } from '@/types/ops';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/intel', () => ({
  intelApi: {
    listIocSources: vi.fn(),
    createIocSource: vi.fn(),
    updateIocSource: vi.fn(),
    deleteIocSource: vi.fn(),
    testIocSource: vi.fn(),
    syncIocSource: vi.fn(),
    syncAllIocSources: vi.fn(),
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
const viewer: UserOut = { ...admin, id: 2, username: 'viewer', role: 'viewer' };

function makeSource(over: Partial<IocSource> = {}): IocSource {
  return {
    id: 1,
    builtin_key: null,
    name: 'IOC 源',
    kind: 'custom',
    builtin: false,
    url: 'https://example.com/feed.txt',
    format: 'lines',
    enabled: true,
    auto_sync: true,
    interval_minutes: 360,
    threat_type: 'unknown',
    threat_level: 'malicious',
    confidence: 80,
    tlp: 'amber',
    tags: [],
    description: null,
    homepage: null,
    license: null,
    attribution: null,
    parser_config: {},
    last_sync_at: null,
    last_sync_status: 'never',
    last_sync_counts: {},
    last_http_status: null,
    last_error: null,
    last_duration_ms: null,
    next_due_at: null,
    etag: null,
    last_modified: null,
    created_by: null,
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T00:00:00Z',
    ...over,
  };
}

const builtin = makeSource({
  id: 1,
  name: 'ShadowWhisperer Malware Domains',
  kind: 'builtin',
  builtin: true,
  builtin_key: 'shadowwhisperer-malware-domains',
  url: 'https://example.com/builtin-domains.txt',
  format: 'domains',
  description: '内置恶意域名订阅源（示例说明）',
  homepage: 'https://example.com/builtin',
  license: 'Unlicense',
  attribution: 'ShadowWhisperer',
  tags: ['builtin', 'malware'],
  last_sync_status: 'success',
  last_sync_at: '2026-12-16T00:00:00Z',
  next_due_at: '2026-12-16T06:00:00Z',
  last_http_status: 200,
  last_duration_ms: 321.5,
  last_sync_counts: {
    parsed: 10, created: 8, updated: 2, reactivated: 0, deactivated: 1, conflicts: 0,
    invalid_lines: 0, banned_lines: 0, comments: 1, duplicates: 0,
  },
});

const custom = makeSource({
  id: 9,
  name: '自建自定义源',
  url: 'https://example.com/custom.txt',
  format: 'lines',
  last_sync_status: 'failed',
  last_error: 'HTTP 403 token=abc123 failed',
  description: '自定义订阅源说明',
});

function makePage(items: IocSource[] | null, extra: Partial<IocSourceListResponse> = {}): IocSourceListResponse {
  return {
    items: items as IocSource[],
    total: items ? items.length : 0,
    page: 1,
    page_size: 20,
    pages: items && items.length > 20 ? 2 : 1,
    auto_sync_enabled: true,
    ...extra,
  };
}

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="loc-probe">{loc.pathname + loc.search}</div>;
}

function renderTab(opts: { withLocation?: boolean } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/intel?tab=feeds']}>
          <IocFeedsTab />
          {opts.withLocation ? <LocationProbe /> : null}
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(intelApi.listIocSources).mockReset();
  vi.mocked(intelApi.createIocSource).mockReset();
  vi.mocked(intelApi.updateIocSource).mockReset();
  vi.mocked(intelApi.deleteIocSource).mockReset();
  vi.mocked(intelApi.testIocSource).mockReset();
  vi.mocked(intelApi.syncIocSource).mockReset();
  vi.mocked(intelApi.syncAllIocSources).mockReset();
  vi.mocked(toast.success).mockReset();
  vi.mocked(toast.error).mockReset();
  vi.mocked(toast.warning).mockReset();
  vi.mocked(toast.info).mockReset();
  vi.mocked(intelApi.listIocSources).mockResolvedValue(makePage([custom, builtin]));
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('IocFeedsTab', () => {
  it('内置源置顶展示内置徽标与不可删除说明，自定义源可删除，并安全脱敏 last_error', async () => {
    renderTab();
    await screen.findByTestId('feed-card-1');
    const cards = screen.getAllByTestId(/^feed-card-\d+$/);
    expect(cards.map((c) => c.getAttribute('data-testid'))).toEqual(['feed-card-1', 'feed-card-9']);
    const builtinCard = cards[0];
    expect(within(builtinCard).getByText('内置')).toBeTruthy();
    expect(within(builtinCard).getByText('ShadowWhisperer Malware Domains')).toBeTruthy();
    expect(within(builtinCard).getByText('内置恶意域名订阅源（示例说明）')).toBeTruthy();
    expect(within(builtinCard).getByTestId('feed-builtin-nodelete-1').textContent).toContain('内置源不可删除');
    expect(within(builtinCard).queryByRole('button', { name: /删除/ })).toBeNull();
    expect(within(builtinCard).getByText('同步成功')).toBeTruthy();
    expect(within(builtinCard).getByTestId('feed-counts-1').textContent).toContain('10');
    const customCard = cards[1];
    expect(within(customCard).getByRole('button', { name: /删除/ })).toBeTruthy();
    const lastErr = within(customCard).getByTestId('feed-last-error-9').textContent ?? '';
    expect(lastErr).toContain('token=***');
    expect(lastErr).not.toContain('abc123');
    expect(screen.getByTestId('feed-stat-total').parentElement?.textContent).toContain('2');
    expect(intelApi.listIocSources).toHaveBeenCalledWith(expect.objectContaining({ page: 1, page_size: 20, sort: '-created_at' }));
  });

  it('viewer 只读：显示只读提示、不渲染写操作与开关，仍可跳转入库 IOC', async () => {
    useAuthStore.setState({ user: viewer });
    renderTab();
    const card = await screen.findByTestId('feed-card-1');
    expect(screen.getByTestId('feeds-readonly-note')).toBeTruthy();
    expect(screen.queryByRole('switch')).toBeNull();
    expect(within(card).queryByRole('button', { name: /测试|立即同步|编辑|删除/ })).toBeNull();
    expect(screen.queryByRole('button', { name: '新建自定义源' })).toBeNull();
    expect(screen.queryByRole('button', { name: /同步全部启用源/ })).toBeNull();
    expect(screen.queryByTestId('feed-builtin-nodelete-1')).toBeNull();
    expect(within(card).getByRole('button', { name: /查看入库 IOC/ })).toBeTruthy();
    expect(intelApi.updateIocSource).not.toHaveBeenCalled();
    expect(intelApi.deleteIocSource).not.toHaveBeenCalled();
  });

  it('管理员切换启用/自动同步时调用 PATCH 并刷新列表', async () => {
    vi.mocked(intelApi.updateIocSource).mockImplementation(async (id, payload) => ({ ...builtin, id, ...(payload as Partial<IocSource>) }));
    renderTab();
    await screen.findByTestId('feed-card-1');
    const enableSwitch = screen.getByTestId('feed-enabled-1');
    fireEvent.click(enableSwitch);
    await waitFor(() => expect(intelApi.updateIocSource).toHaveBeenCalledWith(1, { enabled: false }));
    await waitFor(() => expect(vi.mocked(intelApi.listIocSources).mock.calls.length).toBeGreaterThanOrEqual(2));
    fireEvent.click(screen.getByTestId('feed-auto-1'));
    await waitFor(() => expect(intelApi.updateIocSource).toHaveBeenCalledWith(1, { auto_sync: false }));
  });

  it('编辑内置源：URL/格式锁定，提交载荷不包含 url/format/kind/builtin_key，并可修改间隔', async () => {
    vi.mocked(intelApi.updateIocSource).mockResolvedValue({ ...builtin, interval_minutes: 720, name: 'Renamed Builtin' });
    renderTab();
    const card = await screen.findByTestId('feed-card-1');
    fireEvent.click(within(card).getByRole('button', { name: /编辑/ }));
    await screen.findByTestId('feed-form-builtin-lock');
    const urlInput = document.getElementById('feed-form-url') as HTMLInputElement;
    const formatSelect = document.getElementById('feed-form-format') as HTMLSelectElement;
    const intervalInput = document.getElementById('feed-form-interval') as HTMLInputElement;
    const nameInput = document.getElementById('feed-form-name') as HTMLInputElement;
    expect(urlInput.disabled).toBe(true);
    expect(formatSelect.disabled).toBe(true);
    expect(intervalInput.disabled).toBe(false);
    expect(nameInput.disabled).toBe(false);

    fireEvent.change(intervalInput, { target: { value: '2' } });
    fireEvent.click(screen.getByRole('button', { name: '保存修改' }));
    await waitFor(() => expect(document.body.textContent ?? '').toContain('5 – 10080'));
    expect(intelApi.updateIocSource).not.toHaveBeenCalled();

    fireEvent.change(nameInput, { target: { value: 'Renamed Builtin' } });
    fireEvent.change(intervalInput, { target: { value: '720' } });
    fireEvent.click(screen.getByRole('button', { name: '保存修改' }));
    await waitFor(() => expect(intelApi.updateIocSource).toHaveBeenCalledTimes(1));
    const [id, payload] = vi.mocked(intelApi.updateIocSource).mock.calls[0] as [number, Record<string, unknown>];
    expect(id).toBe(1);
    expect(payload.name).toBe('Renamed Builtin');
    expect(payload.interval_minutes).toBe(720);
    expect(payload).not.toHaveProperty('url');
    expect(payload).not.toHaveProperty('format');
    expect(payload).not.toHaveProperty('kind');
    expect(payload).not.toHaveProperty('builtin_key');
    expect(toast.success).toHaveBeenCalled();
  });

  it('新建自定义源：校验失败与 422 保留输入，成功后提交完整载荷', async () => {
    vi.mocked(intelApi.createIocSource).mockResolvedValue({ ...custom, id: 12, name: '新订阅源' });
    renderTab();
    await screen.findByTestId('feed-card-1');
    fireEvent.click(screen.getByRole('button', { name: '新建自定义源' }));
    await screen.findByText('新建自定义订阅源');
    fireEvent.change(document.getElementById('feed-form-name') as HTMLInputElement, { target: { value: '新订阅源' } });
    fireEvent.change(document.getElementById('feed-form-url') as HTMLInputElement, { target: { value: 'https://feeds.example.com/list.txt' } });
    fireEvent.change(document.getElementById('feed-form-format') as HTMLSelectElement, { target: { value: 'domains' } });
    fireEvent.change(document.getElementById('feed-form-tags') as HTMLInputElement, { target: { value: 'malware, c2, malware' } });
    fireEvent.change(document.getElementById('feed-form-parser') as HTMLTextAreaElement, { target: { value: '[]' } });
    fireEvent.click(screen.getByRole('button', { name: '创建订阅源' }));
    await screen.findByTestId('feed-form-error');
    expect(intelApi.createIocSource).not.toHaveBeenCalled();

    fireEvent.change(document.getElementById('feed-form-parser') as HTMLTextAreaElement, { target: { value: '{"max_entries": 100}' } });
    vi.mocked(intelApi.createIocSource).mockRejectedValueOnce(
      new ApiError({
        status: 422,
        code: 'VALIDATION_ERROR',
        message: '请求参数校验失败',
        details: [{ field: 'url', message: 'URL 出站校验失败：禁止私网地址' }],
      }),
    );
    fireEvent.click(screen.getByRole('button', { name: '创建订阅源' }));
    await waitFor(() => expect(document.body.textContent ?? '').toContain('URL 出站校验失败：禁止私网地址'));
    expect((document.getElementById('feed-form-url') as HTMLInputElement).value).toBe('https://feeds.example.com/list.txt');
    expect((document.getElementById('feed-form-name') as HTMLInputElement).value).toBe('新订阅源');

    fireEvent.click(screen.getByRole('button', { name: '创建订阅源' }));
    await waitFor(() => expect(intelApi.createIocSource).toHaveBeenCalledTimes(2));
    const payload = vi.mocked(intelApi.createIocSource).mock.calls[1][0] as Record<string, unknown>;
    expect(payload).toMatchObject({
      name: '新订阅源',
      url: 'https://feeds.example.com/list.txt',
      format: 'domains',
      enabled: true,
      auto_sync: true,
      interval_minutes: 360,
      tags: ['malware', 'c2'],
      parser_config: { max_entries: 100 },
    });
    expect(payload).not.toHaveProperty('kind');
    expect(payload).not.toHaveProperty('builtin_key');
  });

  it('测试只读探测：结果摘要展示、不写入数据；立即同步后刷新 IOC 并可跳转 source=feed', async () => {
    const testResult: IocSourceTestResult = {
      ok: true, status: 'ok', source_id: 1, name: 'ShadowWhisperer Malware Domains', http_status: 200, bytes: 100,
      parsed: 3, invalid_lines: 1, banned_lines: 0, comments: 2, duplicates: 0, duration_ms: 15,
      checked_at: '2026-12-16T00:00:00Z', message: '解析到 3 条唯一 IOC',
    };
    const syncResult: IocSourceSyncResult = {
      ok: true, status: 'success', source_id: 1, name: 'ShadowWhisperer Malware Domains', http_status: 200, not_modified: false,
      bytes: 100, parsed: 3, created: 2, updated: 1, reactivated: 0, deactivated: 0, conflicts: 0,
      invalid_lines: 0, banned_lines: 0, comments: 0, duplicates: 0, duration_ms: 20,
    };
    vi.mocked(intelApi.testIocSource).mockResolvedValue(testResult);
    vi.mocked(intelApi.syncIocSource).mockResolvedValue(syncResult);
    renderTab({ withLocation: true });
    const card = await screen.findByTestId('feed-card-1');
    fireEvent.click(within(card).getByRole('button', { name: /测试/ }));
    await waitFor(() => expect(intelApi.testIocSource).toHaveBeenCalledWith(1));
    const testPanel = await screen.findByTestId('feed-test-result-1');
    expect(testPanel.textContent).toContain('只读探测');
    expect(testPanel.textContent).toContain('解析 3 条');
    expect(testPanel.textContent).toContain('解析到 3 条唯一 IOC');
    expect(toast.success).toHaveBeenCalled();

    const callsBefore = vi.mocked(intelApi.listIocSources).mock.calls.length;
    await waitFor(() => {
      const syncBtn = within(screen.getByTestId('feed-card-1')).getByRole('button', { name: /立即同步/ }) as HTMLButtonElement;
      expect(syncBtn.disabled).toBe(false);
    });
    fireEvent.click(within(screen.getByTestId('feed-card-1')).getByRole('button', { name: /立即同步/ }));
    await waitFor(() => expect(intelApi.syncIocSource).toHaveBeenCalledWith(1));
    const syncPanel = await screen.findByTestId('feed-sync-result-1');
    expect(syncPanel.textContent).toContain('IOC 库已刷新');
    expect(syncPanel.textContent).toContain('新增 2');
    expect(syncPanel.textContent).toContain('更新 1');
    await waitFor(() => expect(vi.mocked(intelApi.listIocSources).mock.calls.length).toBeGreaterThan(callsBefore));

    fireEvent.click(within(screen.getByTestId('feed-card-1')).getByRole('button', { name: /查看入库 IOC/ }));
    await waitFor(() => expect(screen.getByTestId('loc-probe').textContent).toBe('/intel?tab=iocs&source=feed'));
  });

  it('立即同步遇到 409 SYNC_IN_PROGRESS 时给出友好提示且按钮恢复可用', async () => {
    vi.mocked(intelApi.syncIocSource).mockRejectedValue(
      new ApiError({ status: 409, code: 'SYNC_IN_PROGRESS', message: '该订阅源正在同步中', details: { reason: 'sync_in_progress', source_id: 1 } }),
    );
    renderTab();
    const card = await screen.findByTestId('feed-card-1');
    fireEvent.click(within(card).getByRole('button', { name: /立即同步/ }));
    const rowErr = await screen.findByTestId('feed-row-error-1');
    expect(rowErr.textContent).toContain('正在同步中');
    expect(toast.warning).toHaveBeenCalled();
    await waitFor(() => {
      const syncBtn = within(screen.getByTestId('feed-card-1')).getByRole('button', { name: /立即同步/ }) as HTMLButtonElement;
      expect(syncBtn.disabled).toBe(false);
    });
  });

  it('同步全部启用源：展示成功/失败汇总并脱敏失败原因；失败时显示页面错误', async () => {
    vi.mocked(intelApi.syncAllIocSources).mockResolvedValue({
      results: [
        { source_id: 1, name: 'ShadowWhisperer Malware Domains', ok: true, status: 'success', http_status: 200, not_modified: false, parsed: 3, created: 2, updated: 1, reactivated: 0, deactivated: 0, conflicts: 0, duration_ms: 11 },
        { source_id: 9, name: '自建自定义源', ok: false, status: 'failed', http_status: 403, not_modified: false, parsed: 0, created: 0, updated: 0, reactivated: 0, deactivated: 0, conflicts: 0, duration_ms: 5, error_code: 'HTTP_ERROR', error: 'HTTP 403 token=abc123' },
      ],
      total: 2, succeeded: 1, failed: 1, due_only: false, duration_ms: 20,
    });
    renderTab();
    await screen.findByTestId('feed-card-1');
    fireEvent.click(screen.getByRole('button', { name: /同步全部启用源/ }));
    await waitFor(() => expect(intelApi.syncAllIocSources).toHaveBeenCalledWith(false));
    const panel = await screen.findByTestId('feed-sync-all-result');
    expect(panel.textContent).toContain('成功 1');
    expect(panel.textContent).toContain('失败 1');
    expect(panel.textContent).toContain('ShadowWhisperer Malware Domains');
    expect(panel.textContent).toContain('HTTP 403');
    expect(panel.textContent).not.toContain('abc123');
    expect(toast.warning).toHaveBeenCalled();

    cleanup();
    vi.mocked(intelApi.syncAllIocSources).mockRejectedValueOnce(new Error('调度器繁忙'));
    renderTab();
    await screen.findByTestId('feed-card-1');
    fireEvent.click(screen.getByRole('button', { name: /同步全部启用源/ }));
    const pageErr = await screen.findByTestId('feeds-page-error');
    expect(pageErr.textContent).toContain('调度器繁忙');
  });

  it('删除自定义源前二次确认，调用 DELETE 并刷新列表', async () => {
    vi.mocked(intelApi.deleteIocSource).mockResolvedValue(undefined as never);
    renderTab();
    const card = await screen.findByTestId('feed-card-9');
    fireEvent.click(within(card).getByRole('button', { name: /删除/ }));
    await screen.findByText('删除自定义订阅源？');
    fireEvent.click(screen.getByRole('button', { name: '删除订阅源' }));
    await waitFor(() => expect(intelApi.deleteIocSource).toHaveBeenCalledWith(9));
    expect(toast.success).toHaveBeenCalled();
  });

  it('自动同步关闭提示、空值安全与空态展示', async () => {
    vi.mocked(intelApi.listIocSources).mockResolvedValue(makePage(null, { total: 0, pages: 0, auto_sync_enabled: false }));
    renderTab();
    expect(await screen.findByTestId('feeds-auto-sync-off')).toBeTruthy();
    expect(await screen.findByText('暂无 IOC 订阅源')).toBeTruthy();
    expect(screen.getByTestId('feed-stat-total').parentElement?.textContent).toContain('0');
  });

  it('加载中显示骨架，请求失败显示错误横幅与重试', async () => {
    vi.mocked(intelApi.listIocSources).mockReturnValueOnce(new Promise<IocSourceListResponse>(() => {}));
    renderTab();
    expect(screen.getByTestId('feeds-loading')).toBeTruthy();
    cleanup();

    vi.mocked(intelApi.listIocSources).mockRejectedValueOnce(new Error('订阅源列表异常'));
    renderTab();
    const errBox = await screen.findByTestId('feeds-error');
    expect(errBox.textContent).toContain('订阅源列表异常');
    expect(errBox.textContent).toContain('重试');
  });
});