import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import DetectionPage from './DetectionPage';
import { detectionApi } from '@/api/ops/detection';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/detection', () => ({ detectionApi: { summary: vi.fn() } }));
vi.mock('./IdsRulesTab', () => ({ IdsRulesTab: () => <div data-testid="ids-tab-probe">IDS 规则测试桩</div> }));
vi.mock('./AvSignaturesTab', () => ({ AvSignaturesTab: () => <div data-testid="av-tab-probe">AV 特征测试桩</div> }));
vi.mock('./AppSignaturesTab', () => ({ AppSignaturesTab: () => <div data-testid="app-tab-probe">应用特征测试桩</div> }));
vi.mock('./SignatureUpgradeTab', () => ({
  SignatureUpgradeTab: ({ initialAction }: { initialAction?: string | null }) => (
    <div data-testid="upgrade-tab-probe">{initialAction ?? 'idle'}</div>
  ),
}));
vi.mock('./EnginesTab', () => ({ EnginesTab: () => <div data-testid="engines-tab-probe">检测引擎测试桩</div> }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const summary = {
  ids_rules: { total: 12, enabled: 8, builtin: 5, custom: 7 },
  av_signatures: { total: 20, enabled: 15, builtin: 12, custom: 8 },
  app_signatures: { total: 93, enabled: 90, builtin: 92, custom: 1 },
  files: { scanned: 40, total: 50, malicious: 2, suspicious: 3, clean: 35, unscanned: 10 },
  engines: [
    { enabled: true, display_name: 'IDS 规则引擎' },
    { enabled: true, display_name: '应用识别引擎' },
  ],
  signature_version: { ids: '1.0.0-builtin', av: '1.0.0-builtin', app: '1.0.0-builtin' },
  last_scan_at: '2026-12-17T10:00:00Z',
};

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location-probe">{loc.pathname + loc.search}</div>;
}

function renderPage(entry = '/detection') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[entry]}>
          <Routes>
            <Route path="/detection" element={<DetectionPage />} />
            <Route path="/capture" element={<LocationProbe />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(detectionApi.summary).mockResolvedValue(summary as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('DetectionPage 应用特征与文件判定入口', () => {
  it('概览展示应用特征库版本、数量统计，并可切换到应用特征页签', async () => {
    renderPage();
    const page = await screen.findByTestId('detection-page');
    await waitFor(() => expect(page.textContent).toContain('应用特征库 1.0.0-builtin'));
    expect(page.textContent).toContain('当前版本 1.0.0-builtin');
    expect(page.textContent).toContain('已启用 90 · 内置 92 · 自定义 1');
    expect(screen.queryByTestId('app-tab-probe')).toBeNull();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /应用特征/ }), { button: 0 });
    expect(await screen.findByTestId('app-tab-probe')).toBeTruthy();
    expect(screen.getByRole('tab', { name: /应用特征/ }).getAttribute('aria-selected')).toBe('true');
  });

  it.each([
    ['恶意', 'malicious'],
    ['可疑', 'suspicious'],
    ['安全', 'clean'],
    ['未扫描', 'unscanned'],
  ])('文件扫描判定 %s 区块为可点击按钮并跳转到采集文件页对应判定', async (label, verdict) => {
    renderPage();
    const button = await screen.findByRole('button', { name: `查看文件扫描判定：${label}` });
    expect(button.tagName).toBe('BUTTON');
    expect(button.getAttribute('type')).toBe('button');
    fireEvent.click(button);
    const probe = await screen.findByTestId('location-probe');
    expect(probe.textContent).toBe(`/capture?tab=files&av_verdict=${verdict}`);
  });

  it('旧版 summary 缺少应用特征字段时仍渲染空值兜底且不出现 undefined', async () => {
    vi.mocked(detectionApi.summary).mockResolvedValue({
      ids_rules: { total: 1, enabled: 1, builtin: 1, custom: 0 },
      av_signatures: { total: 1, enabled: 1, builtin: 1, custom: 0 },
      files: { scanned: 0, total: 0, malicious: 0, suspicious: 0, clean: 0, unscanned: 0 },
      engines: [],
      signature_version: { ids: 'ips-old', av: 'av-old' },
    } as never);
    renderPage();
    const page = await screen.findByTestId('detection-page');
    await waitFor(() => expect(page.textContent).toContain('应用特征库 —'));
    expect(page.textContent).toContain('当前版本 —');
    expect(page.textContent).not.toContain('undefined');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /应用特征/ }), { button: 0 });
    expect(await screen.findByTestId('app-tab-probe')).toBeTruthy();
  });

  it('URL 直接指定 app 页签时渲染应用特征页签并可切换回概览', async () => {
    renderPage('/detection?tab=app');
    expect(await screen.findByTestId('app-tab-probe')).toBeTruthy();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /检测概览/ }), { button: 0 });
    await waitFor(() => expect(screen.getByTestId('detection-page').textContent).toContain('检测能力分布'));
    expect(screen.queryByTestId('app-tab-probe')).toBeNull();
  });
});
