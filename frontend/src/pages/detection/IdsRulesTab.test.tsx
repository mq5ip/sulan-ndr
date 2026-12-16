import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import { IdsRulesTab } from './IdsRulesTab';
import { detectionApi } from '@/api/ops/detection';
import { useAuthStore } from '@/stores/auth';
import type { IdsRule } from '@/types/ops';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/detection', () => ({
  detectionApi: {
    listIdsRules: vi.fn(),
    getIdsRule: vi.fn(),
    updateIdsRule: vi.fn(),
    deleteIdsRule: vi.fn(),
    exportIdsRules: vi.fn(),
    importIdsRules: vi.fn(),
  },
}));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const rule = {
  id: 11, sid: 900011, name: '缺失匹配模式字段的规则', description: '', alert_type: 'manual',
  severity: 'high', protocol: 'http', pattern_type: 'regex', pattern: undefined,
  category: 'web-attack', enabled: true, action: 'alert', confidence: 70, is_builtin: false,
  tags: undefined, cve: undefined, mitre_tactic: undefined, mitre_technique: undefined,
  kill_chain_phase: undefined, source: undefined, version: undefined,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
} as unknown as IdsRule;

function renderTab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <IdsRulesTab />
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(detectionApi.listIdsRules).mockReset();
  vi.mocked(detectionApi.getIdsRule).mockReset();
  vi.mocked(detectionApi.listIdsRules).mockResolvedValue({
    items: [rule], total: 1, page: 1, page_size: 20, pages: 1,
  } as never);
  vi.mocked(detectionApi.getIdsRule).mockResolvedValue(rule as never);
  useAuthStore.setState({ user: admin });
});

afterEach(() => {
  cleanup();
});

describe('IdsRulesTab 字段缺失兜底', () => {
  it('规则 pattern 缺失时列表显示占位，不调用 undefined.length / slice 崩溃', async () => {
    renderTab();
    expect(await screen.findByText('缺失匹配模式字段的规则')).toBeTruthy();
    const row = screen.getByText('缺失匹配模式字段的规则').closest('tr');
    expect(row).toBeTruthy();
    expect(row?.textContent).toContain('900011');
    expect(row?.textContent).toContain('—');
    expect(withinRow(row as HTMLElement, '缺失匹配模式字段的规则').textContent).not.toContain('undefined');
  });

  it('打开详情时 pattern 缺失仍安全渲染匹配模式区块与占位', async () => {
    renderTab();
    fireEvent.click(await screen.findByText('缺失匹配模式字段的规则'));
    expect(await screen.findByText('规则详情 · SID 900011')).toBeTruthy();
    await waitFor(() => expect(vi.mocked(detectionApi.getIdsRule)).toHaveBeenCalledWith(11));
    expect(await screen.findByText('匹配模式（pattern）')).toBeTruthy();
    expect(screen.getByText('规则详情 · SID 900011')).toBeTruthy();
  });
});

function withinRow(row: HTMLElement, text: string): HTMLElement {
  const el = Array.from(row.querySelectorAll('*')).find((n) => n.textContent === text);
  return (el as HTMLElement | undefined) ?? row;
}
