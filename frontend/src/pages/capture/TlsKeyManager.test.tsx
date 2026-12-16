import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TooltipProvider } from '@/components/ui';
import TlsKeyManager from './TlsKeyManager';
import { captureApi, type TlsKeyItem, type TlsKeyImportResult } from '@/api/ops/capture';
import { ApiError } from '@/api/client';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/capture', () => ({
  captureApi: {
    tlsKeys: vi.fn(),
    importTlsKeyFile: vi.fn(),
    importTlsKeyText: vi.fn(),
    deleteTlsKey: vi.fn(),
    clearTlsKeys: vi.fn(),
  },
}));
vi.mock('@/hooks/useSystemInfo', () => ({
  useSystemInfo: () => ({
    info: null, features: { tls_decrypt: true }, demoMode: true, ttsEnabled: true, isLoading: false, isError: false,
  }),
}));

const keysMock = vi.mocked(captureApi.tlsKeys);
const importTextMock = vi.mocked(captureApi.importTlsKeyText);
const deleteKeyMock = vi.mocked(captureApi.deleteTlsKey);
const clearKeysMock = vi.mocked(captureApi.clearTlsKeys);

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};
const viewer: UserOut = { ...admin, id: 2, username: 'viewer', role: 'viewer' };

const keyFixture: TlsKeyItem = {
  id: 1, label: 'CLIENT_RANDOM', client_random: 'ab'.repeat(32), source: 'keylog.txt',
  created_by: 1, created_at: '2026-12-15T00:00:00Z', last_used_at: null,
};
const listResponse = { items: [keyFixture], total: 1, page: 1, page_size: 20, pages: 1 };

function makeClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
}

function renderManager() {
  const onOpenChange = vi.fn();
  const onChanged = vi.fn();
  const utils = render(
    <TooltipProvider>
      <QueryClientProvider client={makeClient()}>
        <TlsKeyManager open onOpenChange={onOpenChange} onChanged={onChanged} />
      </QueryClientProvider>
    </TooltipProvider>,
  );
  return { ...utils, onOpenChange, onChanged };
}

beforeEach(() => {
  keysMock.mockReset();
  importTextMock.mockReset();
  deleteKeyMock.mockReset();
  clearKeysMock.mockReset();
  keysMock.mockResolvedValue(listResponse);
  useAuthStore.setState({ user: admin });
});

describe('TlsKeyManager', () => {
  it('lists key metadata and deletes a key after confirmation', async () => {
    deleteKeyMock.mockResolvedValue(undefined as never);
    const { onChanged } = renderManager();
    await screen.findByTestId('tls-key-delete-1');
    const manager = screen.getByTestId('tls-key-manager');
    expect(manager.textContent).toContain('CLIENT_RANDOM');
    expect(manager.textContent).toContain('keylog.txt');
    expect(manager.textContent).toContain('尚未使用');
    expect(manager.textContent).not.toContain('ab'.repeat(32));
    fireEvent.click(screen.getByTestId('tls-key-delete-1'));
    const confirmBtn = await screen.findByRole('button', { name: '删除密钥' });
    fireEvent.click(confirmBtn);
    await waitFor(() => expect(deleteKeyMock).toHaveBeenCalledWith(1));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it('imports pasted key-log text and shows imported/rejected summary', async () => {
    importTextMock.mockResolvedValue({
      imported: 2, updated: 1, duplicates: 0, rejected: 1, total_lines: 5, valid: 3, blank_lines: 1, comment_lines: 0,
      rejected_lines: [{ line: 4, reason: 'malformed_line' }],
    } as TlsKeyImportResult);
    const { onChanged } = renderManager();
    await screen.findByTestId('tls-key-delete-1');
    fireEvent.click(screen.getByTestId('tls-key-import-open'));
    await screen.findByTestId('tls-key-import-modal');
    fireEvent.click(screen.getByTestId('tls-key-mode-paste'));
    const sample = `CLIENT_RANDOM ${'ab'.repeat(32)} ${'cd'.repeat(48)}`;
    fireEvent.change(screen.getByTestId('tls-key-paste-input'), { target: { value: sample } });
    fireEvent.click(screen.getByTestId('tls-key-import-submit'));
    await waitFor(() => expect(importTextMock).toHaveBeenCalledWith(sample));
    const result = await screen.findByTestId('tls-key-import-result');
    expect(result.textContent).toContain('新增 2');
    expect(result.textContent).toContain('更新 1');
    expect(result.textContent).toContain('拒绝 1');
    const rejected = screen.getByTestId('tls-key-rejected-lines');
    expect(rejected.textContent).toContain('第 4 行');
    expect(rejected.textContent).toContain('3 列');
    expect(onChanged).toHaveBeenCalled();
  });

  it('rejects empty paste client-side and parses 422 rejected lines from API', async () => {
    importTextMock.mockRejectedValue(new ApiError({
      status: 422, code: 'VALIDATION_ERROR', message: 'key-log 中没有可导入的有效密钥行',
      details: [{ field: 'file', reason: 'no_valid_entries', rejected: 1, rejected_lines: [{ line: 2, reason: 'unknown_label' }] }],
    }));
    renderManager();
    await screen.findByTestId('tls-key-delete-1');
    fireEvent.click(screen.getByTestId('tls-key-import-open'));
    await screen.findByTestId('tls-key-import-modal');
    fireEvent.click(screen.getByTestId('tls-key-mode-paste'));
    fireEvent.click(screen.getByTestId('tls-key-import-submit'));
    const err = await screen.findByTestId('tls-key-import-error');
    expect(err.textContent).toContain('请粘贴');
    expect(importTextMock).not.toHaveBeenCalled();
    fireEvent.change(screen.getByTestId('tls-key-paste-input'), { target: { value: 'FOO bar baz' } });
    fireEvent.click(screen.getByTestId('tls-key-import-submit'));
    await waitFor(() => expect(importTextMock).toHaveBeenCalledTimes(1));
    const apiErr = await screen.findByTestId('tls-key-import-error');
    expect(apiErr.textContent).toContain('没有可导入');
    expect(apiErr.textContent).toContain('第 2 行');
  });

  it('clears all keys after confirmation', async () => {
    clearKeysMock.mockResolvedValue({ deleted: 1 });
    const { onChanged } = renderManager();
    await screen.findByTestId('tls-key-delete-1');
    fireEvent.click(screen.getByTestId('tls-key-clear-open'));
    const confirmBtn = await screen.findByRole('button', { name: '清空密钥' });
    fireEvent.click(confirmBtn);
    await waitFor(() => expect(clearKeysMock).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it('shows read-only view for non-admin and disables write actions', async () => {
    useAuthStore.setState({ user: viewer });
    renderManager();
    await screen.findByTestId('tls-key-delete-1');
    expect(screen.getByTestId('tls-key-readonly-banner').textContent).toContain('只读视图');
    expect(screen.getByTestId('tls-key-readonly-banner').textContent).toContain('viewer');
    expect((screen.getByTestId('tls-key-import-open') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('tls-key-delete-1') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByTestId('tls-key-import-open'));
    expect(screen.queryByTestId('tls-key-import-modal')).toBeNull();
  });
});