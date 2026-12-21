import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { UpdateNoticeBanner, UpdateNoticeChip } from './UpdateNotice';
import { useUpdateNotice, type UpdateNoticeState } from '@/hooks/useUpdateNotice';

vi.mock('@/hooks/useUpdateNotice', () => ({ useUpdateNotice: vi.fn() }));

const noticeMock = vi.mocked(useUpdateNotice);
const BUILD_ID = '1.0.15-cand.20261218T162846Z.652b76534f9e';
const state: UpdateNoticeState = {
  available: true,
  version: '1.0.15',
  build: BUILD_ID,
  notes: null,
  releaseUrl: null,
  dismissed: false,
  dismiss: vi.fn(),
  refresh: vi.fn(),
  refreshing: false,
};

function renderWithRouter(node: React.ReactNode) {
  return render(<MemoryRouter>{node}</MemoryRouter>);
}

beforeEach(() => {
  noticeMock.mockReset();
  noticeMock.mockReturnValue(state);
});

afterEach(cleanup);

describe('UpdateNotice version display', () => {
  it('banner shows only the short version even though the hook still carries build', () => {
    renderWithRouter(<UpdateNoticeBanner />);
    const banner = screen.getByTestId('update-notice-banner');
    expect(banner.textContent).toContain('发现新版本 v1.0.15');
    expect(banner.textContent).toContain('可前往升级中心查看并启动在线升级');
    expect(banner.textContent).not.toContain(BUILD_ID);
    expect(banner.textContent).not.toContain('build');
    expect(screen.getByTitle('立即重新检查新版本')).toBeTruthy();
    expect(screen.getByTitle('忽略 v1.0.15 的提示（版本再次更新时会重新提示）')).toBeTruthy();
  });

  it('chip title and label show only the short version', () => {
    renderWithRouter(<UpdateNoticeChip />);
    const chip = screen.getByTestId('update-notice-chip');
    expect(chip.textContent).toContain('新版本 v1.0.15');
    expect(chip.getAttribute('title')).toBe('发现新版本 v1.0.15，前往升级中心');
    expect(chip.outerHTML).not.toContain(BUILD_ID);
    expect(chip.outerHTML).not.toContain('build');
  });
});
