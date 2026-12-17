import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { captureApi } from '@/api/ops/capture';
import { FilesTab } from './FilesTab';

vi.mock('@/api/ops/capture', () => ({
  captureApi: {
    files: vi.fn(),
    file: vi.fn(),
    downloadFileSample: vi.fn(),
  },
}));

const filesMock = vi.mocked(captureApi.files);

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location-probe">{loc.pathname + loc.search}</div>;
}

function renderAt(url: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}>
        <FilesTab />
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('FilesTab URL 筛选', () => {
  beforeEach(() => {
    filesMock.mockReset();
    filesMock.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 } as never);
  });

  it('从 URL av_verdict 初始化筛选并传给接口', async () => {
    renderAt('/capture?tab=files&av_verdict=unscanned');
    await waitFor(() => expect(filesMock).toHaveBeenCalled());
    expect(filesMock.mock.calls[0][0]).toMatchObject({ av_verdict: 'unscanned', page: 1 });
    expect((screen.getByLabelText('AV 判定筛选') as HTMLSelectElement).value).toBe('unscanned');
  });

  it('切换判定时写回 URL 并重置页码', async () => {
    renderAt('/capture?tab=files&page_size=20');
    await waitFor(() => expect(filesMock).toHaveBeenCalled());
    fireEvent.change(screen.getByLabelText('AV 判定筛选'), { target: { value: 'malicious' } });
    await waitFor(() => expect(screen.getByTestId('location-probe').textContent).toContain('av_verdict=malicious'));
    expect(filesMock.mock.calls.at(-1)?.[0]).toMatchObject({ av_verdict: 'malicious', page: 1 });
  });

  it('非法 av_verdict 不进入接口查询且重置会清除 URL 参数', async () => {
    renderAt('/capture?tab=files&av_verdict=evil');
    await waitFor(() => expect(filesMock).toHaveBeenCalled());
    expect(filesMock.mock.calls[0][0]).not.toHaveProperty('av_verdict');
    fireEvent.change(screen.getByLabelText('AV 判定筛选'), { target: { value: 'clean' } });
    await waitFor(() => expect(screen.getByTestId('location-probe').textContent).toContain('av_verdict=clean'));
    fireEvent.click(screen.getByRole('button', { name: '重置筛选' }));
    await waitFor(() => expect(screen.getByTestId('location-probe').textContent).not.toContain('av_verdict'));
  });
});
