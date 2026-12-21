import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import AboutPage from './AboutPage';
import { systemApi } from '@/api/system';
import type { SystemInfo, VersionInfo } from '@/types/api';

vi.mock('@/api/system', () => ({ systemApi: { version: vi.fn(), info: vi.fn() } }));

const versionMock = vi.mocked(systemApi.version);
const infoMock = vi.mocked(systemApi.info);
const BUILD_ID = '1.0.15-cand.20261218T162846Z.652b76534f9e';

const runtimeVersion: VersionInfo = {
  name: 'Sulan NDR',
  version: '1.0.15',
  api_version: 'v1',
  edition: 'standard',
  build: BUILD_ID,
  git_commit: 'abc123def456',
  python_version: '3.11.0',
  started_at: '2026-12-18T10:00:00Z',
};

const systemInfo: SystemInfo = {
  edition: 'standard',
  app: { name: 'Sulan NDR', version: '1.0.15', api_version: 'v1', edition: 'standard', started_at: '2026-12-18T10:00:00Z', uptime_seconds: 123 },
  platform: { system: 'Linux', release: '6.8.0', machine: 'x86_64', python_version: '3.11.0', hostname: 'ndr-host', is_linux: true },
  host: {
    hostname: 'ndr-host',
    ip_addresses: ['10.0.0.1'],
    cpu_count: 4,
    memory_total_bytes: 8 * 1024 ** 3,
    memory_used_bytes: 2 * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    disk_used_bytes: 30 * 1024 ** 3,
    data_dir: '/var/lib/sulan',
    data_dir_free_bytes: 70 * 1024 ** 3,
  },
  features: {
    demo_features: true,
    demo_mode: true,
    real_capture: false,
    simulated_capture: true,
    live_response: false,
    host_ops: false,
    raw_socket: false,
    ai_remote: false,
    ai_enabled: false,
    tts_enabled: false,
    notifications_enabled: false,
    offline_signature_upgrade: true,
    sandbox_dynamic: false,
    tls_cert_parse: true,
    tls_decrypt: false,
    ssh_cli: false,
  },
  limits: { page_size_max: 200, request_body_max_mb: 10 },
  time: { server_time: '2026-12-18T10:01:00Z', timezone: 'Asia/Shanghai' },
};

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <AboutPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  versionMock.mockReset();
  infoMock.mockReset();
  versionMock.mockResolvedValue(runtimeVersion);
  infoMock.mockResolvedValue(systemInfo);
});

afterEach(cleanup);

describe('AboutPage version display', () => {
  it('renders only the short runtime version while retaining build returned by /version', async () => {
    renderPage();
    const page = await screen.findByTestId('about-page');
    await waitFor(() => expect(page.textContent).toContain('abc123def456'));
    expect(versionMock).toHaveBeenCalledTimes(1);
    expect(page.textContent).toContain('v1.0.15');
    expect(page.textContent).toContain('Git 提交');
    expect(page.textContent).toContain('abc123def456');
    expect(page.textContent).not.toContain(BUILD_ID);
    expect(page.textContent).not.toContain('build');
    expect(page.textContent).not.toContain('构建编号');
  });
});
