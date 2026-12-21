import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RuntimeVersionLabel, useRuntimeVersion } from './RuntimeVersion';
import { APP_VERSION, resolveRuntimeVersion } from '@/lib/version';
import { systemApi } from '@/api/system';
import type { VersionInfo } from '@/types/api';

vi.mock('@/api/system', () => ({
  systemApi: { version: vi.fn() },
}));

const versionMock = vi.mocked(systemApi.version);

function makeClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

function wrap(client: QueryClient) {
  return function Wrapper({ children }: { children: React.ReactNode }) {
    return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
  };
}

describe('resolveRuntimeVersion', () => {
  it('falls back to APP_VERSION when runtime info is missing or version is empty', () => {
    expect(resolveRuntimeVersion(null)).toEqual({ version: APP_VERSION, build: null, buildLabel: '—', source: 'fallback', gitCommit: null });
    expect(resolveRuntimeVersion(undefined).source).toBe('fallback');
    expect(resolveRuntimeVersion({ version: '   ' }).source).toBe('fallback');
  });

  it('uses runtime version/build/git commit and never invents missing build', () => {
    const full = resolveRuntimeVersion({ version: '1.2.3', build: '20261215.1', git_commit: 'abc123' });
    expect(full).toEqual({ version: '1.2.3', build: '20261215.1', buildLabel: '20261215.1', source: 'runtime', gitCommit: 'abc123' });
    const noBuild = resolveRuntimeVersion({ version: '1.2.3', build: '', git_commit: null });
    expect(noBuild).toEqual({ version: '1.2.3', build: null, buildLabel: '—', source: 'runtime', gitCommit: null });
  });
});

describe('RuntimeVersionLabel', () => {
  beforeEach(() => {
    versionMock.mockReset();
  });

  it('shows only the short runtime version from GET /version while keeping build as data', async () => {
    const info: VersionInfo = { name: 'Sulan NDR', version: '1.4.0', api_version: 'v1', build: 'b-20261215', git_commit: 'deadbeef', python_version: '3.14.3' };
    versionMock.mockResolvedValue(info);
    render(<RuntimeVersionLabel showBuild testId="rv" />, { wrapper: wrap(makeClient()) });
    const el = await screen.findByTestId('rv');
    await waitFor(() => expect(el.getAttribute('data-version-source')).toBe('runtime'));
    expect(el.getAttribute('data-build')).toBe('b-20261215');
    expect(el.textContent).toBe('v1.4.0');
    expect(el.textContent).not.toContain('build');
    expect(el.textContent).not.toContain('b-20261215');
    expect(el.getAttribute('title')).toContain('v1.4.0');
    expect(el.getAttribute('title')).not.toContain('build');
    expect(el.getAttribute('title')).not.toContain('b-20261215');
  });

  it('falls back to the frontend build version when /version fails and hides build', async () => {
    versionMock.mockRejectedValue(new Error('network down'));
    render(<RuntimeVersionLabel testId="rv" />, { wrapper: wrap(makeClient()) });
    const el = await screen.findByTestId('rv');
    await waitFor(() => expect(el.getAttribute('data-version-source')).toBe('fallback'));
    expect(el.getAttribute('data-build')).toBe('');
    expect(el.textContent).toContain(`v${APP_VERSION}`);
    expect(el.textContent).not.toContain('build');
    expect(el.getAttribute('title')).toContain('/version');
  });

  it('renders stacked layout with name and short version only even when build is present', async () => {
    versionMock.mockResolvedValue({ name: 'Sulan NDR', version: '2.0.0', api_version: 'v1', build: '42' });
    render(<RuntimeVersionLabel layout="stacked" testId="rv" />, { wrapper: wrap(makeClient()) });
    const el = await screen.findByTestId('rv');
    await waitFor(() => expect(el.getAttribute('data-version-source')).toBe('runtime'));
    expect(el.getAttribute('data-build')).toBe('42');
    expect(el.textContent).toContain('Sulan NDR');
    expect(el.textContent).toContain('v2.0.0');
    expect(el.textContent).not.toContain('build');
    expect(el.textContent).not.toContain('42');
    expect(el.getAttribute('title')).toBe('运行时版本 v2.0.0（来自 GET /version）');
  });

  it('useRuntimeVersion still exposes build for upgrade checks and diagnostics', async () => {
    versionMock.mockResolvedValue({ name: 'Sulan NDR', version: '3.1.4', api_version: 'v1', build: 'x1' });
    const captured: { current: ReturnType<typeof useRuntimeVersion> | null } = { current: null };
    function Probe() {
      captured.current = useRuntimeVersion();
      return null;
    }
    render(<Probe />, { wrapper: wrap(makeClient()) });
    await waitFor(() => expect(captured.current?.source).toBe('runtime'));
    expect(captured.current?.version).toBe('3.1.4');
    expect(captured.current?.build).toBe('x1');
    expect(versionMock).toHaveBeenCalledTimes(1);
  });
});
