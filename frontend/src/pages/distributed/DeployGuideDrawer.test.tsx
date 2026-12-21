import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TooltipProvider } from '@/components/ui';
import DeployGuideDrawer from './DeployGuideDrawer';
import { distributedApi, type ProbeDeployInfo } from '@/api/ops/distributed';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/distributed', () => ({
  distributedApi: { probeDeployInfo: vi.fn() },
}));
const deployMock = vi.mocked(distributedApi.probeDeployInfo);

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

const fixture: ProbeDeployInfo = {
  product: 'Sulan NDR Probe', version: '1.2.0', build: '20261215',
  packages: [
    { arch: 'amd64', filename: 'sulan-probe-1.2.0-linux-amd64.tar.gz', format: 'tar.gz', unpack_dir: 'sulan-probe-1.2.0', installer: 'install-probe.sh' },
    { arch: 'arm64', filename: 'sulan-probe-1.2.0-linux-arm64.tar.gz', format: 'tar.gz', unpack_dir: 'sulan-probe-1.2.0-arm64', installer: 'install-probe.sh' },
  ],
  unpack_command_template: 'tar -xzf {filename} && cd {unpack_dir}',
  install_script: 'install-probe.sh',
  install_command_template: 'sudo ./install-probe.sh --center {center_url} --token-file {token_file} --name {probe_name} --interface {interface} --ca-cert {ca_cert}',
  install_command: 'sudo ./install-probe.sh --center {center_url} --token-file {token_file}',
  requirements: { os: 'Linux', python: '3.11+' },
  options: { center: '--center URL', tls: '--ca-cert FILE / --insecure' },
  notes: ['令牌文件权限应为 600'],
  docs_path: 'deploy/probe/README.md', token_endpoint: '/api/v1/distributed/enrollment-tokens',
} as ProbeDeployInfo;

function makeClient() { return new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } }); }

function renderDrawer(props: Partial<React.ComponentProps<typeof DeployGuideDrawer>> = {}) {
  const onOpenChange = vi.fn();
  const onGoTokens = vi.fn();
  const onGoNodes = vi.fn();
  const utils = render(
    <TooltipProvider>
      <QueryClientProvider client={makeClient()}>
        <DeployGuideDrawer open onOpenChange={onOpenChange} onGoTokens={onGoTokens} onGoNodes={onGoNodes} {...props} />
      </QueryClientProvider>
    </TooltipProvider>,
  );
  return { ...utils, onOpenChange, onGoTokens, onGoNodes };
}

beforeEach(() => {
  deployMock.mockReset();
  useAuthStore.setState({ user: admin });
});
describe('DeployGuideDrawer', () => {
  it('渲染分步指南、真实包名与当前 origin，并可切换架构', async () => {
    deployMock.mockResolvedValue(fixture);
    renderDrawer();
    const root = await screen.findByTestId('deploy-guide-meta');
    expect(root.textContent).toContain('Sulan NDR Probe');
    expect(root.textContent).toContain('1.2.0');
    expect(root.textContent).not.toContain('20261215');
    expect(root.textContent).not.toContain('构建');
    const origin = window.location.origin;
    expect(screen.getByTestId('deploy-guide-origin').textContent).toBe(origin);
    expect(screen.getByTestId('deploy-guide-step-tokens').textContent).toContain('创建注册令牌');
    expect(screen.getByTestId('deploy-guide-package-info').textContent).toContain('sulan-probe-1.2.0-linux-amd64.tar.gz');
    expect(screen.getByTestId('deploy-guide-install').textContent).toContain('--center ' + origin);
    expect(screen.getByTestId('deploy-guide-install').textContent).not.toContain('{center_url}');
    expect(screen.getByTestId('deploy-guide-install').textContent).not.toContain('T48');
    fireEvent.click(screen.getByTestId('deploy-package-arm64'));
    expect(screen.getByTestId('deploy-package-arm64').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('deploy-guide-package-info').textContent).toContain('sulan-probe-1.2.0-linux-arm64.tar.gz');
    expect(screen.getByTestId('deploy-guide-scp').textContent).toContain('arm64.tar.gz');
  });
  it('接口失败显示错误、文档指引与重试，重试成功后恢复', async () => {
    deployMock.mockRejectedValue(new Error('network down'));
    renderDrawer();
    expect(await screen.findByTestId('deploy-guide-error', {}, { timeout: 4000 })).toBeTruthy();
    const hint = screen.getByTestId('deploy-guide-docs-hint');
    expect(hint.textContent).toContain('deploy/probe/README.md');
    expect(hint.textContent).toContain('docs/DEPLOYMENT.md');
    expect(hint.textContent).toContain('不展示未经接口返回的包名或命令');
    const callsBefore = deployMock.mock.calls.length;
    deployMock.mockResolvedValue(fixture);
    fireEvent.click(screen.getByTestId('deploy-guide-retry'));
    await waitFor(() => expect(screen.getByTestId('deploy-guide-meta')).toBeTruthy());
    expect(deployMock.mock.calls.length).toBeGreaterThan(callsBefore);
  });
  it('接口缺少可用包时显示不完整提示而非编造命令', async () => {
    deployMock.mockResolvedValue({ ...fixture, packages: [] } as unknown as ProbeDeployInfo);
    renderDrawer();
    expect(await screen.findByTestId('deploy-guide-incomplete')).toBeTruthy();
    expect(screen.queryByTestId('deploy-guide-install')).toBeNull();
  });
});
