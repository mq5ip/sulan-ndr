import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import UpgradePage from './UpgradePage';
import { systemOpsApi } from '@/api/ops/system';
import { systemApi } from '@/api/system';
import { ApiError } from '@/api/client';
import { useAuthStore } from '@/stores/auth';
import { computeFileSha256 } from './sha256';
import type { UserOut } from '@/types/api';
import type {
  OfflineUpgradeJob,
  OfflineUpgradeStatus,
  OnlineUpgradeCheckResult,
  OnlineUpgradeLatest,
  OnlineUpgradeStatus,
} from '@/types/system';

vi.mock('@/api/ops/system', () => ({
  systemOpsApi: {
    offlineUpgradeStatus: vi.fn(),
    submitOfflineUpgrade: vi.fn(),
    offlineUpgradeJobs: vi.fn(),
    offlineUpgradeJob: vi.fn(),
    onlineUpgradeStatus: vi.fn(),
    onlineUpgradeCheck: vi.fn(),
    onlineUpgradeSubmit: vi.fn(),
  },
}));
vi.mock('@/api/system', () => ({
  systemApi: { issueConfirmation: vi.fn() },
}));
vi.mock('@/stores/toast', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));
vi.mock('./sha256', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./sha256')>();
  return { ...actual, computeFileSha256: vi.fn() };
});

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const ONLINE_HASH = 'c'.repeat(64);

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};
const viewer: UserOut = { ...admin, id: 2, username: 'viewer', role: 'viewer' };

function makeStatus(overrides: Partial<OfflineUpgradeStatus> = {}): OfflineUpgradeStatus {
  return {
    supported: true,
    reason: null,
    guidance: null,
    current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
    limits: { max_zip_bytes: 500 * 1024 * 1024, max_uncompressed_bytes: 2 * 1024 * 1024 * 1024, max_entries: 20000 },
    active_job: null,
    deployment: 'native',
    ...overrides,
  };
}

function makeJob(overrides: Partial<OfflineUpgradeJob> = {}): OfflineUpgradeJob {
  return {
    job_id: 'upg-20261216-000001-abcdef123456',
    status: 'upgrading',
    stage: 'install',
    progress: 50,
    message: '正在替换程序文件',
    error: null,
    active: true,
    terminal: false,
    created_at: '2026-12-16T09:00:00Z',
    updated_at: '2026-12-16T09:00:10Z',
    finished_at: null,
    filename: 'sulan-ndr-1.1.0-linux-x86_64.zip',
    zip_sha256: HASH_A,
    target: { version: '1.1.0', build: '20261216.2', arch: 'x86_64', edition: 'release' },
    current: { version: '1.0.0', build: '20261216' },
    backup_name: 'backup-1.0.0.tar.gz',
    exit_code: null,
    log_tail: null,
    ...overrides,
  };
}

function jobsPage(items: OfflineUpgradeJob[]) {
  return { items, total: items.length, page: 1, page_size: 20, pages: items.length ? 1 : 0 };
}

function confirmationRequired(): ApiError {
  return new ApiError({ status: 428, code: 'CONFIRMATION_REQUIRED', message: '该操作需要二次确认', details: { reason: 'missing' } });
}

function wrap(node: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } } });
  return (
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/system/upgrade']}>{node}</MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>
  );
}

function setRole(user: UserOut) {
  useAuthStore.setState({ user, accessToken: 't', refreshToken: 'r' } as never);
}

function pickFile(input: HTMLElement, file: File) {
  fireEvent.change(input, { target: { files: [file] } });
}

function mockStatus(status: OfflineUpgradeStatus) {
  vi.mocked(systemOpsApi.offlineUpgradeStatus).mockResolvedValue(status);
}

function mockLists(items: OfflineUpgradeJob[] = []) {
  vi.mocked(systemOpsApi.offlineUpgradeJobs).mockResolvedValue(jobsPage(items) as never);
}

function makeOnlineLatest(overrides: Partial<OnlineUpgradeLatest> = {}): OnlineUpgradeLatest {
  const asset = { name: 'sulan-ndr-1.1.0-linux-x86_64.zip', arch: 'x86_64', sha256: ONLINE_HASH, size: 104857600 };
  return {
    version: '1.1.0',
    build: '20261216.2',
    edition: 'release',
    product: 'Sulan NDR',
    tag: 'v1.1.0',
    assets: [asset],
    asset,
    ...overrides,
  };
}

const ONLINE_SOURCE = {
  url: 'https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest',
  default: true,
  override: false,
  repository: 'mq5ip/sulan-ndr',
  host: 'gitee.com',
};

function makeOnlineStatus(overrides: Partial<OnlineUpgradeStatus> = {}): OnlineUpgradeStatus {
  return {
    available: true,
    reason: null,
    guidance: null,
    current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
    source: ONLINE_SOURCE,
    signature: {
      algorithm: 'ed25519',
      key_configured: true,
      key_fingerprint: 'f'.repeat(64),
      status: 'unchecked',
      message: null,
      checked_at: null,
    },
    update_available: false,
    latest: null,
    last_check: null,
    active_job: null,
    limits: { max_zip_bytes: 512 * 1024 * 1024, max_manifest_bytes: 128 * 1024, max_assets: 8, max_redirects: 3 },
    deployment: 'native',
    ...overrides,
  };
}

function makeOnlineCheck(overrides: Partial<OnlineUpgradeCheckResult> = {}): OnlineUpgradeCheckResult {
  return {
    ok: true,
    checked_at: '2026-12-16T12:00:00Z',
    reason: null,
    message: null,
    current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
    source: ONLINE_SOURCE,
    signature: {
      algorithm: 'ed25519',
      key_configured: true,
      key_fingerprint: 'f'.repeat(64),
      status: 'valid',
      message: 'Ed25519 签名校验通过',
      checked_at: '2026-12-16T12:00:00Z',
    },
    update_available: true,
    latest: makeOnlineLatest(),
    ...overrides,
  };
}

function onlineToken() {
  return {
    token: 'tok-online',
    token_type: 'X-Confirm-Token',
    action: 'system.online_upgrade',
    target: 'system',
    purpose: 'ui:system.online_upgrade',
    expires_at: new Date(Date.now() + 120_000).toISOString(),
    expires_in_seconds: 120,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  setRole(admin);
  vi.mocked(computeFileSha256).mockResolvedValue(HASH_A);
  mockLists([]);
  vi.mocked(systemOpsApi.onlineUpgradeStatus).mockResolvedValue(makeOnlineStatus());
  vi.mocked(systemApi.issueConfirmation).mockResolvedValue({
    token: 'tok-upgrade',
    token_type: 'X-Confirm-Token',
    action: 'system.offline_upgrade',
    target: 'system',
    purpose: 'ui:system.offline_upgrade',
    expires_at: new Date(Date.now() + 120_000).toISOString(),
    expires_in_seconds: 120,
  } as never);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('UpgradePage', () => {
  it('只读用户：显示当前版本与不支持上传提示，不请求作业历史、不显示上传表单', async () => {
    setRole(viewer);
    mockStatus(makeStatus({ current: { version: '1.0.0', build: 'b1', edition: 'standard', arch: 'x86_64' } }));
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(makeJob());
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-admin-required')).toBeTruthy();
    expect(screen.getByTestId('upgrade-admin-required').textContent).toContain('仅管理员');
    expect(screen.queryByTestId('upgrade-upload-form')).toBeNull();
    expect(screen.queryByTestId('upgrade-jobs-refresh')).toBeNull();
    expect(screen.queryByText('升级历史')).toBeNull();
    expect(vi.mocked(systemOpsApi.offlineUpgradeJobs)).not.toHaveBeenCalled();
    expect(screen.getByText(/当前版本：/).textContent).toBe('当前版本：v1.0.0');
    expect(screen.queryByText(/构建：/)).toBeNull();
    expect(screen.getByTestId('upgrade-page').textContent).not.toContain('b1');
  });

  it('不支持站内升级（如 Windows）：展示原因、服务端 guidance 与 CLI 命令，禁用上传入口', async () => {
    mockStatus(makeStatus({
      supported: false,
      reason: 'not_linux',
      guidance: '当前平台为 Windows，仅支持 Linux 原生部署站内升级。',
      deployment: 'windows-dev',
      current: { version: '1.0.0', build: 'dev', edition: 'release', arch: 'amd64' },
    }));
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-unsupported')).toBeTruthy();
    expect(screen.getByTestId('upgrade-unsupported').textContent).toContain('非 Linux 平台');
    expect(screen.getByTestId('upgrade-unsupported-guidance').textContent).toContain('当前平台为 Windows');
    expect(screen.getByTestId('upgrade-cli-guidance').textContent).toContain('当前平台不支持系统内离线升级');
    const commands = screen.getByTestId('upgrade-cli-commands').textContent ?? '';
    expect(commands).toContain('sudo ndrctl upgrade --bundle');
    expect(commands).toContain('sha256sum');
    expect(screen.queryByTestId('upgrade-upload-form')).toBeNull();
    expect(screen.queryByTestId('upgrade-submit-btn')).toBeNull();
    expect(vi.mocked(systemOpsApi.offlineUpgradeJobs)).toHaveBeenCalledTimes(1);
  });

  it('上传 ZIP + SHA256 匹配 + 428 二次确认：保留同一 File 携带令牌重试，成功后展示升级结果', async () => {
    mockStatus(makeStatus());
    const file = new File([new Uint8Array(4096)], 'sulan-ndr-1.1.0-linux-x86_64.zip', { type: 'application/zip' });
    const submittedJob = makeJob({
      job_id: 'upg-new-1',
      status: 'succeeded',
      stage: 'done',
      progress: 100,
      message: '升级完成',
      active: false,
      terminal: true,
      finished_at: '2026-12-16T09:01:00Z',
      exit_code: 0,
      log_tail: ['校验通过', '服务已在新版本启动'],
    });
    vi.mocked(systemOpsApi.submitOfflineUpgrade)
      .mockRejectedValueOnce(confirmationRequired())
      .mockResolvedValueOnce({
        job_id: 'upg-new-1', status: 'queued',
        package: { filename: file.name, sha256: HASH_A, version: '1.1.0', build: '20261216.2', arch: 'x86_64', edition: 'release' },
        current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
      } as never);
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(submittedJob);
    render(wrap(<UpgradePage />));
    await screen.findByTestId('upgrade-upload-form');

    pickFile(screen.getByTestId('upgrade-zip-input'), file);
    await waitFor(() => expect(screen.getByTestId('upgrade-computed-sha').textContent).toBe(HASH_A));
    expect(screen.getByTestId('upgrade-file-info').textContent).toContain(file.name);
    expect(vi.mocked(computeFileSha256)).toHaveBeenCalledWith(file, expect.objectContaining({ signal: expect.any(AbortSignal) }));

    fireEvent.change(screen.getByTestId('upgrade-sha-input'), { target: { value: HASH_A } });
    await waitFor(() => expect(screen.getByTestId('upgrade-sha-match').textContent).toContain('校验值匹配（手动输入）'));
    const submit = screen.getByTestId('upgrade-submit-btn') as HTMLButtonElement;
    expect(submit.disabled).toBe(false);

    fireEvent.click(submit);
    await waitFor(() => expect(screen.getByText('确认执行离线整机升级？')).toBeTruthy());
    expect(vi.mocked(systemApi.issueConfirmation)).toHaveBeenCalledWith({
      action: 'system.offline_upgrade', target: 'system', purpose: 'ui:system.offline_upgrade',
    });
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[0][0]).toBe(file);
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[0][1]).toEqual({ sha256: HASH_A, sha256File: undefined });
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[0][2]).toBeUndefined();
    await waitFor(() => expect(screen.getByText(/确认令牌有效/)).toBeTruthy());

    fireEvent.click(screen.getByRole('button', { name: '确认升级' }));
    await waitFor(() => expect(vi.mocked(systemOpsApi.submitOfflineUpgrade)).toHaveBeenCalledTimes(2));
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[1][0]).toBe(file);
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[1][2]).toBe('tok-upgrade');

    expect(await screen.findByTestId('upgrade-result-succeeded')).toBeTruthy();
    expect(screen.getByTestId('upgrade-result-succeeded').textContent).toContain('升级成功');
    expect(screen.getByTestId('upgrade-result-succeeded').textContent).toContain('目标版本：1.1.0');
    expect(screen.getByTestId('upgrade-progress-card').textContent).toContain('upg-new-1');
    expect(screen.getByTestId('upgrade-job-status').textContent).toBe('升级成功');
    expect(vi.mocked(systemOpsApi.offlineUpgradeJob)).toHaveBeenCalled();
  });

  it('SHA256 不匹配：阻止提交并保留文件与期望值，不发升级请求', async () => {
    mockStatus(makeStatus());
    vi.mocked(computeFileSha256).mockResolvedValue(HASH_B);
    const file = new File([new Uint8Array(2048)], 'sulan-ndr-1.1.0-linux-x86_64.zip', { type: 'application/zip' });
    render(wrap(<UpgradePage />));
    await screen.findByTestId('upgrade-upload-form');
    pickFile(screen.getByTestId('upgrade-zip-input'), file);
    await waitFor(() => expect(screen.getByTestId('upgrade-computed-sha').textContent).toBe(HASH_B));
    fireEvent.change(screen.getByTestId('upgrade-sha-input'), { target: { value: HASH_A } });
    expect(await screen.findByTestId('upgrade-sha-mismatch-note')).toBeTruthy();
    expect(screen.getByTestId('upgrade-sha-match').textContent).toContain('校验值不匹配');
    expect((screen.getByTestId('upgrade-submit-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('upgrade-submit-blocked-note').textContent).toContain('SHA256 校验不匹配');
    fireEvent.click(screen.getByTestId('upgrade-submit-btn'));
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade)).not.toHaveBeenCalled();
    expect(screen.getByTestId('upgrade-file-info').textContent).toContain(file.name);
    expect((screen.getByTestId('upgrade-sha-input') as HTMLTextAreaElement).value).toBe(HASH_A);
  });

  it('上传 SHA256SUMS 校验文件匹配文件名，提交返回 422 SHA256_MISMATCH 时显示友好错误并保留文件', async () => {
    mockStatus(makeStatus());
    const file = new File([new Uint8Array(3000)], 'sulan-ndr-1.1.0-linux-x86_64.zip', { type: 'application/zip' });
    vi.mocked(systemOpsApi.submitOfflineUpgrade).mockRejectedValueOnce(
      new ApiError({ status: 422, code: 'SHA256_MISMATCH', message: '服务端校验 SHA256 不一致' }),
    );
    render(wrap(<UpgradePage />));
    await screen.findByTestId('upgrade-upload-form');
    pickFile(screen.getByTestId('upgrade-zip-input'), file);
    await waitFor(() => expect(screen.getByTestId('upgrade-computed-sha').textContent).toBe(HASH_A));
    const sums = new File([HASH_B + '  other.zip\n' + HASH_A + ' *sulan-ndr-1.1.0-linux-x86_64.zip\n'], 'SHA256SUMS', { type: 'text/plain' });
    pickFile(screen.getByTestId('upgrade-sha-file-input'), sums);
    await waitFor(() => expect(screen.getByTestId('upgrade-sha-match').textContent).toContain('校验值匹配（来自校验和文件）'));
    expect(screen.getByTestId('upgrade-sha-file-info').textContent).toContain('SHA256SUMS');

    fireEvent.click(screen.getByTestId('upgrade-submit-btn'));
    await screen.findByTestId('upgrade-submit-error');
    expect(screen.getByTestId('upgrade-submit-error').textContent).toContain('SHA256 校验不匹配');
    expect(screen.getByTestId('upgrade-submit-error').textContent).toContain('已选文件已保留');
    expect(vi.mocked(systemOpsApi.submitOfflineUpgrade).mock.calls[0][1]).toEqual({ sha256: HASH_A, sha256File: undefined });
    expect(screen.getByTestId('upgrade-file-info').textContent).toContain(file.name);
    expect(screen.getByTestId('upgrade-sha-file-info').textContent).toContain('SHA256SUMS');
  });

  it('自动接管进行中的作业并显示失败结果、错误信息与管理员日志摘要', async () => {
    const failed = makeJob({
      job_id: 'upg-failed-1',
      status: 'failed',
      stage: 'restart',
      progress: 80,
      message: '新版本健康检查失败',
      error: '新版本服务启动超时，已恢复旧版本文件',
      active: false,
      terminal: true,
      exit_code: 2,
      log_tail: ['[step] backup ok', '[step] install ok', '[error] health check failed'],
    });
    mockStatus(makeStatus({ active_job: failed }));
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(failed);
    vi.mocked(systemOpsApi.offlineUpgradeJobs).mockResolvedValue(jobsPage([failed]) as never);
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-result-failed')).toBeTruthy();
    expect(screen.getByTestId('upgrade-result-failed').textContent).toContain('升级失败');
    expect(screen.getByTestId('upgrade-result-failed').textContent).toContain('新版本服务启动超时');
    const details = screen.getByTestId('upgrade-log-details');
    expect(details.textContent).toContain('3 行');
    fireEvent.click(details.querySelector('summary')!);
    expect(screen.getByTestId('upgrade-log-tail').textContent).toContain('[error] health check failed');
    expect(screen.getByTestId('upgrade-job-status').textContent).toBe('升级失败');
  });

  it('自动接管已回滚作业：展示回滚提示与原版本', async () => {
    const rolled = makeJob({
      job_id: 'upg-rolled-1',
      status: 'rolled_back',
      stage: 'rollback',
      progress: 95,
      message: '健康检查失败，已回滚',
      error: '健康检查失败',
      active: false,
      terminal: true,
      exit_code: 1,
      log_tail: [],
    });
    mockStatus(makeStatus({ active_job: rolled }));
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(rolled);
    vi.mocked(systemOpsApi.offlineUpgradeJobs).mockResolvedValue(jobsPage([rolled]) as never);
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-result-rolled_back')).toBeTruthy();
    expect(screen.getByTestId('upgrade-result-rolled_back').textContent).toContain('已自动回滚');
    expect(screen.getByTestId('upgrade-result-rolled_back').textContent).toContain('原版本 1.0.0');
    expect(screen.getByTestId('upgrade-job-status').textContent).toBe('已回滚');
    expect(screen.getByTestId('upgrade-log-empty')).toBeTruthy();
  });

  it('服务重启轮询失败：显示重启等待提示与重试信息（非终态中断）', async () => {
    const active = makeJob({ job_id: 'upg-restart-1', status: 'restarting', stage: 'restart', progress: 90, message: '等待服务恢复', active: true, terminal: false });
    mockStatus(makeStatus({ active_job: active }));
    vi.mocked(systemOpsApi.offlineUpgradeJob).mockRejectedValue(Object.assign(new Error('service unavailable'), { status: 503 }));
    vi.mocked(systemOpsApi.offlineUpgradeJobs).mockResolvedValue(jobsPage([]) as never);
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-restart-banner')).toBeTruthy();
    const text = screen.getByTestId('upgrade-restart-banner').textContent ?? '';
    expect(text).toContain('服务正在重启，等待恢复后继续');
    expect(text).toContain('第 1 次');
    expect(text).toContain('下次等待 2 秒');
    expect(text).toContain('约 10 分钟');
    expect(screen.getByTestId('upgrade-job-status').textContent).toBe('服务重启中');
  });

  it('升级历史列表：管理员分页查看并打开作业详情（含日志摘要）', async () => {
    mockStatus(makeStatus());
    const oldJob = makeJob({
      job_id: 'upg-old-1',
      status: 'failed',
      stage: 'validate',
      progress: 15,
      message: '校验失败',
      error: 'SHA256 不匹配',
      active: false,
      terminal: true,
      finished_at: '2026-12-15T09:00:30Z',
      log_tail: ['validate failed: sha mismatch'],
    });
    mockLists([oldJob]);
    render(wrap(<UpgradePage />));
    const detailBtn = await screen.findByTestId('upgrade-history-detail-upg-old-1');
    expect(vi.mocked(systemOpsApi.offlineUpgradeJobs)).toHaveBeenCalledWith({ page: 1, page_size: 20 }, expect.objectContaining({ signal: expect.any(AbortSignal) }));
    fireEvent.click(detailBtn);
    const detail = await screen.findByTestId('upgrade-history-detail');
    expect(detail.textContent).toContain('upg-old-1');
    expect(detail.textContent).toContain('SHA256 不匹配');
    expect(detail.textContent).toContain('validate failed: sha mismatch');
  });

  it('文件校验：非 .zip 显示错误且不计算哈希；状态接口失败显示错误条并可重试', async () => {
    mockStatus(makeStatus());
    render(wrap(<UpgradePage />));
    await screen.findByTestId('upgrade-upload-form');
    const bad = new File([new Uint8Array(100)], 'bundle.tar.gz');
    pickFile(screen.getByTestId('upgrade-zip-input'), bad);
    expect((await screen.findByTestId('upgrade-file-error')).textContent).toContain('.zip');
    expect(vi.mocked(computeFileSha256)).not.toHaveBeenCalled();
    expect((screen.getByTestId('upgrade-submit-btn') as HTMLButtonElement).disabled).toBe(true);
    cleanup();

    vi.mocked(systemOpsApi.offlineUpgradeStatus).mockRejectedValueOnce(new ApiError({ status: 500, code: 'INTERNAL_ERROR', message: '服务暂时不可用' }));
    vi.mocked(systemOpsApi.offlineUpgradeStatus).mockResolvedValueOnce(makeStatus());
    render(wrap(<UpgradePage />));
    expect(await screen.findByTestId('upgrade-status-error')).toBeTruthy();
    expect(screen.getByTestId('upgrade-status-error').textContent).toContain('无法读取离线升级状态');
    fireEvent.click(within(screen.getByTestId('upgrade-status-error')).getByRole('button', { name: '重试' }));
    expect(await screen.findByTestId('upgrade-upload-form')).toBeTruthy();
  });

  describe('在线升级（Gitee Releases）', () => {
    it('管理员检查更新：展示新版本、发布说明、清单摘要与 Ed25519 签名通过，并启用立即升级', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck({
        latest: makeOnlineLatest({ release_notes: '新增在线自动升级与 Ed25519 签名校验' }),
      }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      expect(screen.getByTestId('online-source-url').textContent).toContain(
        'https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest',
      );
      expect(screen.getByTestId('online-signature-status').textContent).toContain('尚未校验');
      expect(screen.getByTestId('online-not-checked')).toBeTruthy();
      expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(true);
      expect(screen.getByTestId('online-upgrade-blocked-note').textContent).toContain('请先点击「检查更新」');
      fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
      expect(await screen.findByTestId('online-update-available')).toBeTruthy();
      expect(vi.mocked(systemOpsApi.onlineUpgradeCheck)).toHaveBeenCalledWith({});
      const banner = screen.getByTestId('online-update-available').textContent ?? '';
      expect(banner).toContain('发现新版本 v1.1.0');
      expect(banner).toContain('目标版本：1.1.0');
      expect(banner).not.toContain('20261216.2');
      expect(banner).not.toContain('构建');
      expect(banner).toContain('v1.1.0');
      expect(screen.getByTestId('online-release-notes').textContent).toContain('新增在线自动升级与 Ed25519 签名校验');
      expect(screen.getByTestId('online-signature-status').textContent).toContain('Ed25519 签名校验通过');
      expect(screen.getByTestId('online-asset-name').textContent).toBe('sulan-ndr-1.1.0-linux-x86_64.zip');
      const detail = screen.getByTestId('online-latest-detail').textContent ?? '';
      expect(detail).toContain('product=Sulan NDR');
      expect(detail).toContain('version=1.1.0');
      expect(detail).toContain('edition=release');
      expect(detail).not.toContain('build=');
      expect(detail).not.toContain('20261216.2');
      expect(detail).toContain(ONLINE_HASH);
      expect(screen.getByTestId('upgrade-page').textContent).not.toContain('20261216.2');
      await waitFor(() => expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(false));
      expect(screen.queryByTestId('online-upgrade-blocked-note')).toBeNull();
    });

    it('已是新版本：显示“当前已是最新版本”，立即升级保持禁用', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck({ update_available: false, latest: null }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
      expect(await screen.findByTestId('online-up-to-date')).toBeTruthy();
      expect(screen.getByTestId('online-up-to-date').textContent).toContain('当前已是最新版本');
      expect(screen.queryByTestId('online-update-available')).toBeNull();
      expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(true);
      expect(screen.getByTestId('online-upgrade-blocked-note').textContent).toContain('当前已是最新版本，无需升级');
    });

    it('检查返回 ok=false（签名无效）：展示签名校验失败与服务端消息，禁用立即升级', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck({
        ok: false,
        reason: 'invalid_signature',
        message: '签名与清单字节不匹配',
        update_available: false,
        latest: null,
        signature: {
          algorithm: 'ed25519',
          key_configured: true,
          key_fingerprint: 'f'.repeat(64),
          status: 'invalid',
          message: 'Ed25519 验签失败',
          checked_at: '2026-12-16T12:00:00Z',
        },
      }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
      const failure = await screen.findByTestId('online-check-failure');
      expect(failure.textContent).toContain('更新检查未通过');
      expect(failure.textContent).toContain('发布清单 Ed25519 签名校验失败');
      expect(failure.textContent).toContain('签名与清单字节不匹配');
      expect(screen.getByTestId('online-signature-status').textContent).toContain('Ed25519 签名校验失败');
      expect(screen.getByTestId('online-signature-message').textContent).toContain('Ed25519 验签失败');
      expect(screen.queryByTestId('online-update-available')).toBeNull();
      expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(true);
      expect(screen.getByTestId('online-upgrade-blocked-note').textContent).toContain('更新检查未通过');
    });

    it('检查更新失败中文映射：网络错误、429、5xx 与 422 非法更新源，并可重试', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck)
        .mockRejectedValueOnce(new ApiError({ status: 0, code: 'NETWORK_ERROR', message: '网络错误' }))
        .mockRejectedValueOnce(new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'too many requests' }))
        .mockRejectedValueOnce(new ApiError({ status: 503, code: 'SERVICE_UNAVAILABLE', message: '升级服务繁忙' }))
        .mockRejectedValueOnce(new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: '更新源非法', details: { reason: 'ssrf_blocked' } }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      const checkBtn = screen.getByTestId('online-upgrade-check-btn');
      fireEvent.click(checkBtn);
      expect((await screen.findByTestId('online-check-error')).textContent).toContain('无法连接后端服务');
      fireEvent.click(screen.getByTestId('online-check-retry'));
      await waitFor(() => expect(screen.getByTestId('online-check-error').textContent).toContain('请求过于频繁（HTTP 429）'));
      fireEvent.click(screen.getByTestId('online-check-retry'));
      await waitFor(() => expect(screen.getByTestId('online-check-error').textContent).toContain('升级服务暂时不可用（HTTP 503）'));
      fireEvent.click(screen.getByTestId('online-check-retry'));
      await waitFor(() => {
        const text = screen.getByTestId('online-check-error').textContent ?? '';
        expect(text).toContain('更新源不可用');
        expect(text).toContain('出站安全策略拒绝');
      });
      expect(vi.mocked(systemOpsApi.onlineUpgradeCheck)).toHaveBeenCalledTimes(4);
    });

    it('立即升级 + 428 二次确认：申请 system.online_upgrade 令牌并携带令牌提交，成功后进入作业进度并展示成功结果', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck());
      vi.mocked(systemApi.issueConfirmation).mockResolvedValue(onlineToken() as never);
      vi.mocked(systemOpsApi.onlineUpgradeSubmit)
        .mockRejectedValueOnce(confirmationRequired())
        .mockResolvedValueOnce({
          job_id: 'upg-online-1',
          status: 'queued',
          origin: 'online',
          package: {
            filename: 'sulan-ndr-1.1.0-linux-x86_64.zip',
            sha256: ONLINE_HASH,
            version: '1.1.0',
            build: '20261216.2',
            arch: 'x86_64',
            edition: 'release',
          },
          current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
        } as never);
      vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(makeJob({
        job_id: 'upg-online-1',
        status: 'succeeded',
        stage: 'done',
        progress: 100,
        message: '在线升级完成',
        active: false,
        terminal: true,
        finished_at: '2026-12-16T12:05:00Z',
        exit_code: 0,
        log_tail: ['下载完成', 'Ed25519 签名校验通过', 'SHA-256 校验通过', '服务已在新版本启动'],
      }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
      await screen.findByTestId('online-update-available');
      expect(screen.getByTestId('online-release-notes').textContent).toContain('更新源未提供发布说明');
      await waitFor(() => expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(false));
      fireEvent.click(screen.getByTestId('online-upgrade-now-btn'));
      await waitFor(() => expect(screen.getByText('确认执行在线自动升级？')).toBeTruthy());
      expect(vi.mocked(systemApi.issueConfirmation)).toHaveBeenCalledWith({
        action: 'system.online_upgrade', target: 'system', purpose: 'ui:system.online_upgrade',
      });
      expect(vi.mocked(systemOpsApi.onlineUpgradeSubmit)).toHaveBeenCalledTimes(1);
      expect(vi.mocked(systemOpsApi.onlineUpgradeSubmit).mock.calls[0][0]).toBeUndefined();
      const dialog = screen.getByRole('dialog');
      expect(dialog.textContent).toContain('版本 1.1.0 · v1.1.0');
      expect(dialog.textContent).not.toContain('20261216.2');
      expect(dialog.textContent).toContain('确认令牌有效');
      expect(dialog.textContent).toContain('action=system.online_upgrade');
      fireEvent.click(within(dialog).getByRole('button', { name: '确认升级' }));
      await waitFor(() => expect(vi.mocked(systemOpsApi.onlineUpgradeSubmit)).toHaveBeenCalledTimes(2));
      expect(vi.mocked(systemOpsApi.onlineUpgradeSubmit).mock.calls[1][0]).toBe('tok-online');
      expect(await screen.findByTestId('upgrade-result-succeeded')).toBeTruthy();
      expect(screen.getByTestId('upgrade-progress-card').textContent).toContain('upg-online-1');
      expect(screen.getByTestId('upgrade-job-status').textContent).toBe('升级成功');
    });

    for (const tc of [
      {
        name: '签名无效 422',
        error: new ApiError({ status: 422, code: 'SIGNATURE_INVALID', message: '签名无效', details: { reason: 'invalid_signature' } }),
        expect: ['发布清单签名校验失败', '升级包不可信'],
      },
      {
        name: 'SHA256 不符 422',
        error: new ApiError({ status: 422, code: 'CHECKSUM_MISMATCH', message: '校验失败', details: { reason: 'sha256_mismatch' } }),
        expect: ['升级包校验失败', '升级包 SHA-256 与签名清单不一致'],
      },
      {
        name: '版本过旧 422',
        error: new ApiError({ status: 422, code: 'VERSION_TOO_OLD', message: '版本过低', details: { reason: 'version_downgrade' } }),
        expect: ['不允许降级', '目标版本低于当前版本'],
      },
      {
        name: '架构不支持 422',
        error: new ApiError({ status: 422, code: 'ARCH_MISMATCH', message: '架构不匹配', details: { reason: 'arch_mismatch' } }),
        expect: ['架构不支持'],
      },
      {
        name: '升级进行中 409',
        error: new ApiError({ status: 409, code: 'UPGRADE_IN_PROGRESS', message: '升级进行中', details: { reason: 'upgrade_in_progress', active_job_id: 'upg-active-9' } }),
        expect: ['已有升级作业正在进行中', 'upg-active-9'],
      },
      {
        name: '已是最新 409',
        error: new ApiError({ status: 409, code: 'CONFLICT', message: '已是最新', details: { reason: 'already_latest' } }),
        expect: ['当前已是最新版本，无需升级'],
      },
      {
        name: '429 限流',
        error: new ApiError({ status: 429, code: 'RATE_LIMITED', message: 'too many requests' }),
        expect: ['请求过于频繁（HTTP 429）'],
      },
      {
        name: '503 服务不可用',
        error: new ApiError({ status: 503, code: 'SERVICE_UNAVAILABLE', message: '升级服务繁忙' }),
        expect: ['升级服务暂时不可用（HTTP 503）', '升级服务繁忙'],
      },
      {
        name: '422 非法更新源',
        error: new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: '更新源非法', details: { reason: 'ssrf_blocked' } }),
        expect: ['更新源不可用', '出站安全策略拒绝'],
      },
    ]) {
      it('立即升级失败中文映射：' + tc.name, async () => {
        mockStatus(makeStatus());
        vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck());
        vi.mocked(systemApi.issueConfirmation).mockResolvedValue(onlineToken() as never);
        vi.mocked(systemOpsApi.onlineUpgradeSubmit)
          .mockRejectedValueOnce(confirmationRequired())
          .mockRejectedValueOnce(tc.error);
        vi.mocked(systemOpsApi.offlineUpgradeJob).mockResolvedValue(makeJob({ job_id: 'upg-active-9' }));
        render(wrap(<UpgradePage />));
        await screen.findByTestId('online-upgrade-content');
        fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
        await screen.findByTestId('online-update-available');
        await waitFor(() => expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(false));
        fireEvent.click(screen.getByTestId('online-upgrade-now-btn'));
        await waitFor(() => expect(screen.getByText('确认执行在线自动升级？')).toBeTruthy());
        const dialog = screen.getByRole('dialog');
        fireEvent.click(within(dialog).getByRole('button', { name: '确认升级' }));
        const banner = await screen.findByTestId('online-upgrade-error');
        const text = banner.textContent ?? '';
        for (const expected of tc.expect) expect(text).toContain(expected);
        expect(banner.textContent).toContain('在线升级提交失败');
      });
    }

    it('在线升级提交后进入作业轮询：服务重启时显示等待恢复，退避重试后恢复并展示成功', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeCheck).mockResolvedValue(makeOnlineCheck());
      vi.mocked(systemApi.issueConfirmation).mockResolvedValue(onlineToken() as never);
      vi.mocked(systemOpsApi.onlineUpgradeSubmit)
        .mockRejectedValueOnce(confirmationRequired())
        .mockResolvedValueOnce({
          job_id: 'upg-online-restart',
          status: 'queued',
          origin: 'online',
          package: {
            filename: 'sulan-ndr-1.1.0-linux-x86_64.zip',
            sha256: ONLINE_HASH,
            version: '1.1.0',
            build: '20261216.2',
            arch: 'x86_64',
            edition: 'release',
          },
          current: { version: '1.0.0', build: '20261216', edition: 'release', arch: 'x86_64' },
        } as never);
      const restartJob = makeJob({
        job_id: 'upg-online-restart',
        status: 'restarting',
        stage: 'restart',
        progress: 90,
        message: '等待服务恢复',
        active: true,
        terminal: false,
      });
      const finished = makeJob({
        job_id: 'upg-online-restart',
        status: 'succeeded',
        stage: 'done',
        progress: 100,
        message: '升级完成',
        active: false,
        terminal: true,
        finished_at: '2026-12-16T12:06:00Z',
        exit_code: 0,
      });
      vi.mocked(systemOpsApi.offlineUpgradeJob)
        .mockRejectedValueOnce(Object.assign(new Error('service unavailable'), { status: 503 }))
        .mockResolvedValue(restartJob)
        .mockResolvedValue(finished);
      vi.mocked(systemOpsApi.offlineUpgradeJobs).mockResolvedValue(jobsPage([]) as never);
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      fireEvent.click(screen.getByTestId('online-upgrade-check-btn'));
      await screen.findByTestId('online-update-available');
      await waitFor(() => expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(false));
      fireEvent.click(screen.getByTestId('online-upgrade-now-btn'));
      await waitFor(() => expect(screen.getByText('确认执行在线自动升级？')).toBeTruthy());
      fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '确认升级' }));
      const restartBanner = await screen.findByTestId('upgrade-restart-banner');
      const bannerText = restartBanner.textContent ?? '';
      expect(bannerText).toContain('服务正在重启，等待恢复后继续');
      expect(bannerText).toContain('第 1 次');
      expect(bannerText).toContain('下次等待 2 秒');
      expect(bannerText).toContain('约 10 分钟');
      expect(vi.mocked(systemOpsApi.offlineUpgradeJob).mock.calls[0][0]).toBe('upg-online-restart');
      // 退避 2 秒后重试成功（服务恢复），展示终态成功且重启等待提示消失
      expect(await screen.findByTestId('upgrade-result-succeeded', undefined, { timeout: 6000 })).toBeTruthy();
      await waitFor(() => expect(screen.queryByTestId('upgrade-restart-banner')).toBeNull());
      expect(screen.getByTestId('upgrade-job-status').textContent).toBe('升级成功');
      expect(vi.mocked(systemOpsApi.offlineUpgradeJob).mock.calls.length).toBeGreaterThanOrEqual(2);
    });

    it('在线升级不可用（缺公钥 fail-closed）：显示原因与说明，立即升级禁用且空值安全', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeStatus).mockResolvedValue(makeOnlineStatus({
        available: false,
        reason: 'public_key_unavailable',
        guidance: '请在服务器放置受信 Ed25519 公钥并重启后端。',
        current: undefined,
        source: undefined,
        signature: undefined,
        latest: undefined,
        last_check: undefined,
      }));
      render(wrap(<UpgradePage />));
      const unavailable = await screen.findByTestId('online-upgrade-unavailable');
      expect(unavailable.textContent).toContain('在线升级当前不可用');
      expect(unavailable.textContent).toContain('未配置受信发布公钥');
      expect(unavailable.textContent).toContain('public_key_unavailable');
      expect(unavailable.textContent).toContain('fail-closed');
      expect(unavailable.textContent).toContain('请在服务器放置受信 Ed25519 公钥并重启后端');
      expect(screen.getByTestId('online-source-url').textContent).toBe('—');
      expect(screen.getByTestId('online-signature-status').textContent).toContain('尚未校验');
      expect(screen.queryByTestId('online-update-available')).toBeNull();
      expect((screen.getByTestId('online-upgrade-now-btn') as HTMLButtonElement).disabled).toBe(true);
      expect(screen.getByTestId('online-upgrade-blocked-note').textContent).toContain('在线升级当前不可用');
    });

    it('在线状态加载中只显示骨架屏，不闪假数据；加载完成后展示真实内容', async () => {
      mockStatus(makeStatus());
      let resolveStatus: (s: OnlineUpgradeStatus) => void = () => {};
      vi.mocked(systemOpsApi.onlineUpgradeStatus).mockReturnValue(new Promise<OnlineUpgradeStatus>((resolve) => { resolveStatus = resolve; }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-loading');
      expect(screen.queryByTestId('online-upgrade-content')).toBeNull();
      expect(screen.queryByTestId('online-update-available')).toBeNull();
      expect(screen.queryByTestId('online-up-to-date')).toBeNull();
      expect(screen.queryByTestId('online-upgrade-now-btn')).toBeNull();
      resolveStatus(makeOnlineStatus());
      expect(await screen.findByTestId('online-upgrade-content')).toBeTruthy();
      expect(screen.getByTestId('online-source-url').textContent).toContain('gitee.com');
    });

    it('在线状态接口失败：显示错误条并可重试恢复', async () => {
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeStatus)
        .mockRejectedValueOnce(new ApiError({ status: 500, code: 'INTERNAL_ERROR', message: '服务暂时不可用' }))
        .mockResolvedValue(makeOnlineStatus());
      render(wrap(<UpgradePage />));
      const errBox = await screen.findByTestId('online-status-error');
      expect(errBox.textContent).toContain('无法读取在线升级状态');
      fireEvent.click(within(errBox).getByRole('button', { name: '重试' }));
      expect(await screen.findByTestId('online-upgrade-content')).toBeTruthy();
      expect(screen.getByTestId('online-source-url').textContent).toContain('gitee.com');
    });

    it('只读用户：可查看在线升级状态与更新信息，但不显示检查更新/立即升级按钮，不发起写请求', async () => {
      setRole(viewer);
      mockStatus(makeStatus());
      vi.mocked(systemOpsApi.onlineUpgradeStatus).mockResolvedValue(makeOnlineStatus({
        update_available: true,
        latest: makeOnlineLatest(),
        last_check: makeOnlineCheck({ latest: makeOnlineLatest({ release_notes: '只读可见的发布说明' }) }),
      }));
      render(wrap(<UpgradePage />));
      await screen.findByTestId('online-upgrade-content');
      const note = screen.getByTestId('online-upgrade-admin-required');
      expect(note.textContent).toContain('仅管理员');
      expect(note.textContent).toContain('写请求仍由服务端按管理员权限校验并拦截');
      expect(screen.queryByTestId('online-upgrade-actions')).toBeNull();
      expect(screen.queryByTestId('online-upgrade-check-btn')).toBeNull();
      expect(screen.queryByTestId('online-upgrade-now-btn')).toBeNull();
      expect(screen.queryByTestId('online-upgrade-blocked-note')).toBeNull();
      expect(screen.getByTestId('online-source-url').textContent).toContain('gitee.com');
      expect(screen.getByTestId('online-update-available').textContent).toContain('发现新版本 v1.1.0');
      expect(screen.getByTestId('online-signature-status').textContent).toContain('Ed25519 签名校验通过');
      expect(vi.mocked(systemOpsApi.onlineUpgradeCheck)).not.toHaveBeenCalled();
      expect(vi.mocked(systemOpsApi.onlineUpgradeSubmit)).not.toHaveBeenCalled();
      expect(vi.mocked(systemOpsApi.offlineUpgradeJobs)).not.toHaveBeenCalled();
    });
  });
});
