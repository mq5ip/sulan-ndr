import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TasksTab } from './TasksTab';
import { ApiError } from '@/api/client';
import { useAuthStore } from '@/stores/auth';
import type { CaptureTask } from '@/api/ops/capture';
import type { UserOut } from '@/types/api';

const mocks = vi.hoisted(() => ({
  tasks: vi.fn(),
  interfaces: vi.fn(),
  pcaps: vi.fn(),
  task: vi.fn(),
  createTask: vi.fn(),
  updateTask: vi.fn(),
  deleteTask: vi.fn(),
  replay: vi.fn(),
  startTask: vi.fn(),
  pauseTask: vi.fn(),
  resumeTask: vi.fn(),
  stopTask: vi.fn(),
}));

vi.mock('@/api/ops/capture', () => ({ captureApi: mocks }));

const analyst: UserOut = {
  id: 1, username: 'tester', role: 'analyst', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function task(overrides: Partial<CaptureTask> = {}): CaptureTask {
  return {
    id: 5, name: '旧任务', mode: 'replay', status: 'completed', interface: null,
    bpf_filter: null, pcap_path: 'pcap/demo.pcap', replay_speed: 1, packet_limit: null,
    duration_seconds: null, packets_captured: 10, bytes_captured: 1024, flows_parsed: 1,
    alerts_generated: 0, is_simulated: false, restart_policy: 'none', auto_start: null,
    started_at: null, stopped_at: null, last_error: null, config: {}, created_by: 'tester',
    created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
    ...overrides,
  } as CaptureTask;
}

function renderTasks() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <QueryClientProvider client={client}>
      <TasksTab onGoInterfaces={() => {}} onGoPcaps={() => {}} />
    </QueryClientProvider>,
  );
}

async function openCreateModal() {
  const buttons = await screen.findAllByRole('button', { name: /新建采集任务/ });
  fireEvent.click(buttons[0]);
  await waitFor(() => expect(document.getElementById('ct-name')).toBeTruthy());
  await screen.findByTestId('ct-restart-policy');
}

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.tasks.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, pages: 0 });
  mocks.interfaces.mockResolvedValue({ items: [{ name: 'eth0', is_up: true, is_capture_candidate: true }] });
  mocks.pcaps.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 100, pages: 0 });
  mocks.task.mockResolvedValue(null);
  mocks.createTask.mockResolvedValue(task({ id: 9, name: 'created', status: 'pending' }));
  mocks.updateTask.mockResolvedValue(task({}));
  useAuthStore.setState({ user: analyst });
});

describe('TasksTab create flow', () => {
  it('creates a demo task with auto_start and omits restart_policy for non-live modes', async () => {
    renderTasks();
    await openCreateModal();
    const policy = screen.getByTestId('ct-restart-policy') as HTMLSelectElement;
    expect(policy.disabled).toBe(true);
    fireEvent.change(document.getElementById('ct-name')!, { target: { value: 'T48 演示任务' } });
    fireEvent.click(screen.getByTestId('ct-submit'));
    await waitFor(() => expect(mocks.createTask).toHaveBeenCalledTimes(1));
    const body = mocks.createTask.mock.calls[0][0];
    expect(body).toMatchObject({ name: 'T48 演示任务', mode: 'demo', auto_start: true });
    expect(body).not.toHaveProperty('restart_policy');
    expect(body).not.toHaveProperty('interface');
    expect(body).not.toHaveProperty('packet_limit');
  });

  it('sends live interface and explicit restart_policy when chosen', async () => {
    renderTasks();
    await openCreateModal();
    fireEvent.change(document.getElementById('ct-name')!, { target: { value: '核心交换机旁路' } });
    fireEvent.change(document.getElementById('ct-mode')!, { target: { value: 'live' } });
    const policy = screen.getByTestId('ct-restart-policy') as HTMLSelectElement;
    expect(policy.disabled).toBe(false);
    fireEvent.change(document.getElementById('ct-iface')!, { target: { value: 'eth0' } });
    fireEvent.change(policy, { target: { value: 'on_boot' } });
    fireEvent.click(screen.getByTestId('ct-submit'));
    await waitFor(() => expect(mocks.createTask).toHaveBeenCalledTimes(1));
    expect(mocks.createTask.mock.calls[0][0]).toMatchObject({
      name: '核心交换机旁路', mode: 'live', auto_start: true, interface: 'eth0', restart_policy: 'on_boot',
    });
  });

  it('validates required fields and positive-integer limits before calling the API', async () => {
    renderTasks();
    await openCreateModal();
    fireEvent.change(document.getElementById('ct-limit')!, { target: { value: '0' } });
    fireEvent.click(screen.getByTestId('ct-submit'));
    expect((await screen.findByTestId('ct-error-name')).textContent).toBe('请填写任务名称');
    expect((await screen.findByTestId('ct-error-limit')).textContent).toContain('正整数');
    expect(mocks.createTask).not.toHaveBeenCalled();
  });

  it('shows 422 field errors inline and keeps the modal open', async () => {
    mocks.createTask.mockRejectedValueOnce(new ApiError({
      status: 422, code: 'VALIDATION_ERROR', message: '请求校验失败',
      details: [
        { field: 'name', message: '任务名称已存在' },
        { field: 'bpf_filter', message: 'BPF 过滤语法非法' },
      ],
    }));
    renderTasks();
    await openCreateModal();
    fireEvent.change(document.getElementById('ct-name')!, { target: { value: '重复名' } });
    fireEvent.click(screen.getByTestId('ct-submit'));
    expect((await screen.findByTestId('ct-error-name')).textContent).toBe('任务名称已存在');
    expect(screen.getByText('BPF 过滤语法非法')).toBeTruthy();
    expect(screen.getByTestId('ct-submit')).toBeTruthy();
  });
});

describe('TasksTab edit flow', () => {
  it('patches only changed name and restart_policy for a completed task', async () => {
    mocks.tasks.mockResolvedValue({ items: [task()], total: 1, page: 1, page_size: 20, pages: 1 });
    renderTasks();
    fireEvent.click(await screen.findByLabelText('编辑任务 旧任务'));
    const nameInput = (await screen.findByTestId('ct-edit-name')) as HTMLInputElement;
    expect(nameInput.disabled).toBe(false);
    fireEvent.change(nameInput, { target: { value: '新名称' } });
    const policy = screen.getByTestId('ct-edit-restart-policy') as HTMLSelectElement;
    fireEvent.change(policy, { target: { value: 'on_boot' } });
    fireEvent.click(screen.getByTestId('ct-edit-submit'));
    await waitFor(() => expect(mocks.updateTask).toHaveBeenCalledTimes(1));
    expect(mocks.updateTask).toHaveBeenCalledWith(5, { name: '新名称', restart_policy: 'on_boot' });
  });

  it('disables the name for active tasks and sends only restart_policy', async () => {
    mocks.tasks.mockResolvedValue({
      items: [task({ id: 6, name: '运行中任务', status: 'running', restart_policy: 'on_boot' })],
      total: 1, page: 1, page_size: 20, pages: 1,
    });
    renderTasks();
    fireEvent.click(await screen.findByLabelText('编辑任务 运行中任务'));
    const nameInput = (await screen.findByTestId('ct-edit-name')) as HTMLInputElement;
    expect(nameInput.disabled).toBe(true);
    expect(screen.getByText(/仅可修改重启恢复策略/)).toBeTruthy();
    const policy = screen.getByTestId('ct-edit-restart-policy') as HTMLSelectElement;
    fireEvent.change(policy, { target: { value: 'none' } });
    fireEvent.click(screen.getByTestId('ct-edit-submit'));
    await waitFor(() => expect(mocks.updateTask).toHaveBeenCalledTimes(1));
    expect(mocks.updateTask).toHaveBeenCalledWith(6, { restart_policy: 'none' });
  });

  it('surfaces backend 409 conflict text without closing the edit modal', async () => {
    mocks.tasks.mockResolvedValue({
      items: [task({ id: 7, name: '运行中任务', status: 'running', restart_policy: 'on_boot' })],
      total: 1, page: 1, page_size: 20, pages: 1,
    });
    mocks.updateTask.mockRejectedValueOnce(new ApiError({
      status: 409, code: 'CONFLICT', message: '运行或暂停中的任务只能修改 restart_policy，请先停止任务',
    }));
    renderTasks();
    fireEvent.click(await screen.findByLabelText('编辑任务 运行中任务'));
    await screen.findByTestId('ct-edit-name');
    fireEvent.change(screen.getByTestId('ct-edit-restart-policy'), { target: { value: 'none' } });
    fireEvent.click(screen.getByTestId('ct-edit-submit'));
    expect(await screen.findByText(/运行或暂停中的任务只能修改 restart_policy/)).toBeTruthy();
    expect((screen.getByTestId('ct-edit-name') as HTMLInputElement).disabled).toBe(true);
  });
});

describe('TasksTab delete flow', () => {
  it('删除确认后刷新列表；接口返回缺失 items 时安全显示空态而不是崩溃', async () => {
    mocks.tasks
      .mockResolvedValueOnce({ items: [task()], total: 1, page: 1, page_size: 20, pages: 1 })
      .mockResolvedValue({ items: undefined, total: 0, page: 1, page_size: 20, pages: 0 });
    mocks.deleteTask.mockResolvedValue(undefined);
    renderTasks();

    fireEvent.click(await screen.findByLabelText('删除任务 旧任务'));
    expect(await screen.findByText('确认删除采集任务？')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '删除任务' }));

    await waitFor(() => expect(mocks.deleteTask).toHaveBeenCalledWith(5));
    await waitFor(() => expect(screen.getByText('尚未创建采集任务')).toBeTruthy());
    await waitFor(() => expect(screen.getByText(/共 0 条任务/)).toBeTruthy());
    expect(screen.getByTestId('capture-tasks-tab')).toBeTruthy();
    expect(screen.queryByText('旧任务')).toBeNull();
  });
});
