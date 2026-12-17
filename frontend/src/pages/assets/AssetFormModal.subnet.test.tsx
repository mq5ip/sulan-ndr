import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AssetFormModal } from './AssetsPage';
import { assetsApi } from '@/api/ops/assets';
import { ApiError } from '@/api/client';
import { toast } from '@/stores/toast';
import type { AssetRecord, AssetSubnetBatchResult } from '@/types/ops';

vi.mock('@/api/ops/assets', () => ({
  assetsApi: { create: vi.fn(), update: vi.fn(), batchSubnet: vi.fn() },
}));
vi.mock('@/stores/toast', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

const batchSubnet = vi.mocked(assetsApi.batchSubnet);
const createAsset = vi.mocked(assetsApi.create);
const updateAsset = vi.mocked(assetsApi.update);

function renderModal(props: { asset?: AssetRecord | null } = {}) {
  const onOpenChange = vi.fn();
  const onSaved = vi.fn();
  const utils = render(<AssetFormModal open onOpenChange={onOpenChange} asset={props.asset ?? null} onSaved={onSaved} />);
  return { ...utils, onOpenChange, onSaved };
}

function switchToSubnet() {
  fireEvent.click(screen.getByRole('radio', { name: 'IP 网段' }));
}

function cidrInput(): HTMLInputElement {
  return screen.getByPlaceholderText('192.168.10.0/24') as HTMLInputElement;
}

function setCidr(value: string) {
  fireEvent.change(cidrInput(), { target: { value } });
}

function fill(placeholder: string | RegExp, value: string) {
  fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
}

function setSelect(id: string, value: string) {
  fireEvent.change(document.getElementById(id) as HTMLSelectElement, { target: { value } });
}

beforeEach(() => {
  batchSubnet.mockReset();
  createAsset.mockReset();
  updateAsset.mockReset();
  vi.mocked(toast.success).mockClear();
});

describe('AssetFormModal：按网段批量新增', () => {
  it('新增默认单个 IP；切到 IP 网段后显示 CIDR 输入并按 /24 预览 254 个主机地址，隐藏 IP 与 MAC', () => {
    renderModal();
    expect((screen.getByRole('radio', { name: '单个 IP' }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole('radio', { name: 'IP 网段' }) as HTMLInputElement).checked).toBe(false);
    expect(screen.queryByPlaceholderText('192.168.10.0/24')).toBeNull();
    switchToSubnet();
    expect((screen.getByRole('radio', { name: 'IP 网段' }) as HTMLInputElement).checked).toBe(true);
    expect(screen.queryByPlaceholderText('10.20.1.10')).toBeNull();
    expect(screen.queryByPlaceholderText('00:1A:2B:3C:4D:5E')).toBeNull();
    setCidr('192.168.10.0/24');
    const preview = screen.getByTestId('asset-cidr-preview');
    expect(preview.textContent).toContain('将创建 254 个主机地址');
    expect(preview.textContent).toContain('已排除网络地址和广播地址');
    expect(batchSubnet).not.toHaveBeenCalled();
  });

  it.each([
    ['192.168.10.0/31', '2', '/31、/32'],
    ['192.168.10.7/32', '1', '/31、/32'],
    ['2001:db8::/126', '3', 'IPv6 无广播地址'],
    ['2001:db8::/127', '2', '/127、/128'],
  ])('预览 %s：主机数 %s 与地址规则提示 %s', (cidr, count, note) => {
    renderModal();
    switchToSubnet();
    setCidr(cidr);
    const preview = screen.getByTestId('asset-cidr-preview');
    expect(preview.textContent).toContain(`将创建 ${count} 个主机地址`);
    expect(preview.textContent).toContain(note);
  });

  it('空 CIDR 与非法 CIDR 阻止提交并在字段上给出错误', async () => {
    renderModal();
    switchToSubnet();
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText('请输入 IP 网段（CIDR），例如 192.168.10.0/24')).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
    setCidr('not-a-cidr');
    expect(screen.getByTestId('asset-cidr-preview').textContent).toContain('CIDR');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText('请输入带前缀长度的 CIDR，例如 192.168.10.0/24')).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
    setCidr('192.168.1.0/33');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText(/前缀长度非法/)).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
    setCidr('999.1.1.0/24');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText('IP 网段格式非法，请填写 CIDR，例如 192.168.10.0/24')).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
    setCidr('2001:db8::/129');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText(/前缀长度非法/)).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
  });

  it('超过单次最大主机数时即时预警并阻止提交（IPv4 与 IPv6）', async () => {
    renderModal();
    switchToSubnet();
    setCidr('10.0.0.0/16');
    expect(screen.getByTestId('asset-cidr-preview').textContent).toContain('超过单次最大主机数 1024');
    expect(screen.getByTestId('asset-cidr-preview').textContent).toContain('65534');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText(/网段包含 65534 个主机地址，超过单次最大主机数 1024/)).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
    setCidr('2001:db8::/64');
    expect(screen.getByTestId('asset-cidr-preview').textContent).toContain('超过单次最大主机数 1024');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText(/18446744073709551615 个主机地址，超过单次最大主机数 1024/)).toBeTruthy());
    expect(batchSubnet).not.toHaveBeenCalled();
  });

  it('提交网段时携带全部公共表单字段，不携带 ip/mac；成功后展示汇总并刷新列表且保持弹窗', async () => {
    batchSubnet.mockResolvedValue({
      cidr: '192.168.10.0/30',
      host_count: 2,
      created_count: 2,
      skipped_existing: 0,
      skipped_ips: [],
      created: [
        { id: 11, ip: '192.168.10.1' },
        { id: 12, ip: '192.168.10.2' },
      ],
      created_truncated: false,
    });
    const { onOpenChange, onSaved } = renderModal();
    switchToSubnet();
    setCidr('192.168.10.0/30');
    fill('web-01', 'node-01');
    fill('Ubuntu 22.04', 'Ubuntu 24.04');
    setSelect('asset-device-type', 'workstation');
    fill('Dell / 华为 / 深信服', 'Dell');
    fill('PowerEdge R740', 'R740');
    setSelect('asset-importance', 'high');
    setSelect('asset-status', 'confirmed');
    fill('张三', '王工');
    fill('运维部', '安全部');
    fill('核心业务', '办公网');
    fill('web, prod', 'web, prod，办公');
    fill(/补充说明/, '批量备注');
    fireEvent.click(screen.getByRole('switch'));
    expect(screen.getByText('外网资产')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(batchSubnet).toHaveBeenCalledTimes(1));
    expect(batchSubnet).toHaveBeenCalledWith({
      cidr: '192.168.10.0/30',
      hostname: 'node-01',
      os_guess: 'Ubuntu 24.04',
      device_type: 'workstation',
      vendor: 'Dell',
      model: 'R740',
      importance: 'high',
      owner: '王工',
      department: '安全部',
      group_name: '办公网',
      tags: ['web', 'prod', '办公'],
      is_internal: false,
      notes: '批量备注',
      status: 'confirmed',
    });
    expect(createAsset).not.toHaveBeenCalled();
    expect(updateAsset).not.toHaveBeenCalled();
    const summary = await screen.findByTestId('asset-subnet-result');
    expect(summary.textContent).toContain('已创建 2 个资产');
    expect(summary.textContent).toContain('跳过 0 个已存在 IP');
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: '创建资产' })).toBeNull();
    expect(screen.getByRole('button', { name: '完成' })).toBeTruthy();
    expect(vi.mocked(toast.success)).toHaveBeenCalledWith('已创建 2 个资产，跳过 0 个已存在 IP', { title: '网段添加完成' });
  });

  it('成功汇总展示 created/skipped 计数与跳过的 IP 列表', async () => {
    batchSubnet.mockResolvedValue({
      cidr: '10.10.0.0/29',
      host_count: 6,
      created_count: 4,
      skipped_existing: 2,
      skipped_ips: ['10.10.0.2', '10.10.0.5'],
    });
    const { onSaved } = renderModal();
    switchToSubnet();
    setCidr('10.10.0.0/29');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    const summary = await screen.findByTestId('asset-subnet-result');
    expect(summary.textContent).toContain('已创建 4 个资产');
    expect(summary.textContent).toContain('跳过 2 个已存在 IP');
    expect(summary.textContent).toContain('10.10.0.2');
    expect(summary.textContent).toContain('10.10.0.5');
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it('响应字段缺失/null 或类型异常时汇总空值安全（不崩溃、不显示 NaN/undefined）', async () => {
    batchSubnet.mockResolvedValue({
      created_count: null,
      skipped_existing: undefined,
      skipped_ips: [null, 42, '', '10.0.0.2'],
    } as unknown as AssetSubnetBatchResult);
    renderModal();
    switchToSubnet();
    setCidr('10.0.0.0/30');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    const summary = await screen.findByTestId('asset-subnet-result');
    expect(summary.textContent).toContain('已创建 0 个资产');
    expect(summary.textContent).toContain('跳过 0 个已存在 IP');
    expect(summary.textContent).toContain('10.0.0.2');
    expect(summary.textContent).not.toContain('NaN');
    expect(summary.textContent).not.toContain('undefined');
    expect(summary.textContent).not.toContain('42');
  });

  it('后端 422 字段错误与网络错误均以提示展示，不伪造成功汇总', async () => {
    batchSubnet.mockRejectedValueOnce(
      new ApiError({
        status: 422,
        code: 'VALIDATION_ERROR',
        message: '网段 10.0.0.0/24 包含 254 个主机地址，超过单次最大主机数 100，请拆分为更小的网段',
        details: [{ field: 'cidr', message: '后端上限更小' }],
      }),
    );
    const { onSaved, onOpenChange } = renderModal();
    switchToSubnet();
    setCidr('10.0.0.0/24');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText('后端上限更小')).toBeTruthy());
    expect(screen.getByText(/超过单次最大主机数 100/)).toBeTruthy();
    expect(screen.queryByTestId('asset-subnet-result')).toBeNull();
    expect(onSaved).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalled();

    batchSubnet.mockRejectedValueOnce(new Error('网络异常，请稍后重试'));
    setCidr('10.0.0.0/30');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(screen.getByText('网络异常，请稍后重试')).toBeTruthy());
    expect(screen.queryByTestId('asset-subnet-result')).toBeNull();
    expect(onSaved).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: '创建资产' })).toBeTruthy();
  });

  it('切回单个 IP 后走原有 assetsApi.create，载荷包含 ip 且不含 cidr', async () => {
    createAsset.mockResolvedValue({ id: 9, ip: '10.0.0.8' } as AssetRecord);
    const { onOpenChange, onSaved } = renderModal();
    switchToSubnet();
    setCidr('10.0.0.0/30');
    fireEvent.click(screen.getByRole('radio', { name: '单个 IP' }));
    expect(screen.queryByPlaceholderText('192.168.10.0/24')).toBeNull();
    expect(screen.queryByTestId('asset-cidr-preview')).toBeNull();
    fill('10.20.1.10', '10.0.0.8');
    fireEvent.click(screen.getByRole('button', { name: '创建资产' }));
    await waitFor(() => expect(createAsset).toHaveBeenCalledTimes(1));
    const payload = createAsset.mock.calls[0][0];
    expect(payload.ip).toBe('10.0.0.8');
    expect(payload.mac).toBeNull();
    expect(payload).not.toHaveProperty('cidr');
    expect(batchSubnet).not.toHaveBeenCalled();
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it('编辑模式不提供添加方式切换或网段字段，继续走 assetsApi.update', async () => {
    const asset: AssetRecord = {
      id: 7,
      ip: '10.20.30.40',
      hostname: 'db-01',
      device_type: 'server',
      importance: 'high',
      status: 'confirmed',
      tags: ['db'],
      is_internal: true,
    };
    updateAsset.mockResolvedValue(asset);
    const { onOpenChange, onSaved } = renderModal({ asset });
    expect(screen.queryByRole('radio', { name: 'IP 网段' })).toBeNull();
    expect(screen.queryByRole('radiogroup', { name: '添加方式' })).toBeNull();
    expect(screen.queryByPlaceholderText('192.168.10.0/24')).toBeNull();
    const ipInput = screen.getByPlaceholderText('10.20.1.10') as HTMLInputElement;
    expect(ipInput.value).toBe('10.20.30.40');
    expect(ipInput.disabled).toBe(true);
    fill('张三', '李工');
    fireEvent.click(screen.getByRole('button', { name: '保存修改' }));
    await waitFor(() => expect(updateAsset).toHaveBeenCalledTimes(1));
    const [id, payload] = updateAsset.mock.calls[0];
    expect(id).toBe(7);
    expect(payload.owner).toBe('李工');
    expect(payload).not.toHaveProperty('cidr');
    expect(payload).not.toHaveProperty('ip');
    expect(batchSubnet).not.toHaveBeenCalled();
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
    expect(onSaved).toHaveBeenCalledTimes(1);
  });
});
