import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/api/client';
import { assetsApi } from './assets';

describe('assetsApi.batchSubnet', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it('向 POST /assets/batch-subnet 发送原始载荷并原样返回汇总结果', async () => {
    const result = {
      cidr: '192.168.10.0/30',
      host_count: 2,
      created_count: 1,
      skipped_existing: 1,
      skipped_ips: ['192.168.10.2'],
      created: [{ id: 11, ip: '192.168.10.1', hostname: 'node-01' }],
      created_truncated: false,
    };
    const post = vi.spyOn(api, 'post').mockResolvedValue(result);
    const body = { cidr: '192.168.10.0/30', hostname: 'node-01', importance: 'high', is_internal: false };
    await expect(assetsApi.batchSubnet(body)).resolves.toBe(result);
    expect(post).toHaveBeenCalledTimes(1);
    expect(post).toHaveBeenCalledWith('/assets/batch-subnet', body);
  });
});