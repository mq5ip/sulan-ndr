import { describe, expect, it } from 'vitest';
import {
  asRec, fieldLabel, fieldName, fieldRequired, responseCheckText, sortVendorPresets,
  supportedActionList, unsupportedActionList, vendorOrder,
} from '@/pages/response/vendorUtils';
import { REQUIRED_VENDORS } from '@/pages/response/constants';

describe('response vendorUtils', () => {
  it('六家重点国产厂商排在其余厂商之前，且其余保持原顺序', () => {
    const input = [
      { vendor: 'topsec' }, { vendor: 'qianxin' }, { vendor: 'nsfocus' }, { vendor: 'h3c' },
      { vendor: 'venustech' }, { vendor: 'sangfor_af' }, { vendor: 'generic' }, { vendor: 'huawei_usg' },
      { vendor: 'dptech' }, { vendor: 'hillstone' }, { vendor: 'dbappsecurity' },
    ];
    const out = sortVendorPresets(input).map((x) => x.vendor);
    expect(out.slice(0, REQUIRED_VENDORS.length)).toEqual([...REQUIRED_VENDORS]);
    expect(out.slice(REQUIRED_VENDORS.length)).toEqual(['topsec', 'nsfocus', 'venustech', 'generic', 'dptech']);
    expect(vendorOrder('h3c')).toBe(0);
    expect(vendorOrder('huawei_usg')).toBe(1);
    expect(vendorOrder('topsec')).toBe(REQUIRED_VENDORS.length + 1);
  });

  it('sortVendorPresets 不修改原数组', () => {
    const input = [{ vendor: 'topsec' }, { vendor: 'h3c' }];
    sortVendorPresets(input);
    expect(input[0].vendor).toBe('topsec');
  });

  it('responseCheckText 渲染成功判定、回退与状态码', () => {
    const text = responseCheckText({
      mode: 'success_field', field: 'code', value: 0, fallback: 'http_status', success_codes: [200, 201, 202, 204],
    });
    expect(text).toContain('字段 code == 0');
    expect(text).toContain('回退：HTTP 状态码');
    expect(text).toContain('200/201/202/204');
  });

  it('responseCheckText 对空值返回 null，非 success_field 模式不伪造字段判定', () => {
    expect(responseCheckText(null)).toBeNull();
    expect(responseCheckText({})).toBeNull();
    expect(responseCheckText({ mode: 'http_ok' })).toBe('成功判定：http_ok');
  });

  it('字段标签与必填标记兼容字符串和对象', () => {
    expect(fieldName('api_key')).toBe('api_key');
    expect(fieldName({ name: 'base_url', label: '管理地址' })).toBe('管理地址');
    expect(fieldLabel({ key: 'password' })).toBe('password');
    expect(fieldLabel({})).toBe('{}');
    expect(fieldRequired({ name: 'api_key', required: true })).toBe(true);
    expect(fieldRequired('api_key')).toBe(false);
  });

  it('能力动作归一化保留 supported 并给出 unsupported 原因默认值', () => {
    expect(supportedActionList(['block_ip', 'unblock_ip'])).toEqual(['block_ip', 'unblock_ip']);
    expect(supportedActionList(undefined)).toEqual([]);
    expect(supportedActionList(['block_ip', null, { x: 1 }, 123, '  ', ' unblock_ip '])).toEqual(['block_ip', '123', 'unblock_ip']);
    expect(supportedActionList('block_ip')).toEqual([]);
    expect(unsupportedActionList([{ action: 'block_session', reason: '接口不支持' }, { action: 'isolate_host' }])).toEqual([
      { action: 'block_session', reason: '接口不支持' },
      { action: 'isolate_host', reason: '该厂商预设不支持此动作' },
    ]);
    expect(unsupportedActionList('bad')).toEqual([]);
    expect(asRec([1, 2])).toEqual({});
  });
});
