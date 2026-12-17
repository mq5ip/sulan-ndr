import { describe, expect, it } from 'vitest';
import { MAX_SUBNET_HOSTS, previewSubnet } from './subnet';

describe('previewSubnet：CIDR 校验与主机数预览', () => {
  it('IPv4 常规网段按 2^(32-prefix)-2 计算并明确提示排除网络地址/广播地址', () => {
    const r = previewSubnet('192.168.10.0/24');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.version).toBe(4);
    expect(r.prefix).toBe(24);
    expect(r.hostCount).toBe(254);
    expect(r.tooMany).toBe(false);
    expect(r.message).toContain('254');
    expect(r.message).toContain('网络地址和广播地址');
  });

  it.each([
    ['192.168.10.0/30', 2],
    ['192.168.10.0/29', 6],
    ['192.168.10.0/31', 2],
    ['192.168.10.0/32', 1],
  ])('IPv4 %s 的主机数为 %i（/31、/32 不排除任何地址）', (cidr, count) => {
    const r = previewSubnet(cidr);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.hostCount).toBe(count);
    expect(r.tooMany).toBe(false);
    expect(r.message).toContain(String(count));
    if (cidr.endsWith('/31') || cidr.endsWith('/32')) {
      expect(r.message).toContain('/31、/32');
    }
  });

  it('接受首尾空白与主机位非零的 IPv4 CIDR（与后端 strict=False 一致）', () => {
    const r = previewSubnet('  192.168.10.7/24  ');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.hostCount).toBe(254);
  });

  it('IPv4 上限边界：/22（1022）允许，/21（2046）超限并给出明确提示', () => {
    const ok = previewSubnet('10.0.0.0/22');
    expect(ok.ok && ok.tooMany === false && ok.hostCount === 1022).toBe(true);
    const over = previewSubnet('10.0.0.0/21');
    expect(over.ok).toBe(true);
    if (!over.ok) return;
    expect(over.tooMany).toBe(true);
    expect(over.hostCount).toBeNull();
    expect(over.message).toContain('2046');
    expect(over.message).toContain('1024');
    expect(over.message).toContain('超过单次最大主机数');
  });

  it.each(['10.0.0.0/16', '0.0.0.0/0'])('IPv4 大网段 %s 超限且不返回不安全的 Number 主机数', (cidr) => {
    const r = previewSubnet(cidr);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.tooMany).toBe(true);
    expect(r.hostCount).toBeNull();
    expect(r.message).toContain('1024');
  });

  it('IPv4 /16 的提示包含真实主机数 65534', () => {
    const r = previewSubnet('10.0.0.0/16');
    expect(r.ok && r.message).toContain('65534');
  });

  it.each([
    ['2001:db8::/126', 3],
    ['2001:db8::/127', 2],
    ['2001:db8::/128', 1],
    ['2001:DB8::/126', 3],
  ])('IPv6 %s 的主机数为 %i（/127、/128 不排除任何地址）', (cidr, count) => {
    const r = previewSubnet(cidr);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.version).toBe(6);
    expect(r.hostCount).toBe(count);
    expect(r.tooMany).toBe(false);
    expect(r.message).toContain(String(count));
  });

  it('IPv6 常规网段按 2^(128-prefix)-1 计算，说明 IPv6 无广播地址', () => {
    const r = previewSubnet('2001:db8::/120');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.hostCount).toBe(255);
    expect(r.message).toContain('IPv6 无广播地址');
    expect(r.message).toContain('已排除网络地址');
  });

  it('IPv6 上限边界：/118（1023）允许，/117（2047）与 /64 超限', () => {
    const ok = previewSubnet('2001:db8::/118');
    expect(ok.ok && ok.tooMany === false && ok.hostCount === 1023).toBe(true);
    const over = previewSubnet('2001:db8::/117');
    expect(over.ok).toBe(true);
    if (!over.ok) return;
    expect(over.tooMany).toBe(true);
    expect(over.message).toContain('2047');
    const big = previewSubnet('2001:db8::/64');
    expect(big.ok).toBe(true);
    if (!big.ok) return;
    expect(big.tooMany).toBe(true);
    expect(big.message).toContain('18446744073709551615');
    expect(big.message).toContain('1024');
  });

  it('上限可通过参数覆盖（与后端可配置常量对应的前端预检）', () => {
    const over = previewSubnet('10.0.0.0/30', 1);
    expect(over.ok).toBe(true);
    if (!over.ok) return;
    expect(over.tooMany).toBe(true);
    expect(over.message).toContain('单次最大主机数 1');
    const ok = previewSubnet('10.0.0.0/30', 2);
    expect(ok.ok && ok.tooMany === false && ok.hostCount === 2).toBe(true);
    const v6over = previewSubnet('2001:db8::/126', 2);
    expect(v6over.ok && v6over.tooMany).toBe(true);
    expect(MAX_SUBNET_HOSTS).toBe(1024);
  });

  it.each([
    '',
    '   ',
    '192.168.1.0',
    'not-a-cidr',
    '192.168.1.0/33',
    '192.168.1.0/-1',
    '192.168.1.0/abc',
    '192.168.1.0/',
    '/24',
    '999.1.1.0/24',
    '192.168.1/24',
    '10.0.0.01/24',
    '192.168.1.0/24/8',
    '192.168.1.0/+24',
    '2001:db8::/129',
    '2001:db8::',
    '2001:db8:::1/64',
    '2001:db8::zz/64',
    '2001:db8::%eth0/64',
    '2001:db8::/64/8',
  ])('非法/空 CIDR %j 返回可展示的错误而非抛异常', (bad) => {
    const r = previewSubnet(bad);
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error.length).toBeGreaterThan(0);
    expect(r.error).toContain('CIDR');
  });

  it('空输入提示填写 CIDR 示例', () => {
    const r = previewSubnet('');
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error).toContain('192.168.10.0/24');
  });
});
