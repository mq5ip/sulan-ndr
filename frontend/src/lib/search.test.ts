import { describe, expect, it } from 'vitest';
import { resolveSearchTarget, sanitizeNext } from './search';

describe('resolveSearchTarget 全局搜索意图解析', () => {
  it('空输入返回 null', () => {
    expect(resolveSearchTarget('')).toBeNull();
    expect(resolveSearchTarget('   ')).toBeNull();
  });

  it('修饰语法：alert/incident/event/asset', () => {
    expect(resolveSearchTarget('alert:12')?.to).toBe('/alerts/12');
    expect(resolveSearchTarget('alert：7')?.to).toBe('/alerts/7');
    expect(resolveSearchTarget('ALERT: 9')?.to).toBe('/alerts/9');
    expect(resolveSearchTarget('incident:abc')?.to).toBe('/events/abc');
    expect(resolveSearchTarget('event:9')?.to).toBe('/events/9');
    expect(resolveSearchTarget('asset:3')?.to).toBe('/assets/3');
    expect(resolveSearchTarget('alert:12')?.label).toBe('打开告警详情');
  });

  it('修饰语法：ip/domain/hash/file/user/http 进入全流量回溯', () => {
    expect(resolveSearchTarget('ip:1.2.3.4')?.to).toBe('/search?q=' + encodeURIComponent('ip:1.2.3.4'));
    expect(resolveSearchTarget('domain:example.com')?.to).toBe('/search?q=' + encodeURIComponent('domain:example.com'));
    expect(resolveSearchTarget('hash:abc123')?.to).toBe('/search?q=' + encodeURIComponent('hash:abc123'));
    expect(resolveSearchTarget('file:payload.bin')?.to).toBe('/search?q=' + encodeURIComponent('file:payload.bin'));
    expect(resolveSearchTarget('user:admin')?.to).toBe('/search?q=' + encodeURIComponent('user:admin'));
    expect(resolveSearchTarget('http:https://x.test/a')?.to).toBe('/search?q=' + encodeURIComponent('https://x.test/a'));
  });

  it('自由输入：纯数字 → 告警详情；IPv4 → 按 IP 检索；其余 → 全文回溯', () => {
    expect(resolveSearchTarget('12345')?.to).toBe('/alerts/12345');
    expect(resolveSearchTarget('1.2.3.4')?.to).toBe('/search?q=' + encodeURIComponent('ip:1.2.3.4'));
    expect(resolveSearchTarget('example.com')?.to).toBe('/search?q=' + encodeURIComponent('example.com'));
    expect(resolveSearchTarget('12.34')?.to).toBe('/search?q=' + encodeURIComponent('12.34'));
  });
});

describe('sanitizeNext 仅允许站内跳转', () => {
  it('合法站内路径原样保留（含查询串）', () => {
    expect(sanitizeNext('/alerts?page=2')).toBe('/alerts?page=2');
    expect(sanitizeNext('/events/42')).toBe('/events/42');
  });

  it('外站/协议/登录页/反斜杠回退到默认页', () => {
    expect(sanitizeNext(null)).toBe('/dashboard');
    expect(sanitizeNext(undefined)).toBe('/dashboard');
    expect(sanitizeNext('')).toBe('/dashboard');
    expect(sanitizeNext('https://evil.example.com')).toBe('/dashboard');
    expect(sanitizeNext('//evil.example.com')).toBe('/dashboard');
    expect(sanitizeNext('javascript:alert(1)')).toBe('/dashboard');
    expect(sanitizeNext('/login?next=/x')).toBe('/dashboard');
    expect(sanitizeNext('/\\evil')).toBe('/dashboard');
    expect(sanitizeNext('/bad', '/alerts')).toBe('/bad');
    expect(sanitizeNext('', '/alerts')).toBe('/alerts');
  });
});
