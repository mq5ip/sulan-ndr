import { describe, expect, it } from 'vitest';
import { cn } from './cn';

// 锁定自定义 fontSize token 与 tailwind-merge 的协作：
// 1) text-body + text-ink-1 必须同时保留（不能被误判为同类冲突）；
// 2) 任意值文字颜色 text-[color:#xxxxxx] 与 text-body 共存；
// 3) 真正的颜色冲突仍由后者覆盖。
describe('cn (tailwind-merge 配置)', () => {
  it('保留自定义字号 token 与文字颜色', () => {
    const out = cn('text-body text-ink-1');
    expect(out).toContain('text-body');
    expect(out).toContain('text-ink-1');
  });

  it('支持大屏字号 token', () => {
    const out = cn('text-screen-h1 text-ink-2');
    expect(out).toContain('text-screen-h1');
    expect(out).toContain('text-ink-2');
  });

  it('任意值颜色与字号共存', () => {
    const out = cn('text-[color:#04131C] text-body');
    expect(out).toContain('text-[color:#04131C]');
    expect(out).toContain('text-body');
  });

  it('颜色冲突时以后者为准', () => {
    const out = cn('text-ink-1 text-cyan-400');
    expect(out).not.toContain('text-ink-1');
    expect(out).toContain('text-cyan-400');
  });

  it('条件类正确拼接与省略', () => {
    const out = cn('px-2', false && 'hidden', undefined, { 'text-ink-1': true, 'text-ink-2': false });
    expect(out).toBe('px-2 text-ink-1');
  });
});
