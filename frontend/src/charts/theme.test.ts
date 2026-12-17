import { afterEach, describe, expect, it, vi } from 'vitest';
import { chartAnimation } from './theme';

const mql = (matches: boolean) => ({ matches }) as unknown as MediaQueryList;

afterEach(() => {
  delete document.documentElement.dataset.reduceMotion;
  vi.restoreAllMocks();
});

describe('chartAnimation 动态效果开关', () => {
  it('默认开启 400ms cubicOut 过渡', () => {
    vi.spyOn(window, 'matchMedia').mockReturnValue(mql(false));
    expect(chartAnimation(true)).toEqual({
      animation: true,
      animationDuration: 400,
      animationEasing: 'cubicOut',
    });
  });

  it('系统 prefers-reduced-motion 时自动关闭动画', () => {
    vi.spyOn(window, 'matchMedia').mockReturnValue(mql(true));
    expect(chartAnimation(true).animation).toBe(false);
  });

  it('应用级 reduce-motion 标记优先于系统设置，显式 enable=false 始终关闭', () => {
    vi.spyOn(window, 'matchMedia').mockReturnValue(mql(false));
    document.documentElement.dataset.reduceMotion = 'true';
    expect(chartAnimation(true).animation).toBe(false);
    delete document.documentElement.dataset.reduceMotion;
    expect(chartAnimation(false).animation).toBe(false);
  });
});
