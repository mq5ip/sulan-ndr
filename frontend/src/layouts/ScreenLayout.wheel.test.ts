import { describe, expect, it } from 'vitest';
import { canScrollWheelTarget } from './ScreenLayout';

function scrollBox(opts: { overflowY?: string; scrollHeight?: number; clientHeight?: number; scrollTop?: number } = {}): HTMLDivElement {
  const el = document.createElement('div');
  el.style.overflowY = opts.overflowY ?? 'auto';
  el.scrollTop = opts.scrollTop ?? 0;
  Object.defineProperty(el, 'scrollHeight', { value: opts.scrollHeight ?? 1000, configurable: true });
  Object.defineProperty(el, 'clientHeight', { value: opts.clientHeight ?? 300, configurable: true });
  return el;
}

describe('F35-02 ScreenLayout 滚轮让位给可滚动的页面/容器', () => {
  it('向下还有余量时让原生滚动消费；向上只要有历史位移同样让位', () => {
    const boundary = scrollBox({ overflowY: 'hidden' });
    const page = scrollBox({ scrollTop: 0 });
    const target = document.createElement('span');
    page.appendChild(target);
    boundary.appendChild(page);
    expect(canScrollWheelTarget(target, 120, boundary)).toBe(true);
    page.scrollTop = 700;
    expect(canScrollWheelTarget(target, -120, boundary)).toBe(true);
    page.scrollTop = 0;
    expect(canScrollWheelTarget(target, -120, boundary)).toBe(false);
  });

  it('已到滚动边界后不再让位，由大屏恢复滚轮缩放', () => {
    const boundary = scrollBox({ overflowY: 'hidden' });
    const page = scrollBox({ scrollTop: 700 });
    const target = document.createElement('div');
    page.appendChild(target);
    boundary.appendChild(page);
    expect(canScrollWheelTarget(target, 120, boundary)).toBe(false);
    page.scrollTop = 698; // 还剩 >1px 可滚，说明未到边界；699/700 的亚像素余量按无意义余量忽略
    expect(canScrollWheelTarget(target, 120, boundary)).toBe(true);
  });

  it('overflow hidden/visible 即使内容超长也不算可滚；嵌套时跳过它们看真正的祖先滚动面', () => {
    const boundary = scrollBox({ overflowY: 'hidden' });
    const outer = scrollBox({ overflowY: 'scroll' });
    const hidden = scrollBox({ overflowY: 'hidden' });
    const visible = scrollBox({ overflowY: 'visible' });
    const target = document.createElement('em');
    visible.appendChild(target); hidden.appendChild(visible); outer.appendChild(hidden); boundary.appendChild(outer);
    expect(canScrollWheelTarget(target, 200, boundary)).toBe(true);
  });

  it('嵌套内层滚到自己的边界后，仍可继续检查外层可滚动祖先', () => {
    const boundary = scrollBox({ overflowY: 'hidden' });
    const outer = scrollBox({ scrollTop: 100 });
    const inner = scrollBox({ scrollTop: 700 });
    const target = document.createElement('i');
    inner.appendChild(target); outer.appendChild(inner); boundary.appendChild(outer);
    expect(canScrollWheelTarget(target, 100, boundary)).toBe(true);
  });

  it('只检查到滚轮缩放容器 boundary（含），不把 boundary 之外的祖先当成页面滚动证据', () => {
    const outside = scrollBox();
    const boundary = scrollBox({ overflowY: 'hidden' });
    const target = document.createElement('b');
    boundary.appendChild(target); outside.appendChild(boundary);
    expect(canScrollWheelTarget(target, 150, boundary)).toBe(false);
    const boundaryItself = scrollBox();
    expect(canScrollWheelTarget(boundaryItself, 150, boundaryItself)).toBe(true);
  });

  it('无效 delta 或非元素事件目标不影响缩放判定', () => {
    const boundary = scrollBox();
    const page = scrollBox(); boundary.appendChild(page);
    expect(canScrollWheelTarget(page, 0, boundary)).toBe(false);
    expect(canScrollWheelTarget(page, Number.NaN, boundary)).toBe(false);
    expect(canScrollWheelTarget(null, 120, boundary)).toBe(false);
    expect(canScrollWheelTarget(new EventTarget(), 120, boundary)).toBe(false);
  });
});
