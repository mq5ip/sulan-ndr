import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { useScreenWindow } from '../hooks';
import { ScreenFreshness, ScreenWindowSwitch } from './ScreenUI';
import type { ScreenWindow } from '@/types/screen';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function WindowProbe({ fallback }: { fallback?: ScreenWindow }) {
  const [win, setWin] = useScreenWindow(fallback);
  const loc = useLocation();
  return (
    <div>
      <span data-testid="win">{win}</span>
      <span data-testid="search">{loc.search}</span>
      <button type="button" onClick={() => setWin('realtime')}>set-rt</button>
      <button type="button" onClick={() => setWin('6h')}>set-6h</button>
      <button type="button" onClick={() => setWin('24h')}>set-24h</button>
      <button type="button" onClick={() => setWin(fallback ?? '30d')}>set-fb</button>
    </div>
  );
}

describe('T61/T78 useScreenWindow（默认实时）', () => {
  it('?window=realtime 解析为 realtime；切到 24h 写入参数、再切回默认实时删除 window 并保留其他参数', () => {
    render(
      <MemoryRouter initialEntries={['/screen/overview?window=realtime&incident=7']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    fireEvent.click(screen.getByText('set-24h'));
    expect(screen.getByTestId('win').textContent).toBe('24h');
    const sp = new URLSearchParams(screen.getByTestId('search').textContent ?? '');
    expect(sp.get('window')).toBe('24h');
    expect(sp.get('incident')).toBe('7');
    fireEvent.click(screen.getByText('set-rt'));
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    const sp2 = new URLSearchParams(screen.getByTestId('search').textContent ?? '');
    expect(sp2.get('window')).toBeNull();
    expect(sp2.get('incident')).toBe('7');
  });

  it('非法 window 回落显式 fallback=30d；点击实时写回 URL，切回 fallback 删除参数', () => {
    render(
      <MemoryRouter initialEntries={['/screen/attack-chain?window=10m']}>
        <WindowProbe fallback="30d" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('30d');
    fireEvent.click(screen.getByText('set-rt'));
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('realtime');
    fireEvent.click(screen.getByText('set-fb'));
    expect(screen.getByTestId('win').textContent).toBe('30d');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBeNull();
  });

  it('缺省或非法 window 使用默认实时；点击 24h 写 ?window=24h，点击实时删除参数；可切到 6h', () => {
    render(
      <MemoryRouter initialEntries={['/screen/geo']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    expect(screen.getByTestId('search').textContent).toBe('');
    fireEvent.click(screen.getByText('set-24h'));
    expect(screen.getByTestId('win').textContent).toBe('24h');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('24h');
    fireEvent.click(screen.getByText('set-rt'));
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBeNull();
    fireEvent.click(screen.getByText('set-6h'));
    expect(screen.getByTestId('win').textContent).toBe('6h');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('6h');
  });

  it('显式 ?window=24h / 30d 优先于默认实时；短时 15m 可识别；非法 ?window=10m 回落实时', () => {
    const { unmount } = render(
      <MemoryRouter initialEntries={['/screen/overview?window=24h&incident=3']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('24h');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('24h');
    unmount();
    render(
      <MemoryRouter initialEntries={['/screen/overview?window=30d']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('30d');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('30d');
    cleanup();
    render(
      <MemoryRouter initialEntries={['/screen/overview?window=10m']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('realtime');
    cleanup();
    render(
      <MemoryRouter initialEntries={['/screen/overview?window=15m']}>
        <WindowProbe />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('win').textContent).toBe('15m');
    expect(new URLSearchParams(screen.getByTestId('search').textContent ?? '').get('window')).toBe('15m');
  });
});

describe('T61 ScreenWindowSwitch 实时选项', () => {
  it('渲染 实时 + 5M/15M/30M + 5 个原有时间窗，实时置前并带说明 title', () => {
    render(<ScreenWindowSwitch value="24h" onChange={() => {}} />);
    const group = screen.getByRole('group', { name: '统计时间窗' });
    const buttons = Array.from(group.querySelectorAll('button'));
    expect(buttons.map((b) => b.textContent)).toEqual(['实时', '5M', '15M', '30M', '1H', '6H', '24H', '7D', '30D']);
    for (const [key, label] of [['5m', '最近 5 分钟'], ['15m', '最近 15 分钟'], ['30m', '最近 30 分钟']]) {
      const btn = group.querySelector(`button[data-window="${key}"]`);
      expect(btn?.textContent).toBe(label.replace('最近 ', '').replace(' 分钟', 'M'));
      expect(btn?.getAttribute('title')).toBe(label);
    }
    const rt = screen.getByTestId('screen-window-realtime');
    expect(rt.getAttribute('data-window')).toBe('realtime');
    expect(rt.getAttribute('title')).toBe('实时状态 · 最近60秒');
    expect(rt.getAttribute('aria-pressed')).toBe('false');
    // 未选中实时时不播放脉冲
    expect(rt.querySelector('span')?.className).toContain('bg-ok/70');
    expect(rt.querySelector('span')?.className).not.toContain('tj-rt-pulse');
  });

  it('选中实时时 aria-pressed=true 且圆点脉冲；点击回调 realtime 与原有窗口', () => {
    const onChange = vi.fn();
    const { rerender } = render(<ScreenWindowSwitch value="realtime" onChange={onChange} />);
    const rt = screen.getByTestId('screen-window-realtime');
    expect(rt.getAttribute('aria-pressed')).toBe('true');
    expect(rt.querySelector('span')?.className).toContain('tj-rt-pulse');
    fireEvent.click(rt);
    expect(onChange).toHaveBeenLastCalledWith('realtime');
    fireEvent.click(screen.getByRole('button', { name: '6H' }));
    expect(onChange).toHaveBeenLastCalledWith('6h');
    fireEvent.click(screen.getByRole('button', { name: '15M' }));
    expect(onChange).toHaveBeenLastCalledWith('15m');
    rerender(<ScreenWindowSwitch value="24h" onChange={onChange} disabled />);
    expect((screen.getByTestId('screen-window-realtime') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: '30D' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByTestId('screen-window-realtime'));
    expect(onChange).toHaveBeenCalledTimes(3);
  });
});

describe('T61 ScreenFreshness 新鲜度标签', () => {
  it('每秒跳动：更新 10s 时不陈旧，11s 时转为数据陈旧', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-15T10:00:15.000Z'));
    const updatedAt = Date.parse('2026-12-15T10:00:05.000Z');
    render(<ScreenFreshness updatedAt={updatedAt} />);
    const el = screen.getByTestId('screen-freshness');
    expect(el.getAttribute('data-stale')).toBe('false');
    expect(el.textContent).toMatch(/^最后更新 \d{2}:\d{2}:\d{2} · 距今 10 秒$/);
    expect(el.getAttribute('title')).toBe(el.textContent);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(el.getAttribute('data-stale')).toBe('true');
    expect(el.textContent).toMatch(/^数据陈旧 · 最后更新 \d{2}:\d{2}:\d{2} · 距今 11 秒$/);
    expect(el.getAttribute('title')).toContain('数据陈旧');
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(el.textContent).toContain('距今 13 秒');
  });

  it('请求失败：data-error=true 且保留最后更新时间并标更新失败/数据陈旧', () => {
    render(<ScreenFreshness updatedAt={Date.now() - 1000} isError />);
    const el = screen.getByTestId('screen-freshness');
    expect(el.getAttribute('data-error')).toBe('true');
    expect(el.getAttribute('data-stale')).toBe('true');
    expect(el.textContent).toMatch(/^更新失败 · 数据陈旧 · 最后更新 /);
    expect(el.className).toContain('text-gold-500');
  });

  it('加载中与尚无数据：不标陈旧，不显示 0 值', () => {
    const { rerender } = render(<ScreenFreshness updatedAt={null} loading />);
    let el = screen.getByTestId('screen-freshness');
    expect(el.textContent).toBe('加载中…');
    expect(el.getAttribute('data-stale')).toBe('false');
    rerender(<ScreenFreshness updatedAt={undefined} />);
    el = screen.getByTestId('screen-freshness');
    expect(el.textContent).toBe('等待首次更新');
    expect(el.getAttribute('data-stale')).toBe('false');
    rerender(<ScreenFreshness updatedAt={null} isError />);
    el = screen.getByTestId('screen-freshness');
    expect(el.textContent).toBe('更新失败 · 尚无可用数据');
    expect(el.getAttribute('data-stale')).toBe('true');
  });
});
