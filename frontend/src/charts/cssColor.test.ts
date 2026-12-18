import { describe, expect, it, vi } from 'vitest';
import { normalizeCanvasColor, resolveChartOption } from './cssColor';
import { withAlpha } from './TrendChart';
import { buildTrafficTrendOption } from '@/pages/screen/overviewTrafficOption';

describe('chart colors: computed CSS Color 4 → legacy canvas rgba', () => {
  it.each([
    ['xuanqing', 'color(srgb 0.184314 0.713726 0.85098 / 0.34)', 'rgba(47,182,217,0.34)'],
    ['haoyue', 'color(srgb 0.0431373 0.462745 0.584314 / 0.34)', 'rgba(11,118,149,0.34)'],
    ['liujin', 'color(srgb 0.858823 0.65098 0.243137 / 0.34)', 'rgba(219,166,62,0.34)'],
    ['qinglan', 'color(srgb 0.243137 0.776471 0.658824 / 0.34)', 'rgba(62,198,168,0.34)'],
    ['low alpha', 'color(srgb 0.184314 0.713726 0.85098 / 0.02)', 'rgba(47,182,217,0.02)'],
  ])('normalizes real Chrome computed color for %s', (_theme, computed, expected) => {
    expect(normalizeCanvasColor(computed)).toBe(expected);
  });

  it('handles percentages, none, out-of-range channels and opaque alpha', () => {
    expect(normalizeCanvasColor('color(srgb 100% 50% 0% / 50%)')).toBe('rgba(255,128,0,0.5)');
    expect(normalizeCanvasColor('color(srgb none 1 none / none)')).toBe('rgba(0,255,0,0)');
    expect(normalizeCanvasColor('color(srgb 1.2 -0.2 0.5)')).toBe('rgba(255,0,128,1)');
  });

  it('keeps zrender-compatible legacy colors and rejects unknown values', () => {
    expect(normalizeCanvasColor(' #2fb6d9 ')).toBe('#2fb6d9');
    expect(normalizeCanvasColor('#fff')).toBe('#fff');
    expect(normalizeCanvasColor('rgba(47,182,217,0.34)')).toBe('rgba(47,182,217,0.34)');
    expect(normalizeCanvasColor('rgb(47, 182, 217)')).toBe('rgb(47, 182, 217)');
    expect(normalizeCanvasColor('hsla(190, 65%, 52%, 0.5)')).toBe('hsla(190, 65%, 52%, 0.5)');
    expect(normalizeCanvasColor('RED')).toBe('red');
    expect(normalizeCanvasColor('transparent')).toBe('transparent');
    const badValues: unknown[] = [undefined, null, NaN, 0, {}, [], '', '  ', 'color(srgb nope 0 0)', 'color(srgb 1 2)', 'color-mix(in srgb, red 10%, transparent)', 'var(--x)', 'not a color', (name: string) => name, '<span style="color:red">red</span>'];
    for (const bad of badValues) {
      expect(normalizeCanvasColor(bad)).toBeNull();
    }
  });
});

describe('resolveChartOption gradient boundary', () => {
  it('sanitizes every missing/malformed stop field without touching valid fields', () => {
    const input = {
      animation: true,
      type: 'linear',
      x: 0, y: 0, x2: 0, y2: 1,
      colorStops: [
        { offset: 0, color: 'color(srgb 0.184314 0.713726 0.85098 / 0.34)', label: 'keep-me' },
        { offset: Number.NaN, color: undefined },
        { offset: Number.POSITIVE_INFINITY, color: null },
        { offset: Number.NEGATIVE_INFINITY, color: 42 },
        { color: '' },
        null,
        { offset: '0.5', color: 'rgba(1,2,3,0.5)' },
        { offset: 2, color: '#ff0000' },
        { offset: -1, color: 'not a color' },
        { offset: 0.3, color: 'var(--tj-cyan-500)' },
        { offset: 0.6, color: 'color-mix(in srgb, var(--tj-cyan-500) 34%, transparent)' },
      ],
    };
    const snapshot = JSON.stringify(input);
    const output = resolveChartOption(input, (value) => {
      if (value.includes('color-mix')) return 'color(srgb 0.184314 0.713726 0.85098 / 0.34)';
      if (value.includes('var(')) return 'color(srgb 0.184314 0.713726 0.85098)';
      return value;
    });
    const stops = output.colorStops as Array<{ offset: number; color: string; label?: string }>;
    expect(stops.map((s) => s.offset)).toEqual([0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 1, 0, 0.3, 0.6]);
    expect(stops.map((s) => s.color)).toEqual([
      'rgba(47,182,217,0.34)', 'transparent', 'transparent', 'transparent', 'transparent', 'transparent',
      'rgba(1,2,3,0.5)', '#ff0000', 'transparent', 'rgba(47,182,217,1)', 'rgba(47,182,217,0.34)',
    ]);
    expect(stops.every((s) => typeof s.offset === 'number' && Number.isFinite(s.offset) && typeof s.color === 'string')).toBe(true);
    expect(stops[0].label).toBe('keep-me');
    expect(output.type).toBe('linear');
    expect(output.animation).toBe(true);
    // 输入（可能是 React useMemo 缓存或图表共享对象）保持原样，后续主题重绘不会读到已被改写的残缺数据。
    expect(JSON.stringify(input)).toBe(snapshot);
    const rawStop = input.colorStops[1] as { color?: unknown; offset?: number };
    expect(rawStop.color).toBeUndefined();
    expect(Number.isNaN(rawStop.offset)).toBe(true);
    expect(output).not.toBe(input);
    expect(output.colorStops).not.toBe(input.colorStops);
    expect(output.colorStops[0]).not.toBe(input.colorStops[0]);
  });

  it('sanitizes both occurrences of a shared gradient and survives cycles/aliases', () => {
    const shared = { type: 'linear', colorStops: [{ offset: Number.NaN, color: undefined }] };
    const option: Record<string, unknown> = {
      series: [
        { areaStyle: { color: shared } },
        { areaStyle: { color: shared } },
      ],
      tooltip: { extraCssText: '<span style="color:var(--tj-cyan-500)">tip</span>' },
      title: { text: 'var(--tj-no-such-token)' },
    };
    const formatter = () => 'var(--raw)';
    option.formatter = formatter;
    option.self = option;
    const seen: string[] = [];
    const out = resolveChartOption(option, (value) => { seen.push(value); return value; });
    const series = out.series as Array<{ areaStyle: { color: { colorStops: Array<{ offset: number; color: string }> } } }>;
    expect(series[0].areaStyle.color).toBe(series[1].areaStyle.color);
    expect(series[0].areaStyle.color).not.toBe(shared);
    expect(series[0].areaStyle.color.colorStops).toEqual([{ offset: 0, color: 'transparent' }]);
    expect(shared.colorStops[0].color).toBeUndefined();
    expect((out as Record<string, unknown>).self).toBe(out);
    expect((out.tooltip as Record<string, unknown>).extraCssText).toContain('<span');
    expect((out.title as Record<string, unknown>).text).toBe('var(--tj-no-such-token)');
    expect(out.formatter).toBe(formatter);
    expect(seen).not.toContain(option.tooltip && (option.tooltip as Record<string, unknown>).extraCssText);
    expect(seen).not.toContain(formatter);
    expect(seen).not.toContain('var(--raw)');
    expect(seen).toContain('var(--tj-no-such-token)');
  });

  it('keeps non-gradient arrays/objects and functions unchanged without mutating aliases', () => {
    const data = [1, NaN, null, { name: 'var(--x)' }];
    const input = { series: [{ data }, { data }] };
    const resolved = resolveChartOption(input, (value) => 'rgba(1,2,3,0.5)');
    expect(resolved.series[0].data).toBe(resolved.series[1].data);
    expect(resolved.series[0].data[0]).toBe(1);
    expect(Number.isNaN(resolved.series[0].data[1] as number)).toBe(true);
    expect(resolved.series[0].data[3]).toEqual({ name: 'rgba(1,2,3,0.5)' });
    expect((input.series[0].data[3] as { name: string }).name).toBe('var(--x)');
  });
});

describe('real overview traffic option uses only legacy gradient stops', () => {
  const computed: Record<string, [string, string]> = {
    xuanqing: ['rgba(47,182,217,0.34)', 'rgba(47,182,217,0.02)'],
    haoyue: ['rgba(11,118,149,0.34)', 'rgba(11,118,149,0.02)'],
    liujin: ['rgba(219,166,62,0.34)', 'rgba(219,166,62,0.02)'],
    qinglan: ['rgba(62,198,168,0.34)', 'rgba(62,198,168,0.02)'],
  };
  it.each(Object.entries(computed))('switches theme resolver %s without raw color(srgb) stops', (_theme, rgba) => {
    const option = buildTrafficTrendOption({
      timeline: [
        { bucket: '2026-12-18T03:00:00+08:00', bytes: 1_250_000, flows: 12, packets: 1000 },
        { bucket: '2026-12-18T03:00:01+08:00', bytes: 900_000, flows: 9, packets: 800 },
      ],
      winSec: 60,
      win: 'realtime',
    }) as Record<string, unknown>;
    const before = JSON.stringify(option, (key, value) => (typeof value === 'function' ? '[fn]' : value));
    const resolve = vi.fn((value: string) => {
      if (value.includes('34%')) return 'color(srgb 0.1 0.2 0.3 / 0.34)';
      if (value.includes('2%')) return 'color(srgb 0.1 0.2 0.3 / 0.02)';
      return rgba[0];
    });
    const resolved = resolveChartOption(option, resolve) as { series: Array<{ areaStyle?: { color?: { colorStops?: Array<{ offset: number; color: string }> } } }> };
    const gradient = resolved.series[0].areaStyle?.color;
    expect(gradient?.colorStops).toEqual([
      { offset: 0, color: 'rgba(26,51,77,0.34)' },
      { offset: 1, color: 'rgba(26,51,77,0.02)' },
    ]);
    for (const stop of gradient?.colorStops ?? []) {
      expect(stop.color).not.toMatch(/color\(|color-mix|var\(|undefined|null|NaN/);
      expect(normalizeCanvasColor(stop.color)).toBe(stop.color);
    }
    expect(JSON.stringify(option, (key, value) => (typeof value === 'function' ? '[fn]' : value))).toBe(before);
    expect(resolve).toHaveBeenCalled();
  });
});

describe('withAlpha shared helper', () => {
  it('keeps legacy rgba for hex and theme expression output for CSS vars', () => {
    expect(withAlpha('#2fb6d9', 0.34)).toBe('rgba(47,182,217,0.34)');
    expect(withAlpha('#2fb6d9', 0.02)).toBe('rgba(47,182,217,0.02)');
    expect(withAlpha(' #2fb6d9 ', 1)).toBe('rgba(47,182,217,1)');
    expect(withAlpha('var(--tj-cyan-500)', 0.22)).toBe('color-mix(in srgb, var(--tj-cyan-500) 22%, transparent)');
    expect(withAlpha('color-mix(in srgb, var(--tj-cyan-500) 34%, transparent)', 0.5)).toBe('color-mix(in srgb, color-mix(in srgb, var(--tj-cyan-500) 34%, transparent) 50%, transparent)');
    expect(withAlpha('rgba(1,2,3,0.8)', 0.5)).toBe('color-mix(in srgb, rgba(1,2,3,0.8) 50%, transparent)');
  });

  it('does not throw or emit NaN/undefined for malformed runtime inputs', () => {
    for (const bad of [undefined, null, '', '   ', 0, {}, [], 'garbage', '#12345', '#zzzzzz', 'rgb(nope)']) {
      expect(withAlpha(bad as unknown as string, 0.22)).toBe('transparent');
      expect(withAlpha(bad as unknown as string, 1)).toBe('transparent');
    }
    for (const badAlpha of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, undefined, null, '0.5']) {
      const color = withAlpha('#2fb6d9', badAlpha as unknown as number);
      expect(color).toBe('rgba(47,182,217,1)');
      expect(color).not.toMatch(/NaN|undefined/);
    }
    expect(withAlpha('#2fb6d9', 2)).toBe('rgba(47,182,217,1)');
    expect(withAlpha('#2fb6d9', -1)).toBe('rgba(47,182,217,0)');
    expect(withAlpha('var(--tj-cyan-500)', Number.NaN)).toBe('var(--tj-cyan-500)');
    expect(withAlpha('red', 1)).toBe('red');
  });
});
