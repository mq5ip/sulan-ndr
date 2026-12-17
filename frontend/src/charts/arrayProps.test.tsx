import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

/** 用轻量替身观察 ECharts option：真实 EChart 需要 canvas，本文件只验证 props 归一与 option 派生不抛错。 */
vi.mock('./EChart', () => ({
  EChart: (props: { empty?: boolean; option?: { legend?: { data?: string[] }; series?: Array<{ data?: unknown[] }> } }) => (
    <div
      data-testid="chart-stub"
      data-empty={String(!!props.empty)}
      data-legend={JSON.stringify(props.option?.legend?.data ?? null)}
      data-series={JSON.stringify(props.option?.series?.map((s) => s.data) ?? [])}
    />
  ),
}));

import { TrendChart } from './TrendChart';
import { SeverityDonut } from './SeverityDonut';
import { TopBarList } from './TopBarList';

afterEach(() => cleanup());

describe('图表组件数组 props 的运行期防御（API 缺字段/类型漂移）', () => {
  it('TrendChart：data/series 为 undefined、null 时降级空图而不抛错', () => {
    for (const bad of [undefined, null]) {
      expect(() => render(<TrendChart data={bad as never} series={bad as never} />)).not.toThrow();
      expect(screen.getByTestId('chart-stub').getAttribute('data-empty')).toBe('true');
      cleanup();
    }
  });

  it('TrendChart：空行/标量行/非法 series 项被跳过，正常行仍生成 option', () => {
    const rows = [undefined, null, 'oops', { time: '2026-01-01T00:00:00Z', count: '2' }, { time: '2026-01-02T00:00:00Z', count: 4 }];
    expect(() => render(<TrendChart data={rows as never} series={[null, undefined, 'count'] as never} />)).not.toThrow();
    const stub = screen.getByTestId('chart-stub');
    expect(stub.getAttribute('data-empty')).toBe('false');
    expect(stub.getAttribute('data-legend')).toBe(JSON.stringify(['count']));
    expect(stub.getAttribute('data-series')).toBe(JSON.stringify([[2, 4]]));
  });

  it('TrendChart：稀疏数组首元素缺失时 detectXKey 不再对 undefined 使用 in', () => {
    const sparse: Array<Record<string, unknown>> = [];
    sparse[1] = { bucket: 'b1', count: 1 };
    expect(() => render(<TrendChart data={sparse} series={['count']} />)).not.toThrow();
    expect(screen.getByTestId('chart-stub').getAttribute('data-empty')).toBe('false');
  });

  it('SeverityDonut：data 为 undefined/null/非数组及含空项时渲染空态或保留有效项', () => {
    for (const bad of [undefined, null, 'not-an-array', 42, {}]) {
      expect(() => render(<SeverityDonut data={bad as never} />)).not.toThrow();
      expect(screen.getByTestId('chart-stub').getAttribute('data-empty')).toBe('true');
      cleanup();
    }
    const dirty = [null, undefined, { severity: undefined, count: undefined }, { severity: 'high', count: '2' }, { severity: 'low', count: -1 }];
    expect(() => render(<SeverityDonut data={dirty as never} />)).not.toThrow();
    expect(screen.getByTestId('chart-stub').getAttribute('data-empty')).toBe('false');
    const series = JSON.parse(screen.getByTestId('chart-stub').getAttribute('data-series') ?? '[]') as Array<Array<{ value: number; severity: string }>>;
    expect(series).toHaveLength(1);
    expect(series[0]).toHaveLength(1);
    expect(series[0][0]).toMatchObject({ severity: 'high', value: 2 });
  });

  it('TopBarList：items 缺失/含 null 项时降级为空态或忽略空项', () => {
    for (const bad of [undefined, null, 0, 'not-an-array']) {
      expect(() => render(<MemoryRouter><TopBarList items={bad as never} /></MemoryRouter>)).not.toThrow();
      expect(screen.getByText('暂无数据')).toBeTruthy();
      cleanup();
    }
    const dirty = [null, undefined, { label: '10.0.0.1', value: 4 }];
    expect(() => render(<MemoryRouter><TopBarList items={dirty as never} /></MemoryRouter>)).not.toThrow();
    expect(screen.getByText('10.0.0.1')).toBeTruthy();
    expect(screen.getByText('4')).toBeTruthy();
  });
});
