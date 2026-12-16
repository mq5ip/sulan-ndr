import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { DataTable, TooltipProvider, type DataTableColumn } from '@/components/ui';
import { IocChip, Timeline } from '@/components/domain';

describe('domain/UI 组件运行时字段缺失兜底', () => {
  it('IocChip：value 缺失/null/空串显示占位且不渲染复制按钮；非字符串 type 回落 other', () => {
    const { rerender } = render(
      <TooltipProvider>
        <MemoryRouter>
          <IocChip type="ip" value={undefined} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const chip = screen.getByText('—');
    expect(chip).toBeTruthy();
    expect(screen.queryByRole('button', { name: /复制/ })).toBeNull();
    expect(chip.closest('[data-ioc-type]')?.getAttribute('data-ioc-type')).toBe('ip');

    rerender(
      <TooltipProvider>
        <MemoryRouter>
          <IocChip type={undefined} value={null} to="/assets" />
        </MemoryRouter>
      </TooltipProvider>,
    );
    expect(screen.getByText('—').closest('[data-ioc-type]')?.getAttribute('data-ioc-type')).toBe('other');
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByRole('button', { name: /复制/ })).toBeNull();

    rerender(
      <TooltipProvider>
        <MemoryRouter>
          <IocChip type="domain" value="   " />
        </MemoryRouter>
      </TooltipProvider>,
    );
    expect(screen.getByText('—')).toBeTruthy();
  });

  it('IocChip：有效值渲染链接与复制按钮', () => {
    render(
      <TooltipProvider>
        <MemoryRouter>
          <IocChip type="ip" value="10.0.0.1" to="/assets?q=10.0.0.1" />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const link = screen.getByRole('link', { name: '10.0.0.1' });
    expect(link.getAttribute('href')).toContain('/assets');
    expect(screen.getByRole('button', { name: /复制/ })).toBeTruthy();
  });

  it('Timeline：items 为 undefined/null 时显示空态而不是崩溃', () => {
    const { rerender } = render(<Timeline items={undefined} />);
    expect(screen.getByText('暂无时间线记录')).toBeTruthy();
    rerender(<Timeline items={null} emptyTitle="自定义空态" />);
    expect(screen.getByText('自定义空态')).toBeTruthy();
    rerender(<Timeline items={[null as never, { id: 1, time: '2026-12-15T00:00:00Z', title: '有效事件' }]} />);
    expect(screen.getByText('有效事件')).toBeTruthy();
  });

  it('DataTable：data/columns/pageSizes 缺失时安全渲染空表', () => {
    interface Row { id: number }
    const { rerender } = render(<DataTable<Row> columns={undefined} data={undefined} rowKey={(r) => String(r.id)} />);
    expect(screen.getAllByText('暂无数据').length).toBeGreaterThan(0);
    const columns: DataTableColumn<Row>[] = [{ id: 'id', header: 'ID', accessor: 'id' }];
    rerender(<DataTable<Row> columns={columns} data={[null as never, { id: 7 }]} rowKey={(r) => String(r.id)} pageSizes={null} />);
    expect(screen.getByText('7')).toBeTruthy();
    rerender(<DataTable<Row> columns={columns} data={undefined} rowKey={(r) => String(r.id)} serverPagination={{ page: 1, pageSize: 20, total: 0, onPageChange: () => {} }} />);
    expect(screen.getAllByText('暂无数据').length).toBeGreaterThan(0);
  });
});
