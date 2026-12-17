import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { DataTable, type DataTableColumn } from './DataTable';

interface Row {
  id: string;
  title: string;
}

const columns: DataTableColumn<Row>[] = [{ id: 'title', header: '标题', accessor: 'title' }];
const manyRows: Row[] = Array.from({ length: 120 }, (_, i) => ({ id: `r-${i}`, title: `行 ${i + 1}` }));

describe('DataTable 增量渲染', () => {
  it('首屏只渲染前 N 行，点击后展开全部且按钮消失', () => {
    const { container } = render(
      <DataTable columns={columns} data={manyRows} rowKey={(r) => r.id} initialVisibleRows={50} defaultPageSize={120} pageSizes={null} />,
    );
    expect(container.querySelectorAll('tbody tr')).toHaveLength(50);
    const button = screen.getByTestId('datatable-show-more');
    expect(button.textContent).toContain('显示剩余 70 行');
    fireEvent.click(button);
    expect(container.querySelectorAll('tbody tr')).toHaveLength(120);
    expect(screen.queryByTestId('datatable-show-more')).toBeNull();
  });

  it('不设置 initialVisibleRows 时保持一次性渲染', () => {
    const { container } = render(<DataTable columns={columns} data={manyRows} rowKey={(r) => r.id} defaultPageSize={120} pageSizes={null} />);
    expect(container.querySelectorAll('tbody tr')).toHaveLength(120);
    expect(screen.queryByTestId('datatable-show-more')).toBeNull();
  });
});
