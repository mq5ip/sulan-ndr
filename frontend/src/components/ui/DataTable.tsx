import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type PaginationState,
  type Row,
  type SortingState,
  type Updater,
  type VisibilityState,
} from '@tanstack/react-table';
import * as Popover from '@radix-ui/react-popover';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  ChevronsUpDown,
  Columns3,
  RefreshCw,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import { asArray, asNumber } from '@/lib/arrays';
import { Button, IconButton } from './Button';
import { Checkbox } from './Form';
import { EmptyState } from './EmptyState';
import { TableSkeleton } from './Skeleton';

export interface DataTableColumn<T> {
  /** 列唯一 id（同时用于列显隐/排序状态） */
  id: string;
  header: ReactNode;
  /** 取值器：用于默认渲染与排序 */
  accessor?: keyof T | ((row: T) => unknown);
  /** 自定义渲染；返回 null 表示回退默认渲染 */
  cell?: (row: T, index: number) => ReactNode;
  /** 是否可排序；默认：有 accessor 即可排序 */
  sortable?: boolean;
  align?: 'left' | 'center' | 'right';
  width?: number | string;
  className?: string;
  /** 默认隐藏（仍可在"列"菜单中开启） */
  defaultHidden?: boolean;
  /** 是否允许在"列"菜单中切换，默认 true */
  hideable?: boolean;
}

export interface ServerPagination {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
}

export interface DataTableProps<T> {
  columns?: DataTableColumn<T>[] | null;
  data?: T[] | null;
  rowKey: (row: T, index: number) => string;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  emptyTitle?: ReactNode;
  emptyDescription?: ReactNode;
  emptyAction?: ReactNode;
  density?: 'normal' | 'compact';
  /** 客户端分页的初始每页条数（默认 20） */
  defaultPageSize?: number;
  pageSizes?: number[] | null;
  /** 增量渲染：服务端每页超过该行数时先渲染前 N 行，点击后再展开（不改变服务端分页） */
  initialVisibleRows?: number;
  /** 服务端分页；提供后页码/页大小/总数由外部控制 */
  serverPagination?: ServerPagination;
  /** 受控排序（服务端排序）；提供 onSortingChange 即启用 manualSorting */
  sorting?: SortingState;
  onSortingChange?: (sorting: SortingState) => void;
  /** 受控多选（勾选行） */
  selectedKeys?: Set<string>;
  onSelectionChange?: (keys: Set<string>) => void;
  activeKey?: string | null;
  onRowClick?: (row: T, index: number) => void;
  renderExpanded?: (row: T) => ReactNode;
  toolbar?: ReactNode;
  /** 首列固定（sticky），默认 true */
  stickyFirstColumn?: boolean;
  /** 去掉外框/圆角/底色（嵌入已有卡片时用） */
  bare?: boolean;
  className?: string;
  /** 该值变化时，客户端分页回到第 1 页 */
  resetPageKey?: string | number;
}

interface CheckBoxProps {
  checked: boolean;
  indeterminate?: boolean;
  onChange: (checked: boolean) => void;
  label: string;
}

function GridCheckbox({ checked, indeterminate = false, onChange, label }: CheckBoxProps) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate && !checked;
  }, [indeterminate, checked]);
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
      onClick={(e) => e.stopPropagation()}
      className="h-3.5 w-3.5 cursor-pointer accent-[var(--tj-cyan-500)]"
    />
  );
}

const ALIGN: Record<'left' | 'center' | 'right', string> = {
  left: 'text-left',
  center: 'text-center',
  right: 'text-right',
};

function defaultCell(value: unknown): ReactNode {
  if (value === null || value === undefined || value === '') return <span className="text-ink-4">—</span>;
  if (typeof value === 'string' || typeof value === 'number') return value;
  if (typeof value === 'boolean') return value ? '是' : '否';
  if (value instanceof Date) return value.toLocaleString();
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/**
 * TjTable：基于 TanStack Table。
 *  - 表头吸附、首列固定、无斑马纹、hover/选中青色高亮
 *  - 排序、列显隐、行展开、多选、行点击
 *  - 加载骨架 6 行 / 空态 / 错误重试
 *  - 客户端分页（默认）或服务端分页（serverPagination）
 *  - 底部：共 N 条 · 每页 20/50/100/200 · 上下页 · 跳页
 */
export function DataTable<T>({
  columns,
  data,
  rowKey,
  loading = false,
  error = null,
  onRetry,
  emptyTitle = '暂无数据',
  emptyDescription,
  emptyAction,
  density = 'normal',
  defaultPageSize = 20,
  pageSizes = [20, 50, 100, 200],
  initialVisibleRows,
  serverPagination,
  sorting: controlledSorting,
  onSortingChange,
  selectedKeys,
  onSelectionChange,
  activeKey = null,
  onRowClick,
  renderExpanded,
  toolbar,
  stickyFirstColumn = true,
  bare = false,
  className,
  resetPageKey,
}: DataTableProps<T>) {
  const server = Boolean(serverPagination);
  const selectable = Boolean(onSelectionChange);
  const expandable = Boolean(renderExpanded);
  const safeData = useMemo(() => asArray<T>(data).filter((row): row is T => row != null), [data]);
  const safeColumns = useMemo(() => asArray<DataTableColumn<T>>(columns), [columns]);
  const safePageSizes = useMemo(() => {
    const sizes = asArray<number>(pageSizes).filter((n) => typeof n === 'number' && Number.isFinite(n) && n > 0);
    return sizes.length > 0 ? sizes : [20, 50, 100, 200];
  }, [pageSizes]);

  const [localSorting, setLocalSorting] = useState<SortingState>([]);
  const sortState = controlledSorting ?? localSorting;
  const manualSorting = Boolean(onSortingChange);

  const incrementalLimit = initialVisibleRows && initialVisibleRows > 0 ? Math.floor(initialVisibleRows) : null;
  const [visibleCount, setVisibleCount] = useState(incrementalLimit ?? Number.POSITIVE_INFINITY);

  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: defaultPageSize });
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [visibility, setVisibility] = useState<VisibilityState>(() => {
    const init: VisibilityState = {};
    for (const c of safeColumns) if (c.defaultHidden) init[c.id] = false;
    return init;
  });
  const [jumpValue, setJumpValue] = useState('');

  // 客户端分页：resetPageKey 变化回到第一页
  useEffect(() => {
    if (resetPageKey === undefined) return;
    setPagination((p) => (p.pageIndex === 0 ? p : { ...p, pageIndex: 0 }));
  }, [resetPageKey]);

  // 换页/改每页条数后回到首屏行数；展开状态不会残留到下一页。
  useEffect(() => {
    setVisibleCount(incrementalLimit ?? Number.POSITIVE_INFINITY);
  }, [incrementalLimit, serverPagination?.page, serverPagination?.pageSize, pagination.pageIndex, pagination.pageSize, resetPageKey]);

  const selected = selectedKeys ?? EMPTY_SET;
  const pageKeysOf = useCallback(
    (rows: Row<T>[]) => rows.map((r) => rowKey(r.original, r.index)),
    [rowKey],
  );

  const toggleOne = useCallback(
    (key: string, checked: boolean) => {
      const next = new Set(selected);
      if (checked) next.add(key);
      else next.delete(key);
      onSelectionChange?.(next);
    },
    [selected, onSelectionChange],
  );

  const tableColumns = useMemo<ColumnDef<T, unknown>[]>(() => {
    const cols: ColumnDef<T, unknown>[] = [];
    if (selectable) {
      cols.push({
        id: '__select',
        size: 36,
        enableSorting: false,
        header: ({ table }) => {
          const rows = table.getRowModel().rows;
          const keys = pageKeysOf(rows);
          const all = keys.length > 0 && keys.every((k) => selected.has(k));
          const some = keys.some((k) => selected.has(k));
          return (
            <GridCheckbox
              label="选择本页全部"
              checked={all}
              indeterminate={some && !all}
              onChange={(checked) => {
                const next = new Set(selected);
                for (const k of keys) {
                  if (checked) next.add(k);
                  else next.delete(k);
                }
                onSelectionChange?.(next);
              }}
            />
          );
        },
        cell: ({ row }) => {
          const key = rowKey(row.original, row.index);
          return (
            <GridCheckbox
              label="选择此行"
              checked={selected.has(key)}
              onChange={(checked) => toggleOne(key, checked)}
            />
          );
        },
      });
    }
    if (expandable) {
      cols.push({
        id: '__expand',
        size: 32,
        enableSorting: false,
        header: () => <span className="sr-only">展开</span>,
        cell: ({ row }) => {
          const key = rowKey(row.original, row.index);
          const isOpen = Boolean(expanded[key]);
          return (
            <button
              type="button"
              aria-label={isOpen ? '折叠详情' : '展开详情'}
              aria-expanded={isOpen}
              onClick={(e) => {
                e.stopPropagation();
                setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));
              }}
              className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1"
            >
              <ChevronRight size={14} className={cn('transition-transform', isOpen && 'rotate-90')} aria-hidden />
            </button>
          );
        },
      });
    }
    for (const col of safeColumns) {
      const getValue =
        col.accessor === undefined
          ? undefined
          : typeof col.accessor === 'function'
            ? col.accessor
            : (row: T) => (row as Record<string, unknown>)[col.accessor as string];
      const canSort = Boolean(getValue) && col.sortable !== false;
      cols.push({
        id: col.id,
        accessorFn: getValue ? (row) => getValue(row) : undefined,
        enableSorting: canSort,
        sortingFn: 'alphanumeric',
        header: ({ column }) => {
          const dir = column.getIsSorted();
          const clickable = column.getCanSort();
          return (
            <button
              type="button"
              disabled={!clickable}
              onClick={clickable ? column.getToggleSortingHandler() : undefined}
              className={cn(
                'inline-flex max-w-full items-center gap-1 whitespace-nowrap focus-visible:outline-none',
                clickable && 'cursor-pointer transition-colors hover:text-ink-1',
                col.align === 'right' && 'flex-row-reverse',
                col.align === 'center' && 'justify-center',
              )}
            >
              <span className="truncate">{col.header}</span>
              {clickable ? (
                dir === 'asc' ? (
                  <ArrowUp size={12} className="shrink-0 text-cyan-400" aria-hidden />
                ) : dir === 'desc' ? (
                  <ArrowDown size={12} className="shrink-0 text-cyan-400" aria-hidden />
                ) : (
                  <ChevronsUpDown size={12} className="shrink-0 text-ink-4" aria-hidden />
                )
              ) : null}
            </button>
          );
        },
        cell: ({ row, getValue: getCellValue }) => {
          if (col.cell) return col.cell(row.original, row.index);
          const v = getCellValue();
          return defaultCell(v);
        },
      });
    }
    return cols;
  }, [safeColumns, selectable, expandable, selected, pageKeysOf, rowKey, toggleOne, onSelectionChange, expanded]);

  const handleSortingChange = (updater: Updater<SortingState>) => {
    const next = typeof updater === 'function' ? updater(sortState) : updater;
    if (onSortingChange) onSortingChange(next);
    else setLocalSorting(next);
  };

  const total = server ? Math.max(0, Math.floor(asNumber(serverPagination?.total, 0))) : safeData.length;
  const pageSizeCurrent = server
    ? Math.max(1, Math.floor(asNumber(serverPagination?.pageSize, asNumber(defaultPageSize, 20) || 20)))
    : Math.max(1, Math.floor(asNumber(pagination.pageSize, asNumber(defaultPageSize, 20) || 20)));
  const totalPages = server ? Math.max(1, Math.ceil(total / Math.max(1, pageSizeCurrent))) : Math.max(1, Math.ceil(total / Math.max(1, pageSizeCurrent)));
  const serverPage = Math.max(1, Math.floor(asNumber(serverPagination?.page, 1)));
  const currentPage = server ? Math.max(1, Math.min(serverPage, totalPages)) : pagination.pageIndex + 1;

  const goToPage = (page: number) => {
    const clamped = Math.max(1, Math.min(totalPages, page));
    if (server) {
      if (clamped !== serverPage) serverPagination?.onPageChange(clamped);
    } else {
      setPagination((p) => ({ ...p, pageIndex: clamped - 1 }));
    }
  };

  const changePageSize = (size: number) => {
    if (server) {
      // Server callers reset the page to 1 inside onPageSizeChange; calling
      // onPageChange(1) in the same tick would race that URL/state update and
      // drop the new page_size (seen with URL-synced audit pagination).
      if (size !== pageSizeCurrent) serverPagination?.onPageSizeChange?.(size);
      else if (serverPage !== 1) serverPagination?.onPageChange(1);
    } else {
      setPagination({ pageIndex: 0, pageSize: size });
    }
  };

  const handlePaginationChange = (updater: Updater<PaginationState>) => {
    if (server) return;
    const prev = pagination;
    const next = typeof updater === 'function' ? updater(prev) : updater;
    if (next.pageSize !== prev.pageSize) setPagination({ pageIndex: 0, pageSize: next.pageSize });
    else setPagination(next);
  };

  const table = useReactTable<T>({
    data: safeData,
    columns: tableColumns,
    state: {
      sorting: sortState,
      columnVisibility: visibility,
      pagination: server ? { pageIndex: Math.max(0, currentPage - 1), pageSize: pageSizeCurrent } : pagination,
    },
    onSortingChange: handleSortingChange,
    onColumnVisibilityChange: setVisibility,
    onPaginationChange: handlePaginationChange,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: server ? undefined : getPaginationRowModel(),
    manualPagination: server,
    manualSorting,
    pageCount: server ? totalPages : undefined,
    getRowId: (row, index) => rowKey(row, index),
    autoResetPageIndex: false,
    enableSortingRemoval: true,
  });

  // 当前页变化时清空跳页输入
  useEffect(() => {
    setJumpValue('');
  }, [currentPage]);

  const rows = table.getRowModel().rows;
  const visibleRows = incrementalLimit === null ? rows : rows.slice(0, visibleCount);
  const leafColumns = table.getVisibleLeafColumns();
  const colCount = Math.max(1, leafColumns.length);

  const stickyColId = (() => {
    if (!stickyFirstColumn) return null;
    const first = leafColumns[0];
    if (!first || first.id === '__select' || first.id === '__expand') return null;
    return first.id;
  })();

  const sizeOptions = useMemo(() => {
    const set = new Set<number>([...safePageSizes, pageSizeCurrent]);
    return Array.from(set).sort((a, b) => a - b);
  }, [safePageSizes, pageSizeCurrent]);

  const hideableColumns = safeColumns.filter((c) => c.hideable !== false);
  const cellPad = density === 'compact' ? 'h-[34px] py-1' : 'h-10 py-2';

  const submitJump = () => {
    const n = Number.parseInt(jumpValue, 10);
    if (Number.isFinite(n)) goToPage(n);
    setJumpValue('');
  };

  return (
    <div
      className={cn(
        'flex min-w-0 flex-col',
        !bare && 'overflow-hidden rounded-md border border-line-1 bg-bg-2',
        className,
      )}
    >
      {/* 工具栏：自定义操作 + 列显隐 */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 px-3 py-2">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">{toolbar}</div>
        <Popover.Root>
          <Popover.Trigger asChild>
            <Button variant="ghost" size="sm" icon={<Columns3 size={13} aria-hidden />} className="text-ink-3">
              列
            </Button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              align="end"
              sideOffset={6}
              collisionPadding={8}
              className="z-dropdown w-[200px] rounded-md border border-line-2 bg-bg-1 p-2.5 shadow-overlay animate-tj-fade-in focus:outline-none"
            >
              <div className="mb-1.5 flex items-center justify-between px-1">
                <span className="text-caption text-ink-3">显示列</span>
                <button
                  type="button"
                  className="text-caption text-cyan-400 hover:text-cyan-400"
                  onClick={() => table.resetColumnVisibility()}
                >
                  重置
                </button>
              </div>
              <div className="tj-scroll flex max-h-[280px] flex-col gap-1.5 overflow-y-auto">
                {hideableColumns.map((c) => (
                  <Checkbox
                    key={c.id}
                    checked={visibility[c.id] !== false}
                    onCheckedChange={(checked) => table.setColumnVisibility((prev) => ({ ...prev, [c.id]: Boolean(checked) }))}
                    label={typeof c.header === 'string' ? c.header : c.id}
                  />
                ))}
              </div>
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      </div>

      {/* 表格区 */}
      <div className="tj-scroll relative min-h-0 max-w-full flex-1 overflow-auto" data-testid="datatable-scroll">
        <table className="w-full border-separate border-spacing-0 text-body">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((header) => {
                  const col = header.column;
                  const meta = safeColumns.find((c) => c.id === col.id);
                  const isSticky = col.id === stickyColId;
                  const align = meta?.align ?? 'left';
                  const isSpecial = col.id === '__select' || col.id === '__expand';
                  const width = header.getSize() !== 150 ? header.getSize() : undefined;
                  return (
                    <th
                      key={header.id}
                      scope="col"
                      style={{ width: width ? `${width}px` : meta?.width }}
                      className={cn(
                        'sticky top-0 z-20 h-9 whitespace-nowrap border-b border-line-2 bg-bg-3 px-3 text-small font-medium text-ink-3',
                        ALIGN[align],
                        isSpecial && 'w-9 px-2 text-center',
                        isSticky && 'left-0 z-30',
                        meta?.className,
                      )}
                    >
                      {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {loading ? (
              <TableSkeleton rows={6} cols={colCount} />
            ) : error ? (
              <tr>
                <td colSpan={colCount} className="px-4 py-10 text-center">
                  <div className="flex flex-col items-center gap-3">
                    <div className="inline-flex items-center gap-2 text-body text-cinnabar-400">
                      <AlertTriangle size={15} aria-hidden />
                      {error}
                    </div>
                    {onRetry ? (
                      <Button size="sm" icon={<RefreshCw size={12} aria-hidden />} onClick={onRetry}>
                        重试
                      </Button>
                    ) : null}
                  </div>
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={colCount}>
                  <EmptyState title={emptyTitle} description={emptyDescription} action={emptyAction} />
                </td>
              </tr>
            ) : (
              visibleRows.map((row) => {
                const key = row.id;
                const isSelected = selected.has(key);
                const isActive = activeKey !== null && activeKey === key;
                const isExpanded = Boolean(expanded[key]);
                const clickable = Boolean(onRowClick);
                return (
                  <Fragment key={key}>
                    <tr
                      data-selected={isSelected || undefined}
                      data-active={isActive || undefined}
                      className={cn(
                        'group transition-colors',
                        clickable && 'cursor-pointer',
                        !isSelected && 'hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_7%,transparent)]',
                        isSelected && 'bg-cyan-soft',
                        isActive && 'shadow-[inset_2px_0_0_var(--tj-cyan-500)]',
                      )}
                      onClick={onRowClick ? () => onRowClick(row.original, row.index) : undefined}
                    >
                      {row.getVisibleCells().map((cell) => {
                        const col = cell.column;
                        const meta = safeColumns.find((c) => c.id === col.id);
                        const isSpecial = col.id === '__select' || col.id === '__expand';
                        const isSticky = col.id === stickyColId;
                        const align = isSpecial ? 'center' : (meta?.align ?? 'left');
                        return (
                          <td
                            key={cell.id}
                            className={cn(
                              'border-b border-line-1 px-3 align-middle text-ink-2',
                              cellPad,
                              ALIGN[align],
                              isSpecial && 'w-9 px-2',
                              meta?.className,
                              isSticky &&
                                cn(
                                  'sticky left-0 z-10 bg-bg-2 transition-colors',
                                  !isSelected && 'group-hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_7%,var(--tj-bg-2))]',
                                  isSelected && 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_14%,var(--tj-bg-2))]',
                                ),
                            )}
                          >
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        );
                      })}
                    </tr>
                    {expandable && isExpanded ? (
                      <tr>
                        <td
                          colSpan={colCount}
                          className={cn(
                            'border-b border-line-1 bg-bg-2 px-4',
                            stickyFirstColumn ? 'pl-4' : 'pl-4',
                          )}
                        >
                          <div className="py-3">{renderExpanded!(row.original)}</div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
        {incrementalLimit !== null && rows.length > visibleCount ? (
          <button
            type="button"
            data-testid="datatable-show-more"
            onClick={() => setVisibleCount(rows.length)}
            className="m-2 rounded-md border border-line-2 bg-bg-3 px-3 py-1.5 text-small text-cyan-400 hover:text-cyan-400"
          >
            显示剩余 {rows.length - visibleCount} 行
          </button>
        ) : null}
      </div>

      {/* 分页条（右下角）：共 N 条 · 每页条数 · 上下页 · 跳页 */}
      {!error && (total > 0 || loading) ? (
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-x-3 gap-y-2 border-t border-line-1 px-3 py-2.5 text-small text-ink-3">
          <span className="tj-nums">
            共 <span className="font-mono text-ink-1">{total}</span> 条
          </span>
          <label className="inline-flex items-center gap-1.5">
            <span className="sr-only">每页条数</span>
            <select
              aria-label="每页条数"
              value={pageSizeCurrent}
              onChange={(e) => changePageSize(Number(e.target.value))}
              className="tj-nums h-7 cursor-pointer rounded-md border border-line-2 bg-bg-3 px-1.5 font-mono text-small text-ink-1 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] focus:outline-none"
            >
              {sizeOptions.map((n) => (
                <option key={n} value={n}>
                  {n} 条/页
                </option>
              ))}
            </select>
          </label>
          <div className="flex items-center gap-1">
            <IconButton label="上一页" size="sm" disabled={currentPage <= 1 || loading} onClick={() => goToPage(currentPage - 1)}>
              <ChevronLeft size={14} aria-hidden />
            </IconButton>
            <span className="tj-nums min-w-[64px] px-1 text-center font-mono">
              {currentPage} / {totalPages}
            </span>
            <IconButton label="下一页" size="sm" disabled={currentPage >= totalPages || loading} onClick={() => goToPage(currentPage + 1)}>
              <ChevronRight size={14} aria-hidden />
            </IconButton>
          </div>
          <label className="inline-flex items-center gap-1.5">
            跳至
            <input
              type="text"
              inputMode="numeric"
              aria-label="跳转页码"
              value={jumpValue}
              onChange={(e) => setJumpValue(e.target.value.replace(/[^0-9]/g, '').slice(0, 5))}
              onKeyDown={(e) => {
                if (e.key === 'Enter') submitJump();
              }}
              onBlur={() => {
                if (jumpValue) submitJump();
              }}
              className="tj-nums h-7 w-11 rounded-md border border-line-2 bg-bg-3 px-1.5 text-center font-mono text-small text-ink-1 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] focus:shadow-focus focus:outline-none"
            />
            页
          </label>
        </div>
      ) : null}
    </div>
  );
}

const EMPTY_SET: Set<string> = new Set();
