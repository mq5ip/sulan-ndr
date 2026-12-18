// 威胁情报 · 情报查询记录（留痕）
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { Button, DataTable, FilterBar, Select, Tag, type DataTableColumn } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { Dash, OpsErrorBanner } from '@/components/ops/common';
import { useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import type { IntelQueryRecord } from '@/types/ops';

const QUERY_DEFAULTS = { indicator: '', provider: '', status: '' };
const QUERY_SORT_MAP: Record<string, string> = { created_at: 'created_at', duration_ms: 'duration_ms' };

const STATUS_TONE: Record<string, 'ok' | 'cinnabar' | 'warn' | 'cyan' | 'neutral'> = {
  success: 'ok',
  ok: 'ok',
  error: 'cinnabar',
  failed: 'cinnabar',
  degraded: 'warn',
  timeout: 'warn',
  cached: 'cyan',
  rate_limited: 'warn',
  empty: 'neutral',
};

const STATUS_LABEL: Record<string, string> = {
  success: '成功',
  ok: '成功',
  error: '失败',
  failed: '失败',
  degraded: '降级',
  timeout: '超时',
  cached: '缓存命中',
  rate_limited: '限流',
  empty: '未命中',
};

const PROVIDER_LABEL: Record<string, string> = {
  local: '本地情报',
  local_ioc: '本地情报',
  threatbook: '微步在线',
  otx: 'AlienVault OTX',
  abuse_ch: 'abuse.ch',
  generic: '通用源',
};

export function QueriesTab() {
  const LQ = useListQuery(QUERY_DEFAULTS, { defaultSort: '-created_at', sortFieldMap: QUERY_SORT_MAP });

  const apiParams = useMemo(() => {
    const p: Record<string, string | number | undefined> = { ...LQ.query };
    const f = LQ.filters;
    if (f.indicator.trim()) p.indicator = f.indicator.trim();
    if (f.provider) p.provider = f.provider;
    if (f.status) p.status = f.status;
    return p;
  }, [LQ.query, LQ.filters]);

  const listQuery = useQuery({
    queryKey: ['ops', 'intel', 'queries', apiParams],
    queryFn: () => intelApi.queries(apiParams),
    placeholderData: (prev) => prev,
    retry: 0,
  });
  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;

  const columns: DataTableColumn<IntelQueryRecord>[] = [
    {
      id: 'created_at',
      header: '查询时间',
      width: '150px',
      accessor: 'created_at',
      sortable: true,
      cell: (r) => (
        <span className="font-mono text-caption text-ink-2" title={formatDateTime(r.created_at ?? null)}>
          {r.created_at ? formatRelativeTime(r.created_at) : '—'}
        </span>
      ),
    },
    {
      id: 'provider',
      header: '情报源',
      width: '130px',
      cell: (r) => <Tag tone="outline">{PROVIDER_LABEL[r.provider ?? ''] ?? r.provider ?? '—'}</Tag>,
    },
    {
      id: 'indicator',
      header: '查询指标',
      accessor: 'indicator',
      cell: (r) => (
        <div className="min-w-0">
          <div className="tj-truncate font-mono text-small text-ink-1" title={r.indicator}>{r.indicator}</div>
          {r.indicator_type ? <div className="text-caption text-ink-3">{r.indicator_type}</div> : null}
        </div>
      ),
    },
    { id: 'status', header: '状态', width: '96px', cell: (r) => <Tag tone={STATUS_TONE[r.status ?? ''] ?? 'neutral'}>{STATUS_LABEL[r.status ?? ''] ?? r.status ?? '未知'}</Tag> },
    { id: 'duration', header: '耗时', width: '88px', align: 'right', accessor: 'duration_ms', sortable: true, cell: (r) => (r.duration_ms != null ? <span className="font-mono text-caption text-ink-2">{r.duration_ms} ms</span> : <Dash />) },
    { id: 'request_id', header: '请求 ID', width: '180px', cell: (r) => (r.request_id ? <span className="tj-truncate block font-mono text-caption text-ink-3" title={r.request_id}>{r.request_id}</span> : <Dash />) },
    { id: 'error', header: '错误信息', cell: (r) => (r.error ? <span className="tj-truncate block text-caption text-cinnabar-400" title={r.error}>{r.error}</span> : <Dash />) },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="情报查询记录"
        description="所有外部/本地情报查询都会留痕，便于回溯研判过程与排查情报源故障。"
        actions={
          <Button variant="secondary" size="sm" icon={<RefreshCw size={13} className={listQuery.isFetching ? 'animate-spin' : undefined} />} onClick={() => void listQuery.refetch()}>
            刷新
          </Button>
        }
      />
      <div className="rounded-md border border-line-1 bg-bg-2">
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => void listQuery.refetch()}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 条查询记录
            </span>
          }
        >
          <div className="w-56 max-w-full">
            <input
              aria-label="按指标过滤"
              className="h-8 w-full rounded-sm border border-line-1 bg-bg-3 px-2.5 text-body text-ink-1 outline-none placeholder:text-ink-4 focus:border-cyan-500"
              placeholder="按指标值 / 关键字过滤…"
              value={LQ.filters.indicator}
              onChange={(e) => LQ.setFilter('indicator', e.target.value)}
            />
          </div>
          <Select aria-label="情报源" selectSize="sm" value={LQ.filters.provider} onChange={(e) => LQ.setFilter('provider', e.target.value)} wrapperClassName="w-[136px]">
            <option value="">全部情报源</option>
            {Object.keys(PROVIDER_LABEL).map((k) => (
              <option key={k} value={k}>
                {PROVIDER_LABEL[k]}
              </option>
            ))}
          </Select>
          <Select aria-label="状态" selectSize="sm" value={LQ.filters.status} onChange={(e) => LQ.setFilter('status', e.target.value)} wrapperClassName="w-[112px]">
            <option value="">全部状态</option>
            <option value="success">成功</option>
            <option value="empty">未命中</option>
            <option value="error">失败</option>
            <option value="degraded">降级</option>
            <option value="timeout">超时</option>
          </Select>
          {LQ.activeCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>
        {listQuery.isError ? (
          <div className="p-3">
            <OpsErrorBanner error={listQuery.error} fallback={'查询记录加载失败（' + errorMessage(listQuery.error, '接口不可用') + '）'} onRetry={() => void listQuery.refetch()} />
          </div>
        ) : (
          <DataTable<IntelQueryRecord>
            columns={columns}
            data={items}
            rowKey={(r) => String(r.id)}
            loading={listQuery.isLoading}
            bare
            sorting={LQ.sorting}
            onSortingChange={LQ.makeSortHandler(QUERY_SORT_MAP)}
            serverPagination={{ page: LQ.page, pageSize: LQ.pageSize, total, onPageChange: LQ.setPage, onPageSizeChange: LQ.setPageSize }}
            emptyTitle={LQ.activeCount > 0 ? '没有匹配的查询记录' : '暂无情报查询记录'}
            emptyDescription={LQ.activeCount > 0 ? '尝试重置筛选条件。' : '在「情报查询」中发起一次指标查询后，记录会出现在这里。'}
          />
        )}
      </div>
    </div>
  );
}
