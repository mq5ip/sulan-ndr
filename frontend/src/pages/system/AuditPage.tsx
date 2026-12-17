// 审计日志：全量操作留痕查询、详情与导出（仅管理员）
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileClock, RefreshCw, ShieldCheck } from 'lucide-react';
import {
  Badge, Button, DataTable, DateRangePicker, DescriptionList, Drawer, Select, Tag, type DataTableColumn,
} from '@/components/ui';
import { PageHeader, SectionCard } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { listQueryOptions } from '@/lib/queryOptions';
import { FilterSearchInput, OpsErrorBanner, Dash, useOpsRole } from '@/components/ops/common';
import { auditApi } from '@/api/ops/users';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';

interface AuditRow {
  id: number; request_id?: string | null; user_id?: number | null; username?: string | null; actor_type?: string | null;
  action: string; resource_type?: string | null; resource_id?: string | null; method?: string | null; path?: string | null;
  status_code?: number | null; ip?: string | null; user_agent?: string | null; outcome?: string | null;
  detail?: unknown; created_at?: string | null;
}

const OUTCOME_TONE: Record<string, 'ok' | 'cinnabar' | 'warn' | 'neutral'> = { success: 'ok', failure: 'cinnabar', failed: 'cinnabar', error: 'cinnabar', denied: 'warn', forbidden: 'warn' };
const OUTCOME_LABEL: Record<string, string> = { success: '成功', failure: '失败', failed: '失败', error: '错误', denied: '拒绝', forbidden: '拒绝' };

function methodTone(m?: string | null): 'cyan' | 'ok' | 'gold' | 'cinnabar' | 'neutral' {
  switch ((m || '').toUpperCase()) {
    case 'GET': return 'cyan';
    case 'POST': return 'ok';
    case 'PUT': case 'PATCH': return 'gold';
    case 'DELETE': return 'cinnabar';
    default: return 'neutral';
  }
}

export default function AuditPage() {
  useDocumentTitle('审计日志');
  const { isAdmin } = useOpsRole();
  const list = useListQuery(
    { q: '', user_id: '', action: '', resource_type: '', outcome: '', method: '', start: '', end: '' },
    { defaultSort: '-created_at', defaultPageSize: 20, sortFieldMap: { created_at: 'created_at', action: 'action', status_code: 'status_code' } },
  );
  const [showRange, setShowRange] = useState(false);
  // 搜索输入防抖，避免每次键入都触发请求；筛选其他条件立即生效。
  const qDebounced = useDebouncedValue(list.filters.q, 350);
  const query = useMemo(() => ({ ...list.query, q: qDebounced }), [list.query, qDebounced]);
  const auditQuery = useQuery(listQueryOptions({
    queryKey: ['ops', 'audit-logs', 'list'],
    params: query,
    queryFn: () => auditApi.list(query),
  }));
  const rows: AuditRow[] = Array.isArray(auditQuery.data?.items) ? auditQuery.data.items : [];
  const total: number = auditQuery.data?.total ?? 0;
  const [selected, setSelected] = useState<AuditRow | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const name = await auditApi.export(format);
      toast.success(`已导出审计日志：${name || format.toUpperCase()}`);
    } catch (e) {
      toast.error(errorMessage(e, '导出失败'));
    } finally {
      setExporting(null);
    }
  };

  const columns = useMemo<DataTableColumn<AuditRow>[]>(() => [
    {
      id: 'created_at', header: '时间', sortable: true, width: 180,
      cell: (r) => (<div><div className="font-mono text-[12px] text-ink-1">{formatDateTime(r.created_at)}</div><div className="text-[11px] text-ink-3">{formatRelativeTime(r.created_at)}</div></div>),
    },
    {
      id: 'actor', header: '操作者', width: 150,
      cell: (r) => (<div className="min-w-0"><div className="truncate font-medium text-ink-1">{r.username || (r.actor_type === 'system' ? '系统' : r.actor_type === 'anonymous' ? '匿名' : '—')}</div><div className="font-mono text-[11px] text-ink-3">{r.actor_type || 'user'}{r.user_id ? ` #${r.user_id}` : ''}</div></div>),
    },
    {
      id: 'action', header: '动作', sortable: true,
      cell: (r) => (<div className="min-w-0"><div className="truncate font-medium text-ink-1">{r.action}</div><div className="truncate text-[11px] text-ink-3">{r.resource_type || '—'}{r.resource_id ? ` #${r.resource_id}` : ''}</div></div>),
    },
    {
      id: 'request', header: '请求',
      cell: (r) => (
        <div className="flex min-w-0 items-center gap-1.5">
          {r.method ? <Tag tone={methodTone(r.method)}>{r.method}</Tag> : null}
          <span className="truncate font-mono text-[12px] text-ink-2">{r.path || '—'}</span>
        </div>
      ),
    },
    { id: 'outcome', header: '结果', width: 120, cell: (r) => { const ok = !r.outcome || r.outcome === 'success'; return (<div className="flex items-center gap-1"><Tag tone={OUTCOME_TONE[r.outcome || ''] ?? (ok ? 'ok' : 'neutral')}>{OUTCOME_LABEL[r.outcome || ''] ?? r.outcome ?? '—'}</Tag>{r.status_code ? <span className="font-mono text-[11px] text-ink-3">{r.status_code}</span> : null}</div>); } },
    { id: 'ip', header: '来源 IP', width: 140, cell: (r) => r.ip ? <span className="font-mono text-[12px] text-ink-2">{r.ip}</span> : <Dash /> },
  ], []);

  const rangeSet = Boolean(list.filters.start || list.filters.end);

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="audit-page">
      <PageHeader
        title="审计日志"
        icon={<ShieldCheck size={20} />}
        description="记录登录、配置变更、响应处置、令牌签发等全部敏感操作，支持按操作者、动作、结果与时间检索和导出。"
        meta={<span className="inline-flex items-center gap-1.5"><FileClock size={13} /> 仅管理员可访问 · 审计记录不可修改</span>}
        actions={(
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={auditQuery.isFetching} onClick={() => void auditQuery.refetch()}>刷新</Button>
            <Button variant="secondary" size="sm" icon={<Download size={13} />} loading={exporting === 'csv'} disabled={!isAdmin || exporting !== null} onClick={() => void doExport('csv')}>导出 CSV</Button>
            <Button variant="secondary" size="sm" icon={<Download size={13} />} loading={exporting === 'json'} disabled={!isAdmin || exporting !== null} onClick={() => void doExport('json')}>导出 JSON</Button>
          </div>
        )}
      />
      {auditQuery.error ? <OpsErrorBanner error={auditQuery.error} onRetry={() => void auditQuery.refetch()} title="审计日志加载失败" /> : null}
      <SectionCard padding="none">
        <div className="space-y-2 border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索动作 / 路径 / 请求 ID…" className="w-64" />
            <Select aria-label="结果筛选" className="w-28" value={list.filters.outcome} onChange={(e) => list.setFilter('outcome', e.target.value)}>
              <option value="">全部结果</option>
              <option value="success">成功</option>
              <option value="failure">失败</option>
              <option value="denied">拒绝</option>
            </Select>
            <Select aria-label="方法筛选" className="w-28" value={list.filters.method} onChange={(e) => list.setFilter('method', e.target.value)}>
              <option value="">全部方法</option>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => <option key={m} value={m}>{m}</option>)}
            </Select>
            <Select aria-label="资源类型筛选" className="w-36" value={list.filters.resource_type} onChange={(e) => list.setFilter('resource_type', e.target.value)}>
              <option value="">全部资源</option>
              {['auth', 'user', 'api_token', 'alert', 'incident', 'response_action', 'firewall_device', 'response_policy', 'notification_channel', 'broadcast', 'ai_provider', 'ai_insight', 'report', 'log_source', 'probe_node', 'network', 'system_setting', 'geoip', 'signature', 'settings'].map((t) => <option key={t} value={t}>{t}</option>)}
            </Select>
            {!showRange && !rangeSet ? (
              <Button size="sm" variant="ghost" onClick={() => setShowRange(true)}>按时间筛选</Button>
            ) : (
              <DateRangePicker
                start={list.filters.start} end={list.filters.end}
                onChange={(v) => list.patchFilters({ start: v.start, end: v.end })}
              />
            )}
            {rangeSet ? <Button size="sm" variant="ghost" onClick={() => { list.patchFilters({ start: '', end: '' }); setShowRange(false); }}>清除时间</Button> : null}
            {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { list.reset(); setShowRange(false); }}>重置筛选 ({list.activeCount})</Button> : null}
            <span className="ml-auto text-caption text-ink-3">共 {total} 条审计记录</span>
          </div>
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          loading={auditQuery.isLoading} error={auditQuery.error ? errorMessage(auditQuery.error, '加载失败') : null} onRetry={() => void auditQuery.refetch()}
          emptyTitle="暂无审计记录" emptyDescription="当前筛选条件下没有匹配的操作记录。"
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          sorting={list.sorting} onSortingChange={list.makeSortHandler({ created_at: 'created_at', action: 'action', status_code: 'status_code' })}
          onRowClick={(r) => setSelected(r)}
        />
      </SectionCard>

      <Drawer
        open={selected !== null} onOpenChange={(o) => { if (!o) setSelected(null); }}
        title="审计记录详情" description={selected ? `记录 #${selected.id} · ${selected.action}` : undefined}
        size="lg"
      >
        {selected ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={selected.outcome === 'success' || !selected.outcome ? 'ok' : 'cinnabar'}>{OUTCOME_LABEL[selected.outcome || ''] ?? selected.outcome ?? '成功'}</Badge>
              {selected.method ? <Tag tone={methodTone(selected.method)}>{selected.method}</Tag> : null}
              {selected.status_code ? <Tag tone="outline">HTTP {selected.status_code}</Tag> : null}
              <Tag tone="outline">{formatDateTime(selected.created_at)}</Tag>
            </div>
            <DescriptionList
              columns={2}
              items={[
                { label: '操作者', value: selected.username || '—', mono: true },
                { label: '主体类型', value: selected.actor_type || '—' },
                { label: '动作', value: selected.action, mono: true },
                { label: '资源', value: `${selected.resource_type || '—'}${selected.resource_id ? ` #${selected.resource_id}` : ''}` },
                { label: '请求路径', value: selected.path || '—', mono: true, span: 2 },
                { label: '请求 ID', value: selected.request_id || '—', mono: true, copyable: Boolean(selected.request_id) },
                { label: '来源 IP', value: selected.ip || '—', mono: true },
                { label: 'User-Agent', value: selected.user_agent || '—', span: 2 },
              ]}
            />
            <div>
              <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">附加详情（detail）</div>
              <pre className="max-h-96 overflow-auto rounded-md border border-line-1 bg-bg-0 p-3 font-mono text-[12px] leading-relaxed text-ink-2">
                {selected.detail === undefined || selected.detail === null ? '—' : typeof selected.detail === 'string' ? selected.detail : JSON.stringify(selected.detail, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
