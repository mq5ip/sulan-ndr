// 告警中心：多条件筛选 / 统计 / 批量处置 / 详情抽屉（?drawer=alert:{id}）
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { BellRing, CheckCheck, Clock3, Download, RefreshCw, ShieldAlert, Siren, Trash2, XCircle } from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  DataTable,
  Drawer,
  Field,
  FilterBar,
  Select,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, SectionCard, SeverityBadge, StatCard, StatusPill } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useDrawerParam } from '@/hooks/useUrlParam';
import { useDebouncedValue, useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatNumber, formatRelativeTime, quickRangeToIso, type QuickRangeKey } from '@/lib/format';
import { listQueryOptions } from '@/lib/queryOptions';
import { errorMessage } from '@/api/client';
import { alertsOpsApi } from '@/api/ops/alerts';
import { toast } from '@/stores/toast';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { AlertDetailView } from '@/components/ops/AlertDetailView';
import type { AlertRecord } from '@/types/ops';

const ALERT_DEFAULTS = {
  q: '',
  severity: '',
  // 大屏总览按告警类型下钻：保留在 URL 白名单内，才能由 useListQuery 回填并传给列表 API。
  alert_type: '',
  status: '',
  source: '',
  engine: '',
  fact: '',
  range: '',
};

const ALERT_SORT_MAP: Record<string, string> = {
  last_seen: 'last_seen',
  first_seen: 'first_seen',
  severity: 'severity',
  confidence: 'confidence',
  hit_count: 'hit_count',
};

/** 告警类型中文映射（未收录的自定义类型原样显示） */
export const ALERT_TYPE_LABELS: Record<string, string> = {
  brute_force: '暴力破解',
  web_attack: 'Web 攻击',
  web_scan: 'Web 扫描',
  sql_injection: 'SQL 注入',
  sqli: 'SQL 注入',
  xss: 'XSS 跨站脚本',
  rce: '远程命令执行',
  webfile: 'WebShell / 文件上传',
  scan: '端口扫描',
  port_scan: '端口扫描',
  malware: '恶意软件',
  trojan: '木马',
  c2: '命令与控制',
  exfil: '数据外泄',
  ioc_match: '威胁情报命中',
  anomaly: '异常行为',
  ids_match: 'IDS 规则命中',
  manual: '手工创建',
  correlation: '关联分析',
  dns_tunnel: 'DNS 隧道',
  icmp_tunnel: 'ICMP 隧道',
  tor: 'Tor 匿名流量',
  tls_anomaly: 'TLS 异常',
  dga: 'DGA 域名',
};

export function alertTypeLabel(value: string | null | undefined): string {
  const key = String(value ?? '').trim();
  if (!key) return '';
  return ALERT_TYPE_LABELS[key] ?? key;
}

export function triggerRuleLabel(r: Pick<AlertRecord, 'rule_name' | 'rule_sid' | 'rule_id' | 'av_signature_id'>): string {
  const parts: string[] = [];
  if (r.rule_name) parts.push(String(r.rule_name));
  if (r.rule_sid) parts.push(`SID ${r.rule_sid}`);
  else if (r.rule_id != null && String(r.rule_id) !== '') parts.push(`规则 #${r.rule_id}`);
  if (r.av_signature_id != null && r.av_signature_id !== '') parts.push(`特征 ${r.av_signature_id}`);
  return parts.join(' · ');
}

const SEVERITY_FILTER_OPTIONS = [
  { value: '', label: '全部严重级' },
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高' },
  { value: 'medium', label: '中' },
  { value: 'low', label: '低' },
  { value: 'info', label: '信息' },
];

const STATUS_FILTER_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'new', label: '新建' },
  { value: 'acknowledged', label: '已确认' },
  { value: 'investigating', label: '调查中' },
  { value: 'resolved', label: '已解决' },
  { value: 'closed', label: '已关闭' },
  { value: 'false_positive', label: '误报' },
];

const FACT_OPTIONS = [
  { value: '', label: '不限关联状态' },
  { value: 'yes', label: '已关联事件' },
  { value: 'no', label: '未关联事件' },
  { value: 'false_positive', label: '仅误报告警' },
  { value: 'true_positive', label: '排除误报' },
];

const RANGE_OPTIONS: { value: string; label: string }[] = [
  { value: '', label: '全部时间' },
  { value: '1h', label: '最近 1 小时' },
  { value: '6h', label: '最近 6 小时' },
  { value: '24h', label: '最近 24 小时' },
  { value: '7d', label: '最近 7 天' },
  { value: '30d', label: '最近 30 天' },
];

type BulkAction = 'acknowledged' | 'investigating' | 'resolved' | 'false_positive' | 'close';

const BULK_META: Record<BulkAction, { title: string; label: string; desc: string; tone: 'primary' | 'danger' }> = {
  acknowledged: { title: '批量确认', label: '确认', desc: '将所选告警状态置为「已确认」，表示已知悉并进入待处置队列。', tone: 'primary' },
  investigating: { title: '批量开始调查', label: '开始调查', desc: '将所选告警状态置为「调查中」。', tone: 'primary' },
  resolved: { title: '批量标记已解决', label: '标记已解决', desc: '将所选告警状态置为「已解决」，请确认已完成核查。', tone: 'primary' },
  false_positive: { title: '批量标记误报', label: '标记误报', desc: '将所选告警标记为误报（false_positive），后续同类告警可据此降噪。', tone: 'danger' },
  close: { title: '批量关闭', label: '关闭告警', desc: '将所选告警状态置为「已关闭」，关闭后不再出现在未处置队列中。', tone: 'danger' },
};

const BULK_STATUS: Record<BulkAction, { status?: string; false_positive?: boolean }> = {
  acknowledged: { status: 'acknowledged' },
  investigating: { status: 'investigating' },
  resolved: { status: 'resolved' },
  false_positive: { status: 'false_positive', false_positive: true },
  close: { status: 'closed' },
};

export function buildAlertSearchParams(filters: typeof ALERT_DEFAULTS): Record<string, string> {
  const out: Record<string, string> = {};
  if (filters.severity) out.severity = filters.severity;
  if (filters.alert_type) out.alert_type = filters.alert_type;
  if (filters.status) out.status = filters.status;
  if (filters.source) out.source = filters.source;
  if (filters.engine) out.engine = filters.engine;
  if (filters.fact === 'yes') out.has_incident = 'true';
  else if (filters.fact === 'no') out.has_incident = 'false';
  else if (filters.fact === 'false_positive') out.false_positive = 'true';
  else if (filters.fact === 'true_positive') out.false_positive = 'false';
  if (filters.range) {
    const { start, end } = quickRangeToIso(filters.range as QuickRangeKey);
    out.start = start;
    out.end = end;
  }
  return out;
}

export default function AlertsPage() {
  useDocumentTitle('告警中心');
  const qc = useQueryClient();
  const { canWrite, isAdmin } = useOpsRole();
  const LQ = useListQuery(ALERT_DEFAULTS, { defaultSort: '-last_seen', sortFieldMap: ALERT_SORT_MAP });
  const drawer = useDrawerParam('drawer');
  const qDebounced = useDebouncedValue(LQ.filters.q, 350);

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkAction, setBulkAction] = useState<BulkAction | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const [bulkNote, setBulkNote] = useState('');
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null);

  const apiParams = useMemo(() => {
    const params: Record<string, string | number | boolean | null | undefined> = { ...LQ.query, ...buildAlertSearchParams(LQ.filters) };
    delete params.range;
    params.q = qDebounced || undefined;
    return params;
  }, [LQ.query, LQ.filters, qDebounced]);

  const listQuery = useQuery(
    listQueryOptions({
      queryKey: ['ops', 'alerts', 'list'],
      params: apiParams,
      queryFn: () => alertsOpsApi.list(apiParams),
    }),
  );

  const statsQuery = useQuery({
    queryKey: ['ops', 'alerts', 'stats'],
    queryFn: () => alertsOpsApi.stats(),
    retry: 0,
    staleTime: 30_000,
  });

  const stats = statsQuery.data;
  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;
  const statsUnavailable = statsQuery.isError;

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'alerts'] });
    void qc.invalidateQueries({ queryKey: ['alerts', 'center'] });
  };

  const handleReset = () => {
    LQ.reset();
    setSelected(new Set());
  };

  const windowIds = useMemo(() => items.map((a) => String(a.id)), [items]);
  const allSelected = windowIds.length > 0 && windowIds.every((id) => selected.has(id));

  const toggleSelectAll = (checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const id of windowIds) {
        if (checked) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const openBulk = (action: BulkAction) => {
    if (selected.size === 0) {
      toast.info('请先勾选需要批量处置的告警');
      return;
    }
    setBulkError(null);
    setBulkNote('');
    setBulkAction(action);
  };

  const confirmBulk = async () => {
    if (!bulkAction) return;
    const ids = Array.from(selected)
      .map((s) => Number(s))
      .filter((n) => Number.isFinite(n));
    if (ids.length === 0) {
      setBulkError('所选告警 ID 无效');
      return;
    }
    setBulkBusy(true);
    setBulkError(null);
    try {
      const res = await alertsOpsApi.bulkUpdate({
        ids,
        ...BULK_STATUS[bulkAction],
        note: bulkNote.trim() || undefined,
      });
      const failed = res.errors?.length ?? 0;
      if (failed > 0) {
        toast.warning(`已更新 ${res.updated ?? 0} 条，${failed} 条失败`, { title: BULK_META[bulkAction].title });
      } else {
        toast.success(`已更新 ${res.updated ?? ids.length} 条告警`, { title: BULK_META[bulkAction].title });
      }
      setBulkAction(null);
      setSelected(new Set());
      invalidate();
    } catch (err) {
      setBulkError(errorMessage(err, '批量更新失败'));
    } finally {
      setBulkBusy(false);
    }
  };

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const name = await alertsOpsApi.exportAlerts(format, apiParams);
      toast.success(`已导出告警明细：${name}`, { title: '导出成功' });
    } catch (err) {
      toast.error(errorMessage(err, '导出告警失败'));
    } finally {
      setExporting(null);
    }
  };

  const confirmDeleteBatch = async () => {
    const ids = Array.from(selected)
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n) && n > 0);
    if (ids.length === 0) {
      setDeleteError('所选告警 ID 无效');
      return;
    }
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      const res = await alertsOpsApi.batchRemove(ids);
      const missing = res.missing_ids?.length ?? 0;
      const deleted = res.deleted ?? 0;
      const suffix = missing > 0 ? `，${missing} 条不存在` : '';
      if (deleted > 0) toast.success(`已删除 ${deleted} 条告警${suffix}`);
      else toast.warning(`未删除任何告警${suffix}`);
      setDeleteOpen(false);
      setSelected(new Set());
      invalidate();
    } catch (err) {
      setDeleteError(errorMessage(err, '批量删除告警失败'));
    } finally {
      setDeleteBusy(false);
    }
  };

  const columns: DataTableColumn<AlertRecord>[] = [
    {
      id: 'severity',
      header: '严重等级',
      width: '92px',
      accessor: 'severity',
      sortable: true,
      cell: (r) => <SeverityBadge severity={r.severity} size="sm" />,
    },
    {
      id: 'title',
      header: '告警',
      cell: (r) => (
        <div className="min-w-0">
          <Link
            to={`/alerts/${r.id}`}
            onClick={(e) => e.stopPropagation()}
            className="tj-truncate block max-w-[360px] font-medium text-ink-1 hover:text-cyan-400"
            title={r.title}
          >
            {r.title}
          </Link>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-caption text-ink-3">
            <span className="font-mono">{r.alert_uid}</span>
            {r.source ? <span>· {r.source}</span> : null}
            {r.engine ? <span>· {r.engine}</span> : null}
          </div>
        </div>
      ),
    },
    {
      id: 'alert_type',
      header: '告警类型',
      width: '118px',
      cell: (r) => (
        <span className="tj-truncate block text-caption text-ink-2" title={r.alert_type ? `${alertTypeLabel(r.alert_type)}（${r.alert_type}）` : undefined}>
          {r.alert_type ? alertTypeLabel(r.alert_type) : <Dash />}
        </span>
      ),
    },
    {
      id: 'confidence',
      header: '告警置信度',
      width: '104px',
      align: 'right',
      accessor: 'confidence',
      sortable: true,
      cell: (r) => (
        <span className="tj-nums font-mono text-ink-2" title={r.confidence != null ? `${formatNumber(r.confidence)}%` : undefined}>
          {r.confidence != null ? `${formatNumber(r.confidence)}%` : <Dash />}
        </span>
      ),
    },
    {
      id: 'src_ip',
      header: '源地址',
      width: '158px',
      cell: (r) => (
        <span className="tj-truncate block font-mono text-caption text-ink-1" title={r.src_ip ? `${r.src_ip}${r.src_port != null ? `:${r.src_port}` : ''}` : undefined}>
          {r.src_ip ? `${r.src_ip}${r.src_port != null ? `:${r.src_port}` : ''}` : <Dash />}
        </span>
      ),
    },
    {
      id: 'dst_ip',
      header: '目的地址',
      width: '158px',
      cell: (r) => (
        <span className="tj-truncate block font-mono text-caption text-ink-1" title={r.dst_ip ? `${r.dst_ip}${r.dst_port != null ? `:${r.dst_port}` : ''}` : undefined}>
          {r.dst_ip ? `${r.dst_ip}${r.dst_port != null ? `:${r.dst_port}` : ''}` : <Dash />}
        </span>
      ),
    },
    {
      id: 'trigger_rule',
      header: '触发规则',
      width: '190px',
      cell: (r) => {
        const rule = triggerRuleLabel(r);
        return (
          <span className="tj-truncate block text-caption text-ink-2" title={rule || undefined}>
            {rule || <Dash />}
          </span>
        );
      },
    },
    {
      id: 'status',
      header: '状态',
      width: '104px',
      cell: (r) => (
        <div className="flex flex-col items-start gap-1">
          <StatusPill status={r.status} size="sm" />
          {r.false_positive ? <Tag tone="neutral">误报</Tag> : null}
        </div>
      ),
    },
    {
      id: 'hit_count',
      header: '命中',
      width: '64px',
      align: 'right',
      accessor: 'hit_count',
      sortable: true,
      cell: (r) => (r.hit_count != null ? <span className="tj-nums font-mono text-ink-2">{r.hit_count}</span> : <Dash />),
    },
    {
      id: 'incident',
      header: '事件',
      width: '92px',
      cell: (r) =>
        r.incident_id ? (
          <Link
            to={`/events/${r.incident_id}`}
            onClick={(e) => e.stopPropagation()}
            className="inline-flex items-center gap-1 font-mono text-caption text-cyan-400 hover:underline"
          >
            #{r.incident_id}
          </Link>
        ) : (
          <span className="text-caption text-ink-3">未关联</span>
        ),
    },
    {
      id: 'last_seen',
      header: '最近发生',
      width: '132px',
      accessor: 'last_seen',
      sortable: true,
      cell: (r) => (
        <div>
          <div className="text-caption text-ink-1" title={formatDateTime(r.last_seen)}>
            {r.last_seen ? formatRelativeTime(r.last_seen) : <Dash />}
          </div>
          <div className="font-mono text-[11px] text-ink-3">{r.last_seen ? formatDateTime(r.last_seen) : ''}</div>
        </div>
      ),
    },
  ];

  const activeFilterCount = LQ.activeCount;
  const drawerAlertId = drawer.kind === 'alert' ? drawer.id : null;

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="alerts-page">
      <PageHeader
        title="告警中心"
        icon={<Siren size={20} />}
        description="多引擎告警统一收口：展示告警类型、严重等级、置信度、触发规则与源/目的地址明细，支持批量处置、批量删除与明细导出。"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone="outline">GET /api/v1/alerts</Tag>
            <Tag tone="outline">WS alert.* 实时刷新</Tag>
          </div>
        }
        actions={
          <>
            <RoleButton
              minRole="viewer"
              variant="secondary"
              size="sm"
              icon={<Download size={13} />}
              loading={exporting === 'csv'}
              disabled={exporting != null}
              onClick={() => void doExport('csv')}
              data-testid="alerts-export-csv"
            >
              导出 CSV
            </RoleButton>
            <RoleButton
              minRole="viewer"
              variant="secondary"
              size="sm"
              icon={<Download size={13} />}
              loading={exporting === 'json'}
              disabled={exporting != null}
              onClick={() => void doExport('json')}
              data-testid="alerts-export-json"
            >
              导出 JSON
            </RoleButton>
            <Button
              variant="ghost"
              size="sm"
              icon={<RefreshCw size={13} />}
              loading={listQuery.isFetching}
              onClick={() => {
                void listQuery.refetch();
                void statsQuery.refetch();
              }}
            >
              刷新
            </Button>
          </>
        }
      />

      {statsUnavailable ? (
        <Banner tone="warn" inline>
          告警统计暂不可用（{errorMessage(statsQuery.error, 'GET /alerts/stats 调用失败')}）。列表与处置功能不受影响。
        </Banner>
      ) : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
        <StatCard label="告警总数" value={stats?.total ?? '—'} icon={<BellRing size={15} />} tone="cyan" loading={statsQuery.isLoading && !stats} hint="全部时间" />
        <StatCard
          label="未处置"
          value={stats?.open ?? '—'}
          icon={<ShieldAlert size={15} />}
          tone="cinnabar"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `新建 24h：${stats.new_24h ?? 0}` : undefined}
        />
        <StatCard
          label="严重 / 高危"
          value={stats ? (stats.by_severity?.critical ?? 0) + (stats.by_severity?.high ?? 0) : '—'}
          icon={<Siren size={15} />}
          tone="cinnabar"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `严重 ${stats.by_severity?.critical ?? 0} · 高 ${stats.by_severity?.high ?? 0}` : undefined}
        />
        <StatCard
          label="已升级事件"
          value={stats?.escalated ?? '—'}
          icon={<CheckCheck size={15} />}
          tone="gold"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `未分配 ${stats.unassigned ?? 0}` : undefined}
        />
        <StatCard
          label="误报"
          value={stats?.false_positive ?? '—'}
          icon={<XCircle size={15} />}
          tone="neutral"
          loading={statsQuery.isLoading && !stats}
          hint={stats ? `新建 24h ${stats.new_24h ?? 0}` : undefined}
        />
        <StatCard
          label="24h 已解决 / MTTR"
          value={stats?.resolved_24h ?? '—'}
          icon={<Clock3 size={15} />}
          tone="ok"
          loading={statsQuery.isLoading && !stats}
          hint={stats?.mttr_seconds != null ? `平均处置 ${Math.round((stats.mttr_seconds / 60) * 10) / 10} 分钟` : '平均处置时长未知'}
        />
      </div>

      {listQuery.isError ? (
        <OpsErrorBanner error={listQuery.error} fallback="告警列表加载失败" onRetry={() => void listQuery.refetch()} />
      ) : null}

      <SectionCard padding="none">
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => {
            void listQuery.refetch();
            void statsQuery.refetch();
          }}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 条{selected.size > 0 ? ` · 已选 ${selected.size}` : ''}
            </span>
          }
        >
          <FilterSearchInput value={LQ.filters.q} onChange={(v) => LQ.setFilter('q', v)} placeholder="搜索标题 / alert_uid / IP / 规则…" />
          <Select
            aria-label="严重级"
            selectSize="sm"
            value={LQ.filters.severity}
            onChange={(e) => LQ.setFilter('severity', e.target.value)}
            wrapperClassName="w-[116px]"
          >
            {SEVERITY_FILTER_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="处置状态"
            selectSize="sm"
            value={LQ.filters.status}
            onChange={(e) => LQ.setFilter('status', e.target.value)}
            wrapperClassName="w-[116px]"
          >
            {STATUS_FILTER_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="来源"
            selectSize="sm"
            value={LQ.filters.source}
            onChange={(e) => LQ.setFilter('source', e.target.value)}
            wrapperClassName="w-[120px]"
          >
            <option value="">全部来源</option>
            <option value="ids">IDS</option>
            <option value="av">AV</option>
            <option value="behavior">行为分析</option>
            <option value="anomaly">异常检测</option>
            <option value="intel">威胁情报</option>
            <option value="manual">手工创建</option>
          </Select>
          <Select
            aria-label="关联状态"
            selectSize="sm"
            value={LQ.filters.fact}
            onChange={(e) => LQ.setFilter('fact', e.target.value)}
            wrapperClassName="w-[136px]"
          >
            {FACT_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="时间范围"
            selectSize="sm"
            value={LQ.filters.range}
            onChange={(e) => LQ.setFilter('range', e.target.value)}
            wrapperClassName="w-[128px]"
          >
            {RANGE_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          {activeFilterCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={handleReset}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>

        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 bg-bg-1 px-3 py-2">
          <Checkbox
            checked={allSelected ? true : selected.size > 0 && windowIds.some((id) => selected.has(id)) ? 'indeterminate' : false}
            onCheckedChange={(v) => toggleSelectAll(v === true)}
            disabled={items.length === 0}
            label={`全选当前页（${items.length} 条）`}
          />
          <span className="text-caption text-ink-3">已选 {selected.size} 条</span>
          <div className="mx-1 h-4 w-px bg-[color-mix(in_srgb,var(--tj-line-2)_80%,transparent)]" />
          <RoleButton minRole="analyst" size="sm" variant="secondary" disabled={selected.size === 0} onClick={() => openBulk('acknowledged')}>
            批量确认
          </RoleButton>
          <RoleButton minRole="analyst" size="sm" variant="secondary" disabled={selected.size === 0} onClick={() => openBulk('investigating')}>
            开始调查
          </RoleButton>
          <RoleButton minRole="analyst" size="sm" variant="secondary" disabled={selected.size === 0} onClick={() => openBulk('resolved')}>
            标记已解决
          </RoleButton>
          <RoleButton minRole="analyst" size="sm" variant="outline-danger" disabled={selected.size === 0} onClick={() => openBulk('false_positive')}>
            标记误报
          </RoleButton>
          <RoleButton minRole="analyst" size="sm" variant="ghost" disabled={selected.size === 0} onClick={() => openBulk('close')}>
            关闭
          </RoleButton>
          <RoleButton
            minRole="admin"
            size="sm"
            variant="outline-danger"
            icon={<Trash2 size={13} />}
            disabled={selected.size === 0}
            deniedTip="批量删除告警需要管理员权限"
            onClick={() => {
              setDeleteError(null);
              setDeleteOpen(true);
            }}
            data-testid="alerts-batch-delete"
          >
            批量删除
          </RoleButton>
          {selected.size > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => setSelected(new Set())}>
              取消选择
            </Button>
          ) : null}
          {!canWrite ? <span className="ml-auto text-caption text-ink-3">只读角色仅可查看与筛选，处置操作需分析员及以上权限</span> : null}
        </div>

        <DataTable<AlertRecord>
          columns={columns}
          data={items}
          rowKey={(r) => String(r.id)}
          loading={listQuery.isLoading}
          error={listQuery.isError ? errorMessage(listQuery.error, '告警列表加载失败') : null}
          onRetry={() => void listQuery.refetch()}
          initialVisibleRows={10}
          bare
          density="normal"
          selectedKeys={selected}
          onSelectionChange={setSelected}
          activeKey={drawerAlertId ?? undefined}
          onRowClick={(r) => drawer.openDrawer('alert', String(r.id))}
          sorting={LQ.sorting}
          onSortingChange={LQ.makeSortHandler(ALERT_SORT_MAP)}
          serverPagination={{
            page: LQ.page,
            pageSize: LQ.pageSize,
            total,
            onPageChange: LQ.setPage,
            onPageSizeChange: LQ.setPageSize,
          }}
          emptyTitle={LQ.activeCount > 0 ? '没有匹配筛选条件的告警' : '暂无告警'}
          emptyDescription={
            LQ.activeCount > 0
              ? '尝试放宽严重级、状态或时间范围，或重置全部筛选条件。'
              : '检测引擎产生告警后将自动出现在这里；也可通过 WS alert.* 事件实时接收。'
          }
          emptyAction={
            LQ.activeCount > 0 ? (
              <Button size="sm" variant="secondary" onClick={handleReset}>
                重置筛选
              </Button>
            ) : null
          }
        />
      </SectionCard>

      <Drawer
        open={drawerAlertId != null}
        onOpenChange={(o) => {
          if (!o) drawer.closeDrawer();
        }}
        title={drawerAlertId ? `告警详情 #${drawerAlertId}` : '告警详情'}
        description="证据、关联对象与处置"
        size="xl"
      >
        {drawerAlertId ? (
          <AlertDetailView
            alertId={drawerAlertId}
            onChanged={invalidate}
            onDeleted={() => {
              drawer.closeDrawer();
              invalidate();
            }}
          />
        ) : null}
      </Drawer>

      <ConfirmDialog
        open={bulkAction != null}
        onOpenChange={(o) => {
          if (!o && !bulkBusy) setBulkAction(null);
        }}
        title={bulkAction ? `${BULK_META[bulkAction].title}（${selected.size} 条告警）？` : ''}
        target={bulkAction ? `告警 ID：${Array.from(selected).slice(0, 12).join('、')}${selected.size > 12 ? ` 等 ${selected.size} 条` : ''}` : undefined}
        confirmLabel={bulkAction ? BULK_META[bulkAction].label : '确认'}
        tone={bulkAction ? BULK_META[bulkAction].tone : 'primary'}
        loading={bulkBusy}
        error={bulkError}
        onConfirm={() => void confirmBulk()}
      >
        {bulkAction ? (
          <div className="space-y-3">
            <p className="text-body text-ink-2">{BULK_META[bulkAction].desc}</p>
            <Field label="处置备注（可选，写入告警 note）" htmlFor="bulk-note">
              <Textarea
                id="bulk-note"
                value={bulkNote}
                onChange={(e) => setBulkNote(e.target.value)}
                rows={3}
                maxLength={500}
                placeholder="例如：确认为扫描器误报 / 已通知值班同事…"
              />
            </Field>
            <p className="text-caption text-ink-3">批量处置将逐条校验权限与状态，失败项会在结果中返回；该操作会写入审计日志。</p>
          </div>
        ) : null}
      </ConfirmDialog>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(o) => {
          if (!o && !deleteBusy) setDeleteOpen(false);
        }}
        title={`批量删除告警（${selected.size} 条）？`}
        target={`告警 ID：${Array.from(selected).slice(0, 12).join('、')}${selected.size > 12 ? ` 等 ${selected.size} 条` : ''}`}
        confirmLabel="确认删除"
        tone="danger"
        loading={deleteBusy}
        error={deleteError}
        onConfirm={() => void confirmDeleteBatch()}
      >
        <p className="text-body text-ink-2">
          删除后不可恢复；已关联事件中的所选告警会被解除关联并重新计算事件统计。该操作写入审计日志（alert.batch_delete），需要管理员权限。
        </p>
      </ConfirmDialog>
    </div>
  );
}
