// 全流量回溯：统一查询台（时间/五元组/协议/应用/关键字/威胁）+ 结果表 + 详情 + PCAP 提取下载 + 保存检索
import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bookmark,
  BookmarkPlus,
  Download,
  Eraser,
  FileDown,
  FileText,
  Filter,
  Globe2,
  History,
  Layers,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  DateRangePicker,
  DescriptionList,
  Drawer,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  Tag,
  Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, RiskScore, SectionCard, SeverityBadge, StatusPill } from '@/components/domain';
import { FlowDetailDrawer } from '@/components/ops/FlowDetailDrawer';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { formatBytes, formatCompactNumber, formatDateTime, formatDuration, formatNumber, formatRelativeTime, quickRangeToIso } from '@/lib/format';
import { flowAppProtocolLabel, flowDirectionLabel } from '@/pages/capture/captureUtils';
import { listQueryOptions } from '@/lib/queryOptions';
import { searchResultQueryEnabled } from './searchQuery';
import { errorMessage } from '@/api/client';
import { searchApi } from '@/api/ops/search';
import { captureApi } from '@/api/ops/capture';
import { toast } from '@/stores/toast';
import { useAuthStore } from '@/stores/auth';
import type {
  AlertRecord,
  DnsRecordItem,
  FlowSummary,
  IocRecord,
  LogEntryItem,
  PcapExtractResult,
  RecoveredFileItem,
  SavedSearch,
  SearchAllResponse,
  SearchScope,
  SearchSingleResponse,
  TlsSessionItem,
} from '@/types/ops';

const SCOPES: { value: SearchScope; label: string; icon: React.ReactNode }[] = [
  { value: 'all', label: '全部', icon: <Layers size={13} /> },
  { value: 'flows', label: '流量', icon: <Globe2 size={13} /> },
  { value: 'dns', label: 'DNS', icon: <Globe2 size={13} /> },
  { value: 'tls', label: 'TLS', icon: <ShieldAlert size={13} /> },
  { value: 'files', label: '文件', icon: <FileText size={13} /> },
  { value: 'logs', label: '日志', icon: <FileText size={13} /> },
  { value: 'alerts', label: '告警', icon: <ShieldAlert size={13} /> },
  { value: 'iocs', label: '情报', icon: <ShieldAlert size={13} /> },
];

const FILTER_KEYS = [
  'src_ip',
  'dst_ip',
  'src_port',
  'dst_port',
  'protocol',
  'app_protocol',
  'severity',
  'status',
  'alert_type',
  'source',
  'ioc_type',
  'threat_type',
  'file_type',
  'mime_type',
  'sni',
  'ja3',
  'user_name',
  'host',
  'log_type',
  'filename',
  'has_file',
] as const;

type FilterKey = (typeof FILTER_KEYS)[number];
type Filters = Record<FilterKey, string>;
type Draft = { q: string; start: string; end: string; filters: Filters };

interface SearchState extends Draft {
  scope: SearchScope;
  page: number;
  pageSize: number;
  sort: string;
  perGroup: number;
}

const SORT_OPTIONS = [
  { value: '-time', label: '时间倒序（默认）' },
  { value: 'time', label: '时间正序' },
  { value: '-bytes', label: '字节数（大→小）' },
  { value: '-risk_score', label: '风险分（高→低）' },
  { value: '-severity', label: '严重级（高→低）' },
];

function emptyFilters(): Filters {
  const f = {} as Filters;
  for (const k of FILTER_KEYS) f[k] = '';
  return f;
}

function readState(sp: URLSearchParams): SearchState {
  const rawScope = sp.get('scope') ?? 'all';
  const scope = (SCOPES.some((s) => s.value === rawScope) ? rawScope : 'all') as SearchScope;
  const filters = emptyFilters();
  for (const k of FILTER_KEYS) filters[k] = sp.get(k) ?? '';
  const pageNum = Number(sp.get('page'));
  const pageSizeNum = Number(sp.get('page_size'));
  const perGroupNum = Number(sp.get('per_group'));
  return {
    q: sp.get('q') ?? '',
    start: sp.get('start') ?? '',
    end: sp.get('end') ?? '',
    filters,
    scope,
    page: Number.isFinite(pageNum) && pageNum >= 1 ? Math.floor(pageNum) : 1,
    pageSize: Number.isFinite(pageSizeNum) && pageSizeNum >= 1 ? Math.min(200, Math.floor(pageSizeNum)) : 20,
    sort: sp.get('sort') || '-time',
    perGroup: Number.isFinite(perGroupNum) && perGroupNum >= 1 ? Math.min(20, Math.floor(perGroupNum)) : 5,
  };
}

function draftFromState(s: SearchState): Draft {
  return { q: s.q, start: s.start, end: s.end, filters: { ...s.filters } };
}

function stateToParams(s: SearchState): Record<string, string | number | boolean | undefined> {
  const p: Record<string, string | number | boolean | undefined> = {
    scope: s.scope,
    q: s.q.trim() || undefined,
    start: s.start || undefined,
    end: s.end || undefined,
  };
  if (s.scope === 'all') {
    p.per_group = s.perGroup;
  } else {
    p.page = s.page;
    p.page_size = s.pageSize;
    p.sort = s.sort;
  }
  for (const k of FILTER_KEYS) {
    const v = s.filters[k].trim();
    if (v) p[k] = v;
  }
  return p;
}

function savedQueryFromState(s: SearchState): Record<string, unknown> {
  const obj: Record<string, unknown> = { scope: s.scope };
  if (s.q.trim()) obj.q = s.q.trim();
  for (const k of FILTER_KEYS) {
    const v = s.filters[k].trim();
    if (v) obj[k] = v;
  }
  // 若时间范围贴近快捷范围，则保存相对范围，避免保存的检索随时间过期
  const now = Date.now();
  const endMs = Date.parse(s.end);
  const startMs = Date.parse(s.start);
  const diffH = (endMs - startMs) / 3600000;
  const QUICK: { key: string; hours: number }[] = [
    { key: '1h', hours: 1 },
    { key: '6h', hours: 6 },
    { key: '24h', hours: 24 },
    { key: '7d', hours: 168 },
    { key: '30d', hours: 720 },
    { key: '90d', hours: 2160 },
  ];
  const matched = Number.isFinite(diffH) ? QUICK.find((q) => Math.abs(diffH - q.hours) <= 0.1) : undefined;
  if (matched && Math.abs(now - endMs) <= 5 * 60000) {
    obj.range = matched.key;
  } else {
    if (s.start) obj.start = s.start;
    if (s.end) obj.end = s.end;
  }
  if (s.scope !== 'all' && s.sort !== '-time') obj.sort = s.sort;
  if (s.scope === 'all' && s.perGroup !== 5) obj.per_group = s.perGroup;
  return obj;
}

function savedToSearchParams(q: Record<string, unknown>): URLSearchParams {
  const sp = new URLSearchParams();
  const pick = (k: string): string => {
    const v = q[k];
    if (v == null) return '';
    if (Array.isArray(v)) return v.join(',');
    return String(v);
  };
  const scopeRaw = pick('scope');
  const scope = SCOPES.some((s) => s.value === scopeRaw) ? scopeRaw : 'all';
  if (scope !== 'all') sp.set('scope', scope);
  const qv = pick('q') || pick('keyword') || pick('query');
  if (qv) sp.set('q', qv);
  for (const k of FILTER_KEYS) {
    const v = pick(k);
    if (v) sp.set(k, v);
  }
  const rangeKey = pick('range');
  if (rangeKey) {
    const r = quickRangeToIso(rangeKey as Parameters<typeof quickRangeToIso>[0]);
    sp.set('start', r.start);
    sp.set('end', r.end);
  } else {
    if (pick('start')) sp.set('start', pick('start'));
    if (pick('end')) sp.set('end', pick('end'));
  }
  if (pick('sort') && pick('sort') !== '-time') sp.set('sort', pick('sort'));
  if (pick('per_group')) sp.set('per_group', pick('per_group'));
  return sp;
}

type SearchRow = FlowSummary | DnsRecordItem | TlsSessionItem | RecoveredFileItem | LogEntryItem | AlertRecord | IocRecord;
type RecordScope = 'dns' | 'tls' | 'files' | 'logs';

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'info'];
const ALERT_STATUS_OPTIONS = ['new', 'acknowledged', 'investigating', 'resolved', 'closed', 'false_positive'];
const PROTOCOL_OPTIONS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'TLS', 'SSH', 'SMB', 'FTP', 'SMTP'];
const IOC_TYPE_OPTIONS = ['ip', 'domain', 'url', 'md5', 'sha1', 'sha256', 'ja3', 'email'];
const THREAT_LEVEL_OPTIONS = ['malicious', 'suspicious', 'benign', 'unknown'];

function asRecord(row: SearchRow): Record<string, unknown> {
  return row as unknown as Record<string, unknown>;
}

function str(v: unknown): string {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

function answersText(v: unknown): string {
  if (v == null) return '';
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'object' && x !== null ? str((x as Record<string, unknown>).ip ?? (x as Record<string, unknown>).value ?? x) : str(x))).join(', ');
  return str(v);
}

// ============================ 主页面 ============================
export default function SearchPage() {
  useDocumentTitle('全流量回溯');
  const navigate = useNavigate();
  const qc = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const { canWrite, isAdmin } = useOpsRole();
  const [searchParams, setSearchParams] = useSearchParams();
  const state = useMemo(() => readState(searchParams), [searchParams]);
  const [draft, setDraft] = useState<Draft>(() => draftFromState(state));
  const [showAdvanced, setShowAdvanced] = useState(false);

  // 详情抽屉
  const [flowId, setFlowId] = useState<number | null>(null);
  const [record, setRecord] = useState<{ scope: RecordScope; row: SearchRow } | null>(null);

  // PCAP 窗口提取
  const [pcapOpen, setPcapOpen] = useState(false);
  const [pcapName, setPcapName] = useState('');
  const [pcapFilter, setPcapFilter] = useState('');
  const [pcapMax, setPcapMax] = useState('5000');
  const [pcapError, setPcapError] = useState<string | null>(null);
  const [pcapBusy, setPcapBusy] = useState(false);
  const [pcapResult, setPcapResult] = useState<PcapExtractResult | null>(null);
  const [pcapDownloading, setPcapDownloading] = useState(false);
  const [extractingFlowId, setExtractingFlowId] = useState<number | null>(null);

  // 保存检索
  const [saveOpen, setSaveOpen] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saveDesc, setSaveDesc] = useState('');
  const [saveShared, setSaveShared] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveBusy, setSaveBusy] = useState(false);
  const [deleteSavedTarget, setDeleteSavedTarget] = useState<SavedSearch | null>(null);
  const [deleteSavedBusy, setDeleteSavedBusy] = useState(false);
  const [deleteSavedError, setDeleteSavedError] = useState<string | null>(null);

  // URL 变化时同步表单草稿
  useEffect(() => {
    setDraft(draftFromState(readState(searchParams)));
  }, [searchParams]);

  // 默认时间范围：最近 24 小时
  useEffect(() => {
    const sp = new URLSearchParams(searchParams);
    if (!sp.get('start') || !sp.get('end')) {
      const r = quickRangeToIso('24h');
      sp.set('start', r.start);
      sp.set('end', r.end);
      setSearchParams(sp, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const setParamsFromState = (next: SearchState, replace = false) => {
    const sp = new URLSearchParams();
    if (next.q.trim()) sp.set('q', next.q.trim());
    if (next.scope !== 'all') sp.set('scope', next.scope);
    for (const k of FILTER_KEYS) {
      const v = next.filters[k].trim();
      if (v) sp.set(k, v);
    }
    if (next.start) sp.set('start', next.start);
    if (next.end) sp.set('end', next.end);
    if (next.scope === 'all') {
      if (next.perGroup !== 5) sp.set('per_group', String(next.perGroup));
    } else {
      if (next.page > 1) sp.set('page', String(next.page));
      if (next.pageSize !== 20) sp.set('page_size', String(next.pageSize));
      if (next.sort && next.sort !== '-time') sp.set('sort', next.sort);
    }
    setSearchParams(sp, { replace });
  };

  const applyDraft = () => {
    let start = draft.start;
    let end = draft.end;
    if (!start || !end || Date.parse(start) >= Date.parse(end)) {
      const r = quickRangeToIso('24h');
      start = r.start;
      end = r.end;
      toast.warning('时间范围无效，已重置为最近 24 小时');
    }
    setParamsFromState({ ...state, q: draft.q, start, end, filters: { ...draft.filters }, page: 1 });
  };

  const changeScope = (scope: SearchScope) => {
    if (scope === state.scope) return;
    setParamsFromState({ ...state, scope, page: 1 });
  };

  const resetAll = () => {
    const r = quickRangeToIso('24h');
    setParamsFromState({ ...state, q: '', filters: emptyFilters(), start: r.start, end: r.end, page: 1, pageSize: state.pageSize, sort: '-time', perGroup: state.perGroup, scope: state.scope });
  };

  const activeFilterCount = useMemo(() => FILTER_KEYS.filter((k) => state.filters[k].trim() !== '').length, [state.filters]);

  // 查询参数
  const apiParams = useMemo(() => stateToParams(state), [state]);
  const resultQuery = useQuery(
    listQueryOptions({
      queryKey: ['ops', 'search', 'result', state.scope],
      params: apiParams,
      queryFn: () => searchApi.search(apiParams),
      enabled: searchResultQueryEnabled(state),
      retry: 0,
    }),
  );

  // 保存检索列表
  const savedQuery = useQuery({
    queryKey: ['ops', 'search', 'saved'],
    queryFn: () => searchApi.saved({}),
    retry: 0,
    staleTime: 15_000,
  });

  const invalidateSaved = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'search', 'saved'] });
  };

  const result = resultQuery.data;
  const isAll = state.scope === 'all';
  const allData: SearchAllResponse | null = result && isAll && 'groups' in result ? (result as SearchAllResponse) : null;
  const singleData: SearchSingleResponse<SearchRow> | null = result && !isAll && 'items' in result ? (result as SearchSingleResponse<SearchRow>) : null;

  // ---------- 行点击 / 详情 ----------
  const openRow = (scope: SearchScope, row: SearchRow) => {
    const r = asRecord(row);
    if (scope === 'flows') {
      setFlowId(Number(r.id));
    } else if (scope === 'alerts') {
      navigate('/alerts/' + String(r.id));
    } else if (scope === 'iocs') {
      navigate('/intel?tab=iocs&q=' + encodeURIComponent(String(r.value ?? '')));
    } else if (scope === 'dns' || scope === 'tls' || scope === 'files' || scope === 'logs') {
      setRecord({ scope, row });
    }
  };

  const applySaved = (s: SavedSearch) => {
    const sp = savedToSearchParams(s.query ?? {});
    if (!sp.get('start') || !sp.get('end')) {
      const r = quickRangeToIso('24h');
      sp.set('start', r.start);
      sp.set('end', r.end);
    }
    setSearchParams(sp);
    toast.info('已应用保存的检索：' + s.name);
  };

  // ---------- PCAP 窗口提取 ----------
  const openPcapModal = () => {
    setPcapError(null);
    setPcapResult(null);
    setPcapFilter('');
    setPcapName('');
    setPcapMax('5000');
    setPcapOpen(true);
  };

  const submitPcap = async () => {
    setPcapError(null);
    const maxNum = Number(pcapMax);
    if (pcapMax.trim() !== '' && (!Number.isFinite(maxNum) || maxNum < 1 || maxNum > 200000)) {
      setPcapError('最大包数需为 1–200000 之间的整数');
      return;
    }
    if (pcapFilter.trim().length > 200) {
      setPcapError('BPF 过滤表达式过长（建议不超过 200 字符）');
      return;
    }
    setPcapBusy(true);
    try {
      const res = await searchApi.extractPcap({
        mode: 'window',
        start: state.start,
        end: state.end,
        bpf_filter: pcapFilter.trim() || undefined,
        name: pcapName.trim() || undefined,
        max_packets: pcapMax.trim() !== '' ? Math.floor(maxNum) : undefined,
      });
      setPcapResult(res);
      toast.success('PCAP 提取任务已完成');
    } catch (err) {
      setPcapError(errorMessage(err, 'PCAP 提取失败'));
    } finally {
      setPcapBusy(false);
    }
  };

  const downloadExtractedPcap = async () => {
    const f = pcapResult?.pcap_file;
    if (!f) return;
    setPcapDownloading(true);
    try {
      const name = await captureApi.downloadPcapFile(f.id, f.filename || ('window-' + f.id + '.pcap'));
      toast.success('已下载 ' + name);
    } catch (err) {
      toast.error(errorMessage(err, '下载 PCAP 失败'));
    } finally {
      setPcapDownloading(false);
    }
  };

  const extractAndDownloadFlow = async (f: FlowSummary) => {
    setExtractingFlowId(f.id);
    try {
      const name = await captureApi.downloadFlowPcap(f.id);
      toast.success('已下载 ' + name);
    } catch (err) {
      toast.error(errorMessage(err, '提取流 PCAP 失败'));
    } finally {
      setExtractingFlowId(null);
    }
  };

  // ---------- 保存检索 ----------
  const openSaveModal = () => {
    setSaveName('');
    setSaveDesc('');
    setSaveShared(false);
    setSaveError(null);
    setSaveOpen(true);
  };

  const submitSave = async () => {
    const name = saveName.trim();
    if (!name) {
      setSaveError('请输入检索名称');
      return;
    }
    if (name.length > 80) {
      setSaveError('检索名称不超过 80 个字符');
      return;
    }
    if (!state.start || !state.end) {
      setSaveError('当前时间范围无效，无法保存');
      return;
    }
    setSaveBusy(true);
    setSaveError(null);
    try {
      const q = savedQueryFromState(state);
      await searchApi.createSaved({ name, description: saveDesc.trim() || undefined, query: q, is_shared: saveShared });
      toast.success('已保存检索：' + name, { title: '保存成功' });
      setSaveOpen(false);
      invalidateSaved();
    } catch (err) {
      setSaveError(errorMessage(err, '保存检索失败'));
    } finally {
      setSaveBusy(false);
    }
  };

  const doDeleteSaved = async () => {
    if (!deleteSavedTarget) return;
    setDeleteSavedBusy(true);
    setDeleteSavedError(null);
    try {
      await searchApi.deleteSaved(deleteSavedTarget.id);
      toast.success('已删除保存的检索：' + deleteSavedTarget.name);
      setDeleteSavedTarget(null);
      invalidateSaved();
    } catch (err) {
      setDeleteSavedError(errorMessage(err, '删除失败'));
    } finally {
      setDeleteSavedBusy(false);
    }
  };

  // ---------- 列定义 ----------
  const columnsByScope: Record<Exclude<SearchScope, 'all'>, DataTableColumn<SearchRow>[]> = {
    flows: [
      { id: 'time', header: '开始时间', width: '152px', cell: (r) => <span className="font-mono text-caption text-ink-2">{formatDateTime(asRecord(r).start_time as string)}</span> },
      {
        id: 'endpoints',
        header: '源 → 目的',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="font-mono text-small">
              <span className="text-ink-1">{str(x.src_ip) || '—'}{x.src_port ? ':' + str(x.src_port) : ''}</span>
              <span className="mx-1 text-cyan-400">→</span>
              <span className="text-ink-1">{str(x.dst_ip) || '—'}{x.dst_port ? ':' + str(x.dst_port) : ''}</span>
            </div>
          );
        },
      },
      {
        id: 'protocol',
        header: '协议 / 应用',
        width: '130px',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="flex flex-wrap gap-1">
              {x.protocol ? <Tag tone="outline">{str(x.protocol)}</Tag> : null}
              {x.app_protocol ? <Tag tone={str(x.app_protocol).toLowerCase() === 'unknown' ? 'neutral' : 'cyan'}>{flowAppProtocolLabel(str(x.app_protocol))}</Tag> : null}
              {x.direction ? <span className="w-full text-[11px] text-ink-3">{flowDirectionLabel(str(x.direction))}</span> : null}
              {!x.protocol && !x.app_protocol ? <Dash /> : null}
            </div>
          );
        },
      },
      { id: 'duration', header: '持续', width: '84px', align: 'right', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).duration_ms != null ? formatDuration(Number(asRecord(r).duration_ms)) : '—'}</span> },
      {
        id: 'traffic',
        header: '包 / 字节',
        width: '132px',
        align: 'right',
        cell: (r) => {
          const x = asRecord(r);
          return <span className="font-mono text-caption text-ink-2">{x.packets_total != null ? formatCompactNumber(Number(x.packets_total)) : '—'} / {x.bytes_total != null ? formatBytes(Number(x.bytes_total)) : '—'}</span>;
        },
      },
      { id: 'risk', header: '风险', width: '92px', cell: (r) => (asRecord(r).risk_score != null ? <RiskScore score={Number(asRecord(r).risk_score)} size="sm" /> : <Dash />) },
      {
        id: 'alerts',
        header: '告警',
        width: '60px',
        align: 'right',
        cell: (r) => {
          const n = Number(asRecord(r).alert_count ?? 0);
          return n > 0 ? <Tag tone="cinnabar">{n}</Tag> : <span className="font-mono text-caption text-ink-4">0</span>;
        },
      },
      {
        id: 'pcap',
        header: 'PCAP',
        width: '72px',
        cell: (r) => (
          <RoleButton
            minRole="analyst"
            variant="ghost"
            size="sm"
            icon={<FileDown size={12} />}
            loading={extractingFlowId === r.id}
            disabled={extractingFlowId != null && extractingFlowId !== r.id}
            onClick={(e) => {
              e.stopPropagation();
              void extractAndDownloadFlow(r as FlowSummary);
            }}
          >
            提取
          </RoleButton>
        ),
      },
    ],
    dns: [
      { id: 'time', header: '查询时间', width: '152px', cell: (r) => <span className="font-mono text-caption text-ink-2">{formatDateTime(asRecord(r).query_time as string)}</span> },
      { id: 'src', header: '客户端', width: '132px', cell: (r) => <span className="font-mono text-small text-ink-1">{str(asRecord(r).src_ip) || '—'}</span> },
      {
        id: 'name',
        header: '查询域名',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="min-w-0">
              <div className="tj-truncate font-mono text-small text-ink-1" title={str(x.query_name)}>{str(x.query_name) || '—'}</div>
              <div className="tj-truncate text-caption text-ink-3">{answersText(x.answers) || '—'}</div>
            </div>
          );
        },
      },
      {
        id: 'type',
        header: '类型 / 响应',
        width: '110px',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="flex flex-wrap gap-1">
              {x.query_type ? <Tag tone="outline">{str(x.query_type)}</Tag> : null}
              {x.response_code ? <Tag tone={['NXDOMAIN', 'SERVFAIL', 'REFUSED', '3', '2', '5'].includes(str(x.response_code).toUpperCase()) ? 'warn' : 'neutral'}>{str(x.response_code)}</Tag> : null}
            </div>
          );
        },
      },
      {
        id: 'flags',
        header: '威胁标记',
        width: '150px',
        cell: (r) => {
          const flags = asRecord(r).threat_flags;
          if (!Array.isArray(flags) || flags.length === 0) return <Dash />;
          return <div className="flex flex-wrap gap-1">{flags.slice(0, 3).map((f, i) => <Tag key={i} tone="cinnabar">{str(f)}</Tag>)}</div>;
        },
      },
      { id: 'latency', header: '延迟', width: '74px', align: 'right', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).latency_ms != null ? str(asRecord(r).latency_ms) + ' ms' : '—'}</span> },
    ],
    tls: [
      { id: 'time', header: '时间', width: '132px', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).created_at ? formatDateTime(asRecord(r).created_at as string) : '—'}</span> },
      {
        id: 'endpoints',
        header: '源 → 目的',
        cell: (r) => {
          const x = asRecord(r);
          return <span className="font-mono text-small text-ink-1">{str(x.src_ip) || '—'}{x.src_port ? ':' + str(x.src_port) : ''} <span className="text-cyan-400">→</span> {str(x.dst_ip) || '—'}{x.dst_port ? ':' + str(x.dst_port) : ''}</span>;
        },
      },
      { id: 'sni', header: 'SNI', cell: (r) => <span className="tj-truncate block max-w-[260px] font-mono text-small text-ink-1" title={str(asRecord(r).sni)}>{str(asRecord(r).sni) || '—'}</span> },
      { id: 'version', header: '版本 / 套件', width: '160px', cell: (r) => { const x = asRecord(r); return x.tls_version ? <Tag tone="outline">{str(x.tls_version)}</Tag> : <Dash />; } },
      { id: 'ja3', header: 'JA3', width: '110px', cell: (r) => { const v = str(asRecord(r).ja3); return v ? <span className="font-mono text-caption text-ink-2" title={v}>{v.slice(0, 10)}…</span> : <Dash />; } },
      {
        id: 'flags',
        header: '风险标记',
        width: '160px',
        cell: (r) => {
          const x = asRecord(r);
          const flags: string[] = [];
          if (x.cert_is_self_signed) flags.push('自签名');
          if (x.cert_is_expired) flags.push('已过期');
          if (Array.isArray(x.risk_flags)) for (const f of x.risk_flags) flags.push(str(f));
          if (flags.length === 0) return <Dash />;
          return <div className="flex flex-wrap gap-1">{flags.slice(0, 3).map((f, i) => <Tag key={i} tone="warn">{f}</Tag>)}</div>;
        },
      },
    ],
    files: [
      { id: 'time', header: '首次发现', width: '132px', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).first_seen ? formatDateTime(asRecord(r).first_seen as string) : '—'}</span> },
      {
        id: 'filename',
        header: '文件名 / 来源',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="min-w-0">
              <div className="tj-truncate text-small text-ink-1" title={str(x.filename)}>{str(x.filename) || ('文件 #' + str(x.id))}</div>
              <div className="tj-truncate text-caption text-ink-3" title={str(x.source_url)}>{str(x.source_url) || [str(x.source_ip), str(x.dest_ip)].filter(Boolean).join(' → ') || '—'}</div>
            </div>
          );
        },
      },
      { id: 'size', header: '大小', width: '82px', align: 'right', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).size_bytes != null ? formatBytes(Number(asRecord(r).size_bytes)) : '—'}</span> },
      { id: 'type', header: '类型', width: '120px', cell: (r) => { const x = asRecord(r); return <span className="text-caption text-ink-2">{[str(x.file_type), str(x.mime_type)].filter(Boolean).join(' · ') || '—'}</span>; } },
      {
        id: 'verdict',
        header: 'AV 判定',
        width: '96px',
        cell: (r) => {
          const v = str(asRecord(r).av_verdict);
          const tone = v === 'malicious' ? 'cinnabar' : v === 'suspicious' ? 'warn' : v === 'clean' ? 'ok' : 'neutral';
          const label: Record<string, string> = { malicious: '恶意', suspicious: '可疑', clean: '安全', unknown: '未知' };
          return v ? <Tag tone={tone}>{label[v] ?? v}</Tag> : <Dash />;
        },
      },
      { id: 'sha', header: 'SHA256', width: '140px', cell: (r) => { const v = str(asRecord(r).sha256); return v ? <span className="font-mono text-caption text-ink-2" title={v}>{v.slice(0, 16)}…</span> : <Dash />; } },
      {
        id: 'actions',
        header: '下载',
        width: '74px',
        cell: (r) => (
          <RoleButton
            minRole="analyst"
            variant="ghost"
            size="sm"
            icon={<Download size={12} />}
            onClick={(e) => {
              e.stopPropagation();
              void downloadSample(r as RecoveredFileItem);
            }}
          >
            下载
          </RoleButton>
        ),
      },
    ],
    logs: [
      { id: 'time', header: '时间', width: '152px', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).event_time ? formatDateTime(asRecord(r).event_time as string) : '—'}</span> },
      {
        id: 'severity',
        header: '级别',
        width: '86px',
        cell: (r) => {
          const s = str(asRecord(r).severity).toLowerCase();
          return s ? <SeverityBadge severity={s as AlertRecord['severity']} size="sm" label={s} /> : <Dash />;
        },
      },
      { id: 'type', header: '类型', width: '100px', cell: (r) => { const t = str(asRecord(r).log_type) || str(asRecord(r).source); return t ? <Tag tone="outline">{t}</Tag> : <Dash />; } },
      { id: 'host', header: '主机 / 用户', width: '150px', cell: (r) => { const x = asRecord(r); return <div className="min-w-0"><div className="tj-truncate text-caption text-ink-1">{str(x.host) || '—'}</div><div className="tj-truncate text-caption text-ink-3">{str(x.user_name) || '—'}</div></div>; } },
      {
        id: 'message',
        header: '日志内容',
        cell: (r) => {
          const x = asRecord(r);
          return <div className="tj-truncate text-small text-ink-2" title={str(x.message)}>{str(x.message) || str(x.raw) || '—'}</div>;
        },
      },
    ],
    alerts: [
      { id: 'last_seen', header: '最近发生', width: '128px', cell: (r) => <span className="font-mono text-caption text-ink-2" title={formatDateTime(asRecord(r).last_seen as string)}>{asRecord(r).last_seen ? formatRelativeTime(asRecord(r).last_seen as string) : '—'}</span> },
      { id: 'severity', header: '严重级', width: '92px', cell: (r) => <SeverityBadge severity={asRecord(r).severity as AlertRecord['severity']} size="sm" /> },
      {
        id: 'title',
        header: '告警标题',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="min-w-0">
              <Link to={'/alerts/' + str(x.id)} onClick={(e) => e.stopPropagation()} className="tj-truncate block text-small font-medium text-ink-1 hover:text-cyan-400">{str(x.title) || '—'}</Link>
              <div className="tj-truncate font-mono text-caption text-ink-3">{str(x.alert_uid)}{x.source ? ' · ' + str(x.source) : ''}{x.rule_sid ? ' · SID ' + str(x.rule_sid) : ''}</div>
            </div>
          );
        },
      },
      {
        id: 'endpoints',
        header: '源 → 目的',
        width: '220px',
        cell: (r) => {
          const x = asRecord(r);
          const src = str(x.src_ip);
          const dst = str(x.dst_ip);
          if (!src && !dst) return <Dash />;
          return <span className="font-mono text-caption text-ink-2">{src || '—'}{x.src_port ? ':' + str(x.src_port) : ''} → {dst || '—'}{x.dst_port ? ':' + str(x.dst_port) : ''}</span>;
        },
      },
      { id: 'status', header: '状态', width: '108px', cell: (r) => <StatusPill status={asRecord(r).status as string} size="sm" /> },
    ],
    iocs: [
      { id: 'time', header: '最近命中', width: '128px', cell: (r) => <span className="font-mono text-caption text-ink-2">{asRecord(r).created_at ? formatRelativeTime(asRecord(r).created_at as string) : '—'}</span> },
      { id: 'type', header: '类型', width: '84px', cell: (r) => <Tag tone="outline">{str(asRecord(r).ioc_type) || '—'}</Tag> },
      {
        id: 'value',
        header: 'IOC 值',
        cell: (r) => {
          const x = asRecord(r);
          return (
            <div className="min-w-0">
              <Link to={'/intel?tab=iocs&q=' + encodeURIComponent(str(x.value))} onClick={(e) => e.stopPropagation()} className="tj-truncate block font-mono text-small text-ink-1 hover:text-cyan-400" title={str(x.value)}>{str(x.value) || '—'}</Link>
              <div className="tj-truncate text-caption text-ink-3">{str(x.threat_type) || '—'}</div>
            </div>
          );
        },
      },
      {
        id: 'level',
        header: '威胁等级',
        width: '100px',
        cell: (r) => {
          const v = str(asRecord(r).threat_level);
          const tone = v === 'malicious' ? 'cinnabar' : v === 'suspicious' ? 'warn' : v === 'benign' ? 'ok' : 'neutral';
          const label: Record<string, string> = { malicious: '恶意', suspicious: '可疑', benign: '良性', unknown: '未知' };
          return v ? <Tag tone={tone}>{label[v] ?? v}</Tag> : <Dash />;
        },
      },
      { id: 'source', header: '来源', width: '130px', cell: (r) => <span className="tj-truncate block text-caption text-ink-2">{str(asRecord(r).source) || '—'}</span> },
      { id: 'hits', header: '命中', width: '70px', align: 'right', cell: (r) => <span className="font-mono text-caption text-ink-2">{str(asRecord(r).hit_count ?? 0)}</span> },
    ],
  };

  // ---------- 详情抽屉数据 ----------
  const detailRecord = record?.row ? asRecord(record.row) : null;

  const downloadSample = async (f: RecoveredFileItem) => {
    try {
      const name = await captureApi.downloadFileSample(f.id, f.filename || ('file-' + f.id + '.bin'));
      toast.success('已下载样本 ' + name);
    } catch (err) {
      toast.error(errorMessage(err, '下载样本失败'));
    }
  };

  const totalShown = isAll
    ? allData
      ? Object.values(allData.groups ?? {}).reduce((acc, g) => acc + (g?.total ?? 0), 0)
      : 0
    : singleData?.total ?? 0;
  const totalLowerBound = isAll
    ? Boolean(allData?.total_is_lower_bound) || Object.values(allData?.groups ?? {}).some((g) => Boolean(g?.total_is_lower_bound))
    : Boolean(singleData?.total_is_lower_bound);
  const truncatedWindow = isAll
    ? Object.values(allData?.groups ?? {}).some((g) => Boolean(g?.window_truncated))
    : Boolean(singleData?.window_truncated);

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="search-page">
      <PageHeader
        icon={<Search size={20} />}
        title="全流量回溯"
        description="以旁路镜像留存的全流量为底账，按时间、五元组、协议/应用、关键字与威胁属性统一检索流、DNS、TLS、文件、日志、告警与情报；支持流详情、PCAP 取证与保存常用检索。"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone="outline">GET /api/v1/search</Tag>
            <Tag tone="outline">最长查询跨度 90 天</Tag>
            <Tag tone="outline">支持 ip: domain: hash: file: user: 修饰</Tag>
          </div>
        }
        actions={
          <>
            <Button variant="ghost" size="sm" icon={<RefreshCw size={13} />} loading={resultQuery.isFetching} onClick={() => void resultQuery.refetch()}>
              刷新
            </Button>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<FileDown size={13} />} onClick={openPcapModal}>
              提取窗口 PCAP
            </RoleButton>
            <RoleButton minRole="analyst" variant="primary" size="sm" icon={<BookmarkPlus size={13} />} onClick={openSaveModal}>
              保存当前检索
            </RoleButton>
          </>
        }
      />

      {/* ============ 查询台 ============ */}
      <SectionCard tone="gold" padding="sm">
        <div className="space-y-3">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              applyDraft();
            }}
          >
            <div className="relative min-w-[240px] flex-1">
              <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-cyan-400" />
              <input
                aria-label="检索关键字"
                value={draft.q}
                onChange={(e) => setDraft((d) => ({ ...d, q: e.target.value }))}
                placeholder="输入 IP / 域名 / URL / 哈希 / 告警 UID，或组合关键字（支持 ip: domain: hash: file: user: 修饰）…"
                className="h-9 w-full rounded-md border border-line-2 bg-bg-1 pl-9 pr-3 text-body text-ink-1 placeholder:text-ink-4 transition-colors focus:border-cyan-500 focus:outline-none focus:shadow-focus"
                maxLength={200}
              />
            </div>
            <Button type="submit" variant="primary" size="md" icon={<Play size={13} />} loading={resultQuery.isFetching} data-testid="search-submit">
              检索
            </Button>
            <Button type="button" variant="ghost" size="md" icon={<Filter size={13} />} onClick={() => setShowAdvanced((v) => !v)} aria-expanded={showAdvanced}>
              高级过滤
              {activeFilterCount > 0 ? <span className="ml-1 rounded-sm bg-cyan-soft px-1.5 font-mono text-[11px] text-cyan-400">{activeFilterCount}</span> : null}
            </Button>
            <Button type="button" variant="ghost" size="md" icon={<Eraser size={13} />} onClick={resetAll}>
              清空条件
            </Button>
          </form>

          <div className="flex flex-wrap items-end gap-4">
            <div className="min-w-[280px]">
              <div className="mb-1 text-caption text-ink-3">时间范围（默认最近 24 小时，跨度不超过 90 天）</div>
              <DateRangePicker
                start={draft.start}
                end={draft.end}
                onChange={(next) => setDraft((d) => ({ ...d, start: next.start, end: next.end }))}
              />
              <div className="mt-1 text-caption text-ink-4">
                当前已应用：{state.start ? formatDateTime(state.start) : '—'} ～ {state.end ? formatDateTime(state.end) : '—'}（修改后请点击「检索」）
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-caption text-ink-3">结果分组每类条数（全部视图）</span>
              <Select
                aria-label="每组条数"
                selectSize="sm"
                value={String(state.perGroup)}
                onChange={(e) => setParamsFromState({ ...state, perGroup: Number(e.target.value), page: 1 })}
                wrapperClassName="w-[112px]"
                disabled={state.scope !== 'all'}
              >
                {[3, 5, 10, 15, 20].map((n) => (
                  <option key={n} value={n}>
                    每类 {n} 条
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex-1" />
            <div className="flex flex-wrap items-center gap-1.5 text-caption text-ink-3">
              <span>快捷时间：</span>
              {[
                { k: '1h', l: '1 小时' },
                { k: '6h', l: '6 小时' },
                { k: '24h', l: '24 小时' },
                { k: '7d', l: '7 天' },
                { k: '30d', l: '30 天' },
              ].map((q) => (
                <button
                  key={q.k}
                  type="button"
                  className="rounded-sm border border-line-1 px-2 py-0.5 text-caption text-ink-2 hover:border-cyan-500 hover:text-cyan-400"
                  onClick={() => {
                    const r = quickRangeToIso(q.k as Parameters<typeof quickRangeToIso>[0]);
                    setDraft((d) => ({ ...d, start: r.start, end: r.end }));
                    setParamsFromState({ ...state, q: draft.q, start: r.start, end: r.end, filters: { ...draft.filters }, page: 1 });
                  }}
                >
                  {q.l}
                </button>
              ))}
            </div>
          </div>

          {showAdvanced ? (
            <div className="rounded-md border border-line-1 bg-bg-1 p-3">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-caption text-ink-3">结构化过滤（与关键字 AND 组合；留空表示不限）</span>
                <button
                  type="button"
                  className="text-caption text-ink-3 hover:text-cyan-400"
                  onClick={() => setDraft((d) => ({ ...d, filters: { ...d.filters, has_file: '' } }))}
                >
                  清除文件过滤
                </button>
              </div>
              <div className="grid grid-cols-2 gap-x-3 gap-y-2 md:grid-cols-3 xl:grid-cols-5">
                <Field label="源 IP" htmlFor="sf-src-ip"><Input id="sf-src-ip" inputSize="sm" value={draft.filters.src_ip} onChange={(e) => setDF('src_ip', e.target.value)} placeholder="10.20.1.5" /></Field>
                <Field label="目的 IP" htmlFor="sf-dst-ip"><Input id="sf-dst-ip" inputSize="sm" value={draft.filters.dst_ip} onChange={(e) => setDF('dst_ip', e.target.value)} placeholder="203.0.113.9" /></Field>
                <Field label="源端口" htmlFor="sf-src-port"><Input id="sf-src-port" inputSize="sm" type="number" min={0} max={65535} value={draft.filters.src_port} onChange={(e) => setDF('src_port', e.target.value)} placeholder="任意" /></Field>
                <Field label="目的端口" htmlFor="sf-dst-port"><Input id="sf-dst-port" inputSize="sm" type="number" min={0} max={65535} value={draft.filters.dst_port} onChange={(e) => setDF('dst_port', e.target.value)} placeholder="443" /></Field>
                <Field label="传输/网络协议" htmlFor="sf-protocol">
                  <Select id="sf-protocol" selectSize="sm" value={draft.filters.protocol} onChange={(e) => setDF('protocol', e.target.value)}>
                    <option value="">全部协议</option>
                    {PROTOCOL_OPTIONS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </Select>
                </Field>
                <Field label="应用协议" htmlFor="sf-app"><Input id="sf-app" inputSize="sm" value={draft.filters.app_protocol} onChange={(e) => setDF('app_protocol', e.target.value)} placeholder="HTTP / TLS / DNS…" /></Field>
                <Field label="严重级（告警）" htmlFor="sf-sev">
                  <Select id="sf-sev" selectSize="sm" value={draft.filters.severity} onChange={(e) => setDF('severity', e.target.value)}>
                    <option value="">全部</option>
                    {SEVERITY_OPTIONS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </Select>
                </Field>
                <Field label="状态（告警）" htmlFor="sf-status">
                  <Select id="sf-status" selectSize="sm" value={draft.filters.status} onChange={(e) => setDF('status', e.target.value)}>
                    <option value="">全部</option>
                    {ALERT_STATUS_OPTIONS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </Select>
                </Field>
                <Field label="告警来源" htmlFor="sf-source"><Input id="sf-source" inputSize="sm" value={draft.filters.source} onChange={(e) => setDF('source', e.target.value)} placeholder="ids / av / intel…" /></Field>
                <Field label="告警类型" htmlFor="sf-alert-type"><Input id="sf-alert-type" inputSize="sm" value={draft.filters.alert_type} onChange={(e) => setDF('alert_type', e.target.value)} placeholder="intrusion / malware…" /></Field>
                <Field label="IOC 类型" htmlFor="sf-ioc-type">
                  <Select id="sf-ioc-type" selectSize="sm" value={draft.filters.ioc_type} onChange={(e) => setDF('ioc_type', e.target.value)}>
                    <option value="">全部</option>
                    {IOC_TYPE_OPTIONS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </Select>
                </Field>
                <Field label="威胁类型" htmlFor="sf-threat-type"><Input id="sf-threat-type" inputSize="sm" value={draft.filters.threat_type} onChange={(e) => setDF('threat_type', e.target.value)} placeholder="c2 / phishing / botnet…" /></Field>
                <Field label="文件类型" htmlFor="sf-file-type"><Input id="sf-file-type" inputSize="sm" value={draft.filters.file_type} onChange={(e) => setDF('file_type', e.target.value)} placeholder="pe / elf / pdf…" /></Field>
                <Field label="MIME 类型" htmlFor="sf-mime"><Input id="sf-mime" inputSize="sm" value={draft.filters.mime_type} onChange={(e) => setDF('mime_type', e.target.value)} placeholder="application/pdf" /></Field>
                <Field label="SNI" htmlFor="sf-sni"><Input id="sf-sni" inputSize="sm" value={draft.filters.sni} onChange={(e) => setDF('sni', e.target.value)} placeholder="example.com" /></Field>
                <Field label="JA3" htmlFor="sf-ja3"><Input id="sf-ja3" inputSize="sm" value={draft.filters.ja3} onChange={(e) => setDF('ja3', e.target.value)} placeholder="JA3 指纹" /></Field>
                <Field label="用户名" htmlFor="sf-user"><Input id="sf-user" inputSize="sm" value={draft.filters.user_name} onChange={(e) => setDF('user_name', e.target.value)} placeholder="admin" /></Field>
                <Field label="主机" htmlFor="sf-host"><Input id="sf-host" inputSize="sm" value={draft.filters.host} onChange={(e) => setDF('host', e.target.value)} placeholder="web-01" /></Field>
                <Field label="日志类型" htmlFor="sf-log-type"><Input id="sf-log-type" inputSize="sm" value={draft.filters.log_type} onChange={(e) => setDF('log_type', e.target.value)} placeholder="syslog / auth / waf…" /></Field>
                <Field label="文件名" htmlFor="sf-filename"><Input id="sf-filename" inputSize="sm" value={draft.filters.filename} onChange={(e) => setDF('filename', e.target.value)} placeholder="invoice.exe" /></Field>
                <Field label="文件相关" htmlFor="sf-has-file" hint="仅对文件类结果生效">
                  <Select id="sf-has-file" selectSize="sm" value={draft.filters.has_file} onChange={(e) => setDF('has_file', e.target.value)}>
                    <option value="">不限</option>
                    <option value="true">仅含文件</option>
                    <option value="false">不含文件</option>
                  </Select>
                </Field>
              </div>
              <div className="mt-3 flex items-center justify-end gap-2">
                <Button variant="ghost" size="sm" onClick={() => setDraft((d) => ({ ...d, filters: emptyFilters() }))}>
                  清空过滤项
                </Button>
                <Button variant="primary" size="sm" icon={<Search size={13} />} onClick={applyDraft}>
                  应用过滤并检索
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      </SectionCard>

      {/* ============ 保存的检索 ============ */}
      <SectionCard
        title="已保存检索"
        description={
          canWrite
            ? '将当前条件保存为常用检索（分析员及以上）；支持共享给团队。点击「应用」即可恢复查询条件。'
            : '只读角色可查看并应用他人共享或本人保存的检索；保存检索需分析员及以上权限。'
        }
        padding="sm"
        actions={
          <span className="inline-flex items-center gap-1 text-caption text-ink-3">
            <Bookmark size={12} /> 共 {savedQuery.data?.total ?? 0} 条
          </span>
        }
      >
        {savedQuery.isLoading ? (
          <Skeleton className="h-14" />
        ) : savedQuery.isError ? (
          <Banner tone="warn" inline>
            保存的检索暂不可用：{errorMessage(savedQuery.error, '加载失败')}
          </Banner>
        ) : (savedQuery.data?.items ?? []).length === 0 ? (
          <EmptyState compact title="暂无已保存检索" description="配置好查询条件后，点击右上角「保存当前检索」，下次即可一键复用。" />
        ) : (
          <ul className="grid grid-cols-1 gap-2 lg:grid-cols-2 2xl:grid-cols-3">
            {(savedQuery.data?.items ?? []).map((s) => {
              const canDelete = isAdmin || (user != null && (String(s.user_id) === String(user.id) || (s.owner_name && s.owner_name === user.username)));
              const sv = (s.query ?? {}) as Record<string, unknown>;
              const scopeVal = typeof sv.scope === 'string' ? sv.scope : 'all';
              return (
                <li key={s.id} className="flex items-start gap-2 rounded-md border border-line-1 bg-bg-1 px-3 py-2 transition-colors hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)]">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="tj-truncate text-body font-medium text-ink-1" title={s.name}>{s.name}</span>
                      <Tag tone="outline">{SCOPES.find((x) => x.value === scopeVal)?.label ?? scopeVal}</Tag>
                      {s.is_shared ? <Tag tone="cyan">共享</Tag> : null}
                    </div>
                    {s.description ? <div className="tj-truncate mt-0.5 text-caption text-ink-3" title={s.description}>{s.description}</div> : null}
                    <div className="tj-truncate mt-0.5 font-mono text-caption text-ink-4" title={typeof sv.q === 'string' ? sv.q : ''}>
                      {typeof sv.q === 'string' && sv.q ? 'q=' + sv.q + ' · ' : ''}
                      {s.owner_name ?? '—'} · {s.updated_at ? formatRelativeTime(s.updated_at) : s.created_at ? formatRelativeTime(s.created_at) : ''}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button variant="secondary" size="sm" icon={<Play size={12} />} onClick={() => applySaved(s)}>
                      应用
                    </Button>
                    {canDelete ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        icon={<Trash2 size={12} />}
                        onClick={() => {
                          setDeleteSavedError(null);
                          setDeleteSavedTarget(s);
                        }}
                        aria-label={'删除保存的检索 ' + s.name}
                      />
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </SectionCard>

      {/* ============ 结果区 ============ */}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-1 px-3 py-2.5">
          <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="结果范围">
            {SCOPES.map((s) => {
              const active = state.scope === s.value;
              return (
                <button
                  key={s.value}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => changeScope(s.value)}
                  className={
                    'inline-flex h-8 items-center gap-1.5 rounded-sm border px-3 text-small transition-colors ' +
                    (active
                      ? 'border-cyan-500 bg-cyan-soft text-cyan-400'
                      : 'border-transparent text-ink-2 hover:bg-bg-3 hover:text-ink-1')
                  }
                >
                  {s.icon}
                  {s.label}
                </button>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
            {totalShown > 0 ? (
              <span>
                {totalLowerBound ? '至少 ' : '共 '}
                <span className="tj-nums font-mono text-ink-1">{formatNumber(totalShown)}</span> 条结果
                {totalLowerBound ? <span>（已按新到旧限制检索范围）</span> : null}
                {result && 'took_ms' in result && result.took_ms != null ? <span> · 耗时 {result.took_ms} ms</span> : null}
              </span>
            ) : null}
            {!isAll ? (
              <Select aria-label="排序方式" selectSize="sm" value={state.sort} onChange={(e) => setParamsFromState({ ...state, sort: e.target.value, page: 1 })} wrapperClassName="w-[164px]">
                {SORT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </Select>
            ) : null}
          </div>
        </div>

        {resultQuery.isError ? (
          <div className="p-3">
            <OpsErrorBanner
              error={resultQuery.error}
              fallback="检索失败"
              title="全流量检索失败"
              onRetry={() => void resultQuery.refetch()}
              action={<Button size="sm" variant="ghost" onClick={resetAll}>重置条件</Button>}
            />
            <p className="mt-2 text-caption text-ink-3">
              常见原因：时间跨度超过 90 天、开始时间晚于结束时间、端口非法，或检索后端组件尚未就绪。可缩小时间范围后重试。
            </p>
          </div>
        ) : !searchResultQueryEnabled(state) ? (
          <div className="p-3" data-testid="search-no-criteria">
            <Banner tone="info" inline>请输入关键字或至少选择一个过滤条件后再检索；仅设置时间范围不会触发全量扫描。</Banner>
          </div>
        ) : !state.start || !state.end ? (
          <div className="p-3"><Skeleton className="h-40" /></div>
        ) : resultQuery.isLoading && !result ? (
          <div className="space-y-2 p-3">
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
          </div>
        ) : isAll ? (
          <div className="space-y-3 p-3" data-testid="search-all-results">
            {allData?.degraded ? (
              <Banner tone="warn" inline>部分数据源处于降级状态（degraded），以下结果可能不完整；可切换至单个范围查看明细。</Banner>
            ) : null}
            {truncatedWindow ? (
              <Banner tone="warn" inline>关键词检索已按时间从新到旧扫描最近的数据窗口；更早时间段内可能仍有匹配结果，请缩小时间范围后重新检索。</Banner>
            ) : null}
            {allData && allData.total === 0 && Object.values(allData.groups ?? {}).every((g) => !g || g.total === 0) ? (
              <EmptyState
                icon={<Search size={26} />}
                title="未找到匹配结果"
                description="请尝试放宽时间范围、减少过滤条件，或检查关键字语法（ip: / domain: / hash: / file: / user:）。"
                action={<Button variant="secondary" size="sm" icon={<Eraser size={13} />} onClick={resetAll}>重置全部条件</Button>}
              />
            ) : null}
            {allData
              ? (['flows', 'dns', 'tls', 'files', 'logs', 'alerts', 'iocs'] as const).map((key) => {
                  const g = allData.groups?.[key];
                  if (!g) return null;
                  if (g.total === 0 && !g.error) return null;
                  const meta = SCOPES.find((s) => s.value === key);
                  const items = (g.items ?? []) as SearchRow[];
                  return (
                    <div key={key} className="rounded-md border border-line-1 bg-bg-1">
                      <div className="flex items-center justify-between gap-2 border-b border-line-1 px-3 py-2">
                        <div className="flex items-center gap-2">
                          <span className="text-cyan-400">{meta?.icon}</span>
                          <span className="text-body font-medium text-ink-1">{meta?.label}结果</span>
                          <Tag tone="cyan">{g.total_is_lower_bound ? '≥ ' : ''}{g.total} 条</Tag>
                          {g.window_truncated ? <Tag tone="warn" title="仅扫描时间窗内最近的数据">近期窗口</Tag> : null}
                          {g.error ? <Tag tone="cinnabar">该分组查询失败</Tag> : null}
                          {g.total > items.length ? <span className="text-caption text-ink-3">仅显示前 {items.length} 条</span> : null}
                        </div>
                        <Button variant="ghost" size="sm" onClick={() => changeScope(key)}>查看全部 →</Button>
                      </div>
                      {g.error ? (
                        <div className="p-3 text-caption text-ink-3">分组错误：{g.error}</div>
                      ) : items.length === 0 ? (
                        <div className="p-3 text-caption text-ink-3">共 {g.total} 条，当前未返回明细。</div>
                      ) : (
                        <ul className="divide-y divide-[color-mix(in_srgb,var(--tj-line-1)_100%,transparent)]">
                          {items.map((row, idx) => (
                            <li key={key + '-' + String(asRecord(row).id ?? idx)}>
                              <CompactRow scope={key} row={row} onOpen={() => openRow(key, row)} onFlowPcap={key === 'flows' ? () => void extractAndDownloadFlow(row as FlowSummary) : undefined} extracting={key === 'flows' && extractingFlowId === asRecord(row).id} />
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  );
                })
              : null}
            {allData && allData.total > 0 && Object.values(allData.groups ?? {}).every((g) => !g || (g.total === 0 && !g.error)) ? (
              <EmptyState compact title="没有可展示的明细" description="各分组均无可见结果，可能因数据源降级或权限受限。" />
            ) : null}
          </div>
        ) : (
          <div data-testid="search-single-results">
            {singleData?.degraded ? (
              <div className="px-3 pt-3">
                <Banner tone="warn" inline>该数据源处于降级状态（degraded），结果可能不完整。</Banner>
              </div>
            ) : null}
            {truncatedWindow ? (
              <div className="px-3 pt-3">
                <Banner tone="warn" inline>关键词检索已按时间从新到旧扫描最近的数据窗口；更早时间段内可能仍有匹配结果，请缩小时间范围后重新检索。</Banner>
              </div>
            ) : null}
            <DataTable<SearchRow>
              columns={columnsByScope[state.scope as Exclude<SearchScope, 'all'>] ?? []}
              data={singleData?.items ?? []}
              rowKey={(r, i) => String(asRecord(r).id ?? i)}
              loading={resultQuery.isFetching && !singleData}
              initialVisibleRows={10}
              bare
              activeKey={flowId != null ? String(flowId) : undefined}
              onRowClick={(r) => openRow(state.scope, r)}
              serverPagination={{
                page: state.page,
                pageSize: state.pageSize,
                total: singleData?.total ?? 0,
                onPageChange: (p) => setParamsFromState({ ...state, page: p }),
                onPageSizeChange: (n) => setParamsFromState({ ...state, pageSize: n, page: 1 }),
              }}
              emptyTitle="未找到匹配结果"
              emptyDescription="请尝试放宽时间范围、减少过滤条件，或检查关键字语法（ip: / domain: / hash: / file: / user:）。"
              emptyAction={<Button variant="secondary" size="sm" icon={<Eraser size={13} />} onClick={resetAll}>重置全部条件</Button>}
            />
          </div>
        )}
      </SectionCard>

      {/* ============ 详情抽屉：流 ============ */}
      <FlowDetailDrawer
        flowId={flowId}
        open={flowId != null}
        onOpenChange={(o) => {
          if (!o) setFlowId(null);
        }}
      />

      {/* ============ 详情抽屉：DNS / TLS / 文件 / 日志 ============ */}
      <Drawer
        open={record != null}
        onOpenChange={(o) => {
          if (!o) setRecord(null);
        }}
        size="lg"
        title={
          record
            ? record.scope === 'dns'
              ? 'DNS 记录详情'
              : record.scope === 'tls'
              ? 'TLS 会话详情'
              : record.scope === 'files'
              ? '还原文件详情'
              : '日志详情'
            : '详情'
        }
        description={record ? '记录 #' + str(asRecord(record.row).id) : undefined}
        headerExtra={
          record?.scope === 'files' ? (
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<Download size={12} />} onClick={() => void downloadSample(record.row as RecoveredFileItem)}>
              下载样本
            </RoleButton>
          ) : record?.scope === 'logs' && asRecord(record.row).flow_id != null ? (
            <Button variant="secondary" size="sm" onClick={() => { setFlowId(Number(asRecord(record.row as SearchRow).flow_id)); setRecord(null); }}>
              查看关联流
            </Button>
          ) : undefined
        }
        footer={
          record && asRecord(record.row).flow_id != null && record.scope !== 'logs' ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setFlowId(Number(asRecord(record.row as SearchRow).flow_id));
                setRecord(null);
              }}
            >
              查看关联流 #{str(asRecord(record.row as SearchRow).flow_id)}
            </Button>
          ) : undefined
        }
      >
        {detailRecord && record ? (
          <div className="space-y-4">
            {record.scope === 'dns' ? (
              <DescriptionList
                columns={2}
                items={[
                  { label: '查询时间', value: formatDateTime(detailRecord.query_time as string || null) },
                  { label: '客户端', value: str(detailRecord.src_ip) || '—', mono: true },
                  { label: 'DNS 服务器', value: str(detailRecord.dst_ip) || '—', mono: true },
                  { label: '事务 ID', value: str(detailRecord.transaction_id) || '—', mono: true },
                  { label: '查询域名', value: str(detailRecord.query_name) || '—', mono: true, copyable: Boolean(detailRecord.query_name), span: 'full' },
                  { label: '查询类型 / 类', value: [str(detailRecord.query_type), str(detailRecord.query_class)].filter(Boolean).join(' / ') || '—' },
                  { label: '响应码', value: str(detailRecord.response_code) || '—' },
                  { label: '应答', value: answersText(detailRecord.answers) || '—', mono: true, span: 'full', copyable: Boolean(answersText(detailRecord.answers)) },
                  { label: 'TTL / 延迟', value: (detailRecord.ttl != null ? str(detailRecord.ttl) + ' s' : '—') + ' / ' + (detailRecord.latency_ms != null ? str(detailRecord.latency_ms) + ' ms' : '—') },
                  { label: '威胁标记', value: Array.isArray(detailRecord.threat_flags) && detailRecord.threat_flags.length > 0 ? <span className="flex flex-wrap gap-1">{detailRecord.threat_flags.map((f, i) => <Tag key={i} tone="cinnabar">{str(f)}</Tag>)}</span> : '无', span: 'full' },
                ]}
              />
            ) : null}
            {record.scope === 'tls' ? (
              <DescriptionList
                columns={2}
                items={[
                  { label: '时间', value: formatDateTime((detailRecord.created_at as string) || null) },
                  { label: '端点', value: (str(detailRecord.src_ip) || '—') + (detailRecord.src_port ? ':' + str(detailRecord.src_port) : '') + ' → ' + (str(detailRecord.dst_ip) || '—') + (detailRecord.dst_port ? ':' + str(detailRecord.dst_port) : ''), mono: true, span: 'full' },
                  { label: 'SNI', value: str(detailRecord.sni) || '—', mono: true, copyable: Boolean(detailRecord.sni) },
                  { label: 'TLS 版本', value: str(detailRecord.tls_version) || '—' },
                  { label: '加密套件', value: str(detailRecord.cipher_suite) || '—', mono: true },
                  { label: 'ALPN', value: str(detailRecord.alpn) || '—' },
                  { label: 'JA3', value: str(detailRecord.ja3) || '—', mono: true, copyable: Boolean(detailRecord.ja3), span: 'full' },
                  { label: 'JA3S', value: str(detailRecord.ja3s) || '—', mono: true, copyable: Boolean(detailRecord.ja3s), span: 'full' },
                  { label: '证书主题', value: str(detailRecord.cert_subject) || '—', mono: true, span: 'full' },
                  { label: '证书签发者', value: str(detailRecord.cert_issuer) || '—', mono: true, span: 'full' },
                  { label: '证书有效期', value: (detailRecord.cert_not_before ? formatDateTime(detailRecord.cert_not_before as string) : '—') + ' ～ ' + (detailRecord.cert_not_after ? formatDateTime(detailRecord.cert_not_after as string) : '—'), span: 'full' },
                  {
                    label: '证书标记',
                    value: (
                      <span className="flex flex-wrap gap-1">
                        {detailRecord.cert_is_self_signed ? <Tag tone="warn">自签名</Tag> : null}
                        {detailRecord.cert_is_expired ? <Tag tone="cinnabar">已过期</Tag> : null}
                        {Array.isArray(detailRecord.risk_flags) ? detailRecord.risk_flags.map((f, i) => <Tag key={i} tone="warn">{str(f)}</Tag>) : null}
                        {!detailRecord.cert_is_self_signed && !detailRecord.cert_is_expired && !(Array.isArray(detailRecord.risk_flags) && detailRecord.risk_flags.length > 0) ? '无' : null}
                      </span>
                    ),
                    span: 'full',
                  },
                ]}
              />
            ) : null}
            {record.scope === 'files' ? (
              <DescriptionList
                columns={2}
                items={[
                  { label: '文件名', value: str(detailRecord.filename) || '—', span: 'full', copyable: Boolean(detailRecord.filename) },
                  { label: '文件大小', value: detailRecord.size_bytes != null ? formatBytes(Number(detailRecord.size_bytes)) : '—' },
                  { label: 'AV 判定', value: str(detailRecord.av_verdict) || '—' },
                  { label: '类型 / MIME', value: [str(detailRecord.file_type), str(detailRecord.mime_type), str(detailRecord.extension)].filter(Boolean).join(' / ') || '—' },
                  { label: '传输协议 / 方向', value: [str(detailRecord.source_protocol), str(detailRecord.direction)].filter(Boolean).join(' / ') || '—' },
                  { label: '来源 URL', value: str(detailRecord.source_url) || '—', span: 'full', copyable: Boolean(detailRecord.source_url) },
                  { label: '源 / 目的 IP', value: [str(detailRecord.source_ip), str(detailRecord.dest_ip)].filter(Boolean).join(' → ') || '—', mono: true },
                  { label: '首次发现', value: formatDateTime((detailRecord.first_seen as string) || null) },
                  { label: 'MD5', value: str(detailRecord.md5) || '—', mono: true, copyable: Boolean(detailRecord.md5), span: 'full' },
                  { label: 'SHA1', value: str(detailRecord.sha1) || '—', mono: true, copyable: Boolean(detailRecord.sha1), span: 'full' },
                  { label: 'SHA256', value: str(detailRecord.sha256) || '—', mono: true, copyable: Boolean(detailRecord.sha256), span: 'full' },
                  { label: '恶意家族 / 命中特征', value: [str(detailRecord.malware_family), str(detailRecord.av_signature)].filter(Boolean).join(' / ') || '—', span: 'full' },
                  { label: '隔离状态', value: detailRecord.quarantined ? <Tag tone="warn">已隔离</Tag> : '未隔离' },
                ]}
              />
            ) : null}
            {record.scope === 'logs' ? (
              <>
                <DescriptionList
                  columns={2}
                  items={[
                    { label: '时间', value: formatDateTime((detailRecord.event_time as string) || null) },
                    { label: '级别', value: str(detailRecord.severity) || '—' },
                    { label: '日志类型', value: str(detailRecord.log_type) || '—' },
                    { label: '主机', value: str(detailRecord.host) || '—' },
                    { label: '用户', value: str(detailRecord.user_name) || '—' },
                    { label: '源 / 目的 IP', value: [str(detailRecord.source_ip), str(detailRecord.destination_ip)].filter(Boolean).join(' → ') || '—', mono: true },
                    { label: '动作', value: str(detailRecord.action) || '—' },
                    { label: '来源 ID', value: str(detailRecord.source_id) || '—' },
                    { label: '内容', value: str(detailRecord.message) || '—', span: 'full' },
                  ]}
                />
                {detailRecord.raw ? (
                  <div>
                    <div className="mb-1 text-caption text-ink-3">原始日志</div>
                    <CodeBlock code={str(detailRecord.raw)} language="text" highlight="auto" maxHeight={260} wrap />
                  </div>
                ) : null}
              </>
            ) : null}
            <div>
              <div className="mb-1 text-caption text-ink-3">原始字段</div>
              <CodeBlock code={JSON.stringify(detailRecord, null, 2)} language="json" maxHeight={280} />
            </div>
          </div>
        ) : null}
      </Drawer>

      {/* ============ PCAP 提取弹窗 ============ */}
      <Modal
        open={pcapOpen}
        onOpenChange={(o) => {
          if (!pcapBusy && !pcapDownloading) setPcapOpen(o);
        }}
        title="提取时间窗口 PCAP"
        description="按当前检索时间窗口从旁路留存中提取原始数据包；该操作会写入审计日志。"
        size="md"
        footer={
          <>
            <Button variant="ghost" size="md" onClick={() => setPcapOpen(false)} disabled={pcapBusy || pcapDownloading}>
              关闭
            </Button>
            {pcapResult?.pcap_file ? (
              <Button variant="primary" size="md" icon={<Download size={14} />} loading={pcapDownloading} onClick={() => void downloadExtractedPcap()}>
                下载 {pcapResult.pcap_file.filename || 'PCAP'}
              </Button>
            ) : (
              <Button variant="primary" size="md" icon={<FileDown size={14} />} loading={pcapBusy} onClick={() => void submitPcap()}>
                开始提取
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-3">
          {pcapError ? <Banner tone="danger">{pcapError}</Banner> : null}
          <div className="rounded-md border border-line-1 bg-bg-1 px-3 py-2 font-mono text-caption text-ink-2">
            窗口：{state.start ? formatDateTime(state.start) : '—'} ～ {state.end ? formatDateTime(state.end) : '—'}
          </div>
          {pcapResult ? (
            <>
              <Banner tone="info" inline>
                提取完成：{pcapResult.pcap_file?.filename ?? '—'}（{pcapResult.pcap_file?.size_bytes != null ? formatBytes(pcapResult.pcap_file.size_bytes) : '—'}，
                {pcapResult.pcap_file?.packet_count != null ? formatNumber(pcapResult.pcap_file.packet_count) + ' 包' : '包数未知'}）
              </Banner>
              {pcapResult.notice ? <p className="text-caption text-ink-3">{pcapResult.notice}</p> : null}
              <DescriptionList
                columns={2}
                items={[
                  { label: '文件 ID', value: pcapResult.pcap_file?.id != null ? String(pcapResult.pcap_file.id) : '—', mono: true },
                  { label: 'SHA256', value: pcapResult.pcap_file?.sha256 || '—', mono: true, copyable: Boolean(pcapResult.pcap_file?.sha256), span: 'full' },
                  { label: '起止时间', value: (pcapResult.pcap_file?.start_time ? formatDateTime(pcapResult.pcap_file.start_time) : '—') + ' ～ ' + (pcapResult.pcap_file?.end_time ? formatDateTime(pcapResult.pcap_file.end_time) : '—'), span: 'full' },
                ]}
              />
            </>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label="文件名称（可选）" htmlFor="pcap-name" hint="默认由服务端生成">
                  <Input id="pcap-name" value={pcapName} onChange={(e) => setPcapName(e.target.value)} placeholder="incident-42-window" maxLength={80} />
                </Field>
                <Field label="最大包数" htmlFor="pcap-max" hint="1–200000，超出由服务端截断/报错">
                  <Input id="pcap-max" type="number" min={1} max={200000} value={pcapMax} onChange={(e) => setPcapMax(e.target.value)} />
                </Field>
              </div>
              <Field label="BPF 过滤表达式（可选）" htmlFor="pcap-filter" hint="例如 host 10.20.1.5 and port 443；非法表达式会被后端拒绝">
                <Input id="pcap-filter" value={pcapFilter} onChange={(e) => setPcapFilter(e.target.value)} placeholder="host 10.20.1.5 and tcp port 443" />
              </Field>
              <p className="text-caption text-ink-3">
                若该时间窗口没有可用的 PCAP 留存，接口会返回 409 PCAP_UNAVAILABLE（no_pcap_source / no_matching_packets / extract_too_large / extract_timeout / pcap_tool_unavailable）。
              </p>
            </>
          )}
        </div>
      </Modal>

      {/* ============ 保存检索弹窗 ============ */}
      <Modal
        open={saveOpen}
        onOpenChange={(o) => {
          if (!saveBusy) setSaveOpen(o);
        }}
        title="保存当前检索"
        description="保存后可在「已保存检索」中一键恢复本次查询条件；如范围贴切快捷时间则保存为相对范围。"
        size="md"
        footer={
          <>
            <Button variant="ghost" size="md" onClick={() => setSaveOpen(false)} disabled={saveBusy}>
              取消
            </Button>
            <Button variant="primary" size="md" icon={<BookmarkPlus size={14} />} loading={saveBusy} onClick={() => void submitSave()}>
              保存检索
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {saveError ? <Banner tone="danger">{saveError}</Banner> : null}
          <Field label="检索名称" htmlFor="save-name" required error={!saveName.trim() && saveError === '请输入检索名称' ? saveError : undefined}>
            <Input
              id="save-name"
              value={saveName}
              onChange={(e) => {
                setSaveName(e.target.value);
                if (saveError === '请输入检索名称') setSaveError(null);
              }}
              placeholder="例如：核心区到外网的 TLS 可疑会话"
              maxLength={80}
              invalid={saveError === '请输入检索名称'}
            />
          </Field>
          <Field label="说明（可选）" htmlFor="save-desc">
            <Textarea id="save-desc" rows={2} value={saveDesc} onChange={(e) => setSaveDesc(e.target.value)} placeholder="使用场景、关注要点…" maxLength={300} />
          </Field>
          <div className="flex h-8 items-center gap-2">
            <Checkbox id="save-shared" checked={saveShared} onCheckedChange={(v) => setSaveShared(v === true)} />
            <label htmlFor="save-shared" className="cursor-pointer text-body text-ink-1">共享给团队所有成员</label>
            <span className="text-caption text-ink-3">（不勾选仅本人可见）</span>
          </div>
          <div className="rounded-md border border-line-1 bg-bg-1 px-3 py-2 text-caption text-ink-2">
            <div className="mb-1 flex flex-wrap gap-1.5">
              <Tag tone="outline">范围 {SCOPES.find((s) => s.value === state.scope)?.label ?? state.scope}</Tag>
              {state.q.trim() ? <Tag tone="cyan">q={state.q.trim()}</Tag> : null}
              {FILTER_KEYS.filter((k) => state.filters[k].trim()).map((k) => <Tag key={k} tone="outline">{k}={state.filters[k].trim()}</Tag>)}
              {!state.q.trim() && activeFilterCount === 0 ? <span className="text-ink-3">无关键字与过滤条件（仅时间窗口）</span> : null}
            </div>
            <div className="font-mono text-caption text-ink-3">
              {state.start ? formatDateTime(state.start) : '—'} ～ {state.end ? formatDateTime(state.end) : '—'}
            </div>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteSavedTarget != null}
        onOpenChange={(o) => {
          if (!o && !deleteSavedBusy) setDeleteSavedTarget(null);
        }}
        title="删除已保存的检索？"
        target={deleteSavedTarget ? deleteSavedTarget.name : undefined}
        confirmLabel="删除检索"
        tone="danger"
        loading={deleteSavedBusy}
        error={deleteSavedError}
        onConfirm={() => void doDeleteSaved()}
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>仅删除该条保存的检索条件，不会删除任何流量、日志、文件或检索结果。</li>
            <li>若该检索已共享给团队，其他成员将无法再看到它。</li>
          </ul>
        }
      >
        <p className="text-body text-ink-2">删除后无法恢复，如需保留可重新配置条件后再次保存。</p>
      </ConfirmDialog>
    </div>
  );

  function setDF(key: FilterKey, value: string) {
    setDraft((d) => ({ ...d, filters: { ...d.filters, [key]: value } }));
  }
}

// ============================ 全部视图的精简行 ============================
function CompactRow({
  scope,
  row,
  onOpen,
  onFlowPcap,
  extracting,
}: {
  scope: Exclude<SearchScope, 'all'>;
  row: SearchRow;
  onOpen: () => void;
  onFlowPcap?: () => void;
  extracting?: boolean;
}) {
  const x = asRecord(row);
  if (scope === 'alerts') {
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <SeverityBadge severity={x.severity as AlertRecord['severity']} size="sm" />
        <div className="min-w-0 flex-1">
          <div className="tj-truncate text-small text-ink-1">{str(x.title) || '—'}</div>
          <div className="tj-truncate font-mono text-caption text-ink-3">
            {str(x.alert_uid)}
            {x.src_ip || x.dst_ip ? ' · ' + (str(x.src_ip) || '—') + ' → ' + (str(x.dst_ip) || '—') : ''}
            {x.source ? ' · ' + str(x.source) : ''}
          </div>
        </div>
        <StatusPill status={x.status as string} size="sm" />
        <span className="w-[86px] shrink-0 text-right text-caption text-ink-3">{x.last_seen ? formatRelativeTime(x.last_seen as string) : '—'}</span>
      </div>
    );
  }
  if (scope === 'flows') {
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <span className="w-[126px] shrink-0 font-mono text-caption text-ink-3">{formatDateTime((x.start_time as string) || null)}</span>
        <span className="tj-truncate min-w-0 flex-1 font-mono text-small text-ink-1">
          {str(x.src_ip) || '—'}{x.src_port ? ':' + str(x.src_port) : ''} <span className="text-cyan-400">→</span> {str(x.dst_ip) || '—'}{x.dst_port ? ':' + str(x.dst_port) : ''}
        </span>
        <span className="hidden w-[150px] shrink-0 items-center gap-1 md:flex">
          {x.protocol ? <Tag tone="outline">{str(x.protocol)}</Tag> : null}
          {x.app_protocol ? <Tag tone={str(x.app_protocol).toLowerCase() === 'unknown' ? 'neutral' : 'cyan'}>{flowAppProtocolLabel(str(x.app_protocol))}</Tag> : null}
          {x.direction ? <span className="text-[11px] text-ink-3">{flowDirectionLabel(str(x.direction))}</span> : null}
        </span>
        <span className="w-[76px] shrink-0 text-right font-mono text-caption text-ink-2">{x.bytes_total != null ? formatBytes(Number(x.bytes_total)) : '—'}</span>
        <span className="hidden w-[92px] shrink-0 justify-end sm:flex">{x.risk_score != null ? <RiskScore score={Number(x.risk_score)} size="sm" /> : null}</span>
        {onFlowPcap ? (
          <RoleButton
            minRole="analyst"
            variant="ghost"
            size="sm"
            icon={<FileDown size={12} />}
            loading={extracting}
            onClick={(e) => {
              e.stopPropagation();
              onFlowPcap();
            }}
          >
            PCAP
          </RoleButton>
        ) : null}
      </div>
    );
  }
  if (scope === 'dns') {
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <span className="w-[126px] shrink-0 font-mono text-caption text-ink-3">{formatDateTime((x.query_time as string) || null)}</span>
        <span className="w-[118px] shrink-0 font-mono text-caption text-ink-2">{str(x.src_ip) || '—'}</span>
        <span className="tj-truncate min-w-0 flex-1 font-mono text-small text-ink-1" title={str(x.query_name)}>{str(x.query_name) || '—'}</span>
        {x.query_type ? <Tag tone="outline">{str(x.query_type)}</Tag> : null}
        {x.response_code ? <Tag tone="neutral">{str(x.response_code)}</Tag> : null}
      </div>
    );
  }
  if (scope === 'tls') {
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <span className="w-[126px] shrink-0 font-mono text-caption text-ink-3">{formatDateTime((x.created_at as string) || null)}</span>
        <span className="tj-truncate min-w-0 flex-1 font-mono text-small text-ink-1">
          {str(x.src_ip) || '—'} <span className="text-cyan-400">→</span> {str(x.dst_ip) || '—'}
          {x.sni ? <span className="ml-2 text-ink-2">{str(x.sni)}</span> : null}
        </span>
        {x.tls_version ? <Tag tone="outline">{str(x.tls_version)}</Tag> : null}
        {x.cert_is_self_signed ? <Tag tone="warn">自签名</Tag> : null}
        {x.cert_is_expired ? <Tag tone="cinnabar">已过期</Tag> : null}
      </div>
    );
  }
  if (scope === 'files') {
    const v = str(x.av_verdict);
    const tone = v === 'malicious' ? 'cinnabar' : v === 'suspicious' ? 'warn' : v === 'clean' ? 'ok' : 'neutral';
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <span className="w-[126px] shrink-0 font-mono text-caption text-ink-3">{formatDateTime((x.first_seen as string) || null)}</span>
        <span className="tj-truncate min-w-0 flex-1 text-small text-ink-1" title={str(x.filename)}>{str(x.filename) || '文件 #' + str(x.id)}</span>
        <span className="w-[76px] shrink-0 text-right font-mono text-caption text-ink-2">{x.size_bytes != null ? formatBytes(Number(x.size_bytes)) : '—'}</span>
        {v ? <Tag tone={tone}>{v}</Tag> : null}
      </div>
    );
  }
  if (scope === 'logs') {
    return (
      <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
        <span className="w-[126px] shrink-0 font-mono text-caption text-ink-3">{formatDateTime((x.event_time as string) || null)}</span>
        {x.log_type ? <Tag tone="outline">{str(x.log_type)}</Tag> : null}
        <span className="w-[110px] shrink-0 truncate text-caption text-ink-2">{str(x.host) || '—'}</span>
        <span className="tj-truncate min-w-0 flex-1 text-small text-ink-2" title={str(x.message)}>{str(x.message) || str(x.raw) || '—'}</span>
      </div>
    );
  }
  // iocs
  const v = str(x.threat_level);
  const tone = v === 'malicious' ? 'cinnabar' : v === 'suspicious' ? 'warn' : v === 'benign' ? 'ok' : 'neutral';
  return (
    <div className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]" onClick={onOpen}>
      <Tag tone="outline">{str(x.ioc_type) || '—'}</Tag>
      <span className="tj-truncate min-w-0 flex-1 font-mono text-small text-ink-1" title={str(x.value)}>{str(x.value) || '—'}</span>
      {v ? <Tag tone={tone}>{v}</Tag> : null}
      <span className="hidden w-[120px] shrink-0 truncate text-caption text-ink-3 sm:inline">{str(x.source) || '—'}</span>
      <span className="w-[60px] shrink-0 text-right font-mono text-caption text-ink-3">{str(x.hit_count ?? 0)} 命中</span>
    </div>
  );
}
