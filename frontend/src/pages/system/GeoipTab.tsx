// GeoIP 管理：归属地记录增删改查、批量导入导出、IP 查询与索引重建
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { Download, Globe2, Pencil, Plus, RefreshCw, Search, Trash2, Upload } from 'lucide-react';
import {
  Banner, Button, ConfirmDialog, DataTable, Field, Input, Modal, Select, Switch, Tag, Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard, StatCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { useListQuery } from '@/hooks/useListQuery';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatNumber } from '@/lib/format';
import { toast } from '@/stores/toast';
import { useIsReleaseEdition } from '@/lib/edition';
import { GeoipUpgradeSection } from './geoipUpgradeSection';

type Rec = Record<string, any>;

interface GeoRow {
  id: number;
  cidr: string;
  country_code: string;
  country_name?: string | null;
  region?: string | null;
  city?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  asn?: string | null;
  as_org?: string | null;
  is_demo?: boolean;
  source?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

const GEOIP_DEFAULTS = { q: '', country_code: '', is_demo: '', source: '' };
const SORT_FIELDS: Record<string, string> = {
  cidr: 'cidr',
  country_code: 'country_code',
  country_name: 'country_name',
  asn: 'asn',
  created_at: 'created_at',
};

interface FormState {
  cidr: string;
  country_code: string;
  country_name: string;
  region: string;
  city: string;
  latitude: string;
  longitude: string;
  asn: string;
  as_org: string;
  source: string;
  is_demo: boolean;
}

const EMPTY_FORM: FormState = {
  cidr: '', country_code: '', country_name: '', region: '', city: '',
  latitude: '', longitude: '', asn: '', as_org: '', source: '', is_demo: false,
};

function rowToForm(row: GeoRow): FormState {
  return {
    cidr: row.cidr ?? '',
    country_code: row.country_code ?? '',
    country_name: row.country_name ?? '',
    region: row.region ?? '',
    city: row.city ?? '',
    latitude: row.latitude === null || row.latitude === undefined ? '' : String(row.latitude),
    longitude: row.longitude === null || row.longitude === undefined ? '' : String(row.longitude),
    asn: row.asn === null || row.asn === undefined ? '' : String(row.asn),
    as_org: row.as_org ?? '',
    source: row.source ?? '',
    is_demo: Boolean(row.is_demo),
  };
}

const CIDR_RE = /^[0-9a-fA-F:.]+\/\d{1,3}$/;

export default function GeoipTab() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const list = useListQuery(GEOIP_DEFAULTS, { defaultSort: 'cidr', defaultPageSize: 20, sortFieldMap: SORT_FIELDS });
  const listParams = useMemo(() => {
    if (!isReleaseEdition) return list.query;
    const { is_demo: _ignored, ...rest } = list.query;
    return rest;
  }, [isReleaseEdition, list.query]);

  const listQ = useQuery({
    queryKey: ['ops', 'system', 'geoip', listParams],
    queryFn: () => systemOpsApi.geoipRecords(listParams),
    placeholderData: keepPreviousData,
  });
  const rows: GeoRow[] = Array.isArray(listQ.data?.items) ? listQ.data.items : [];
  const total: number = Number(listQ.data?.total ?? 0);

  const demoQ = useQuery({
    queryKey: ['ops', 'system', 'geoip', 'demo-count'],
    queryFn: () => systemOpsApi.geoipRecords({ is_demo: 'true', page: 1, page_size: 1 }),
    enabled: !isReleaseEdition,
    staleTime: 30_000,
  });
  const demoTotal: number = Number(demoQ.data?.total ?? 0);

  const invalidateGeo = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'system', 'geoip'] });
  };

  // ---- 新增 / 编辑 ----
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<GeoRow | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setFormErrors({});
    setFormOpen(true);
  };
  const openEdit = (row: GeoRow) => {
    setEditing(row);
    setForm(rowToForm(row));
    setFormErrors({});
    setFormOpen(true);
  };
  const closeForm = (open: boolean) => {
    if (!open) {
      setFormOpen(false);
      setEditing(null);
      setFormErrors({});
    }
  };

  const setField = (key: keyof FormState, value: string | boolean) => {
    setForm((prev) => ({ ...prev, [key]: value }));
    setFormErrors((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const validateForm = (): Record<string, string> => {
    const errs: Record<string, string> = {};
    if (!form.cidr.trim()) errs.cidr = '请输入 CIDR 网段';
    else if (!CIDR_RE.test(form.cidr.trim())) errs.cidr = '格式应为 1.2.3.0/24 或 2001:db8::/32';
    if (!form.country_code.trim()) errs.country_code = '请输入两位国家/地区代码';
    else if (!/^[A-Za-z]{2}$/.test(form.country_code.trim())) errs.country_code = '国家/地区代码必须为 2 位字母';
    if (form.latitude.trim() !== '') {
      const n = Number(form.latitude);
      if (!Number.isFinite(n) || n < -90 || n > 90) errs.latitude = '纬度范围为 -90 ~ 90';
    }
    if (form.longitude.trim() !== '') {
      const n = Number(form.longitude);
      if (!Number.isFinite(n) || n < -180 || n > 180) errs.longitude = '经度范围为 -180 ~ 180';
    }
    if (form.asn.trim().length > 32) errs.asn = 'ASN 不超过 32 个字符';
    return errs;
  };

  const handleSave = async () => {
    const errs = validateForm();
    setFormErrors(errs);
    if (Object.keys(errs).length > 0) return;
    const body: Rec = {
      cidr: form.cidr.trim(),
      country_code: form.country_code.trim().toUpperCase(),
      country_name: form.country_name.trim(),
      region: form.region.trim(),
      city: form.city.trim(),
      latitude: form.latitude.trim() === '' ? null : Number(form.latitude),
      longitude: form.longitude.trim() === '' ? null : Number(form.longitude),
      asn: form.asn.trim(),
      as_org: form.as_org.trim(),
      source: form.source.trim(),
      ...(isReleaseEdition ? {} : { is_demo: form.is_demo }),
    };
    setSaving(true);
    try {
      if (editing) {
        await systemOpsApi.updateGeoip(editing.id, body);
        toast.success(`已更新归属地记录 ${body.cidr}`);
      } else {
        await systemOpsApi.createGeoip(body);
        toast.success(`已新增归属地记录 ${body.cidr}`);
      }
      setFormOpen(false);
      setEditing(null);
      invalidateGeo();
    } catch (e) {
      toast.error(errorMessage(e, '保存归属地记录失败'));
    } finally {
      setSaving(false);
    }
  };

  // ---- 删除 ----
  const [deletingRow, setDeletingRow] = useState<GeoRow | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => systemOpsApi.batchDeleteGeoip(ids),
    onDeleted: () => { setDeletingRow(null); invalidateGeo(); },
    entityLabel: '归属地记录',
  });
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => systemOpsApi.deleteGeoip(id),
    onSuccess: () => {
      toast.success('归属地记录已删除');
      setDeletingRow(null);
      setDeleteError(null);
      invalidateGeo();
    },
    onError: (e) => {
      const msg = errorMessage(e, '删除失败');
      setDeleteError(msg);
      toast.error(msg);
    },
  });

  // ---- 导入 / 导出 / 重建索引 ----
  const [importOpen, setImportOpen] = useState(false);
  const [impFormat, setImpFormat] = useState<'csv' | 'json'>('csv');
  const [impMode, setImpMode] = useState<'skip' | 'upsert'>('skip');
  const [impContent, setImpContent] = useState('');
  const [impFileName, setImpFileName] = useState('');
  const [impResult, setImpResult] = useState<Rec | null>(null);
  const [impError, setImpError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);

  const openImport = () => {
    setImpFormat('csv');
    setImpMode('skip');
    setImpContent('');
    setImpFileName('');
    setImpResult(null);
    setImpError(null);
    setImportOpen(true);
  };

  const handleImportFile = (file: File | null) => {
    if (!file) return;
    setImpFileName(file.name);
    file.text().then((text) => {
      setImpContent(text);
      setImpResult(null);
      setImpError(null);
    }).catch(() => setImpError('读取文件失败'));
  };

  const handleImport = async () => {
    if (!impContent.trim()) {
      setImpError('请粘贴或选择要导入的文件内容');
      return;
    }
    setImporting(true);
    setImpError(null);
    try {
      const res = await systemOpsApi.importGeoip({ format: impFormat, content: impContent, mode: impMode });
      setImpResult(res);
      toast.success(`导入完成：新增 ${res.created ?? 0}，更新 ${res.updated ?? 0}，跳过 ${res.skipped ?? 0}，失败 ${res.failed ?? 0}`);
      invalidateGeo();
    } catch (e) {
      const msg = errorMessage(e, '导入失败');
      setImpError(msg);
      toast.error(msg);
    } finally {
      setImporting(false);
    }
  };

  const [exporting, setExporting] = useState<string | null>(null);
  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const name = await systemOpsApi.exportGeoip(format);
      toast.success(`已导出归属地记录：${name || `geoip.${format}`}`);
    } catch (e) {
      toast.error(errorMessage(e, '导出失败'));
    } finally {
      setExporting(null);
    }
  };

  const [reloading, setReloading] = useState(false);
  const handleReload = async () => {
    setReloading(true);
    try {
      const res = await systemOpsApi.reloadGeoip();
      toast.success(
        isReleaseEdition
          ? `索引已重建：共 ${res.records ?? 0} 条，耗时 ${res.duration_ms ?? 0} ms`
          : `索引已重建：共 ${res.records ?? 0} 条（演示 ${res.demo_records ?? 0} 条），耗时 ${res.duration_ms ?? 0} ms`,
      );
    } catch (e) {
      toast.error(errorMessage(e, '重建索引失败'));
    } finally {
      setReloading(false);
    }
  };

  // ---- IP 归属地查询 ----
  const [lookupIp, setLookupIp] = useState('');
  const [lookupResult, setLookupResult] = useState<Rec | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookingUp, setLookingUp] = useState(false);
  const handleLookup = async () => {
    const ip = lookupIp.trim();
    if (!ip) {
      setLookupError('请输入要查询的 IP 地址');
      return;
    }
    setLookingUp(true);
    setLookupError(null);
    setLookupResult(null);
    try {
      const res = await systemOpsApi.lookupGeoip(ip);
      setLookupResult(res);
    } catch (e) {
      setLookupError(errorMessage(e, '查询失败'));
    } finally {
      setLookingUp(false);
    }
  };

  const sortHandler = list.makeSortHandler(SORT_FIELDS);

  const columns = useMemo<DataTableColumn<GeoRow>[]>(() => [
    {
      id: 'cidr',
      header: 'CIDR 网段',
      sortable: true,
      cell: (row) => <span className="font-mono text-cyan-300">{row.cidr}</span>,
    },
    {
      id: 'country_code',
      header: '国家/地区',
      sortable: true,
      cell: (row) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Tag tone="cyan">{row.country_code}</Tag>
            <span className="truncate text-ink-1">{row.country_name || '—'}</span>
          </div>
        </div>
      ),
    },
    {
      id: 'region',
      header: '省州 / 城市',
      cell: (row) => (
        <span className="text-ink-2">{[row.region, row.city].filter(Boolean).join(' · ') || '—'}</span>
      ),
    },
    {
      id: 'coords',
      header: '经纬度',
      cell: (row) => (
        <span className="font-mono text-small text-ink-2">
          {row.latitude !== null && row.latitude !== undefined && row.longitude !== null && row.longitude !== undefined
            ? `${Number(row.latitude).toFixed(2)}, ${Number(row.longitude).toFixed(2)}`
            : '未定位'}
        </span>
      ),
    },
    {
      id: 'asn',
      header: 'ASN / 组织',
      sortable: true,
      cell: (row) => (
        <div className="min-w-0 max-w-[240px]">
          {row.asn ? <div className="font-mono text-small text-ink-2">{row.asn}</div> : null}
          <div className="truncate text-small text-ink-3" title={row.as_org ?? ''}>{row.as_org || (row.asn ? '—' : '—')}</div>
        </div>
      ),
    },
    {
      id: 'source',
      header: '来源 / 标记',
      cell: (row) => (
        <div className="flex flex-wrap items-center gap-1">
          <Tag tone="neutral">{row.source || 'manual'}</Tag>
          {!isReleaseEdition && row.is_demo ? <Tag tone="gold">演示</Tag> : null}
        </div>
      ),
    },
    {
      id: 'updated_at',
      header: '更新时间',
      sortable: true,
      cell: (row) => (
        <span className="whitespace-nowrap text-small text-ink-3" title={row.updated_at ?? ''}>
          {row.updated_at || row.created_at ? formatDateTime(row.updated_at || row.created_at) : '—'}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '操作',
      align: 'right',
      cell: (row) => (
        <div className="flex items-center justify-end gap-1">
          <Button
            variant="ghost"
            size="sm"
            icon={<Pencil size={13} />}
            disabled={!isAdmin}
            title={isAdmin ? '编辑记录' : '编辑记录需要管理员权限'}
            onClick={() => openEdit(row)}
          >
            编辑
          </Button>
          <Button
            variant="ghost"
            size="sm"
            icon={<Trash2 size={13} />}
            disabled={!isAdmin}
            title={isAdmin ? '删除记录' : '删除记录需要管理员权限'}
            onClick={() => { setDeleteError(null); setDeletingRow(row); }}
          >
            删除
          </Button>
        </div>
      ),
    },
  ], [isAdmin, isReleaseEdition]);

  const pageMatched = rows.filter((r) => r.latitude !== null && r.latitude !== undefined && r.longitude !== null && r.longitude !== undefined).length;
  const sources = new Set(rows.map((r) => r.source || 'manual'));
  const activeCount = list.activeCount;

  return (
    <div className="flex flex-col gap-4" data-testid="system-geoip-tab">
      <div className={`grid grid-cols-2 gap-3 ${isReleaseEdition ? 'lg:grid-cols-3' : 'lg:grid-cols-4'}`}>
        <StatCard label="手工/导入记录" value={formatNumber(total)} unit="条" icon={<Globe2 size={18} />} tone="cyan" hint="仅本地数据库中的覆盖记录；内置/升级数据集单独生效" loading={listQ.isLoading} />
        {!isReleaseEdition ? (
          <StatCard label="演示数据记录" value={formatNumber(demoTotal)} unit="条" tone="gold" hint="标记为演示的合成归属数据" loading={demoQ.isLoading} />
        ) : null}
        <StatCard label="当前页已定位" value={`${pageMatched} / ${rows.length}`} tone="ok" hint="包含经纬度的记录数" loading={listQ.isLoading} />
        <StatCard label="当前页来源数" value={formatNumber(sources.size)} tone="neutral" hint="按来源字段去重" loading={listQ.isLoading} />
      </div>

      <GeoipUpgradeSection />

      <SectionCard title="IP 归属地查询" description="查询指定 IP 命中的网段与归属信息；索引变更后会自动按指纹刷新" padding="md">
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={lookupIp}
              onChange={(e) => { setLookupIp(e.target.value); setLookupError(null); }}
              onKeyDown={(e) => { if (e.key === 'Enter') void handleLookup(); }}
              placeholder="输入 IPv4 / IPv6 地址，例如 8.8.8.8"
              className="max-w-[320px]"
              aria-label="要查询归属地的 IP 地址"
            />
            <Button variant="primary" size="sm" icon={<Search size={14} />} loading={lookingUp} onClick={() => void handleLookup()}>
              查询
            </Button>
          </div>
          {lookupError ? <div role="alert" className="text-small text-cinnabar-400">{lookupError}</div> : null}
          {lookupResult ? (
            lookupResult.matched ? (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 rounded-lg border border-line-2 bg-bg-2 px-3 py-2.5 text-small" data-testid="geoip-lookup-result">
                <span className="font-mono text-ink-1">{String(lookupResult.ip)}</span>
                <Tag tone="ok">已命中</Tag>
                <span className="text-ink-2">{[lookupResult.country_code, lookupResult.country_name].filter(Boolean).join(' · ') || '—'}</span>
                <span className="text-ink-3">{[lookupResult.region, lookupResult.city].filter(Boolean).join(' / ') || '—'}</span>
                <span className="font-mono text-ink-3">网段 {String(lookupResult.cidr ?? '—')}</span>
                {lookupResult.latitude != null && lookupResult.longitude != null ? (
                  <span className="font-mono text-ink-3">{Number(lookupResult.latitude).toFixed(2)}, {Number(lookupResult.longitude).toFixed(2)}</span>
                ) : null}
                {lookupResult.asn || lookupResult.as_org ? (
                  <span className="text-ink-3">{[lookupResult.asn, lookupResult.as_org].filter(Boolean).join(' · ')}</span>
                ) : null}
                {!isReleaseEdition && lookupResult.is_demo ? <Tag tone="gold">演示数据</Tag> : null}
                {lookupResult.source ? (
                  <Tag tone={lookupResult.source === 'builtin' ? 'cyan' : lookupResult.source === 'upgrade' ? 'gold' : 'neutral'}>
                    {lookupResult.source === 'builtin'
                      ? '内置离线库'
                      : lookupResult.source === 'upgrade'
                        ? '联网升级数据集'
                        : lookupResult.source === 'database'
                          ? '本地数据库记录'
                          : String(lookupResult.source)}
                  </Tag>
                ) : null}
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line-2 bg-bg-2 px-3 py-2.5 text-small text-ink-2" data-testid="geoip-lookup-result">
                <span className="font-mono text-ink-1">{String(lookupResult.ip)}</span>
                <Tag tone="neutral">未命中</Tag>
                <span className="text-ink-3">当前 GeoIP 索引中没有匹配的网段。</span>
              </div>
            )
          ) : null}
        </div>
      </SectionCard>

      {!isAdmin ? <Banner tone="readonly">只读账号可查询与查看归属地记录；新增、编辑、删除、导入、导出与重建索引需要管理员权限。</Banner> : null}

      <SectionCard
        title="手工/导入归属地记录"
        description="仅保存手工新增或导入的覆盖记录（可留空）；内置或联网升级 GeoIP 数据集在上方展示并自动生效，不写入本表"
        padding="none"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="ghost" size="sm" icon={<RefreshCw size={14} className={listQ.isFetching ? 'animate-spin' : ''} />} onClick={() => { void listQ.refetch(); if (!isReleaseEdition) void demoQ.refetch(); }} disabled={listQ.isFetching}>
              刷新
            </Button>
            <RoleButton minRole="admin" variant="secondary" size="sm" icon={<Upload size={14} />} deniedTip="导入归属地记录需要管理员权限" onClick={openImport}>导入</RoleButton>
            <RoleButton minRole="admin" variant="secondary" size="sm" icon={<Download size={14} />} loading={exporting === 'csv'} deniedTip="导出归属地记录需要管理员权限" onClick={() => void handleExport('csv')}>导出 CSV</RoleButton>
            <RoleButton minRole="admin" variant="secondary" size="sm" icon={<Download size={14} />} loading={exporting === 'json'} deniedTip="导出归属地记录需要管理员权限" onClick={() => void handleExport('json')}>导出 JSON</RoleButton>
            <RoleButton minRole="admin" variant="secondary" size="sm" icon={<RefreshCw size={14} />} loading={reloading} deniedTip="重建索引需要管理员权限" onClick={() => void handleReload()}>重建索引</RoleButton>
            <RoleButton minRole="admin" variant="primary" size="sm" icon={<Plus size={14} />} deniedTip="新增归属地记录需要管理员权限" onClick={openCreate}>新增记录</RoleButton>
          </div>
        }
      >
        <BatchDeleteBar count={batch.count} entityLabel="归属地记录" minRole="admin" busy={batch.busy} deniedTip="批量删除归属地记录需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <div className="flex flex-col gap-3 border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput
              value={list.filters.q}
              onChange={(v) => list.setFilter('q', v)}
              placeholder="搜索 CIDR / 国家 / 城市 / ASN / 组织…"
              className="w-[260px]"
            />
            <Input
              value={list.filters.country_code}
              onChange={(e) => list.setFilter('country_code', e.target.value.toUpperCase())}
              placeholder="国家代码（如 CN / US）"
              className="w-[170px]"
              maxLength={2}
              aria-label="按国家代码筛选"
            />
            {!isReleaseEdition ? (
              <Select
                value={list.filters.is_demo}
                onChange={(e) => list.setFilter('is_demo', e.target.value)}
                className="w-[140px]"
                aria-label="按演示数据筛选"
              >
                <option value="">全部数据</option>
                <option value="true">仅演示数据</option>
                <option value="false">仅真实数据</option>
              </Select>
            ) : null}
            <Input
              value={list.filters.source}
              onChange={(e) => list.setFilter('source', e.target.value)}
              placeholder={isReleaseEdition ? '来源（manual / csv / …）' : '来源（demo / manual / …）'}
              className="w-[200px]"
              aria-label="按来源筛选"
            />
            {activeCount > 0 ? (
              <Button variant="ghost" size="sm" onClick={list.reset}>清除筛选（{activeCount}）</Button>
            ) : null}
          </div>
        </div>
        {listQ.isError ? (
          <div className="px-4 py-4">
            <OpsErrorBanner error={listQ.error} title="加载归属地记录失败" onRetry={() => void listQ.refetch()} />
          </div>
        ) : (
          <DataTable
            columns={columns}
            data={rows}
            rowKey={(row) => String(row.id)}
            selectedKeys={batch.selected}
            onSelectionChange={batch.setSelected}
            loading={listQ.isLoading}
            sorting={list.sorting}
            onSortingChange={(next) => { if (next.length === 0) { list.setSort('cidr'); return; } sortHandler(next); }}
            serverPagination={{
              page: list.page,
              pageSize: list.pageSize,
              total,
              onPageChange: list.setPage,
              onPageSizeChange: list.setPageSize,
            }}
            emptyTitle="暂无手工/导入归属地记录"
            emptyDescription="内置或联网升级 GeoIP 数据集仍会正常生效并用于地理态势落点；本表仅用于手工覆盖特定网段。可在上方查看当前生效数据集，或通过「新增记录」「导入」维护覆盖记录。"
            emptyAction={isAdmin ? <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新增记录</Button> : undefined}
          />
        )}
      </SectionCard>

      <Modal
        open={formOpen}
        onOpenChange={closeForm}
        title={editing ? `编辑归属地记录 #${editing.id}` : '新增归属地记录'}
        description="CIDR 网段唯一；国家/地区代码为 2 位字母（如 CN）。"
        size="lg"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => closeForm(false)} disabled={saving}>取消</Button>
            <Button variant="primary" loading={saving} icon={<Plus size={14} />} onClick={() => void handleSave()}>
              {editing ? '保存修改' : '创建记录'}
            </Button>
          </div>
        }
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="CIDR 网段" required error={formErrors.cidr || null}>
            <Input
              value={form.cidr}
              onChange={(e) => setField('cidr', e.target.value)}
              placeholder="例如 203.0.113.0/24"
              invalid={Boolean(formErrors.cidr)}
            />
          </Field>
          <Field label="国家/地区代码" required error={formErrors.country_code || null} hint="ISO 3166-1 两位字母代码">
            <Input
              value={form.country_code}
              onChange={(e) => setField('country_code', e.target.value.toUpperCase())}
              placeholder="例如 CN"
              maxLength={2}
              invalid={Boolean(formErrors.country_code)}
            />
          </Field>
          <Field label="国家/地区名称">
            <Input value={form.country_name} onChange={(e) => setField('country_name', e.target.value)} placeholder="例如 中国" />
          </Field>
          <Field label="省 / 州">
            <Input value={form.region} onChange={(e) => setField('region', e.target.value)} placeholder="例如 北京" />
          </Field>
          <Field label="城市">
            <Input value={form.city} onChange={(e) => setField('city', e.target.value)} placeholder="例如 北京" />
          </Field>
          <Field label="来源">
            <Input value={form.source} onChange={(e) => setField('source', e.target.value)} placeholder="留空默认 manual" />
          </Field>
          <Field label="纬度" error={formErrors.latitude || null} hint="-90 ~ 90，可留空">
            <Input value={form.latitude} onChange={(e) => setField('latitude', e.target.value)} placeholder="例如 39.9042" invalid={Boolean(formErrors.latitude)} />
          </Field>
          <Field label="经度" error={formErrors.longitude || null} hint="-180 ~ 180，可留空">
            <Input value={form.longitude} onChange={(e) => setField('longitude', e.target.value)} placeholder="例如 116.4074" invalid={Boolean(formErrors.longitude)} />
          </Field>
          <Field label="ASN" error={formErrors.asn || null}>
            <Input value={form.asn} onChange={(e) => setField('asn', e.target.value)} placeholder="例如 AS4134" />
          </Field>
          <Field label="自治系统组织（AS Org）">
            <Input value={form.as_org} onChange={(e) => setField('as_org', e.target.value)} placeholder="例如 CHINANET-BACKBONE" />
          </Field>
          {!isReleaseEdition ? (
            <Field label="演示数据" hint="标记后将在地图等界面显示为演示/合成数据">
              <div className="flex h-8 items-center">
                <Switch checked={form.is_demo} onCheckedChange={(v) => setField('is_demo', v)} aria-label="标记为演示数据" />
              </div>
            </Field>
          ) : null}
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingRow)}
        onOpenChange={(open) => { if (!open && !del.isPending) { setDeletingRow(null); setDeleteError(null); } }}
        title="确认删除归属地记录？"
        target={deletingRow?.cidr ?? ''}
        impact="删除后该网段的归属地查询将不再命中；若该记录已被删除，重建索引后生效。"
        confirmLabel="删除记录"
        tone="danger"
        loading={del.isPending}
        error={deleteError}
        onConfirm={() => { if (deletingRow) del.mutate(deletingRow.id); }}
      />

      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 条归属地记录？`}
        target={`已选 ${batch.count} 条记录`}
        confirmLabel="批量删除记录"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
        impact="删除后这些网段的归属地查询将不再命中；若记录已被删除，重建索引后生效。"
      />

      <Modal
        open={importOpen}
        onOpenChange={(open) => { if (!open) { setImportOpen(false); setImpResult(null); setImpError(null); } }}
        title="导入 GeoIP 归属地记录"
        description="支持 CSV 与 JSON 内容，单次内容不超过 5MB；解析失败的行会跳过并返回明细。"
        size="lg"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setImportOpen(false)} disabled={importing}>关闭</Button>
            <Button variant="primary" icon={<Upload size={14} />} loading={importing} onClick={() => void handleImport()}>开始导入</Button>
          </div>
        }
      >
        <div className="flex flex-col gap-3">
          <Banner tone="info">
            CSV 表头必须包含 cidr,country_code；JSON 必须为对象数组。已有 CIDR 可按「跳过」保留或「覆盖更新」替换。
          </Banner>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="导入格式">
              <Select value={impFormat} onChange={(e) => { setImpFormat(e.target.value === 'json' ? 'json' : 'csv'); setImpResult(null); }} aria-label="导入格式">
                <option value="csv">CSV（表头 cidr,country_code,…）</option>
                <option value="json">JSON（对象数组）</option>
              </Select>
            </Field>
            <Field label="已存在记录处理">
              <Select value={impMode} onChange={(e) => { setImpMode(e.target.value === 'upsert' ? 'upsert' : 'skip'); setImpResult(null); }} aria-label="已存在记录处理方式">
                <option value="skip">跳过（skip）</option>
                <option value="upsert">覆盖更新（upsert）</option>
              </Select>
            </Field>
          </div>
          <Field label="选择文件" hint={impFileName ? `已读取文件：${impFileName}` : '可直接选择本地 .csv / .json 文件，或粘贴内容'} extra={
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-small text-cyan-300 hover:text-cyan-200">
              <Upload size={13} />选择文件
              <input
                type="file"
                accept=".csv,.json,text/csv,application/json"
                className="sr-only"
                onChange={(e) => handleImportFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
              />
            </label>
          }>
            <Textarea
              rows={7}
              value={impContent}
              onChange={(e) => { setImpContent(e.target.value); setImpResult(null); setImpError(null); }}
              placeholder={impFormat === 'csv' ? 'cidr,country_code,country_name,country,region,city,latitude,longitude,asn,as_org\n203.0.113.0/24,CN,中国,北京,北京,39.9042,116.4074,AS4134' : '[{"cidr":"203.0.113.0/24","country_code":"CN","country_name":"中国"}]'}
              className="font-mono text-small"
              spellCheck={false}
            />
          </Field>
          {impError ? <div role="alert" className="text-small text-cinnabar-400">{impError}</div> : null}
          {impResult ? (
            <div className="flex flex-col gap-2 rounded-lg border border-line-2 bg-bg-2 p-3" data-testid="geoip-import-result">
              <div className="flex flex-wrap items-center gap-2 text-small">
                <span className="font-medium text-ink-1">导入完成</span>
                <Tag tone="neutral">共 {formatNumber(impResult.total)} 条</Tag>
                <Tag tone="ok">新增 {formatNumber(impResult.created)}</Tag>
                <Tag tone="cyan">更新 {formatNumber(impResult.updated)}</Tag>
                <Tag tone="neutral">跳过 {formatNumber(impResult.skipped)}</Tag>
                <Tag tone={Number(impResult.failed) > 0 ? 'cinnabar' : 'neutral'}>失败 {formatNumber(impResult.failed)}</Tag>
              </div>
              {Array.isArray(impResult.errors) && impResult.errors.length > 0 ? (
                <div className="max-h-[180px] overflow-auto rounded-md border border-line-1">
                  <table className="w-full text-small">
                    <thead>
                      <tr className="border-b border-line-1 text-left text-ink-3">
                        <th className="px-2.5 py-1.5 font-medium">行号</th>
                        <th className="px-2.5 py-1.5 font-medium">原因</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(impResult.errors as Rec[]).map((err, idx) => (
                        <tr key={idx} className="border-b border-line-1 last:border-b-0">
                          <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-ink-3">第 {String(err.line ?? '—')} 行</td>
                          <td className="px-2.5 py-1.5 text-ink-2">{String(err.message ?? '')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </Modal>
    </div>
  );
}
