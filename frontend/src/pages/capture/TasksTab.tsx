// 采集任务：任务列表、新建/编辑任务、PCAP 回放与启停控制
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CirclePause, CirclePlay, Pencil, Plus, RefreshCw, RotateCcw, Square, Trash2, Upload } from 'lucide-react';
import {
  Banner, Button, Checkbox, CodeBlock, ConfirmDialog, DataTable, DescriptionList, Drawer, Input, Modal, Select, Tag,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { captureApi, type CaptureInterface, type CaptureTask, type PcapFile, type RestartPolicy, type TaskCreateBody, type TaskUpdateBody } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatRelativeTime } from '@/lib/format';
import { asArray } from '@/lib/arrays';
import { useIsReleaseEdition } from '@/lib/edition';
import { toast } from '@/stores/toast';
import {
  RESTART_POLICY_LABEL,
  RESTART_POLICY_TONE,
  TASK_MODE_LABEL,
  TASK_STATUS_LABEL,
  TASK_STATUS_TONE,
  defaultRestartPolicy,
  extractTaskFieldErrors,
  isTaskActiveStatus,
  normalizeRestartPolicy,
  restartPolicyLabel,
  restartPolicyShort,
  taskProgressText,
} from './captureUtils';

interface TaskFilters { status: string; mode: string; q: string; page: number; pageSize: number; }
const DEFAULT_FILTERS: TaskFilters = { status: '', mode: '', q: '', page: 1, pageSize: 20 };

type CreateFormState = {
  name: string;
  mode: 'live' | 'replay' | 'demo';
  interface: string;
  pcap_file_id: string;
  pcap_path: string;
  bpf_filter: string;
  replay_speed: string;
  packet_limit: string;
  duration_seconds: string;
  auto_start: boolean;
  restart_policy: '' | RestartPolicy;
};

const EMPTY_CREATE: CreateFormState = {
  name: '', mode: 'demo', interface: '', pcap_file_id: '', pcap_path: '',
  bpf_filter: '', replay_speed: '1', packet_limit: '', duration_seconds: '', auto_start: true, restart_policy: '',
};

function FieldError({ message, testId }: { message?: string; testId?: string }) {
  if (!message) return null;
  return <p className="mt-1 text-caption text-cinnabar" role="alert" data-testid={testId}>{message}</p>;
}

export interface TasksTabProps {
  onGoInterfaces: () => void;
  onGoPcaps: () => void;
  /** 由采集健康面板等外部触发的「新建任务」信号（递增整数） */
  createSignal?: number;
  onCreateSignalHandled?: () => void;
}

export function TasksTab({ onGoInterfaces, onGoPcaps, createSignal, onCreateSignalHandled }: TasksTabProps) {
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const { canWrite } = useOpsRole();
  const [filters, setFilters] = useState<TaskFilters>(DEFAULT_FILTERS);
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateFormState>(EMPTY_CREATE);
  const [createErrors, setCreateErrors] = useState<Record<string, string>>({});
  const [replayOpen, setReplayOpen] = useState(false);
  const [replayPcapId, setReplayPcapId] = useState('');
  const [replayForm, setReplayForm] = useState({ speed: '1', loop: false, packet_limit: '', name: '' });
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<CaptureTask | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => captureApi.batchDeleteTasks(ids),
    onDeleted: () => {
      if (deleteTarget) setDeleteTarget(null);
      if (detailId !== null && batch.selected.has(String(detailId))) setDetailId(null);
      refreshAll();
    },
    entityLabel: '采集任务',
  });
  const [detailId, setDetailId] = useState<number | null>(null);
  const [editOpen, setEditOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<CaptureTask | null>(null);
  const [editForm, setEditForm] = useState<{ name: string; restart_policy: RestartPolicy }>({ name: '', restart_policy: 'none' });
  const [editErrors, setEditErrors] = useState<Record<string, string>>({});
  const [editError, setEditError] = useState<string | null>(null);
  const [editSaving, setEditSaving] = useState(false);

  const query = useMemo(() => ({
    page: filters.page, page_size: filters.pageSize, sort: '-created_at',
    ...(filters.status ? { status: filters.status } : {}),
    ...(filters.mode ? { mode: filters.mode } : {}),
    ...(filters.q.trim() ? { q: filters.q.trim() } : {}),
  }), [filters]);
  const tasksQuery = useQuery({
    queryKey: ['ops', 'capture', 'tasks', query],
    queryFn: () => captureApi.tasks(query),
    refetchInterval: 5_000,
    placeholderData: (prev) => prev,
  });
  const rows: CaptureTask[] = Array.isArray(tasksQuery.data?.items) ? tasksQuery.data.items : [];
  const total = tasksQuery.data?.total ?? 0;
  const interfacesQ = useQuery({ queryKey: ['ops', 'capture', 'interfaces'], queryFn: () => captureApi.interfaces(), staleTime: 60_000 });
  const interfaces = asArray<CaptureInterface>(interfacesQ.data?.items);
  const pcapsQ = useQuery({ queryKey: ['ops', 'capture', 'pcaps', 'options'], queryFn: () => captureApi.pcaps({ page: 1, page_size: 100 }), staleTime: 30_000 });
  const pcaps = asArray<PcapFile>(pcapsQ.data?.items);
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'task', detailId], queryFn: () => captureApi.task(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;

  const refreshAll = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'capture'] });
  };

  const patchFilter = (patch: Partial<TaskFilters>) => setFilters((f) => ({ ...f, ...patch, page: patch.page ?? 1 }));

  const runTaskAction = async (task: CaptureTask, action: 'start' | 'pause' | 'resume' | 'stop') => {
    const key = `${task.id}:${action}`;
    setBusyKey(key);
    try {
      const fn = action === 'start' ? captureApi.startTask : action === 'pause' ? captureApi.pauseTask : action === 'resume' ? captureApi.resumeTask : captureApi.stopTask;
      await fn(task.id);
      toast.success(`任务「${task.name}」${{ start: '已启动', pause: '已暂停', resume: '已恢复', stop: '已停止' }[action]}`);
      refreshAll();
    } catch (e) {
      toast.error(errorMessage(e, '任务操作失败'));
    } finally {
      setBusyKey(null);
    }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setBusyKey(`del:${deleteTarget.id}`);
    try {
      await captureApi.deleteTask(deleteTarget.id);
      toast.success(`任务「${deleteTarget.name}」已删除`);
      setDeleteTarget(null);
      if (detailId === deleteTarget.id) setDetailId(null);
      refreshAll();
    } catch (e) {
      toast.error(errorMessage(e, '删除任务失败'));
    } finally {
      setBusyKey(null);
    }
  };

  const openCreate = () => {
    setCreateForm({ ...EMPTY_CREATE, mode: isReleaseEdition ? 'replay' : EMPTY_CREATE.mode });
    setCreateErrors({});
    setFormError(null);
    setCreateOpen(true);
  };
  const openReplay = (pcapId?: number) => {
    setReplayPcapId(pcapId != null ? String(pcapId) : (pcaps[0] ? String(pcaps[0].id) : ''));
    setReplayForm({ speed: '1', loop: false, packet_limit: '', name: '' });
    setFormError(null);
    setReplayOpen(true);
  };

  useEffect(() => {
    if (createSignal && createSignal > 0) {
      openCreate();
      onCreateSignalHandled?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [createSignal]);

  const patchCreate = (patch: Partial<CreateFormState>) => {
    setCreateForm((f) => ({ ...f, ...patch }));
    setCreateErrors((prev) => {
      const keys = Object.keys(patch);
      if (!keys.some((k) => prev[k])) return prev;
      const next = { ...prev };
      for (const k of keys) delete next[k];
      return next;
    });
  };

  const submitCreate = async () => {
    const name = createForm.name.trim();
    const errs: Record<string, string> = {};
    if (!name) errs.name = '请填写任务名称';
    if (createForm.mode === 'live' && !createForm.interface) errs.interface = '实时采集需要选择一个网卡接口';
    if (createForm.mode === 'replay' && !createForm.pcap_file_id && !createForm.pcap_path.trim()) {
      errs.pcap = 'PCAP 回放需要选择 PCAP 文件或填写服务器路径';
    }
    let packetLimit: number | undefined;
    if (createForm.packet_limit.trim()) {
      const n = Number(createForm.packet_limit);
      if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1) errs.packet_limit = '包数上限需为正整数（≥1），留空表示不限制';
      else packetLimit = n;
    }
    let duration: number | undefined;
    if (createForm.duration_seconds.trim()) {
      const n = Number(createForm.duration_seconds);
      if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1) errs.duration_seconds = '时长上限需为正整数秒（≥1），留空表示不限制';
      else duration = n;
    }
    let replaySpeed: number | undefined;
    if (createForm.mode === 'replay' && createForm.replay_speed.trim()) {
      const n = Number(createForm.replay_speed);
      if (!Number.isFinite(n) || n < 0.1 || n > 100) errs.replay_speed = '回放倍速需在 0.1 – 100 之间';
      else replaySpeed = n;
    }
    if (Object.keys(errs).length > 0) {
      setCreateErrors(errs);
      setFormError(Object.values(errs)[0] ?? '请检查表单');
      return;
    }
    const body: TaskCreateBody = { name, mode: createForm.mode, auto_start: createForm.auto_start };
    if (createForm.mode === 'live' && createForm.interface) body.interface = createForm.interface;
    if (createForm.bpf_filter.trim()) body.bpf_filter = createForm.bpf_filter.trim();
    if (createForm.mode === 'replay') {
      if (createForm.pcap_file_id) body.pcap_file_id = Number(createForm.pcap_file_id);
      if (createForm.pcap_path.trim()) body.pcap_path = createForm.pcap_path.trim();
      if (replaySpeed != null) body.replay_speed = replaySpeed;
    }
    if (packetLimit != null) body.packet_limit = packetLimit;
    if (duration != null) body.duration_seconds = duration;
    if (createForm.mode === 'live' && createForm.restart_policy) body.restart_policy = createForm.restart_policy;
    setSaving(true); setFormError(null); setCreateErrors({});
    try {
      const task = await captureApi.createTask(body);
      toast.success(`采集任务「${task.name}」已创建${task.status === 'running' ? '并启动' : ''}`);
      setCreateOpen(false);
      refreshAll();
    } catch (e) {
      setCreateErrors(extractTaskFieldErrors(e));
      setFormError(errorMessage(e, '创建任务失败'));
    } finally { setSaving(false); }
  };

  const submitReplay = async () => {
    const pcapId = replayPcapId ? Number(replayPcapId) : NaN;
    if (!Number.isFinite(pcapId)) { setFormError('请选择要回放的 PCAP 文件'); return; }
    const speed = Number(replayForm.speed || '1');
    if (!Number.isFinite(speed) || speed <= 0 || speed > 100) { setFormError('回放倍速需在 0.1 – 100 之间'); return; }
    let packetLimit: number | undefined;
    if (replayForm.packet_limit.trim()) {
      const n = Number(replayForm.packet_limit);
      if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1) { setFormError('包数上限需为正整数（≥1），留空表示不限制'); return; }
      packetLimit = n;
    }
    setSaving(true); setFormError(null);
    try {
      const task = await captureApi.replay({
        pcap_file_id: pcapId, speed, loop: replayForm.loop,
        ...(packetLimit != null ? { packet_limit: packetLimit } : {}),
        ...(replayForm.name.trim() ? { name: replayForm.name.trim() } : {}),
      });
      toast.success(`PCAP 回放任务「${task.name}」已创建`);
      setReplayOpen(false);
      refreshAll();
    } catch (e) {
      setFormError(errorMessage(e, '创建回放任务失败'));
    } finally { setSaving(false); }
  };

  const openEdit = useCallback((task: CaptureTask) => {
    setEditTarget(task);
    setEditForm({ name: task.name ?? '', restart_policy: normalizeRestartPolicy(task.restart_policy) });
    setEditErrors({});
    setEditError(null);
    setEditOpen(true);
  }, []);

  const editActive = editTarget ? isTaskActiveStatus(editTarget.status) : false;

  const submitEdit = async () => {
    if (!editTarget) return;
    const fields: TaskUpdateBody = {};
    const errs: Record<string, string> = {};
    const targetPolicy = normalizeRestartPolicy(editTarget.restart_policy);
    if (!editActive) {
      const name = editForm.name.trim();
      if (!name) errs.name = '任务名称不能为空';
      else if (name !== editTarget.name) fields.name = name;
    }
    if (editForm.restart_policy !== targetPolicy) fields.restart_policy = editForm.restart_policy;
    if (Object.keys(errs).length > 0) {
      setEditErrors(errs);
      setEditError(Object.values(errs)[0] ?? '请检查表单');
      return;
    }
    if (Object.keys(fields).length === 0) {
      setEditError(editActive ? '当前为活动任务，仅可修改重启恢复策略；未检测到改动。' : '没有需要保存的修改');
      return;
    }
    setEditSaving(true); setEditError(null); setEditErrors({});
    try {
      await captureApi.updateTask(editTarget.id, fields);
      toast.success(`采集任务「${fields.name ?? editTarget.name}」已更新`);
      setEditOpen(false);
      refreshAll();
    } catch (e) {
      setEditErrors(extractTaskFieldErrors(e));
      setEditError(errorMessage(e, '更新任务失败'));
    } finally { setEditSaving(false); }
  };

  const columns = useMemo<DataTableColumn<CaptureTask>[]>(() => [
    {
      id: 'name', header: '任务', width: 230,
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1" title={r.name}>{r.name}</span>{r.is_simulated ? <Tag tone="purple">模拟</Tag> : null}</div>
          <div className="truncate text-[11px] text-ink-3">#{r.id} · {isReleaseEdition && r.mode === 'demo' ? '内置回放' : TASK_MODE_LABEL[r.mode] ?? r.mode}{r.created_by ? ` · ${r.created_by}` : ''}</div>
        </div>
      ),
    },
    { id: 'interface', header: '接口 / 过滤器', width: 160, cell: (r) => (<div className="min-w-0"><div className="truncate font-mono text-[12px] text-ink-2">{r.interface || (r.mode === 'replay' ? (r.pcap_path ? String(r.pcap_path).split('/').pop() : '回放') : '—')}</div><div className="truncate font-mono text-[11px] text-ink-3">{r.bpf_filter || '无 BPF 过滤'}</div></div>) },
    {
      id: 'status', header: '状态 / 恢复策略', width: 136,
      cell: (r) => {
        const active = isTaskActiveStatus(r.status);
        return (
          <div className="space-y-1">
            <Tag tone={TASK_STATUS_TONE[r.status] ?? 'neutral'}>{TASK_STATUS_LABEL[r.status] ?? r.status}</Tag>
            <div className="flex items-center gap-1 text-[11px] text-ink-3" title={restartPolicyLabel(r.restart_policy)}>
              <Tag tone={RESTART_POLICY_TONE[normalizeRestartPolicy(r.restart_policy)] ?? 'outline'}>{restartPolicyShort(r.restart_policy)}</Tag>
              {active ? <span className="text-ink-4">仅可改策略</span> : null}
            </div>
          </div>
        );
      },
    },
    {
      id: 'progress', header: '抓包 / 解析', width: 170,
      cell: (r) => (
        <div className="text-[12px]">
          <div className="text-ink-2"><span className="font-mono">{taskProgressText(r)}</span> 包 · <span className="font-mono">{formatBytes(r.bytes_captured ?? 0)}</span></div>
          <div className="text-[11px] text-ink-3">会话 {Number(r.flows_parsed ?? 0)} · 告警 {Number(r.alerts_generated ?? 0)}{r.last_error ? ' · 有错误' : ''}</div>
        </div>
      ),
    },
    { id: 'time', header: '启动 / 停止', width: 170, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{r.started_at ? formatDateTime(r.started_at) : '尚未启动'}</div><div className="text-[11px] text-ink-3">{r.stopped_at ? `停止 ${formatDateTime(r.stopped_at)}` : r.created_at ? `创建 ${formatRelativeTime(r.created_at)}` : '—'}</div></div>) },
    {
      id: 'actions', header: '操作', width: 240,
      cell: (r) => (
        <div className="flex flex-wrap items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)} aria-label={`编辑任务 ${r.name}`}>编辑</RoleButton>
          {r.status === 'pending' || r.status === 'stopped' ? (
            <RoleButton size="sm" variant="secondary" icon={<CirclePlay size={13} />} loading={busyKey === `${r.id}:start`} onClick={() => void runTaskAction(r, 'start')}>启动</RoleButton>
          ) : null}
          {r.status === 'running' ? (
            <RoleButton size="sm" variant="secondary" icon={<CirclePause size={13} />} loading={busyKey === `${r.id}:pause`} onClick={() => void runTaskAction(r, 'pause')}>暂停</RoleButton>
          ) : null}
          {r.status === 'paused' ? (
            <RoleButton size="sm" variant="secondary" icon={<RotateCcw size={13} />} loading={busyKey === `${r.id}:resume`} onClick={() => void runTaskAction(r, 'resume')}>恢复</RoleButton>
          ) : null}
          {r.status === 'running' || r.status === 'paused' ? (
            <RoleButton size="sm" variant="secondary" icon={<Square size={13} />} loading={busyKey === `${r.id}:stop`} onClick={() => void runTaskAction(r, 'stop')}>停止</RoleButton>
          ) : null}
          <RoleButton size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)} aria-label={`删除任务 ${r.name}`}>删除</RoleButton>
        </div>
      ),
    },
  ], [busyKey, openEdit, isReleaseEdition]);

  const filterCount = [filters.status, filters.mode, filters.q.trim()].filter(Boolean).length;
  const createDefaultPolicy = defaultRestartPolicy(createForm.mode, createForm.auto_start);

  return (
    <div className="space-y-4" data-testid="capture-tasks-tab">
      {tasksQuery.error ? <OpsErrorBanner error={tasksQuery.error} onRetry={() => void tasksQuery.refetch()} title="采集任务加载失败" /> : null}
      {!canWrite ? <Banner tone="readonly">当前角色为只读模式：可查看采集任务与数据，创建、编辑、启停、回放和删除任务需要分析员（analyst）及以上权限。</Banner> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={filters.q} onChange={(v) => patchFilter({ q: v })} placeholder="搜索任务名称…" className="w-56" />
            <Select aria-label="任务状态筛选" className="w-32" value={filters.status} onChange={(e) => patchFilter({ status: e.target.value })}>
              <option value="">全部状态</option>
              {Object.entries(TASK_STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </Select>
            <Select aria-label="任务模式筛选" className="w-36" value={filters.mode} onChange={(e) => patchFilter({ mode: e.target.value })}>
              <option value="">全部模式</option>
              {Object.entries(TASK_MODE_LABEL).filter(([k]) => !isReleaseEdition || k !== 'demo').map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </Select>
            <span className="text-caption text-ink-3">共 {total} 条任务</span>
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={tasksQuery.isFetching} onClick={() => void tasksQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => setFilters(DEFAULT_FILTERS)}>重置筛选</Button> : null}
              <RoleButton size="sm" variant="secondary" icon={<Upload size={13} />} onClick={() => openReplay()}>快速回放 PCAP</RoleButton>
              <RoleButton size="sm" variant="primary" icon={<Plus size={13} />} onClick={openCreate}>新建采集任务</RoleButton>
            </div>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="采集任务" minRole="analyst" busy={batch.busy} deniedTip="批量删除采集任务需要分析员及以上权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={tasksQuery.isLoading} error={tasksQuery.error ? errorMessage(tasksQuery.error, '加载失败') : null} onRetry={() => void tasksQuery.refetch()}
          emptyTitle={filterCount > 0 ? '没有符合条件的采集任务' : '尚未创建采集任务'}
          emptyDescription={filterCount > 0 ? '尝试放宽筛选条件。' : (isReleaseEdition ? '新建采集任务（旁路实时 / PCAP 回放），或前往「PCAP 库」上传样本后快速回放。' : '新建采集任务（旁路实时 / PCAP 回放 / 演示模式），或前往「PCAP 库」上传样本后快速回放。')}
          emptyAction={filterCount > 0 ? undefined : <RoleButton size="sm" variant="primary" icon={<Plus size={13} />} onClick={openCreate}>新建采集任务</RoleButton>}
          serverPagination={{ page: filters.page, pageSize: filters.pageSize, total, onPageChange: (p) => setFilters((f) => ({ ...f, page: p })), onPageSizeChange: (s) => setFilters((f) => ({ ...f, pageSize: s, page: 1 })) }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
        <span>实时（live）采集在非 Linux 或缺少抓包权限时由后端以降级方式处理；{isReleaseEdition ? 'PCAP 回放' : '演示/回放模式'}不依赖外网。</span>
        <Button size="sm" variant="ghost" onClick={onGoInterfaces}>查看采集接口</Button>
        <Button size="sm" variant="ghost" onClick={onGoPcaps}>进入 PCAP 库</Button>
      </div>

      <Modal
        open={createOpen} onOpenChange={setCreateOpen} title="新建采集任务" description="选择采集模式并设置接口、过滤器、限额与恢复策略；auto_start 仅在创建时生效。" size="lg"
        footer={(<><Button size="sm" variant="secondary" onClick={() => setCreateOpen(false)}>取消</Button><Button size="sm" variant="primary" loading={saving} onClick={() => void submitCreate()} data-testid="ct-submit">创建任务</Button></>)}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div>
            <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-name">任务名称 <span className="text-cinnabar">*</span></label>
            <Input id="ct-name" value={createForm.name} onChange={(e) => patchCreate({ name: e.target.value })} placeholder="例如：核心交换机旁路采集" aria-invalid={Boolean(createErrors.name)} />
            <FieldError message={createErrors.name} testId="ct-error-name" />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-mode">采集模式</label>
              <Select id="ct-mode" className="w-full" value={createForm.mode} onChange={(e) => patchCreate({ mode: e.target.value as 'live' | 'replay' | 'demo', restart_policy: '' })}>{!isReleaseEdition ? <option value="demo">演示模式（合成流量）</option> : null}<option value="live">旁路实时采集</option><option value="replay">PCAP 回放</option></Select>
            </div>
            <div>
              <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-iface">网卡接口{createForm.mode === 'live' ? ' *' : ''}</label>
              <Select id="ct-iface" className="w-full" value={createForm.interface} onChange={(e) => patchCreate({ interface: e.target.value })} aria-invalid={Boolean(createErrors.interface)}><option value="">（不指定）</option>{interfaces.map((i) => <option key={i.name} value={i.name}>{i.name}{i.is_capture_candidate ? ' · 推荐' : ''}{!i.is_up ? ' · 未启用' : ''}</option>)}</Select>
              <FieldError message={createErrors.interface} testId="ct-error-interface" />
            </div>
          </div>
          {createForm.mode === 'replay' ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <div><label className="mb-1 block text-caption text-ink-2" htmlFor="ct-pcap">PCAP 文件（已上传）</label><Select id="ct-pcap" className="w-full" value={createForm.pcap_file_id} onChange={(e) => patchCreate({ pcap_file_id: e.target.value })}><option value="">（使用服务器路径）</option>{pcaps.map((p) => <option key={p.id} value={String(p.id)}>#{p.id} {p.filename}</option>)}</Select></div>
              <div><label className="mb-1 block text-caption text-ink-2" htmlFor="ct-pcap-path">或 PCAP 服务器路径</label><Input id="ct-pcap-path" value={createForm.pcap_path} onChange={(e) => patchCreate({ pcap_path: e.target.value })} placeholder="例如 pcap/demo_seed.pcap" /></div>
              <FieldError message={createErrors.pcap ?? createErrors.pcap_path ?? createErrors.pcap_file_id} testId="ct-error-pcap" />
            </div>
          ) : null}
          <div className={createForm.mode === 'replay' ? 'grid gap-3 sm:grid-cols-3' : 'grid gap-3 sm:grid-cols-2'}>
            <div>
              <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-bpf">BPF 过滤器</label>
              <Input id="ct-bpf" value={createForm.bpf_filter} onChange={(e) => patchCreate({ bpf_filter: e.target.value })} placeholder="tcp port 80 或 tcp or udp" aria-invalid={Boolean(createErrors.bpf_filter)} />
              <FieldError message={createErrors.bpf_filter} />
            </div>
            {createForm.mode === 'replay' ? (
              <div>
                <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-snap">回放倍速（0.1 – 100）</label>
                <Input id="ct-snap" type="number" min={0.1} max={100} step={0.1} value={createForm.replay_speed} onChange={(e) => patchCreate({ replay_speed: e.target.value })} aria-invalid={Boolean(createErrors.replay_speed)} />
                <FieldError message={createErrors.replay_speed} />
              </div>
            ) : null}
            <div>
              <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-limit">包数上限</label>
              <Input id="ct-limit" type="number" min={1} value={createForm.packet_limit} onChange={(e) => patchCreate({ packet_limit: e.target.value })} placeholder="留空表示不限制" aria-invalid={Boolean(createErrors.packet_limit)} />
              <FieldError message={createErrors.packet_limit} testId="ct-error-limit" />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-dur">时长上限（秒）</label>
              <Input id="ct-dur" type="number" min={1} value={createForm.duration_seconds} onChange={(e) => patchCreate({ duration_seconds: e.target.value })} placeholder="留空表示不限制" aria-invalid={Boolean(createErrors.duration_seconds)} />
              <FieldError message={createErrors.duration_seconds} testId="ct-error-duration" />
            </div>
            <div className="space-y-2">
              <div>
                <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-restart-policy">重启恢复策略（restart_policy）</label>
                <Select
                  id="ct-restart-policy"
                  className="w-full"
                  value={createForm.restart_policy}
                  disabled={createForm.mode !== 'live'}
                  onChange={(e) => patchCreate({ restart_policy: e.target.value as '' | RestartPolicy })}
                  aria-invalid={Boolean(createErrors.restart_policy)}
                  data-testid="ct-restart-policy"
                >
                  <option value="">跟随默认（当前：{createDefaultPolicy}）</option>
                  <option value="on_boot">随服务启动自动恢复（on_boot）</option>
                  <option value="none">不自动恢复（none）</option>
                </Select>
                <FieldError message={createErrors.restart_policy} testId="ct-error-restart-policy" />
              </div>
              {createForm.mode !== 'live' ? <p className="text-[11px] text-ink-3">仅 live 实时采集支持随服务恢复；回放{isReleaseEdition ? '' : '/演示'}任务固定不自动恢复。</p> : null}
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-line-1 bg-bg-1/50 px-3 py-2">
            <label className="flex items-center gap-2 text-body text-ink-2"><Checkbox checked={createForm.auto_start} onCheckedChange={(v) => patchCreate({ auto_start: v === true })} />创建后立即启动（auto_start，仅创建时生效、不落库）</label>
            <span className="text-caption text-ink-3">未指定 restart_policy 时后端默认：<span className="font-mono">{createDefaultPolicy}</span></span>
          </div>
          <p className="text-[11px] text-ink-3">live 模式仅在具备抓包权限的 Linux 主机可用；其他环境可使用{isReleaseEdition ? '回放' : ' demo 或回放'}模式。BPF 过滤语法由后端校验。任务启动/恢复后后端将恢复策略记为 on_boot，暂停/停止后记为 none。</p>
        </div>
      </Modal>

      <Modal
        open={editOpen} onOpenChange={(o) => { if (!editSaving) setEditOpen(o); }} title={editTarget ? `编辑采集任务 #${editTarget.id}` : '编辑采集任务'}
        description={editActive ? '任务处于活动状态：仅可修改重启恢复策略；名称、接口等需先停止任务后再修改。' : '可修改任务名称与重启恢复策略；其余参数请通过停止后重建或接口调整。'} size="md"
        footer={(<><Button size="sm" variant="secondary" onClick={() => setEditOpen(false)} disabled={editSaving}>取消</Button><Button size="sm" variant="primary" loading={editSaving} onClick={() => void submitEdit()} data-testid="ct-edit-submit">保存修改</Button></>)}
      >
        <div className="space-y-3">
          {editError ? <Banner tone="danger">{editError}</Banner> : null}
          {editActive ? <Banner tone="info">任务当前状态为「{TASK_STATUS_LABEL[editTarget?.status ?? ''] ?? editTarget?.status}」；按后端约束，pending / running / paused 任务只允许修改 <span className="font-mono">restart_policy</span>，修改其他字段会返回 409。</Banner> : null}
          <div>
            <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-edit-name">任务名称</label>
            <Input id="ct-edit-name" data-testid="ct-edit-name" value={editForm.name} disabled={editActive} onChange={(e) => { setEditForm((f) => ({ ...f, name: e.target.value })); setEditErrors((prev) => { if (!prev.name) return prev; const n = { ...prev }; delete n.name; return n; }); }} aria-invalid={Boolean(editErrors.name)} />
            <FieldError message={editErrors.name} testId="ct-edit-error-name" />
            {editActive ? <p className="mt-1 text-caption text-ink-3">活动任务不能改名；请先停止任务。</p> : null}
          </div>
          <div>
            <label className="mb-1 block text-caption text-ink-2" htmlFor="ct-edit-restart-policy">重启恢复策略（restart_policy）</label>
            <Select id="ct-edit-restart-policy" data-testid="ct-edit-restart-policy" className="w-full" value={editForm.restart_policy} onChange={(e) => { setEditForm((f) => ({ ...f, restart_policy: normalizeRestartPolicy(e.target.value) })); setEditErrors((prev) => { if (!prev.restart_policy) return prev; const n = { ...prev }; delete n.restart_policy; return n; }); }} aria-invalid={Boolean(editErrors.restart_policy)}>
              <option value="none">不自动恢复（none）</option>
              <option value="on_boot">随服务启动自动恢复（on_boot）</option>
            </Select>
            <FieldError message={editErrors.restart_policy} testId="ct-edit-error-restart-policy" />
            <p className="mt-1 text-caption text-ink-3">auto_start 仅在创建请求时生效、不落库；当前恢复状态以 restart_policy 为准（{restartPolicyLabel(editTarget?.restart_policy)}）。</p>
          </div>
        </div>
      </Modal>

      <Modal
        open={replayOpen} onOpenChange={setReplayOpen} title="快速回放 PCAP" description="使用已上传到 PCAP 库的文件重新回放，生成解析会话与告警。" size="md"
        footer={(<><Button size="sm" variant="secondary" onClick={() => setReplayOpen(false)}>取消</Button><Button size="sm" variant="primary" loading={saving} onClick={() => void submitReplay()}>开始回放</Button></>)}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          {pcaps.length === 0 ? <Banner tone="warn">PCAP 库为空，请先前往「PCAP 库」上传 .pcap/.pcapng 文件。</Banner> : null}
          <p className="text-caption text-ink-3">快速回放创建的任务恢复策略为「不自动恢复（none）」，不随服务重启恢复。</p>
          <div><label className="mb-1 block text-caption text-ink-2" htmlFor="rp-pcap">PCAP 文件 <span className="text-cinnabar">*</span></label><Select id="rp-pcap" className="w-full" value={replayPcapId} onChange={(e) => setReplayPcapId(e.target.value)}><option value="">请选择 PCAP 文件</option>{pcaps.map((p) => <option key={p.id} value={String(p.id)}>#{p.id} {p.filename}（{p.packet_count ?? '?'} 包 · {formatBytes(p.size_bytes)}）</option>)}</Select></div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div><label className="mb-1 block text-caption text-ink-2" htmlFor="rp-speed">倍速</label><Input id="rp-speed" type="number" min={0.1} max={100} step={0.1} value={replayForm.speed} onChange={(e) => setReplayForm((f) => ({ ...f, speed: e.target.value }))} /></div>
            <div><label className="mb-1 block text-caption text-ink-2" htmlFor="rp-name">任务名称（可选）</label><Input id="rp-name" value={replayForm.name} onChange={(e) => setReplayForm((f) => ({ ...f, name: e.target.value }))} placeholder="留空自动生成" /></div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div><label className="mb-1 block text-caption text-ink-2" htmlFor="rp-limit">包数上限</label><Input id="rp-limit" type="number" min={1} value={replayForm.packet_limit} onChange={(e) => setReplayForm((f) => ({ ...f, packet_limit: e.target.value }))} placeholder="留空表示不限制" /></div>
            <label className="flex items-end gap-2 pb-2 text-body text-ink-2"><Checkbox checked={replayForm.loop} onCheckedChange={(v) => setReplayForm((f) => ({ ...f, loop: v === true }))} />循环回放</label>
          </div>
        </div>
      </Modal>

      <Drawer
        open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }}
        title={detail ? `采集任务 #${detail.id}` : `采集任务 #${detailId ?? ''}`}
        description={detail ? `${detail.name} · ${isReleaseEdition && detail.mode === 'demo' ? '内置回放' : TASK_MODE_LABEL[detail.mode] ?? detail.mode}` : undefined}
        size="lg"
      >
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="任务详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载任务详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone={TASK_STATUS_TONE[detail.status] ?? 'neutral'}>{TASK_STATUS_LABEL[detail.status] ?? detail.status}</Tag>
              <Tag tone="outline">{isReleaseEdition && detail.mode === 'demo' ? '内置回放' : TASK_MODE_LABEL[detail.mode] ?? detail.mode}</Tag>
              <Tag tone={RESTART_POLICY_TONE[normalizeRestartPolicy(detail.restart_policy)] ?? 'neutral'}>{restartPolicyLabel(detail.restart_policy)}</Tag>
              {detail.is_simulated ? <Tag tone="purple">模拟执行</Tag> : null}
              {detail.last_error ? <Tag tone="cinnabar">存在错误</Tag> : null}
            </div>
            {detail.last_error ? <Banner tone="danger">最后错误：{detail.last_error}</Banner> : null}
            <Banner tone="info">
              恢复策略 restart_policy = <span className="font-mono">{normalizeRestartPolicy(detail.restart_policy)}</span>（{RESTART_POLICY_LABEL[normalizeRestartPolicy(detail.restart_policy)]}）；auto_start 仅在创建请求时生效、不落库。任务启动/恢复后后端记为 on_boot，暂停/停止后记为 none。
            </Banner>
            <DescriptionList columns={2} items={[
              { label: '任务名称', value: detail.name, span: 2 },
              { label: '网卡接口', value: detail.interface || '—', mono: true },
              { label: 'BPF 过滤器', value: detail.bpf_filter || '无', mono: true },
              { label: '已抓包', value: `${taskProgressText(detail)} 包 / ${formatBytes(detail.bytes_captured ?? 0)}` },
              { label: '解析会话 / 告警', value: `${Number(detail.flows_parsed ?? 0)} / ${Number(detail.alerts_generated ?? 0)}` },
              { label: '重启恢复策略', value: restartPolicyLabel(detail.restart_policy), mono: true },
              { label: '回放倍速', value: detail.replay_speed != null ? `${detail.replay_speed}x` : '—' },
              { label: '包数上限 / 时长上限', value: `${detail.packet_limit ?? '不限'} / ${detail.duration_seconds != null ? `${detail.duration_seconds} 秒` : '不限'}` },
              { label: 'PCAP 路径', value: detail.pcap_path || '—', mono: true, span: 2 },
              { label: '创建人', value: detail.created_by || '—' },
              { label: '创建时间', value: formatDateTime(detail.created_at) },
              { label: '启动时间', value: detail.started_at ? formatDateTime(detail.started_at) : '尚未启动' },
              { label: '停止时间', value: detail.stopped_at ? formatDateTime(detail.stopped_at) : '—' },
            ]} />
            <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">配置快照</div><CodeBlock code={JSON.stringify(detail.config ?? {}, null, 2)} language="json" highlight="json" copyable maxHeight={260} /></div>
            <div className="flex flex-wrap gap-2" onClick={(e) => e.stopPropagation()}>
              <RoleButton size="sm" variant="secondary" icon={<Pencil size={13} />} onClick={() => openEdit(detail)}>编辑任务</RoleButton>
              {(detail.status === 'pending' || detail.status === 'stopped') ? <RoleButton size="sm" variant="secondary" icon={<CirclePlay size={13} />} loading={busyKey === `${detail.id}:start`} onClick={() => void runTaskAction(detail, 'start')}>启动</RoleButton> : null}
              {detail.status === 'running' ? <RoleButton size="sm" variant="secondary" icon={<CirclePause size={13} />} loading={busyKey === `${detail.id}:pause`} onClick={() => void runTaskAction(detail, 'pause')}>暂停</RoleButton> : null}
              {detail.status === 'paused' ? <RoleButton size="sm" variant="secondary" icon={<RotateCcw size={13} />} loading={busyKey === `${detail.id}:resume`} onClick={() => void runTaskAction(detail, 'resume')}>恢复</RoleButton> : null}
              {(detail.status === 'running' || detail.status === 'paused') ? <RoleButton size="sm" variant="secondary" icon={<Square size={13} />} loading={busyKey === `${detail.id}:stop`} onClick={() => void runTaskAction(detail, 'stop')}>停止</RoleButton> : null}
              <RoleButton size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(detail)}>删除任务</RoleButton>
            </div>
          </div>
        ) : null}
      </Drawer>

      <ConfirmDialog
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o && !busyKey?.startsWith('del:')) setDeleteTarget(null); }}
        title="确认删除采集任务？" target={deleteTarget ? <span>#{deleteTarget.id} {deleteTarget.name}</span> : undefined}
        impact={<div><p>删除后任务记录不可恢复；若任务正在运行会同时尝试停止采集。</p><p className="mt-1">已产生的会话、DNS/TLS 记录与 PCAP 文件不会被一并删除。</p></div>}
        confirmLabel="删除任务" loading={Boolean(busyKey?.startsWith('del:'))} onConfirm={() => void submitDelete()}
      />
      <Dash />
    
      <ConfirmDialog
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 个采集任务？`} target={`已选 ${batch.count} 个采集任务`}
        impact={<ul className="list-disc space-y-1 pl-4"><li>已完成的采集任务记录将被删除；运行中/暂停中的任务会被跳过，需先停止。</li><li>任务产生的 PCAP 与流量记录不会删除，仅解除任务关联。</li></ul>}
        confirmLabel="批量删除任务" loading={batch.busy} error={batch.error} onConfirm={() => void batch.confirm()}
      />
</div>
  );
}
