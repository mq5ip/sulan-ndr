// 响应处置 · 响应动作：审批 → 执行（模拟/演练/实时）→ 结果与重试回滚
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Eye, Plus, RefreshCw, RotateCcw, ShieldAlert, X } from 'lucide-react';
import {
  Banner, Button, Checkbox, CodeViewer, ConfirmDialog, DataTable, DescriptionList, Drawer, Field, Input, Modal, Select, Tag, Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard, Timeline, type TimelineItem } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { useListQuery } from '@/hooks/useListQuery';
import { responseApi } from '@/api/ops/response';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import {
  EnvGateGuidePanel,
  extractEnvGateError,
  hostOpsEffective,
  liveResponseEffective,
  normalizeEnvGates,
  useEnvGates,
  type EnvGateGuideState,
} from '@/pages/system/EnvGateGuide';
import {
  ACTION_LABEL, ACTION_STATUSES, ADAPTER_LABEL, APPROVAL_LABEL, HOST_ACTIONS, REVERSE_ACTIONS, RESPONSE_ACTION_TYPES,
  STATUS_LABEL, STATUS_TONE, TARGET_PLACEHOLDER, TARGET_TYPE_BY_ACTION,
} from './constants';

const DEFAULTS = { q: '', action_type: '', status: '', approval_status: '', is_simulated: '' };
const SORT_MAP = { created_at: 'created_at', finished_at: 'finished_at', updated_at: 'updated_at' };

interface ActionForm {
  action_type: string; target_value: string; target_asset_id: string; firewall_device_id: string; policy_id: string;
  incident_id: string; alert_id: string; dry_run: boolean; reason: string; parameters: string; hostConfirm: boolean;
}
const EMPTY_FORM: ActionForm = {
  action_type: 'block_ip', target_value: '', target_asset_id: '', firewall_device_id: '', policy_id: '',
  incident_id: '', alert_id: '', dry_run: true, reason: '', parameters: '', hostConfirm: false,
};

function idOrNull(v: string, label: string): number | null {
  if (!v.trim()) return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${label} 必须为正整数`);
  return n;
}

export function ActionsTab() {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const { gates, query: gatesQuery, refetch: refetchGates } = useEnvGates();
  const liveReady = liveResponseEffective(gates);
  const hostReady = hostOpsEffective(gates);
  const refreshGates = () => {
    void refetchGates();
    void qc.invalidateQueries({ queryKey: ['ops', 'system'] });
  };
  const list = useListQuery(DEFAULTS, { defaultSort: '-created_at', defaultPageSize: 20, sortFieldMap: SORT_MAP });
  const listQuery = useQuery({ queryKey: ['ops', 'response', 'actions', list.query], queryFn: () => responseApi.actions(list.query) });
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data!.items : [];
  const total: number = listQuery.data?.total ?? 0;
  const devicesQuery = useQuery({ queryKey: ['ops', 'response', 'firewalls', 'all'], queryFn: () => responseApi.firewalls({ page: 1, page_size: 200 }), staleTime: 60_000 });
  const devices: Record<string, any>[] = Array.isArray(devicesQuery.data?.items) ? devicesQuery.data!.items : [];
  const policiesQuery = useQuery({ queryKey: ['ops', 'response', 'policies', 'all'], queryFn: () => responseApi.policies({ page: 1, page_size: 200 }), staleTime: 60_000 });
  const policies: Record<string, any>[] = Array.isArray(policiesQuery.data?.items) ? policiesQuery.data!.items : [];

  const [detailId, setDetailId] = useState<number | null>(null);
  const detailQuery = useQuery({
    queryKey: ['ops', 'response', 'action', detailId],
    queryFn: () => responseApi.action(detailId as number),
    enabled: detailId != null,
    refetchInterval: (q) => {
      const d = q.state.data as Record<string, any> | undefined;
      return d && (d.status === 'running' || d.status === 'pending') ? 3000 : false;
    },
  });
  const logsQuery = useQuery({
    queryKey: ['ops', 'response', 'action-logs', detailId],
    queryFn: () => responseApi.actionLogs(detailId as number),
    enabled: detailId != null,
  });
  const detail: Record<string, any> | undefined = detailId != null && detailQuery.data && Number(detailQuery.data.id) === detailId ? detailQuery.data : undefined;
  const detailLogs: Record<string, any>[] = Array.isArray(logsQuery.data?.items) ? logsQuery.data!.items : (Array.isArray(detail?.logs) ? detail!.logs : []);

  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState<ActionForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [createGateError, setCreateGateError] = useState<EnvGateGuideState | null>(null);
  const [pageGateError, setPageGateError] = useState<EnvGateGuideState | null>(null);
  const [approveTarget, setApproveTarget] = useState<Record<string, any> | null>(null);
  const [approveNote, setApproveNote] = useState('');
  const [approveHostConfirm, setApproveHostConfirm] = useState(false);
  const [approveError, setApproveError] = useState<string | null>(null);
  const [approveGateError, setApproveGateError] = useState<EnvGateGuideState | null>(null);
  const [rejectTarget, setRejectTarget] = useState<Record<string, any> | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [confirm, setConfirm] = useState<{ kind: 'cancel' | 'retry' | 'rollback'; action: Record<string, any> } | null>(null);

  const setF = (patch: Partial<ActionForm>) => setForm((f) => ({ ...f, ...patch }));
  const invalidate = () => { void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); };

  const openCreate = () => {
    const preferred = liveReady ? devices[0] : (devices.find((d) => d.mode !== 'live') ?? devices[0]);
    setForm({ ...EMPTY_FORM, firewall_device_id: preferred ? String(preferred.id) : '' });
    setFormError(null); setCreateGateError(null); setCreateOpen(true);
  };

  const createMut = useMutation({
    mutationFn: async () => {
      if (!form.target_value.trim() && !form.target_asset_id.trim()) throw new Error('目标值（target_value）与目标资产 ID 至少填写一个');
      if (!form.firewall_device_id && !form.policy_id) throw new Error('响应设备与响应策略至少选择一个');
      const isHost = HOST_ACTIONS.includes(form.action_type);
      let parameters: Record<string, unknown> | undefined;
      if (form.parameters.trim()) {
        let parsed: unknown;
        try { parsed = JSON.parse(form.parameters); } catch { throw new Error('附加参数不是合法 JSON'); }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('附加参数必须是 JSON 对象');
        parameters = parsed as Record<string, unknown>;
      }
      const body: Record<string, unknown> = {
        action_type: form.action_type, target_value: form.target_value.trim() || null,
        target_asset_id: idOrNull(form.target_asset_id, '目标资产 ID'),
        firewall_device_id: idOrNull(form.firewall_device_id, '响应设备'),
        policy_id: idOrNull(form.policy_id, '响应策略'),
        incident_id: idOrNull(form.incident_id, '事件 ID'), alert_id: idOrNull(form.alert_id, '告警 ID'),
        dry_run: form.dry_run, reason: form.reason.trim() || null,
      };
      if (parameters) body.parameters = parameters;
      let token: string | undefined;
      if (isHost) {
        if (!form.target_value.trim()) throw new Error('主机隔离 / 恢复必须填写目标主机（target_value，例如 10.20.30.15）');
        if (!form.hostConfirm) throw new Error('请先勾选确认主机运维动作（隔离 / 恢复需一次性确认令牌）');
        const issued = await systemOpsApi.issueConfirmation({
          action: form.action_type === 'isolate_host' ? 'host.isolate' : 'host.restore',
          target: form.target_value.trim(), purpose: 'response:' + form.action_type,
        });
        token = String(issued.token);
      }
      return responseApi.createAction(body, token);
    },
    onSuccess: (data) => {
      const d = data as Record<string, any>;
      const sim = d.is_simulated || d.dry_run;
      toast[sim ? 'info' : 'success'](`响应动作 #${d.id} 已创建 · ${STATUS_LABEL[String(d.status)] ?? d.status}${d.is_simulated ? '（模拟执行）' : ''}${d.dry_run ? '（演练）' : ''}`);
      setCreateGateError(null); setPageGateError(null);
      setCreateOpen(false); invalidate();
      if (d.id != null) setDetailId(Number(d.id));
    },
    onError: (e) => {
      const ge = extractEnvGateError(e, gates);
      if (ge) {
        setCreateGateError(ge); setFormError(null);
        toast.error(ge.message || '需要先启用对应环境变量与设置项双重门控');
        refreshGates();
        return;
      }
      setFormError(errorMessage(e, '创建响应动作失败'));
    },
  });

  const approveMut = useMutation({
    mutationFn: async () => {
      if (!approveTarget) throw new Error('无待审批动作');
      const isHost = HOST_ACTIONS.includes(String(approveTarget.action_type));
      let token: string | undefined;
      if (isHost) {
        if (!approveHostConfirm) throw new Error('主机运维动作审批执行前需勾选确认');
        const issued = await systemOpsApi.issueConfirmation({
          action: approveTarget.action_type === 'isolate_host' ? 'host.isolate' : 'host.restore',
          target: String(approveTarget.target_value ?? ''), purpose: 'response:approve:' + approveTarget.id,
        });
        token = String(issued.token);
      }
      return responseApi.approveAction(Number(approveTarget.id), { note: approveNote.trim() || undefined }, token);
    },
    onSuccess: (data) => {
      const d = data as Record<string, any>;
      const sim = d.is_simulated || d.dry_run;
      toast[sim ? 'info' : 'success'](`动作 #${d.id ?? approveTarget?.id} 已审批并执行 · ${STATUS_LABEL[String(d.status)] ?? d.status}${d.is_simulated ? '（模拟）' : ''}${d.dry_run ? '（演练）' : ''}`);
      setApproveTarget(null); setApproveNote(''); setApproveHostConfirm(false); setApproveError(null); setApproveGateError(null); setPageGateError(null); invalidate();
    },
    onError: (e) => {
      const ge = extractEnvGateError(e, gates);
      if (ge) {
        setApproveGateError(ge); setApproveError(null);
        toast.error(ge.message || '需要先启用对应环境变量与设置项双重门控');
        refreshGates();
        return;
      }
      setApproveError(errorMessage(e, '审批执行失败'));
    },
  });

  const rejectMut = useMutation({
    mutationFn: () => responseApi.rejectAction(Number(rejectTarget?.id), { reason: rejectReason.trim() || undefined }),
    onSuccess: () => { toast.success('已拒绝该响应动作'); setRejectTarget(null); setRejectReason(''); invalidate(); },
    onError: (e) => {
      const ge = extractEnvGateError(e, gates);
      if (ge) { setRejectTarget(null); setPageGateError(ge); toast.error(ge.message || '需要先启用对应双重门控'); refreshGates(); return; }
      toast.error(errorMessage(e, '拒绝失败'));
    },
  });

  const confirmMut = useMutation({
    mutationFn: async () => {
      if (!confirm) throw new Error('无操作');
      if (confirm.kind === 'cancel') return responseApi.cancelAction(Number(confirm.action.id));
      if (confirm.kind === 'retry') return responseApi.retryAction(Number(confirm.action.id));
      return responseApi.rollbackAction(Number(confirm.action.id));
    },
    onSuccess: (data) => {
      const d = data as Record<string, any> | undefined;
      const kind = confirm?.kind;
      if (kind === 'rollback' && d?.id != null) {
        toast.success(`已创建回滚动作 #${d.id}（${ACTION_LABEL[String(d.action_type)] ?? d.action_type}${d.is_simulated ? ' · 模拟' : ''}）`);
        setConfirm(null); invalidate(); setDetailId(Number(d.id));
        return;
      }
      if (kind === 'rollback') toast.success('已创建回滚动作');
      else if (kind === 'retry') toast.success('已重新提交执行，正在重试');
      else toast.success('已取消该响应动作');
      setConfirm(null); invalidate();
    },
    onError: (e) => {
      const ge = extractEnvGateError(e, gates);
      if (ge) { setConfirm(null); setPageGateError(ge); toast.error(ge.message || '需要先启用对应双重门控'); refreshGates(); return; }
      toast.error(errorMessage(e, '操作失败'));
    },
  });

  const openApprove = (a: Record<string, any>) => { setApproveNote(''); setApproveHostConfirm(false); setApproveError(null); setApproveGateError(null); setApproveTarget(a); };
  const openReject = (a: Record<string, any>) => { setRejectReason(''); setRejectTarget(a); };

  const quickAction = (r: Record<string, any>) => {
    if (r.status === 'pending_approval') {
      return (
        <span className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Check size={13} />} onClick={() => openApprove(r)}>通过</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<X size={13} />} onClick={() => openReject(r)}>拒绝</RoleButton>
        </span>
      );
    }
    if (r.status === 'pending') {
      return <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<X size={13} />} onClick={(e) => { e.stopPropagation(); setConfirm({ kind: 'cancel', action: r }); }}>取消</RoleButton>;
    }
    if (r.status === 'failed') {
      const exhausted = Number(r.retry_count ?? 0) >= Number(r.max_retries ?? 3);
      return <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<RotateCcw size={13} />} disabled={exhausted} tooltip={exhausted ? '已达到最大重试次数' : undefined} onClick={(e) => { e.stopPropagation(); setConfirm({ kind: 'retry', action: r }); }}>重试</RoleButton>;
    }
    if (r.status === 'success' && REVERSE_ACTIONS[String(r.action_type)]) {
      return <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={(e) => { e.stopPropagation(); setConfirm({ kind: 'rollback', action: r }); }}>回滚</RoleButton>;
    }
    return null;
  };

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    {
      id: 'target', header: '响应动作 / 目标', cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="font-medium text-ink-1">{ACTION_LABEL[String(r.action_type)] ?? r.action_type}</span>
            <Tag tone="outline">{TARGET_TYPE_BY_ACTION[String(r.action_type)] ?? r.target_type ?? '—'}</Tag>
            {r.is_simulated ? <Tag tone="purple">模拟</Tag> : <Tag tone="cinnabar">实时</Tag>}
            {r.dry_run ? <Tag tone="blue">演练</Tag> : null}
          </div>
          <div className="truncate font-mono text-[12px] text-cyan-300" title={String(r.target_value ?? r.target_asset_id ?? '')}>{r.target_value ?? (r.target_asset_id != null ? `资产 #${r.target_asset_id}` : '—')}</div>
          <div className="truncate font-mono text-[10px] text-ink-4">#{r.id} · {r.action_uid ?? ''}{r.rollback_of_id ? ` · 回滚自 #${r.rollback_of_id}` : ''}</div>
        </div>
      ),
    },
    {
      id: 'status', header: '状态 / 审批', width: 170, cell: (r) => (
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-1"><Tag tone={STATUS_TONE[String(r.status)] ?? 'neutral'}>{STATUS_LABEL[String(r.status)] ?? r.status}</Tag></div>
          <div className="text-[11px] text-ink-3">审批：{APPROVAL_LABEL[String(r.approval_status)] ?? r.approval_status ?? '—'}{r.approved_by_name ? ` · ${r.approved_by_name}` : ''}</div>
          {r.error_message ? <div className="truncate text-[11px] text-cinnabar" title={String(r.error_message)}>{String(r.error_message)}</div> : null}
        </div>
      ),
    },
    {
      id: 'device', header: '设备 / 策略', width: 180, cell: (r) => (
        <div className="min-w-0 text-[12px]">
          <div className="truncate text-ink-1">{r.firewall_device_name ?? (r.firewall_device_id != null ? `设备 #${r.firewall_device_id}` : '未绑定设备')}</div>
          <div className="truncate text-[11px] text-ink-3">{r.policy_id != null ? `策略 #${r.policy_id}` : '手动触发'}{r.incident_id != null ? ` · 事件 #${r.incident_id}` : ''}{r.alert_id != null ? ` · 告警 #${r.alert_id}` : ''}</div>
        </div>
      ),
    },
    {
      id: 'requester', header: '申请人 / 时间', width: 170, cell: (r) => (
        <div className="min-w-0 text-[12px]">
          <div className="truncate text-ink-1">{r.requested_by_name ?? (r.requested_by != null ? `用户 #${r.requested_by}` : '系统')}</div>
          <div className="text-[11px] text-ink-3" title={formatDateTime(r.created_at)}>{formatRelativeTime(r.created_at)}</div>
          {r.finished_at ? <div className="text-[11px] text-ink-3">完成 {formatRelativeTime(r.finished_at)}</div> : null}
        </div>
      ),
    },
    {
      id: 'actions', header: '操作', align: 'right', width: 200, hideable: false, cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => setDetailId(Number(r.id))}>详情</Button>
          {quickAction(r)}
        </div>
      ),
    },
  ], [isAdmin]);

  const timelineItems: TimelineItem[] = detailLogs.map((lg) => ({
    id: String(lg.id ?? `${lg.attempt}-${lg.created_at}`),
    time: String(lg.created_at ?? ''),
    title: `第 ${lg.attempt ?? '?'} 次尝试 · ${lg.status ?? '—'}${lg.is_simulated ? '（模拟）' : '（实时）'}`,
    description: [lg.error ? `错误：${lg.error}` : null, lg.duration_ms != null ? `耗时 ${lg.duration_ms} ms` : null].filter(Boolean).join(' · ') || undefined,
    tone: lg.error || lg.status === 'failed' ? 'danger' : lg.status === 'success' ? 'ok' : lg.is_simulated ? 'simulated' : 'cyan',
    actor: lg.is_simulated ? '模拟适配器' : '实时适配器',
  }));

  const formIsHost = HOST_ACTIONS.includes(form.action_type);
  const targetType = TARGET_TYPE_BY_ACTION[form.action_type] ?? 'ip';
  const selectedDevice = devices.find((d) => String(d.id) === form.firewall_device_id);
  const selectedPolicy = policies.find((p) => String(p.id) === form.policy_id);
  const selectedPolicyDeviceId = selectedPolicy?.firewall_device_id ?? selectedPolicy?.device_id;
  const policyDevice = selectedPolicyDeviceId != null
    ? devices.find((d) => String(d.id) === String(selectedPolicyDeviceId))
    : undefined;
  const selectedLiveDevice = selectedDevice?.mode === 'live' || policyDevice?.mode === 'live';
  const hostBlocked = formIsHost && !hostReady;
  const liveBlocked = !formIsHost && !form.dry_run && selectedLiveDevice && !liveReady;
  const approveIsHost = approveTarget ? HOST_ACTIONS.includes(String(approveTarget.action_type)) : false;
  const approveHostBlocked = approveIsHost && !hostReady;
  const approveLiveBlocked = Boolean(approveTarget && !approveTarget.is_simulated && !approveTarget.dry_run && !liveReady);
  const approveBlocked = approveHostBlocked || approveLiveBlocked;
  const detailIsHost = detail ? HOST_ACTIONS.includes(String(detail.action_type)) : false;
  const detailCanApprove = detail?.status === 'pending_approval';
  const detailCanCancel = detail && (detail.status === 'pending_approval' || detail.status === 'pending');
  const detailCanRetry = detail && detail.status === 'failed' && Number(detail.retry_count ?? 0) < Number(detail.max_retries ?? 3);
  const detailCanRollback = detail && detail.status === 'success' && Boolean(REVERSE_ACTIONS[String(detail.action_type)]);

  const detailItems = detail ? [
    { label: '动作 UID', value: String(detail.action_uid ?? '—'), mono: true, copyable: Boolean(detail.action_uid) },
    { label: '动作类型', value: `${ACTION_LABEL[String(detail.action_type)] ?? detail.action_type}（${detail.action_type}）`, mono: true },
    { label: '目标', value: String(detail.target_value ?? (detail.target_asset_id != null ? `资产 #${detail.target_asset_id}` : '—')), mono: true, copyable: Boolean(detail.target_value) },
    { label: '目标类型', value: String(detail.target_type ?? TARGET_TYPE_BY_ACTION[String(detail.action_type)] ?? '—'), mono: true },
    { label: '响应设备', value: String(detail.firewall_device_name ?? (detail.firewall_device_id != null ? `#${detail.firewall_device_id}` : '未绑定')) },
    { label: '响应策略', value: detail.policy_id != null ? `#${detail.policy_id}` : '手动触发' },
    { label: '关联事件 / 告警', value: [detail.incident_id != null ? `事件 #${detail.incident_id}` : null, detail.alert_id != null ? `告警 #${detail.alert_id}` : null].filter(Boolean).join(' · ') || '—' },
    { label: '执行模式', value: `${detail.is_simulated ? '模拟执行（不触碰真实防火墙）' : '实时执行'} · ${detail.dry_run ? '演练（dry-run）' : '非演练'}` },
    { label: '状态 / 审批', value: `${STATUS_LABEL[String(detail.status)] ?? detail.status}（${detail.status}） · 审批：${APPROVAL_LABEL[String(detail.approval_status)] ?? detail.approval_status ?? '—'}` },
    { label: '申请人', value: String(detail.requested_by_name ?? (detail.requested_by != null ? `用户 #${detail.requested_by}` : '系统')) },
    { label: '审批人', value: detail.approved_by_name ? `${detail.approved_by_name}${detail.approved_at ? ` · ${formatDateTime(detail.approved_at)}` : ''}` : '—' },
    { label: '重试次数', value: `${detail.retry_count ?? 0} / ${detail.max_retries ?? 3}` },
    { label: '创建时间', value: formatDateTime(detail.created_at) },
    { label: '开始 / 完成', value: `${detail.started_at ? formatDateTime(detail.started_at) : '—'} / ${detail.finished_at ? formatDateTime(detail.finished_at) : '—'}` },
  ] : [];

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="响应动作加载失败" /> : null}
      <Banner tone="info">响应动作默认以模拟 / 演练方式执行并记录完整日志；真实联动（live）需同时开启环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置项 response.live_enabled=true，并受审批与审计约束。主机运维动作另需 NDR_HOST_OPS_ENABLED=true 与 host.ops_enabled=true 及一次性确认令牌。当前：真实响应双门控{liveReady ? '已生效' : '未生效（实时设备选项已禁用）'}，主机运维双门控{hostReady ? '已生效' : '未生效（主机隔离 / 恢复选项已禁用）'}；模拟 / 演练不受门控限制。</Banner>
      {pageGateError ? (
        <EnvGateGuidePanel
          gateKey={pageGateError.gate ?? 'response_live_enabled'}
          gates={gates}
          code={pageGateError.code}
          message={pageGateError.message}
          details={pageGateError.details}
          onRefresh={refreshGates}
          refreshing={gatesQuery.isFetching}
          showSettingsLink
          testId="actions-env-gate-409"
        />
      ) : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索目标 / 动作 UID / 原因…" />
          <Select aria-label="动作类型" className="w-36" value={list.filters.action_type} onChange={(e) => list.setFilter('action_type', e.target.value)}>
            <option value="">全部动作</option>{RESPONSE_ACTION_TYPES.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
          </Select>
          <Select aria-label="动作状态" className="w-32" value={list.filters.status} onChange={(e) => list.setFilter('status', e.target.value)}>
            <option value="">全部状态</option>{ACTION_STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
          </Select>
          <Select aria-label="审批状态" className="w-32" value={list.filters.approval_status} onChange={(e) => list.setFilter('approval_status', e.target.value)}>
            <option value="">全部审批</option>{Object.entries(APPROVAL_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          <Select aria-label="执行模式" className="w-32" value={list.filters.is_simulated} onChange={(e) => list.setFilter('is_simulated', e.target.value)}>
            <option value="">模拟 + 实时</option><option value="true">仅模拟</option><option value="false">仅实时</option>
          </Select>
          {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条动作</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="analyst" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建动作</RoleButton>
          </div>
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading}
          error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()}
          sorting={list.sorting} onSortingChange={list.makeSortHandler(SORT_MAP)}
          emptyTitle="暂无响应动作" emptyDescription="响应策略命中或手动创建动作后，将在此显示审批、执行状态与结果日志。"
          emptyAction={<RoleButton minRole="analyst" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建动作</RoleButton>}
          onRowClick={(r) => setDetailId(Number(r.id))}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
        />
      </SectionCard>

      {/* 新建响应动作 */}
      <Modal
        open={createOpen} onOpenChange={(o) => { if (!o) { setCreateOpen(false); setFormError(null); setCreateGateError(null); } }}
        title="新建响应动作" description="手动创建单次响应动作（封禁/解封/隔离/恢复等）。演练模式与模拟设备不产生真实影响。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setCreateOpen(false)}>取消</Button><Button variant="primary" loading={createMut.isPending} disabled={hostBlocked || liveBlocked} onClick={() => { setFormError(null); createMut.mutate(); }}>创建动作</Button></>}
      >
        <div className="space-y-4">
          {createGateError ? (
            <EnvGateGuidePanel
              gateKey={createGateError.gate ?? (formIsHost ? 'host_ops_enabled' : 'response_live_enabled')}
              gates={normalizeEnvGates(gates)}
              code={createGateError.code}
              message={createGateError.message}
              details={createGateError.details}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="actions-env-gate-409"
            />
          ) : null}
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          {!liveReady && !formIsHost ? (
            <EnvGateGuidePanel
              gateKey="response_live_enabled"
              gates={gates}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="actions-live-gate-guide"
              compact
            />
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="动作类型" required hint={formIsHost && !hostReady ? '主机运维双门控未生效：主机隔离 / 恢复选项已禁用' : undefined}>
              <Select value={form.action_type} onChange={(e) => setF({ action_type: e.target.value })}>
                {RESPONSE_ACTION_TYPES.map((a) => {
                  const isHostOpt = HOST_ACTIONS.includes(a);
                  return <option key={a} value={a} disabled={isHostOpt && !hostReady}>{ACTION_LABEL[a]}（{a}）{isHostOpt && !hostReady ? ' · 需启用主机运维双门控' : ''}</option>;
                })}
              </Select>
            </Field>
            <Field label={formIsHost ? '目标主机（target_value）' : `目标值 · ${targetType}`} required hint={formIsHost ? '主机地址（如 10.20.30.15），回滚 / 恢复时将使用同一目标' : undefined}>
              <Input value={form.target_value} onChange={(e) => setF({ target_value: e.target.value })} placeholder={TARGET_PLACEHOLDER[targetType]} className="font-mono text-[12px]" />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="响应设备" hint={liveReady ? '与响应策略至少选择一个' : '实时设备选项已禁用（需双门控生效）；仍可使用模拟设备 / 演练' }>
              <Select value={form.firewall_device_id} onChange={(e) => setF({ firewall_device_id: e.target.value })}>
                <option value="">不指定设备</option>
                {devices.map((d) => {
                  const isLive = d.mode === 'live';
                  return (
                    <option key={d.id} value={String(d.id)} disabled={isLive && !liveReady}>
                      {d.name}（{ADAPTER_LABEL[String(d.adapter_type)] ?? d.adapter_type} · {isLive ? (liveReady ? '实时' : '实时 · 双门控未生效，已禁用') : '模拟'}）
                    </option>
                  );
                })}
              </Select>
            </Field>
            <Field label="响应策略" hint="可选；使用策略的默认设备与动作配置">
              <Select value={form.policy_id} onChange={(e) => setF({ policy_id: e.target.value })}>
                <option value="">不指定策略</option>
                {policies.map((p) => {
                  const pDevId = p.firewall_device_id ?? p.device_id;
                  const pDev = pDevId != null ? devices.find((d) => String(d.id) === String(pDevId)) : undefined;
                  const policyLiveBlocked = pDev?.mode === 'live' && !liveReady;
                  return (
                    <option key={p.id} value={String(p.id)} disabled={policyLiveBlocked}>
                      #{p.id} {p.name}（{ACTION_LABEL[String(p.action_type)] ?? p.action_type}{policyLiveBlocked ? ' · 绑定实时设备，双门控未生效' : ''}）
                    </option>
                  );
                })}
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="目标资产 ID" hint="可选"><Input type="number" min={1} value={form.target_asset_id} onChange={(e) => setF({ target_asset_id: e.target.value })} placeholder="资产 #" /></Field>
            <Field label="关联事件 ID" hint="可选"><Input type="number" min={1} value={form.incident_id} onChange={(e) => setF({ incident_id: e.target.value })} placeholder="事件 #" /></Field>
            <Field label="关联告警 ID" hint="可选"><Input type="number" min={1} value={form.alert_id} onChange={(e) => setF({ alert_id: e.target.value })} placeholder="告警 #" /></Field>
            <Field label="执行方式" hint={!liveReady ? '实时设备需双门控；门控未生效时请保持演练（dry-run）' : undefined}><Select value={form.dry_run ? 'true' : 'false'} onChange={(e) => setF({ dry_run: e.target.value === 'true' })}><option value="true">演练（dry-run）</option><option value="false">按设备 / 策略模式</option></Select></Field>
          </div>
          <Field label="原因 / 备注" hint="写入动作记录与审计日志"><Textarea rows={2} value={form.reason} onChange={(e) => setF({ reason: e.target.value })} placeholder="例如：响应高危告警 AL-xxxx，封禁 C2 源 IP…" /></Field>
          <Field label="附加参数（JSON，可选）" hint="透传给联动适配器，例如 {&quot;duration_minutes&quot;: 60}"><Textarea rows={3} value={form.parameters} onChange={(e) => setF({ parameters: e.target.value })} className="font-mono text-[11px]" placeholder='{ "key": "value" }' /></Field>
          {formIsHost ? (
            <div className="space-y-2 rounded-md border border-cinnabar/40 bg-cinnabar/5 p-3">
              {!hostReady ? (
                <EnvGateGuidePanel
                  gateKey="host_ops_enabled"
                  gates={gates}
                  onRefresh={refreshGates}
                  refreshing={gatesQuery.isFetching}
                  showSettingsLink
                  testId="actions-host-gate-guide"
                  compact
                />
              ) : (
                <Banner tone="warn">主机隔离 / 恢复属于主机运维动作，双门控已生效（NDR_HOST_OPS_ENABLED=true 且 host.ops_enabled=true）；非 Linux 环境仅返回 simulated:true / executed:false；非审批模式下创建时即消耗一次性确认令牌。</Banner>
              )}
              <Checkbox disabled={!hostReady} checked={form.hostConfirm} onCheckedChange={(v) => setF({ hostConfirm: v === true })} label={`我确认对 ${form.target_value.trim() || '目标主机'} 执行「${ACTION_LABEL[form.action_type] ?? form.action_type}」（将申请一次性确认令牌）`} />
              {hostBlocked ? <p className="text-caption text-warn" data-testid="action-host-blocked-note">主机运维双门控未生效：主机隔离 / 恢复动作无法创建，请先按上方步骤启用环境变量与设置项。</p> : null}
            </div>
          ) : (
            <Banner tone="info">是否需要管理员审批由后端根据设备 / 策略模式与设置项 response.require_approval 自动判定；响应动作创建后会显示其审批与执行状态。</Banner>
          )}
          {devices.length === 0 ? <Banner tone="warn">尚未配置响应设备：可先到「防火墙设备」页签新建设备，或仅绑定已有响应策略。</Banner> : null}
          {liveBlocked ? <p className="text-caption text-warn" data-testid="action-live-blocked-note">所选设备 / 策略绑定实时防火墙，但真实响应双门控未生效：请改用模拟设备或演练（dry-run），或先按上方步骤启用双门控。</p> : null}
        </div>
      </Modal>

      {/* 审批通过并执行 */}
      <Modal
        open={approveTarget !== null} onOpenChange={(o) => { if (!o) { setApproveTarget(null); setApproveError(null); setApproveGateError(null); } }}
        title={`审批通过并执行 · 动作 #${approveTarget?.id ?? ''}`} description="通过后后端将立即执行该响应动作（模拟设备仅写入模拟结果）。" size="md"
        footer={<><Button variant="ghost" onClick={() => setApproveTarget(null)}>取消</Button><Button variant="primary" loading={approveMut.isPending} disabled={approveBlocked} onClick={() => { setApproveError(null); approveMut.mutate(); }}>通过并执行</Button></>}
      >
        <div className="space-y-4">
          {approveGateError ? (
            <EnvGateGuidePanel
              gateKey={approveGateError.gate ?? (approveIsHost ? 'host_ops_enabled' : 'response_live_enabled')}
              gates={gates}
              code={approveGateError.code}
              message={approveGateError.message}
              details={approveGateError.details}
              onRefresh={refreshGates}
              refreshing={gatesQuery.isFetching}
              showSettingsLink
              testId="actions-approve-env-gate-409"
            />
          ) : null}
          {approveError ? <Banner tone="danger">{approveError}</Banner> : null}
          {approveTarget ? (
            <div className="space-y-1.5 rounded-md border border-line-1 bg-bg-0/40 p-3 text-small">
              <div className="flex flex-wrap items-center gap-1.5">
                <Tag tone="cyan">{ACTION_LABEL[String(approveTarget.action_type)] ?? approveTarget.action_type}</Tag>
                <span className="font-mono text-ink-1">{approveTarget.target_value ?? `资产 #${approveTarget.target_asset_id}`}</span>
                {approveTarget.is_simulated ? <Tag tone="purple">模拟</Tag> : <Tag tone="cinnabar">实时</Tag>}
                {approveTarget.dry_run ? <Tag tone="blue">演练</Tag> : null}
              </div>
              <div className="text-ink-2">设备：{approveTarget.firewall_device_name ?? (approveTarget.firewall_device_id != null ? `#${approveTarget.firewall_device_id}` : '未绑定')} · 策略：{approveTarget.policy_id != null ? `#${approveTarget.policy_id}` : '手动触发'} · 申请人：{approveTarget.requested_by_name ?? '—'}</div>
              {approveTarget.reason ? <div className="text-ink-3">原因：{approveTarget.reason}</div> : null}
            </div>
          ) : null}
          {approveTarget && HOST_ACTIONS.includes(String(approveTarget.action_type)) ? (
            <div className="space-y-2 rounded-md border border-cinnabar/40 bg-cinnabar/5 p-3">
              {!hostReady ? (
                <EnvGateGuidePanel
                  gateKey="host_ops_enabled"
                  gates={gates}
                  onRefresh={refreshGates}
                  refreshing={gatesQuery.isFetching}
                  showSettingsLink
                  testId="actions-approve-host-gate-guide"
                  compact
                />
              ) : (
                <Banner tone="warn">主机运维双门控已生效：审批执行时需要新的一次性确认令牌（消费后失效），非 Linux 环境仅返回 simulated:true / executed:false。</Banner>
              )}
              <Checkbox disabled={!hostReady} checked={approveHostConfirm} onCheckedChange={(v) => setApproveHostConfirm(v === true)} label={`我确认对 ${String(approveTarget.target_value ?? '目标主机')} 执行「${ACTION_LABEL[String(approveTarget.action_type)] ?? approveTarget.action_type}」`} />
            </div>
          ) : null}
          {approveTarget && !approveTarget.is_simulated && !approveTarget.dry_run ? (
            !liveReady ? (
              <EnvGateGuidePanel
                gateKey="response_live_enabled"
                gates={gates}
                onRefresh={refreshGates}
                refreshing={gatesQuery.isFetching}
                showSettingsLink
                testId="actions-approve-live-gate-guide"
                compact
              />
            ) : (
              <Banner tone="danger">这是实时（live）动作：双门控已生效，审批通过后将向真实响应设备下发联动指令，请确认目标与厂商适配器配置无误。</Banner>
            )
          ) : null}
          {approveBlocked ? <p className="text-caption text-warn" data-testid="action-approve-blocked-note">当前双门控未生效，无法审批执行该动作；取消后按上方步骤启用环境变量与设置项，再刷新重试。</p> : null}
          <Field label="审批备注（可选）" hint="最长 1000 字符"><Textarea rows={3} value={approveNote} onChange={(e) => setApproveNote(e.target.value)} placeholder="例如：已核实为 C2 回连源，批准封禁 60 分钟" /></Field>
        </div>
      </Modal>

      {/* 拒绝 */}
      <Modal
        open={rejectTarget !== null} onOpenChange={(o) => { if (!o) setRejectTarget(null); }}
        title={`拒绝响应动作 · #${rejectTarget?.id ?? ''}`} description="拒绝后动作终止为「已拒绝」，不会执行。" size="md"
        footer={<><Button variant="ghost" onClick={() => setRejectTarget(null)}>取消</Button><Button variant="danger" loading={rejectMut.isPending} onClick={() => rejectMut.mutate()}>确认拒绝</Button></>}
      >
        <div className="space-y-3">
          {rejectTarget ? <p className="text-body text-ink-2">动作：<span className="font-medium text-ink-1">{ACTION_LABEL[String(rejectTarget.action_type)] ?? rejectTarget.action_type}</span> · 目标 <span className="font-mono text-cyan-300">{rejectTarget.target_value ?? `资产 #${rejectTarget.target_asset_id}`}</span></p> : null}
          <Field label="拒绝原因（可选）" hint="最长 500 字符"><Textarea rows={3} value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} placeholder="例如：目标 IP 属于关键业务，需改用白名单或人工处置" /></Field>
        </div>
      </Modal>

      {/* 取消 / 重试 / 回滚确认 */}
      <ConfirmDialog
        open={confirm !== null} onOpenChange={(o) => { if (!o) setConfirm(null); }}
        title={confirm?.kind === 'cancel' ? '取消响应动作' : confirm?.kind === 'retry' ? '重新提交执行（重试）' : '创建回滚动作'}
        target={confirm ? `#${confirm.action.id} ${ACTION_LABEL[String(confirm.action.action_type)] ?? confirm.action.action_type} · ${confirm.action.target_value ?? ''}` : undefined}
        impact={
          confirm?.kind === 'cancel' ? <span>取消后动作将不再执行，状态变为「已取消」。仅待审批 / 待执行动作可取消（申请人或管理员）。</span>
            : confirm?.kind === 'retry' ? <span>将重新提交该失败动作执行，重试次数 +1（当前 {confirm?.action.retry_count ?? 0}/{confirm?.action.max_retries ?? 3}）。达到最大次数或实时动作未获管理员批准时后端会拒绝。</span>
            : <span>将创建一个反向动作（{confirm ? ACTION_LABEL[String(REVERSE_ACTIONS[String(confirm.action.action_type)] ?? '')] ?? REVERSE_ACTIONS[String(confirm.action.action_type)] : ''}）并按其流程执行 / 审批，新动作会记录回滚来源 #{confirm?.action.id}。原动作状态变为「已回滚」。</span>
        }
        confirmLabel={confirm?.kind === 'cancel' ? '确认取消' : confirm?.kind === 'retry' ? '确认重试' : '确认回滚'}
        tone={confirm?.kind === 'cancel' ? 'danger' : 'primary'}
        loading={confirmMut.isPending}
        error={confirmMut.error ? errorMessage(confirmMut.error, '操作失败') : null}
        onConfirm={() => confirmMut.mutate()}
      >
        {confirm ? <p className="text-body text-ink-2">确定对动作 <span className="font-medium text-ink-1">#{confirm.action.id}</span> 执行该操作吗？操作结果将写入审计日志。</p> : null}
      </ConfirmDialog>

      {/* 详情抽屉 */}
      <Drawer
        open={detailId != null} onOpenChange={(o) => { if (!o) setDetailId(null); }}
        title={`响应动作详情 · #${detailId ?? ''}`} description={detail ? `${ACTION_LABEL[String(detail.action_type)] ?? detail.action_type} · ${STATUS_LABEL[String(detail.status)] ?? detail.status}` : '加载动作详情与执行日志…'} size="xl"
        headerExtra={detail ? <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={detailQuery.isFetching} onClick={() => { void detailQuery.refetch(); void logsQuery.refetch(); }}>刷新</Button> : undefined}
        footer={detail ? (
          <div className="flex flex-wrap items-center justify-end gap-2">
            {detailCanCancel ? <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<X size={13} />} onClick={() => setConfirm({ kind: 'cancel', action: detail })}>取消动作</RoleButton> : null}
            {detailCanRetry ? <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<RotateCcw size={13} />} onClick={() => setConfirm({ kind: 'retry', action: detail })}>重试</RoleButton> : null}
            {detailCanRollback ? <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<RotateCcw size={13} />} onClick={() => setConfirm({ kind: 'rollback', action: detail })}>创建回滚动作</RoleButton> : null}
            {detailCanApprove ? <RoleButton minRole="admin" size="sm" variant="ghost" icon={<X size={13} />} onClick={() => openReject(detail)}>拒绝</RoleButton> : null}
            {detailCanApprove ? <RoleButton minRole="admin" size="sm" variant="primary" icon={<Check size={13} />} onClick={() => openApprove(detail)}>通过并执行</RoleButton> : null}
          </div>
        ) : undefined}
      >
        <div className="space-y-4">
          {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="动作详情加载失败" /> : null}
          {detail ? (
            <>
              <div className="flex flex-wrap items-center gap-1.5">
                <Tag tone={STATUS_TONE[String(detail.status)] ?? 'neutral'}>{STATUS_LABEL[String(detail.status)] ?? detail.status}</Tag>
                <Tag tone={detail.is_simulated ? 'purple' : 'cinnabar'}>{detail.is_simulated ? '模拟执行' : '实时执行'}</Tag>
                {detail.dry_run ? <Tag tone="blue">演练（dry-run）</Tag> : null}
                {detailIsHost ? <Tag tone="gold">主机运维动作</Tag> : null}
                {detail.rollback_of_id ? <Tag tone="outline">回滚自 #{detail.rollback_of_id}</Tag> : null}
                {detail.rollback_by_id ? <Tag tone="outline">已被 #{detail.rollback_by_id} 回滚</Tag> : null}
              </div>
              {detail.error_message ? <Banner tone="danger">执行错误：{String(detail.error_message)}</Banner> : null}
              <SectionCard title="动作信息" padding="sm"><DescriptionList items={detailItems} columns={2} /></SectionCard>
              <SectionCard title="附加参数（parameters）" padding="sm">
                {detail.parameters && (typeof detail.parameters !== 'object' || Object.keys(detail.parameters).length > 0) ? (
                  <CodeViewer code={typeof detail.parameters === 'string' ? detail.parameters : JSON.stringify(detail.parameters, null, 2)} language="json" maxHeight={180} />
                ) : <p className="text-small text-ink-3">未传附加参数。</p>}
              </SectionCard>
              <SectionCard title="执行结果（result）" description="模拟 / 演练动作也会记录本地模拟结果" padding="sm">
                {detail.result !== undefined && detail.result !== null && (typeof detail.result !== 'object' || Object.keys(detail.result).length > 0) ? (
                  <CodeViewer code={typeof detail.result === 'string' ? detail.result : JSON.stringify(detail.result, null, 2)} language="json" maxHeight={240} />
                ) : <p className="text-small text-ink-3">{detail.status === 'success' || detail.status === 'failed' ? '该动作未返回结果对象。' : '动作尚未执行完成，结果将在执行后显示。'}</p>}
              </SectionCard>
              <SectionCard title="执行日志" description={`共 ${detailLogs.length} 条适配器调用记录（每次尝试的请求 / 响应）`} padding="sm">
                {logsQuery.error && detailLogs.length === 0 ? <OpsErrorBanner error={logsQuery.error} onRetry={() => void logsQuery.refetch()} title="执行日志加载失败" /> : null}
                {detailLogs.length === 0 ? (
                  <p className="flex items-center gap-1.5 text-small text-ink-3"><ShieldAlert size={14} /> 暂无执行日志：动作尚未执行，或尚未产生适配器调用记录。</p>
                ) : (
                  <Timeline items={timelineItems} />
                )}
              </SectionCard>
              {detailLogs.length > 0 ? (
                <SectionCard title="原始请求 / 响应（逐次尝试）" padding="sm">
                  <div className="space-y-3">
                    {detailLogs.map((lg) => (
                      <details key={String(lg.id)} className="rounded-md border border-line-1 bg-bg-0/40 p-3">
                        <summary className="cursor-pointer text-small text-ink-2">第 {lg.attempt ?? '?'} 次尝试 · {lg.status ?? '—'}{lg.is_simulated ? ' · 模拟' : ' · 实时'}{lg.duration_ms != null ? ` · ${lg.duration_ms} ms` : ''}{lg.created_at ? ` · ${formatDateTime(lg.created_at)}` : ''}</summary>
                        <div className="mt-2 grid gap-3 lg:grid-cols-2">
                          <div><div className="mb-1 text-caption text-ink-3">请求</div><CodeViewer code={lg.request ? (typeof lg.request === 'string' ? lg.request : JSON.stringify(lg.request, null, 2)) : '（无）'} language="json" maxHeight={200} /></div>
                          <div><div className="mb-1 text-caption text-ink-3">响应</div><CodeViewer code={lg.response ? (typeof lg.response === 'string' ? lg.response : JSON.stringify(lg.response, null, 2)) : '（无）'} language="json" maxHeight={200} /></div>
                        </div>
                        {lg.error ? <p className="mt-2 text-small text-cinnabar">错误：{String(lg.error)}</p> : null}
                      </details>
                    ))}
                  </div>
                </SectionCard>
              ) : null}
            </>
          ) : detailQuery.isLoading ? <p className="text-small text-ink-3">正在加载动作详情…</p> : null}
        </div>
      </Drawer>
    </div>
  );
}
