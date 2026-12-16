// 告警详情核心视图：证据 / 关联对象 / 处置（状态、备注、误报、升级事件、PCAP、删除）
// 被告警列表抽屉与 /alerts/:id 独立页共用。
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowUpRight, Download, FileWarning, Sparkles, Trash2 } from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  Field,
  Modal,
  Select,
  SkeletonText,
  Textarea,
} from '@/components/ui';
import {
  AssetChip,
  EvidencePanel,
  MitreBadge,
  SectionCard,
  SeverityBadge,
  StatusPill,
  killChainLabel,
} from '@/components/domain';
import { formatDateTime, formatNumber } from '@/lib/format';
import { errorMessage } from '@/api/client';
import { alertsOpsApi } from '@/api/ops/alerts';
import { captureApi } from '@/api/ops/capture';
import { toast } from '@/stores/toast';
import { alertTriagePath } from '@/lib/aiLinks';
import { Dash, OpsErrorBanner, RoleButton, TagList, useOpsRole } from './common';
import { FlowDetailDrawer } from './FlowDetailDrawer';
import type { AlertRecord } from '@/types/ops';
import type { DescriptionItem } from '@/components/ui';

const STATUS_OPTIONS: { value: string; label: string }[] = [
  { value: 'new', label: '新建（new）' },
  { value: 'acknowledged', label: '已确认（acknowledged）' },
  { value: 'investigating', label: '调查中（investigating）' },
  { value: 'resolved', label: '已解决（resolved）' },
  { value: 'closed', label: '已关闭（closed）' },
  { value: 'false_positive', label: '误报（false_positive）' },
];

const SEVERITY_OPTIONS = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高' },
  { value: 'medium', label: '中' },
  { value: 'low', label: '低' },
  { value: 'info', label: '信息' },
];

function endpoint(ip?: string | null, port?: number | null): string | undefined {
  if (!ip && port == null) return undefined;
  if (port == null) return ip ?? undefined;
  return `${ip ?? '?'}:${port}`;
}

function evidenceText(evidence: unknown): { ok: boolean; code: string; isJson: boolean } {
  if (evidence == null || evidence === '') return { ok: false, code: '', isJson: false };
  if (typeof evidence === 'string') {
    const trimmed = evidence.trim();
    if (!trimmed) return { ok: false, code: '', isJson: false };
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        return { ok: true, code: JSON.stringify(JSON.parse(trimmed), null, 2), isJson: true };
      } catch {
        return { ok: true, code: evidence, isJson: false };
      }
    }
    return { ok: true, code: evidence, isJson: false };
  }
  try {
    return { ok: true, code: JSON.stringify(evidence, null, 2), isJson: true };
  } catch {
    return { ok: true, code: String(evidence), isJson: false };
  }
}

export interface AlertDetailViewProps {
  alertId: number | string;
  /** 数据变更（处置成功/删除）后通知外围（刷新列表、关闭抽屉） */
  onChanged?: () => void;
  onDeleted?: () => void;
}

export function AlertDetailView({ alertId, onChanged, onDeleted }: AlertDetailViewProps) {
  const { canWrite, isAdmin, role } = useOpsRole();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const queryKey = ['ops', 'alert', String(alertId)];
  const query = useQuery({
    queryKey,
    queryFn: () => alertsOpsApi.get(alertId),
    staleTime: 5_000,
    enabled: alertId !== '' && alertId != null,
  });
  const alert: AlertRecord | undefined = query.data;

  const [status, setStatus] = useState<string>('new');
  const [note, setNote] = useState('');
  const [falsePositive, setFalsePositive] = useState(false);
  const [saving, setSaving] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const [escalateOpen, setEscalateOpen] = useState(false);
  const [escTitle, setEscTitle] = useState('');
  const [escSummary, setEscSummary] = useState('');
  const [escSeverity, setEscSeverity] = useState('high');
  const [escNote, setEscNote] = useState('');
  const [escalating, setEscalating] = useState(false);
  const [escalateError, setEscalateError] = useState<string | null>(null);
  const [escalatedIncidentId, setEscalatedIncidentId] = useState<number | null>(null);

  const [pcapLoading, setPcapLoading] = useState(false);
  const [pcapError, setPcapError] = useState<string | null>(null);
  const [flowOpen, setFlowOpen] = useState(false);
  const [flowId, setFlowId] = useState<number | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    if (!alert) return;
    setStatus(alert.status);
    setNote(alert.note ?? '');
    setFalsePositive(Boolean(alert.false_positive));
    // 仅在服务端数据版本变化时重置表单，避免覆盖用户正在输入的内容
  }, [alert?.id, alert?.status, alert?.note, alert?.false_positive]); // eslint-disable-line react-hooks/exhaustive-deps

  const refreshAll = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'alerts'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'alert', String(alertId)] });
    void qc.invalidateQueries({ queryKey: ['alerts', 'center'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'events'] });
    void qc.invalidateQueries({ queryKey: ['ops', 'incidents'] });
    onChanged?.();
  };

  const handleSave = async () => {
    if (!alert || !canWrite) return;
    const patch: Record<string, unknown> = {};
    if (status !== alert.status) patch.status = status;
    if (note !== (alert.note ?? '')) patch.note = note;
    if (falsePositive !== Boolean(alert.false_positive)) patch.false_positive = falsePositive;
    if (Object.keys(patch).length === 0) {
      toast.info('没有需要保存的变更');
      return;
    }
    setSaving(true);
    setActionError(null);
    try {
      await alertsOpsApi.update(alertId, patch as never);
      toast.success('告警处置已保存', { title: '处置成功' });
      refreshAll();
    } catch (err) {
      setActionError(errorMessage(err, '保存处置失败'));
    } finally {
      setSaving(false);
    }
  };

  const openEscalate = () => {
    if (!alert) return;
    setEscTitle(alert.title.slice(0, 200));
    setEscSummary(alert.description ?? '');
    setEscSeverity(['critical', 'high', 'medium', 'low'].includes(alert.severity) ? alert.severity : 'high');
    setEscNote('');
    setEscalateError(null);
    setEscalateOpen(true);
  };

  const handleEscalate = async () => {
    if (!alert) return;
    setEscalating(true);
    setEscalateError(null);
    try {
      const res = await alertsOpsApi.escalate(alertId, {
        title: escTitle.trim() || undefined,
        summary: escSummary.trim() || undefined,
        severity: escSeverity,
        note: escNote.trim() || undefined,
      });
      setEscalateOpen(false);
      setEscalatedIncidentId(res.incident?.id ?? null);
      toast.success(
        res.incident_created === false ? `已关联到已有事件 #${res.incident?.id}` : `已升级为事件 #${res.incident?.id}`,
        { title: '升级成功' },
      );
      refreshAll();
    } catch (err) {
      setEscalateError(errorMessage(err, '升级事件失败'));
    } finally {
      setEscalating(false);
    }
  };

  const handlePcap = async () => {
    if (!alert) return;
    setPcapLoading(true);
    setPcapError(null);
    try {
      const res = await alertsOpsApi.extractPcap(alertId);
      const file = res.pcap_file;
      if (file?.id != null) {
        const name = await captureDownload(file.id, file.filename);
        toast.success(`已开始下载 ${name}`, { title: 'PCAP 取证' });
      } else if (res.download_url) {
        setPcapError(`服务端返回了下载地址但缺少文件标识：${res.download_url}`);
      } else {
        setPcapError('服务端未返回 PCAP 文件信息');
      }
    } catch (err) {
      setPcapError(errorMessage(err, 'PCAP 提取失败'));
    } finally {
      setPcapLoading(false);
    }
  };

  const handleDelete = async () => {
    setDeleting(true);
    setActionError(null);
    try {
      await alertsOpsApi.remove(alertId);
      setDeleteOpen(false);
      toast.success('告警已删除', { title: '删除成功' });
      void qc.invalidateQueries({ queryKey: ['ops', 'alerts'] });
      void qc.invalidateQueries({ queryKey: ['alerts', 'center'] });
      onDeleted?.();
    } catch (err) {
      setActionError(errorMessage(err, '删除告警失败'));
      setDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  if (query.isLoading) {
    return (
      <div className="space-y-3">
        <SkeletonText lines={3} />
        <SkeletonText lines={8} />
      </div>
    );
  }
  if (query.isError) {
    return <OpsErrorBanner error={query.error} fallback="告警详情加载失败" onRetry={() => void query.refetch()} />;
  }
  if (!alert) {
    return <EmptyState icon={<FileWarning size={28} />} title="未找到该告警" description="告警可能已被删除，或链接中的标识有误。" />;
  }

  const ev = evidenceText(alert.evidence);
  const fields: DescriptionItem[] = [
    { label: '告警 UID', value: alert.alert_uid, mono: true, copyable: true },
    { label: '严重级', value: <SeverityBadge severity={alert.severity} size="sm" /> },
    { label: '状态', value: <StatusPill status={alert.status} size="sm" /> },
    { label: '置信度', value: alert.confidence != null ? `${formatNumber(alert.confidence)}%` : <Dash /> },
    { label: '来源 / 引擎', value: [alert.source, alert.engine].filter(Boolean).join(' / ') || <Dash />, mono: true },
    { label: '告警类型', value: alert.alert_type || <Dash /> },
    { label: '命中规则', value: alert.rule_sid ? `SID ${alert.rule_sid}` : alert.rule_id ? `规则 #${alert.rule_id}` : <Dash />, mono: true },
    {
      label: 'MITRE ATT&CK',
      value: <MitreBadge tactic={alert.mitre_tactic ?? undefined} technique={alert.mitre_technique ?? undefined} compact />,
    },
    { label: '杀伤链阶段', value: alert.kill_chain_phase ? killChainLabel(alert.kill_chain_phase) : <Dash /> },
    { label: '源端点', value: endpoint(alert.src_ip, alert.src_port) ?? <Dash />, mono: true, copyable: Boolean(alert.src_ip) },
    { label: '目的端点', value: endpoint(alert.dst_ip, alert.dst_port) ?? <Dash />, mono: true, copyable: Boolean(alert.dst_ip) },
    { label: '协议 / 应用协议', value: [alert.protocol, alert.app_protocol].filter(Boolean).join(' / ') || <Dash /> },
    {
      label: '关联事件',
      value: alert.incident_id ? (
        <Link to={`/events/${alert.incident_id}`} className="text-cyan-400 hover:underline">
          事件 #{alert.incident_id}
        </Link>
      ) : (
        <span className="text-ink-3">未升级</span>
      ),
    },
    {
      label: '关联资产',
      value: alert.asset_id ? (
        <AssetChip name={alert.asset_id != null ? `资产 #${alert.asset_id}` : undefined} ip={alert.src_ip ?? undefined} to={`/assets/${alert.asset_id}`} size="sm" />
      ) : (
        <Dash />
      ),
    },
    { label: '命中次数', value: alert.hit_count != null ? formatNumber(alert.hit_count) : <Dash /> },
    { label: '首次发生', value: formatDateTime(alert.first_seen) },
    { label: '最近发生', value: formatDateTime(alert.last_seen) },
    { label: '误报标记', value: alert.false_positive ? <span className="text-warn">是</span> : '否' },
    { label: '标签', value: <TagList values={alert.tags} />, span: 'full' },
    { label: '描述', value: alert.description || <Dash />, span: 'full' },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={alert.severity} size="sm" />
            <StatusPill status={alert.status} size="sm" />
            <span className="font-mono text-caption text-ink-3">{alert.alert_uid}</span>
          </div>
          <h2 className="text-h2 font-semibold text-ink-1">{alert.title}</h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <RoleButton
            minRole="analyst"
            size="sm"
            variant="secondary"
            icon={<Sparkles size={13} />}
            onClick={() => navigate(alertTriagePath(alert.id))}
            data-testid="alert-detail-ai-triage"
          >
            AI 研判
          </RoleButton>
          {isAdmin ? (
            <Button size="sm" variant="outline-danger" icon={<Trash2 size={13} />} onClick={() => setDeleteOpen(true)}>
              删除
            </Button>
          ) : null}
          <Link
            to={`/alerts/${alert.id}`}
            className="inline-flex h-7 items-center gap-1 rounded-md px-2 text-small text-cyan-400 hover:bg-bg-3"
          >
            独立页面
            <ArrowUpRight size={13} />
          </Link>
        </div>
      </div>

      {escalatedIncidentId != null ? (
        <Banner tone="info">
          已升级 / 关联到事件{' '}
          <Link to={`/events/${escalatedIncidentId}`} className="text-cyan-400 underline">
            #{escalatedIncidentId}
          </Link>
          。可在事件详情中继续调查与处置。
        </Banner>
      ) : null}

      <EvidencePanel
        title="取证与事实"
        description="告警触发时记录的关键字段（来自告警引擎命中证据）"
        fields={fields}
        fieldColumns={2}
        sections={[
          {
            id: 'evidence',
            title: '原始证据（evidence）',
            content: ev.ok ? (
              <CodeBlock code={ev.code} filename="evidence.json" language={ev.isJson ? 'json' : 'text'} highlight={ev.isJson ? 'json' : 'none'} maxHeight={300} />
            ) : (
              <EmptyState compact title="该告警未附带原始证据" description="手工创建的告警或部分引擎告警可能不含 evidence 字段。" />
            ),
          },
        ]}
      />

      <SectionCard title="处置" description="状态流转、备注与误报标记（analyst 及以上可操作）" padding="sm">
        <div className="space-y-3">
          {actionError ? <Banner tone="danger">{actionError}</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="告警状态" htmlFor="alert-status">
              <Select id="alert-status" value={status} onChange={(e) => setStatus(e.target.value)} disabled={!canWrite}>
                {STATUS_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
                {!STATUS_OPTIONS.some((o) => o.value === status) ? <option value={status}>{status}</option> : null}
              </Select>
            </Field>
            <div className="flex items-end pb-1.5">
              <Checkbox
                id="alert-false-positive"
                checked={falsePositive}
                disabled={!canWrite}
                onCheckedChange={(v) => setFalsePositive(v === true)}
                label="标记为误报（false_positive）"
              />
            </div>
          </div>
          <Field label="处置备注" htmlFor="alert-note" hint="记录研判结论、处置动作或误报原因；留空则不修改。">
            <Textarea id="alert-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} disabled={!canWrite} placeholder="例如：已确认内网扫描行为，来源为运维资产，已通知负责人…" />
          </Field>
          <div className="flex flex-wrap items-center gap-2">
            <RoleButton minRole="analyst" variant="primary" size="sm" loading={saving} onClick={() => void handleSave()}>
              保存处置
            </RoleButton>
            <RoleButton minRole="analyst" variant="secondary" size="sm" icon={<ArrowUpRight size={13} />} onClick={openEscalate} disabled={Boolean(alert.incident_id)} disabledTip="该告警已关联事件，无需重复升级">
              {alert.incident_id ? '已升级为事件' : '升级为事件'}
            </RoleButton>
            <Button size="sm" variant="secondary" icon={<Download size={13} />} loading={pcapLoading} onClick={() => void handlePcap()}>
              提取并下载 PCAP
            </Button>
            {alert.flow_id != null ? (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setFlowId(alert.flow_id ?? null);
                  setFlowOpen(true);
                }}
              >
                查看关联会话 #{alert.flow_id}
              </Button>
            ) : null}
            {alert.incident_id ? (
              <Link to={`/events/${alert.incident_id}`} className="inline-flex h-7 items-center gap-1 rounded-md px-2.5 text-small text-cyan-400 hover:bg-bg-3">
                打开事件 #{alert.incident_id}
                <ArrowUpRight size={13} />
              </Link>
            ) : null}
          </div>
          {pcapError ? <Banner tone="warn">{pcapError}</Banner> : null}
          {!canWrite ? <div className="text-caption text-ink-3">当前角色为 {role}（只读）：可查看证据与下载 PCAP，但不能修改告警状态或升级事件。</div> : null}
        </div>
      </SectionCard>

      <Modal
        open={escalateOpen}
        onOpenChange={(o) => {
          if (!escalating) setEscalateOpen(o);
        }}
        title="升级为事件"
        description="基于该告警创建新的事件（或在无告警冲突时由后端归并）。升级后告警将关联到事件，可在事件中心做攻击链分析。"
        size="md"
        footer={
          <>
            <Button variant="ghost" onClick={() => setEscalateOpen(false)} disabled={escalating}>
              取消
            </Button>
            <Button variant="primary" loading={escalating} onClick={() => void handleEscalate()}>
              确认升级
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {escalateError ? <Banner tone="danger">{escalateError}</Banner> : null}
          <Field label="事件标题" required htmlFor="esc-title">
            <Textarea id="esc-title" rows={2} value={escTitle} onChange={(e) => setEscTitle(e.target.value)} placeholder="事件标题（必填，最多约 200 字）" />
          </Field>
          <Field label="事件摘要" htmlFor="esc-summary">
            <Textarea id="esc-summary" rows={3} value={escSummary} onChange={(e) => setEscSummary(e.target.value)} placeholder="攻击概述、影响范围、已确认事实…" />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="事件严重级" htmlFor="esc-severity">
              <Select id="esc-severity" value={escSeverity} onChange={(e) => setEscSeverity(e.target.value)}>
                {SEVERITY_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="升级备注" htmlFor="esc-note">
              <Textarea id="esc-note" rows={1} value={escNote} onChange={(e) => setEscNote(e.target.value)} placeholder="可选：写入事件时间线" />
            </Field>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="删除该告警？"
        target={`告警 #${alert.id} · ${alert.alert_uid}`}
        confirmLabel="删除告警"
        tone="danger"
        loading={deleting}
        onConfirm={() => void handleDelete()}
        impact={
          <ul className="list-disc space-y-1 pl-4 text-small text-ink-2">
            <li>永久删除告警记录及其证据，删除后不可恢复；</li>
            <li>关联的事件、攻击链与统计数字可能随之变化；</li>
            <li>该操作仅管理员可执行，并写入审计日志。</li>
          </ul>
        }
      >
        <span className="text-small text-ink-2">建议优先使用"误报"或"关闭"状态保留取证记录；仅在确认数据为测试/脏数据时删除。</span>
      </ConfirmDialog>

      <FlowDetailDrawer flowId={flowId} open={flowOpen} onOpenChange={setFlowOpen} />
    </div>
  );
}

async function captureDownload(fileId: number, fallbackName?: string | null): Promise<string> {
  return captureApi.downloadPcapFile(fileId, fallbackName || `alert-pcap-${fileId}.pcap`);
}