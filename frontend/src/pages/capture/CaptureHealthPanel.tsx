// 采集健康面板（T47）：真实消费 GET /health → components.capture
import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { Activity, AlertTriangle, CheckCircle2, Plus, RefreshCw, Server, ShieldAlert } from 'lucide-react';
import { Banner, Button, Tag, Spinner } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { RoleButton } from '@/components/ops/common';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { cn } from '@/lib/cn';
import { useIsReleaseEdition } from '@/lib/edition';
import {
  CAPTURE_HEALTH_STATUS_LABEL,
  CAPTURE_HEALTH_STATUS_TONE,
  CAPTURE_MODE_LABEL,
  captureHealthFromStatus,
  captureHealthGuidance,
  collectCaptureReasons,
  describeCaptureReason,
  effectiveCaptureHealthStatus,
  guidanceHasAction,
  useCaptureHealth,
} from './captureHealth';
import { TASK_STATUS_LABEL } from './captureUtils';

export interface CaptureHealthPanelProps {
  /** 点击「创建采集任务」：切到采集任务页签并打开新建弹窗 */
  onCreateTask?: () => void;
  /** 前往采集任务页签 / PCAP 回放 */
  onGoTasks?: () => void;
  /** 前往采集接口页签 */
  onGoInterfaces?: () => void;
  className?: string;
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 rounded-sm border border-line-1 bg-bg-1/50 px-2.5 py-2">
      <dt className="text-[11px] tracking-[0.06em] text-ink-4">{label}</dt>
      <dd className="mt-1 min-w-0 break-words text-body-sm text-ink-1">{children}</dd>
    </div>
  );
}

function boolLabel(value: unknown, yes = '是', no = '否'): string {
  if (value === true) return yes;
  if (value === false) return no;
  return '未知';
}

/** 发布版不展示演示/模拟入口：后端 health 附带的降级说明在 release 下改写为 PCAP 回放口径。 */
export function displayHealthNote(note: string | null | undefined, release: boolean): string {
  if (!note) return '';
  if (!release) return note;
  return note
    .replace(/PCAP 回放\/演示模式/g, 'PCAP 回放')
    .replace(/演示模式/g, 'PCAP 回放')
    .replace(/演示/g, '回放');
}

/**
 * 采集健康面板：
 * - 真实轮询公开 /health（15s，页面隐藏暂停）；失败保留上次快照并明示，不用旧快照冒充正常。
 * - 只有 status=ready 且 ready=true 才显示正常；degraded 展示原因码、中文解释与操作指引。
 */
export function CaptureHealthPanel({ onCreateTask, onGoTasks, onGoInterfaces, className }: CaptureHealthPanelProps) {
  const navigate = useNavigate();
  const isReleaseEdition = useIsReleaseEdition();
  const healthQ = useCaptureHealth();
  const health = captureHealthFromStatus(healthQ.data);
  const loading = healthQ.isLoading && !healthQ.data;
  const err = healthQ.error;
  const hasSnapshot = healthQ.data != null && health != null;
  const stale = Boolean(err && hasSnapshot);
  const status = err && !hasSnapshot ? 'unavailable' : effectiveCaptureHealthStatus(health);
  const statusLabel = healthQ.data == null && loading ? '读取中' : CAPTURE_HEALTH_STATUS_LABEL[status] ?? status;
  const statusTone = CAPTURE_HEALTH_STATUS_TONE[status] ?? 'neutral';
  const reasons = collectCaptureReasons(health).filter((c) => !isReleaseEdition || c !== 'demo_mode');
  const guides = health ? captureHealthGuidance(health, isReleaseEdition ? 'release' : 'standard') : [];
  const activeTask = health?.active_task ?? null;
  const recentPackets = Number(health?.recent_packets ?? activeTask?.recent_packets ?? 0);
  const recentWindow = Number(health?.recent_window_seconds ?? 60);
  const lastPacketAt = health?.last_packet_at ?? activeTask?.last_packet_at ?? null;
  const activeCount = health?.active_tasks ?? (activeTask ? 1 : 0);
  const runningLive = health?.running_live_tasks ?? (activeTask?.mode === 'live' && activeTask?.status === 'running' ? 1 : 0);
  const iface = health?.interface ?? activeTask?.interface ?? null;
  const capability = health?.capability ?? null;
  const capabilityAvailable = capability?.available;
  const noTask = !activeTask && activeCount === 0;
  const showCreate = guidanceHasAction(guides, 'create_task') || (status !== 'ready' && noTask);
  const showServices = guidanceHasAction(guides, 'check_permissions') || guidanceHasAction(guides, 'service_logs');
  const showReplay = guidanceHasAction(guides, 'use_replay');
  const showMirror = guidanceHasAction(guides, 'check_mirror');

  return (
    <div data-testid="capture-health-panel" data-health-status={loading ? 'loading' : status} className={cn('min-w-0', className)}>
      <SectionCard
        title={
          <span className="flex flex-wrap items-center gap-2">
            <Activity size={16} className="text-cyan-400" aria-hidden="true" />
            采集健康
            <span data-testid="capture-health-status" data-status={status}>
              <Tag tone={statusTone}>{statusLabel}</Tag>
            </span>
            {health ? <span className="font-mono text-caption font-normal text-ink-4">{health.status}{health.ready === true ? ' · ready=true' : ''}</span> : null}
            {!isReleaseEdition && health?.simulated ? <Tag tone="gold">模拟</Tag> : null}
            {stale ? <Tag tone="gold">保留上次快照</Tag> : null}
          </span>
        }
        description={
          <>来自 GET /health → components.capture · 每 15 秒轮询，页面隐藏时暂停 · 仅当抓包能力可用{isReleaseEdition ? '' : '、非演示模式'}、实时任务运行且近 {recentWindow} 秒内收到流量包时判定为正常</>
        }
        actions={
          <Button
            size="sm"
            variant="secondary"
            icon={<RefreshCw size={13} className={healthQ.isFetching ? 'animate-spin' : undefined} />}
            loading={healthQ.isFetching && !loading}
            onClick={() => void healthQ.refetch()}
            data-testid="capture-health-refresh"
          >
            刷新健康
          </Button>
        }
      >
        {loading ? (
          <div className="flex items-center gap-2 py-2 text-body-sm text-ink-3" aria-busy="true">
            <Spinner size={14} /> 正在读取采集健康状态…
          </div>
        ) : (
          <div className="space-y-3">
            {stale ? (
              <div data-testid="capture-health-stale">
                <Banner
                  tone="warn"
                  action={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={() => void healthQ.refetch()}>重试</Button>}
                >
                  采集健康刷新失败，已保留上次成功快照（{formatDateTime(health?.evaluated_at)}）：{errorMessage(err, '请求失败')}。快照可能已过期，请勿视为当前正常状态。
                </Banner>
              </div>
            ) : null}

            {err && !hasSnapshot ? (
              <div data-testid="capture-health-error">
                <Banner
                  tone="danger"
                  action={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={() => void healthQ.refetch()}>重试</Button>}
                >
                  采集健康状态获取失败（{errorMessage(err, '请求失败')}）。当前无法确认采集是否正常，请检查后端服务与 /health 接口。
                </Banner>
              </div>
            ) : null}

            {!health && !err && healthQ.data != null ? (
              <Banner tone="warn">
                /health 响应未包含可识别的 components.capture 明细（旧版摘要不作为正常依据），无法确认实时采集是否正常。
              </Banner>
            ) : null}

            {health ? (
              <>
                {status === 'ready' ? (
                  <Banner tone="info">
                    <span className="inline-flex items-start gap-1.5">
                      <CheckCircle2 size={14} className="mt-0.5 shrink-0 text-ok" aria-hidden="true" />
                      <span>
                        实时采集正常：抓包能力可用、实时任务运行中且运行器存活，近 {recentWindow} 秒收到 {formatNumber(recentPackets)} 个流量包。
                      </span>
                    </span>
                  </Banner>
                ) : (
                  <Banner tone={status === 'unavailable' ? 'danger' : 'warn'}>
                    <span className="inline-flex items-start gap-1.5">
                      <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                      <span>
                        采集当前为「{statusLabel}」（{health.status}）
                        {health.note ? <>：{displayHealthNote(health.note, isReleaseEdition)}</> : null}
                        {!health.note && reasons.length > 0 ? <>：{reasons.map((c) => describeCaptureReason(c).label).join('；')}</> : null}
                        。未满足正常采集条件，请按下方指引处理。
                      </span>
                    </span>
                  </Banner>
                )}

                <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
                  <Fact label="采集模式">
                    <span className="font-mono text-[12px]">{isReleaseEdition && health.mode === 'demo' ? '内置回放' : CAPTURE_MODE_LABEL[health.mode ?? ''] ?? health.mode ?? '—'}</span>
                    <span className="ml-1.5 text-caption text-ink-4">raw_capture={boolLabel(health.raw_capture)}{isReleaseEdition ? '' : ` · simulated=${boolLabel(health.simulated)}`}</span>
                  </Fact>
                  <Fact label="活动任务 / 运行中实时任务">
                    <span className="font-mono">{formatNumber(activeCount)}</span> 个活动任务 · <span className="font-mono">{formatNumber(runningLive)}</span> 个运行中实时任务
                    {activeTask ? (
                      <div className="mt-0.5 truncate text-caption text-ink-3" title={activeTask.name ?? undefined}>
                        #{activeTask.id ?? '—'} {activeTask.name ?? '任务'} · {TASK_STATUS_LABEL[activeTask.status ?? ''] ?? activeTask.status ?? '—'}
                        {activeTask.is_simulated ? (isReleaseEdition ? ' · 内置回放' : ' · 模拟') : ''}
                      </div>
                    ) : (
                      <div className="mt-0.5 text-caption text-ink-4">当前没有实时采集任务</div>
                    )}
                  </Fact>
                  <Fact label="采集运行器">
                    <span className={cn('font-mono', health.runner_alive === true ? 'text-ok' : health.runner_alive === false ? 'text-cinnabar' : 'text-ink-3')}>
                      {health.runner_alive === true ? '存活' : health.runner_alive === false ? '未存活' : '未知'}
                    </span>
                    <span className="ml-1.5 text-caption text-ink-4">runner_alive={boolLabel(health.runner_alive)}</span>
                  </Fact>
                  <Fact label="监听网卡接口">
                    <span className="font-mono text-[12px]">{iface || '—'}</span>
                  </Fact>
                  <Fact label={`近期收包（${recentWindow} 秒窗口）`}>
                    <span className="font-mono">{formatNumber(recentPackets)}</span> 包 · 接收中：{boolLabel(health.receiving ?? activeTask?.receiving)}
                    <div className="mt-0.5 text-caption text-ink-3">
                      最近收包：{lastPacketAt ? `${formatDateTime(lastPacketAt)}（${formatRelativeTime(lastPacketAt)}）` : '暂无'}
                    </div>
                  </Fact>
                  <Fact label="抓包能力">
                    <span className={cn('font-mono text-[12px]', capabilityAvailable === true ? 'text-ok' : capabilityAvailable === false ? 'text-cinnabar' : 'text-ink-3')}>
                      {capabilityAvailable === true ? '可用' : capabilityAvailable === false ? '不可用' : '未知'}
                    </span>
                    <span className="ml-1.5 text-caption text-ink-4">
                      platform={capability?.platform ?? '—'}
                      {capability?.reason ? ` · reason=${capability.reason}` : ''}
                      {!isReleaseEdition && capability?.demo_mode ? ' · demo_mode' : ''}
                    </span>
                    {capability?.note ? <div className="mt-0.5 text-caption text-ink-3">{displayHealthNote(capability.note, isReleaseEdition)}</div> : null}
                  </Fact>
                </dl>

                {reasons.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5" data-testid="capture-health-reasons">
                    <span className="mr-1 text-caption text-ink-4">原因码</span>
                    {reasons.map((code) => {
                      const g = describeCaptureReason(code);
                      return (
                        <Tag key={code} tone="outline">
                          {g.label} <span className="font-mono text-[10px] text-ink-3">{code}</span>
                        </Tag>
                      );
                    })}
                  </div>
                ) : null}

                {status !== 'ready' && guides.length > 0 ? (
                  <div className="rounded-md border border-line-1 bg-bg-1/60 p-3" data-testid="capture-health-guidance">
                    <div className="flex items-center gap-1.5 text-caption font-medium tracking-[0.06em] text-ink-2">
                      <ShieldAlert size={13} className="text-gold-500" aria-hidden="true" /> 降级原因与处置指引
                    </div>
                    <ul className="mt-2 space-y-2">
                      {guides.map((g) => (
                        <li key={g.code} className="text-body-sm leading-relaxed text-ink-2">
                          <span className="font-medium text-ink-1">{g.label}</span>
                          <span className="ml-1.5 font-mono text-[11px] text-ink-4">{g.code}</span>
                          <p className="mt-0.5 text-small text-ink-3">{g.advice}</p>
                        </li>
                      ))}
                    </ul>
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      {showCreate ? (
                        <RoleButton
                          size="sm"
                          variant="primary"
                          minRole="analyst"
                          icon={<Plus size={13} />}
                          onClick={onCreateTask}
                          data-testid="capture-health-create-task"
                        >
                          创建采集任务
                        </RoleButton>
                      ) : null}
                      {onGoTasks && !showCreate ? (
                        <Button size="sm" variant="secondary" icon={<Activity size={13} />} onClick={onGoTasks}>查看采集任务</Button>
                      ) : null}
                      {showMirror && onGoInterfaces ? (
                        <Button size="sm" variant="secondary" onClick={onGoInterfaces}>检查采集接口</Button>
                      ) : null}
                      {showReplay && onGoTasks ? (
                        <Button size="sm" variant="secondary" onClick={onGoTasks}>前往 PCAP 回放</Button>
                      ) : null}
                      {showServices ? (
                        <Button size="sm" variant="secondary" icon={<Server size={13} />} onClick={() => navigate('/system?tab=services')}>前往系统服务</Button>
                      ) : null}
                    </div>
                  </div>
                ) : null}

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line-1 pt-2.5 text-caption text-ink-4">
                  <span>健康评估时间：{formatDateTime(health.evaluated_at)}</span>
                  <span>最近刷新：{healthQ.dataUpdatedAt ? formatRelativeTime(healthQ.dataUpdatedAt) : '—'}</span>
                <span>{isReleaseEdition
                  ? '判定规则：ready 仅在能力可用 + 实时任务运行中且非内置回放 + 运行器存活 + 近期有流量包时成立；无流量只降级，不伪装正常。'
                  : '判定规则：ready 仅在能力可用 + 非演示 + 实时任务运行中且非模拟 + 运行器存活 + 近期有流量包时成立；无流量只降级，不伪装正常。'}</span>
                </div>
              </>
            ) : null}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

export default CaptureHealthPanel;
