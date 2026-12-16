import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, LockKeyhole, RefreshCw } from 'lucide-react';
import { Button, CopyButton, Tag } from '@/components/ui';
import { systemOpsApi } from '@/api/ops/system';
import type { EnvGate } from '@/types/api';

export type EnvGatesMap = Record<string, EnvGate>;

export interface EnvGateGuideState {
  gate?: string | null;
  code?: string | null;
  message?: string | null;
  details?: Record<string, unknown> | null;
}

export const ENV_GATE_DEFAULTS: EnvGatesMap = {
  response_live_enabled: {
    gate: 'response_live_enabled',
    env_name: 'NDR_RESPONSE_LIVE_ENABLED',
    env_enabled: false,
    setting_key: 'response.live_enabled',
    setting_value: false,
    effective: false,
    required_for: '真实响应（响应动作真实执行与防火墙 real 模式）',
    error_code: 'LIVE_MODE_DISABLED',
    error_message: '真实响应功能未启用（需要环境变量 NDR_RESPONSE_LIVE_ENABLED=true）',
    how_to_enable:
      '1) 在服务运行环境中设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true（systemd 部署写入 ndr.env，Docker 部署写入 compose environment 或 .env，Windows 本地演示在启动脚本/终端设置）；2) 重启 NDR 服务；3) 在 系统设置 → 响应处置 中开启 response.live_enabled 并保存。两项同时为 true 时生效。',
  },
  host_ops_enabled: {
    gate: 'host_ops_enabled',
    env_name: 'NDR_HOST_OPS_ENABLED',
    env_enabled: false,
    setting_key: 'host.ops_enabled',
    setting_value: false,
    effective: false,
    required_for: '主机级真实操作（主机隔离/恢复、服务与网络配置等）',
    error_code: 'HOST_OPS_DISABLED',
    error_message: '主机级真实操作未启用（需要环境变量 NDR_HOST_OPS_ENABLED=true）',
    how_to_enable:
      '1) 在服务运行环境中设置环境变量 NDR_HOST_OPS_ENABLED=true（systemd 部署写入 ndr.env，Docker 部署写入 compose environment 或 .env，Windows 本地演示在启动脚本/终端设置）；2) 重启 NDR 服务；3) 在 系统设置 → 主机运维 中开启 host.ops_enabled 并保存。两项同时为 true 时生效。',
  },
};

export const GATE_ERROR_TO_KEY: Record<string, string> = {
  LIVE_MODE_DISABLED: 'response_live_enabled',
  HOST_OPS_DISABLED: 'host_ops_enabled',
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function normalizeEnvGates(raw: unknown): EnvGatesMap {
  if (!isRecord(raw)) return {};
  const out: EnvGatesMap = {};
  for (const [key, value] of Object.entries(raw)) {
    if (isRecord(value) && typeof value.gate === 'string' && typeof value.env_name === 'string') {
      out[key] = value as unknown as EnvGate;
    }
  }
  return out;
}

export function gateForKey(gates: EnvGatesMap | undefined, key: string | null | undefined): EnvGate | undefined {
  if (!gates || !key) return undefined;
  if (gates[key]) return gates[key];
  return Object.values(gates).find((g) => g.gate === key);
}

export function findGateForSettingKey(gates: EnvGatesMap | undefined, settingKey: string | null | undefined, gateKey?: string | null): EnvGate | undefined {
  const byKey = gateForKey(gates, gateKey);
  if (byKey) return byKey;
  if (!gates || !settingKey) return undefined;
  return Object.values(gates).find((g) => g.setting_key === settingKey);
}

export function isGateEffective(gates: EnvGatesMap | undefined, key: string): boolean {
  return gateForKey(gates, key)?.effective === true;
}

export function liveResponseEffective(gates: EnvGatesMap | undefined): boolean {
  return isGateEffective(gates, 'response_live_enabled');
}

export function hostOpsEffective(gates: EnvGatesMap | undefined): boolean {
  return isGateEffective(gates, 'host_ops_enabled');
}

export function gateCategory(key: string | null | undefined): 'response' | 'host' {
  return key === 'host_ops_enabled' ? 'host' : 'response';
}

export function gateSettingsPath(key: string | null | undefined): string {
  return '/system?tab=settings&category=' + gateCategory(key);
}

export function gateSettingsLabel(key: string | null | undefined): string {
  return gateCategory(key) === 'host' ? '前往 系统设置 → 主机运维' : '前往 系统设置 → 响应处置';
}

export function gateEnvCommand(envName: string): string {
  return [
    '# 1) 写入环境变量（systemd 部署为 /opt/sulan-ndr/ndr.env）',
    "echo '" + envName + "=true' >> /opt/sulan-ndr/ndr.env",
    '# 2) 重启 NDR 服务',
    'sudo ndrctl restart',
  ].join('\n');
}

export function extractEnvGateError(error: unknown, gates?: EnvGatesMap): EnvGateGuideState | null {
  if (!isRecord(error)) return null;
  const code = typeof error.code === 'string' ? error.code : null;
  if (!code || !(code in GATE_ERROR_TO_KEY)) return null;
  const gate = GATE_ERROR_TO_KEY[code];
  const details = isRecord(error.details) ? error.details : null;
  const message = typeof error.message === 'string' ? error.message : gateForKey(gates, gate)?.error_message ?? null;
  return { gate, code, message, details };
}

export function useEnvGates() {
  const query = useQuery({ queryKey: ['ops', 'system', 'info'], queryFn: () => systemOpsApi.info(), staleTime: 30_000 });
  const gates = normalizeEnvGates(query.data?.features?.env_gates);
  return { gates, query, refetch: query.refetch, loaded: Boolean(query.data) };
}

export interface EnvGateGuidePanelProps {
  gateKey?: string | null;
  gates?: EnvGatesMap;
  code?: string | null;
  message?: string | null;
  details?: Record<string, unknown> | null;
  onRefresh?: () => void;
  refreshing?: boolean;
  showSettingsLink?: boolean;
  showRefresh?: boolean;
  testId?: string;
  className?: string;
  compact?: boolean;
}

export function resolveGateView(gates: EnvGatesMap | undefined, gateKey: string | null | undefined, details?: Record<string, unknown> | null): { gate: EnvGate; known: boolean } {
  const fromDetails = gateKey ? gateForKey(gates, gateKey) : undefined;
  const fallback = (gateKey && ENV_GATE_DEFAULTS[gateKey]) || ENV_GATE_DEFAULTS.response_live_enabled;
  const d = isRecord(details) ? details : {};
  const merged: EnvGate = {
    ...fallback,
    ...(fromDetails ?? {}),
    env_name: typeof d.env_name === 'string' && d.env_name ? d.env_name : fromDetails?.env_name ?? fallback.env_name,
    required_for: typeof d.required_for === 'string' && d.required_for ? d.required_for : fromDetails?.required_for ?? fallback.required_for,
    how_to_enable: typeof d.how_to_enable === 'string' && d.how_to_enable ? d.how_to_enable : fromDetails?.how_to_enable ?? fallback.how_to_enable,
  };
  return { gate: merged, known: Boolean(fromDetails) };
}

/** 环境门控引导面板：SystemSettingsTab 与 response 页面共用；包含双门控状态、三步启用步骤与可复制命令。 */
export function EnvGateGuidePanel({
  gateKey,
  gates,
  code,
  message,
  details,
  onRefresh,
  refreshing = false,
  showSettingsLink = true,
  showRefresh = true,
  testId = 'env-gate-guide',
  className,
  compact = false,
}: EnvGateGuidePanelProps) {
  const { gate, known } = resolveGateView(gates, gateKey, details);
  const envOn = known ? gate.env_enabled === true : false;
  const settingOn = known ? gate.setting_value === true : false;
  const effective = known && gate.effective === true;
  const serverGateError = code === 'LIVE_MODE_DISABLED' || code === 'HOST_OPS_DISABLED';
  const pending = known && envOn && !settingOn && !effective && !serverGateError;
  const categoryLabel = gateCategory(gate.gate) === 'host' ? '主机运维' : '响应处置';
  const heading = pending
    ? '环境变量已启用，还需开启设置项：' + gate.setting_key
    : known
      ? (effective ? '双门控已生效：' + (gate.required_for || gate.gate) : '需要同时开启环境变量与设置项：' + (gate.required_for || gate.gate))
      : '实时/主机真实操作需要环境变量与设置项双重门控';
  const command = gateEnvCommand(gate.env_name);
  const pendingText = '环境变量 ' + gate.env_name + ' 已启用，但设置项 ' + gate.setting_key + ' 尚未开启；开启并保存后双门控生效。';
  const errorText = message || (pending ? pendingText : (effective && !serverGateError ? null : gate.error_message || null));
  const steps = pending
    ? [{ key: 'setting', text: '前往 系统设置 → ' + categoryLabel + ' 开启 ' + gate.setting_key + ' 并保存；保存后双门控立即生效。' }]
    : effective && !serverGateError
      ? []
      : [
          { key: 'env', text: '设置环境变量 ' + gate.env_name + '=true（systemd 部署写入 /opt/sulan-ndr/ndr.env；Docker 写入 compose environment 或 .env；Windows 本地写入启动脚本/终端环境）。' },
          { key: 'restart', text: '重启 NDR 服务：sudo ndrctl restart。' },
          { key: 'setting', text: '刷新本页门控状态，再到 系统设置 → ' + categoryLabel + ' 开启 ' + gate.setting_key + ' 并保存；两项同时启用后生效。' },
        ];
  const showEnvCommand = !pending && (!effective || serverGateError);
  return (
    <section
      data-testid={testId}
      role={code ? 'alert' : 'region'}
      aria-label={'环境门控指引：' + gate.env_name}
      className={['rounded-lg border border-[color-mix(in_srgb,var(--tj-gold-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_8%,var(--tj-bg-1))] text-small text-ink-2', compact ? 'px-3 py-2' : 'px-3 py-2.5', className ?? ''].join(' ')}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-start gap-2">
          <LockKeyhole size={14} className="mt-0.5 shrink-0 text-gold-500" aria-hidden />
          <div className="min-w-0">
            <div className="font-medium text-ink-1" data-testid={testId + '-heading'}>{heading}</div>
            {errorText ? (
              <p className="mt-0.5 text-warn" data-testid={testId + '-message'}>
                {code === 'LIVE_MODE_DISABLED' || code === 'HOST_OPS_DISABLED' ? '服务端返回门控未启用（' + code + '）：' : null}
                {errorText}
              </p>
            ) : null}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5" data-testid={testId + '-tags'}>
          <Tag tone={known ? (envOn ? 'ok' : 'cinnabar') : 'neutral'}>环境变量 {gate.env_name}：{known ? (envOn ? '已启用' : '未启用') : '读取中'}</Tag>
          <Tag tone={known ? (settingOn ? 'ok' : 'cinnabar') : 'neutral'}>设置项 {gate.setting_key}：{known ? (settingOn ? '已开启' : '未开启') : '读取中'}</Tag>
          <Tag tone={known ? (effective ? 'ok' : 'gold') : 'neutral'}>双门控：{known ? (effective ? '已生效' : '未生效') : '读取中'}</Tag>
        </div>
      </div>
      {steps.length > 0 ? (
        <ol className={compact ? 'mt-1.5 list-decimal space-y-0.5 pl-5 text-caption text-ink-2' : 'mt-2 list-decimal space-y-1 pl-5 text-small text-ink-2'}>
          {steps.map((s) => <li key={s.key}>{s.text}</li>)}
        </ol>
      ) : null}
      {showEnvCommand ? (
        <div className="mt-2 flex flex-wrap items-center gap-2 rounded-md border border-line-1 bg-bg-0/60 px-2 py-1.5">
          <pre className="min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] leading-4 text-ink-2" data-testid={testId + '-commands'}>{command}</pre>
          <CopyButton text={command} label="复制启用命令" />
        </div>
      ) : null}
      {showEnvCommand && gate.how_to_enable ? (
        <p className="mt-1.5 text-caption leading-4 text-ink-3" data-testid={testId + '-howto'}>{gate.how_to_enable}</p>
      ) : null}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        {showRefresh && onRefresh ? (
          <Button type="button" size="sm" variant="secondary" onClick={onRefresh} loading={refreshing} data-testid={testId + '-refresh'}>
            <RefreshCw size={13} aria-hidden /> 刷新门控状态
          </Button>
        ) : null}
        {showSettingsLink ? (
          <Link
            to={gateSettingsPath(gate.gate)}
            className="inline-flex items-center gap-1 text-small text-cyan-400 hover:text-cyan-300"
            data-testid={testId + '-settings-link'}
          >
            {gateSettingsLabel(gate.gate)} <ArrowRight size={12} aria-hidden />
          </Link>
        ) : null}
        <span className="text-caption text-ink-3">模拟 / 演练 / 审批流程不受门控影响，可继续使用。</span>
      </div>
    </section>
  );
}
