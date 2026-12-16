// 响应处置 · 厂商支持矩阵：国产防火墙预设适配器、能力与默认配置
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, PlugZap, RefreshCw, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import { Banner, Button, Skeleton, Tag, EmptyState } from '@/components/ui';
import { PageHeader, SectionCard } from '@/components/domain';
import { OpsErrorBanner } from '@/components/ops/common';
import { responseApi } from '@/api/ops/response';
import { errorMessage } from '@/api/client';
import { asArray } from '@/lib/arrays';
import {
  EnvGateGuidePanel,
  liveResponseEffective,
  useEnvGates,
} from '@/pages/system/EnvGateGuide';
import {
  ACTION_LABEL, ADAPTER_LABEL, ADAPTER_TONE, REQUIRED_VENDOR_SET, RESPONSE_ACTION_TYPES, VENDOR_LABEL_FALLBACK,
} from './constants';
import {
  actionLabel, asRec, fieldLabel, fieldRequired, responseCheckText, sortVendorPresets, supportedActionList, unsupportedActionList,
} from './vendorUtils';

const FALLBACK_ENTRIES = Object.entries(VENDOR_LABEL_FALLBACK);

export function VendorsTab({ onPickVendor }: { onPickVendor: (vendor: string) => void }) {
  const q = useQuery({ queryKey: ['ops', 'response', 'vendors'], queryFn: () => responseApi.vendors(), staleTime: 300_000 });
  const { gates, query: gatesQuery, refetch: refetchGates } = useEnvGates();
  const liveReady = liveResponseEffective(gates);
  const items: Record<string, any>[] = useMemo(
    () => sortVendorPresets(Array.isArray(q.data?.items) ? (q.data!.items as Record<string, any>[]) : []),
    [q.data]
  );

  return (
    <div className="space-y-4" data-testid="response-vendors-tab">
      <PageHeader
        title="厂商支持矩阵"
        description="国产防火墙厂商预设适配器、默认端口、支持动作与配置字段。选择厂商后可直接基于预设新建设备；所有设备默认模拟模式，实时联动（live）需环境变量与设置项双门控及审批。"
        actions={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => void q.refetch()}>刷新</Button>}
      />
      <Banner tone="info">
        <div className="space-y-1">
          <div>重点支持六家国产防火墙：华三 H3C、华为、安恒信息、山石网科、深信服、奇安信；并保留其他国产厂商与通用适配。</div>
          <div className="text-caption text-ink-2">支持动作：{RESPONSE_ACTION_TYPES.map((a) => `${ACTION_LABEL[a]}（${a}）`).join('、')}。各厂商预设为可编辑模板（非厂商认证），实际联调前请按设备固件版本调整字段映射与命令模板。</div>
        </div>
      </Banner>
      {!liveReady ? (
        <EnvGateGuidePanel
          gateKey="response_live_enabled"
          gates={gates}
          onRefresh={() => void refetchGates()}
          refreshing={gatesQuery.isFetching}
          showSettingsLink
          testId="vendors-env-gate-guide"
          compact
        />
      ) : (
        <Banner tone="info">
          实时联动双门控已生效（环境变量 NDR_RESPONSE_LIVE_ENABLED=true 且设置项 response.live_enabled=true）：实时设备（mode=live）的测试与执行会连接真实防火墙；模拟/演练模式仍不触碰真实设备。
        </Banner>
      )}
      {q.error ? <OpsErrorBanner error={q.error} onRetry={() => void q.refetch()} title="厂商能力加载失败" /> : null}
      {q.isLoading ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="rounded-lg border border-line-1 bg-bg-2 p-4"><Skeleton className="h-5 w-1/2" /><Skeleton className="mt-3 h-4 w-full" /><Skeleton className="mt-2 h-4 w-4/5" /><Skeleton className="mt-4 h-8 w-28" /></div>
          ))}
        </div>
      ) : items.length === 0 ? (
        <>
          {!q.error ? (
            <EmptyState
              title="后端未返回厂商预设"
              description="无法从 GET /response/vendors 获取厂商列表；以下是前端内置的厂商列表，仍可在「防火墙设备」中手动选择厂商并配置适配器。"
            />
          ) : null}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {FALLBACK_ENTRIES.map(([key, name]) => (
              <SectionCard
                key={key}
                title={<span className="flex flex-wrap items-center gap-2">{name}<span className="font-mono text-[11px] font-normal text-ink-4">{key}</span></span>}
                tone={REQUIRED_VENDOR_SET.has(key) ? 'gold' : 'default'}
                actions={REQUIRED_VENDOR_SET.has(key) ? <Tag tone="gold">重点厂商</Tag> : <Tag tone="outline">内置列表</Tag>}
              >
                <p className="text-small text-ink-3">厂商预设暂不可用，可在「防火墙设备」中手动选择该厂商并设置适配器类型（rest / webhook / ssh_cli / command_template）与地址。预设模板需按固件版本调整。</p>
                <div className="mt-3 flex justify-end"><Button size="sm" variant="secondary" icon={<PlugZap size={13} />} onClick={() => onPickVendor(key)}>基于此厂商新建设备</Button></div>
              </SectionCard>
            ))}
          </div>
        </>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3" data-testid="response-vendors-grid">
          {items.map((v) => {
            const key = String(v.vendor ?? '');
            const fields: unknown[] = asArray(v.config_fields);
            const caps = asRec(v.capabilities);
            const adapterType = String(v.adapter_type ?? caps.adapter_type ?? '');
            const liveSupported = v.live_supported === true || v.live_supported === 'true' || caps.live_supported === true;
            const supported = supportedActionList(v.supported_actions ?? caps.supported_actions);
            const unsupported = unsupportedActionList(v.unsupported_actions ?? caps.unsupported_actions);
            const authFields = asArray(caps.auth_fields);
            const required = REQUIRED_VENDOR_SET.has(key);
            const verified = v.verified_on_device === true || caps.verified_on_device === true;
            const presetVersion = String(v.preset_version ?? caps.preset_version ?? '');
            const rcText = responseCheckText(v.response_check ?? caps.response_check);
            const notes = String(v.notes ?? '');
            const mapping = asRec(v.field_mapping ?? caps.field_mapping);
            const templates = asRec(v.command_templates ?? caps.command_templates);
            const hasTemplate = Object.keys(mapping).length > 0 || Object.keys(templates).length > 0;
            return (
              <SectionCard
                key={key}
                data-testid={`response-vendor-card-${key}`}
                title={<span className="flex flex-wrap items-center gap-2">{String(v.display_name ?? key)}<span className="font-mono text-[11px] font-normal text-ink-4">{key}</span></span>}
                tone={required ? 'gold' : liveSupported ? 'default' : 'flat'}
                actions={required ? <Tag tone="gold">重点国产厂商</Tag> : <Tag tone="outline">国产/通用</Tag>}
              >
                <div className="flex h-full flex-col gap-3" data-testid={`response-vendor-${key}`}>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Tag tone={ADAPTER_TONE[adapterType] ?? 'cyan'}>{ADAPTER_LABEL[adapterType] ?? adapterType ?? '—'}</Tag>
                    {liveSupported ? <Tag tone="cinnabar"><ShieldCheck size={11} className="mr-1" />支持实时联动</Tag> : <Tag tone="neutral">默认仅模拟</Tag>}
                    {v.default_port != null ? <Tag tone="outline">默认端口 {String(v.default_port)}</Tag> : null}
                    {presetVersion ? <Tag tone="outline">预设 {presetVersion}</Tag> : null}
                    {verified ? <Tag tone="ok">已实机认证</Tag> : <Tag tone="warn">未实机认证 · 需按固件调整</Tag>}
                  </div>

                  {(notes || !verified) ? (
                    <div className="rounded-md border border-gold-400/25 bg-gold-soft/30 px-2.5 py-2 text-caption leading-relaxed text-ink-2">
                      {notes || '预设模板非厂商认证，需按防火墙固件版本与接口文档调整 field_mapping / command_templates。'}
                    </div>
                  ) : null}

                  <div>
                    <div className="mb-1 flex items-center gap-1.5 text-caption text-ink-3"><CheckCircle2 size={12} className="text-ok" />支持动作（{supported.length || RESPONSE_ACTION_TYPES.length}）</div>
                    <div className="flex flex-wrap gap-1">
                      {(supported.length ? supported : [...RESPONSE_ACTION_TYPES]).map((a) => (
                        <span key={a} className="rounded-sm border border-ok/25 bg-ok/10 px-1.5 py-0.5 text-[10px] text-ink-1" title={`${actionLabel(a)}（${a}）`}>{ACTION_LABEL[a] ?? a}</span>
                      ))}
                    </div>
                  </div>

                  {unsupported.length > 0 ? (
                    <div>
                      <div className="mb-1 flex items-center gap-1.5 text-caption text-ink-3"><XCircle size={12} className="text-cinnabar-400" />不支持动作（{unsupported.length}）</div>
                      <ul className="space-y-1 text-caption text-ink-2">
                        {unsupported.map((u, i) => (
                          <li key={i} className="flex flex-wrap items-start gap-1.5">
                            <Tag tone="cinnabar">{actionLabel(u.action)}</Tag>
                            <span className="min-w-0 break-words text-ink-3">{String(u.reason ?? '该厂商预设不支持此动作')}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  {(fields.length > 0 || authFields.length > 0) ? (
                    <div>
                      <div className="mb-1 text-caption text-ink-3">认证 / 配置字段（{fields.length || authFields.length}）</div>
                      <div className="flex flex-wrap gap-1">
                        {(fields.length ? fields : authFields).map((f, i) => (
                          <span key={i} className="rounded-sm bg-bg-3 px-1.5 py-0.5 font-mono text-[10px] text-ink-2" title={fieldLabel(f)}>
                            {fieldLabel(f)}{fieldRequired(f) ? <span className="text-cinnabar-400"> *</span> : null}
                          </span>
                        ))}
                      </div>
                    </div>
                  ) : null}

                  {rcText ? (
                    <div className="flex items-start gap-1.5 text-caption text-ink-3">
                      <ShieldAlert size={12} className="mt-0.5 shrink-0 text-gold-500" />
                      <span className="min-w-0 break-words">{rcText}</span>
                    </div>
                  ) : null}

                  {hasTemplate ? (
                    <details className="rounded-md border border-line-1 bg-bg-0/40 px-2.5 py-2 text-caption">
                      <summary className="cursor-pointer font-medium text-ink-2">预设模板（字段映射 / 命令模板，需按固件调整）</summary>
                      <div className="mt-2 space-y-2">
                        {Object.keys(mapping).length > 0 ? (
                          <div>
                            <div className="mb-1 text-[11px] text-ink-3">field_mapping（{Object.keys(mapping).length} 个动作）</div>
                            <pre className="max-h-44 overflow-auto whitespace-pre rounded bg-bg-0 p-2 font-mono text-[10px] leading-relaxed text-ink-3">{JSON.stringify(mapping, null, 2)}</pre>
                          </div>
                        ) : null}
                        {Object.keys(templates).length > 0 ? (
                          <div>
                            <div className="mb-1 text-[11px] text-ink-3">command_templates（{Object.keys(templates).length} 个动作）</div>
                            <pre className="max-h-44 overflow-auto whitespace-pre rounded bg-bg-0 p-2 font-mono text-[10px] leading-relaxed text-ink-3">{JSON.stringify(templates, null, 2)}</pre>
                          </div>
                        ) : null}
                      </div>
                    </details>
                  ) : null}

                  <p className="text-caption text-ink-3">
                    {liveReady
                      ? '双门控已生效：实时联动需设备 mode=live 并通过审批，测试与执行会连接真实防火墙；模拟/演练模式仍不向真实设备发送请求。'
                      : '默认以模拟模式运行，不向真实设备发送请求。当前双门控未生效（需环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置项 response.live_enabled=true），实时选项已禁用；启用步骤见上方指引。'}
                  </p>

                  <div className="mt-auto flex justify-end pt-1">
                    <Button size="sm" variant="secondary" icon={<PlugZap size={13} />} onClick={() => onPickVendor(key)}>基于此厂商新建设备</Button>
                  </div>
                </div>
              </SectionCard>
            );
          })}
        </div>
      )}
      {q.error ? <p className="text-caption text-ink-3">错误详情：{errorMessage(q.error, '无法连接服务器')}</p> : null}
    </div>
  );
}
