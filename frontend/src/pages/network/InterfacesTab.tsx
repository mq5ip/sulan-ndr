// 网卡配置：只读浏览 + 元数据编辑 + L3 预览 / 应用（428 确认令牌，非 Linux 模拟）
import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, Network, Pencil, RefreshCw, Save } from 'lucide-react';
import { Banner, Button, Checkbox, CodeViewer, Drawer, Field, Input, Select, Tag, Textarea, ConfirmDialog } from '@/components/ui';
import { OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { networkApi } from '@/api/ops/network';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';

type Rec = Record<string, any>;

const ROLE_LABEL: Record<string, string> = { management: '管理口', capture: '采集口', other: '其他' };
const ROLE_TONE: Record<string, 'cyan' | 'gold' | 'neutral'> = { management: 'gold', capture: 'cyan', other: 'neutral' };

interface FormState {
  alias: string;
  role: string;
  capture_enabled: boolean;
  promiscuous: boolean;
  description: string;
  is_management: boolean;
  mode: string;
  ipv4_address: string;
  prefix_len: string;
  gateway: string;
  dns_text: string;
  allow_reconnect: boolean;
}

function formFrom(iface: Rec): FormState {
  return {
    alias: String(iface.alias ?? ''),
    role: String(iface.role ?? 'other'),
    capture_enabled: Boolean(iface.capture_enabled),
    promiscuous: Boolean(iface.promiscuous),
    description: String(iface.description ?? ''),
    is_management: Boolean(iface.is_management),
    mode: String(iface.mode ?? 'dhcp'),
    ipv4_address: String(iface.ipv4_address ?? ''),
    prefix_len: iface.prefix_len != null ? String(iface.prefix_len) : '',
    gateway: String(iface.gateway ?? ''),
    dns_text: (Array.isArray(iface.dns_servers) ? iface.dns_servers : []).join(', '),
    allow_reconnect: false,
  };
}

function parseList(text: string): string[] {
  const out: string[] = [];
  for (const part of text.split(/[\s,;]+/)) {
    const v = part.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

function currentL3(iface: Rec): { mode: string; ipv4_address: string; prefix_len: string; gateway: string; dns_servers: string[] } {
  return {
    mode: String(iface.mode ?? 'dhcp'),
    ipv4_address: String(iface.ipv4_address ?? ''),
    prefix_len: iface.prefix_len != null ? String(iface.prefix_len) : '',
    gateway: String(iface.gateway ?? ''),
    dns_servers: Array.isArray(iface.dns_servers) ? iface.dns_servers.map(String) : [],
  };
}

function buildPayload(iface: Rec, form: FormState): { payload: Rec; error: string | null; noop: boolean } {
  const payload: Rec = {};
  const alias = form.alias.trim();
  if (alias !== String(iface.alias ?? '')) payload.alias = alias;
  if (form.role !== String(iface.role ?? 'other')) payload.role = form.role;
  if (form.capture_enabled !== Boolean(iface.capture_enabled)) payload.capture_enabled = form.capture_enabled;
  if (form.promiscuous !== Boolean(iface.promiscuous)) payload.promiscuous = form.promiscuous;
  if (form.is_management !== Boolean(iface.is_management)) payload.is_management = form.is_management;
  const desc = form.description.trim();
  if (desc !== String(iface.description ?? '')) payload.description = desc;

  const cur = currentL3(iface);
  const desired: { mode: string; ipv4_address: string; prefix_len: string; gateway: string; dns_servers: string[] } = {
    mode: form.mode,
    ipv4_address: form.mode === 'static' ? form.ipv4_address.trim() : '',
    prefix_len: form.mode === 'static' ? form.prefix_len.trim() : '',
    gateway: form.mode === 'static' ? form.gateway.trim() : '',
    dns_servers: parseList(form.dns_text),
  };
  const l3Changed = JSON.stringify(cur) !== JSON.stringify(desired);
  if (l3Changed) {
    if (desired.mode === 'static') {
      if (!desired.ipv4_address) return { payload, error: '静态模式必须填写 IPv4 地址', noop: false };
      const prefix = Number(desired.prefix_len);
      if (!desired.prefix_len || !Number.isInteger(prefix) || prefix < 1 || prefix > 32) return { payload, error: '前缀长度必须为 1-32 的整数', noop: false };
      payload.mode = 'static';
      payload.ipv4_address = desired.ipv4_address;
      payload.prefix_len = prefix;
      payload.gateway = desired.gateway;
      payload.dns_servers = desired.dns_servers;
    } else {
      payload.mode = 'dhcp';
      payload.dns_servers = desired.dns_servers;
    }
    if (form.allow_reconnect) payload.allow_reconnect = true;
  }
  return { payload, error: null, noop: Object.keys(payload).length === 0 };
}

export function InterfacesTab() {
  const qc = useQueryClient();
  const [editing, setEditing] = useState<Rec | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [preview, setPreview] = useState<Rec | null>(null);
  const editingNameRef = useRef<string>('');
  editingNameRef.current = editing ? String(editing.name) : '';

  const listQuery = useQuery({ queryKey: ['ops', 'network', 'interfaces'], queryFn: () => networkApi.interfaces() });
  const data = listQuery.data ?? {};
  const items: Rec[] = Array.isArray(data.items) ? data.items : [];
  const platform: Rec = data.platform ?? {};
  const simulated = Boolean(data.simulated ?? platform.simulated);

  const set = (patch: Partial<FormState>) => setForm((prev) => (prev ? { ...prev, ...patch } : prev));

  const openEdit = (iface: Rec) => {
    setEditing(iface);
    setForm(formFrom(iface));
    setFormError(null);
    setPreview(null);
    confirmed.reset();
  };
  const closeEdit = () => {
    setEditing(null);
    setForm(null);
    setPreview(null);
    setFormError(null);
  };

  const previewMut = useMutation({
    mutationFn: (args: { name: string; payload: Rec }) => networkApi.previewInterface(args.name, args.payload),
    onSuccess: (res) => { setPreview(res); setFormError(null); },
    onError: (e) => { setPreview(null); setFormError(errorMessage(e, '演练预览失败')); },
  });

  const confirmed = useConfirmedAction<[string, Rec], Rec>({
    action: 'network.apply',
    target: editingNameRef.current,
    purpose: 'ui:network.apply:interface',
    resolveTarget: (args) => args[0] || editingNameRef.current,
    execute: (args, token) => networkApi.updateInterface(args[0], args[1], token),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ops', 'network'] });
      closeEdit();
    },
  });

  const lastResult: Rec | null = confirmed.lastResult;
  const build = (): { payload: Rec; error: string | null; noop: boolean } | null => {
    if (!editing || !form) return null;
    return buildPayload(editing, form);
  };

  const handlePreview = () => {
    const res = build();
    if (!res || !editing) return;
    if (res.error) { setFormError(res.error); return; }
    if (res.noop) { setFormError('没有检测到任何变更，无需预览'); return; }
    previewMut.mutate({ name: String(editing.name), payload: res.payload });
  };
  const handleSave = () => {
    const res = build();
    if (!res || !editing) return;
    if (res.error) { setFormError(res.error); return; }
    if (res.noop) { setFormError('没有检测到任何变更'); return; }
    setFormError(null);
    void confirmed.run(String(editing.name), res.payload);
  };

  useEffect(() => {
    if (!editing) setPreview(null);
  }, [editing]);

  const commands: string[] = useMemo(() => {
    const raw = preview?.commands;
    if (!Array.isArray(raw)) return [];
    return raw.map((c) => (Array.isArray(c) ? c.join(' ') : String(c)));
  }, [preview]);

  return (
    <div className="space-y-4" data-testid="network-interfaces-tab">
      <Banner tone={simulated ? 'sim' : 'info'}>
        {simulated
          ? '当前主机为模拟环境或未启用真实应用：保存 L3 配置只会写入数据库并以 simulated:true / executed:false 返回，不会改动系统网络。'
          : '当前主机支持真实应用：L3 配置保存时需管理员二次确认令牌（428），并将真实下发到系统网络。'}
        {platform.is_linux != null ? <span className="ml-2 text-ink-3">平台：{platform.is_linux ? 'Linux' : '非 Linux'} · 原始执行能力：{platform.raw_available ? '可用' : '不可用'}</span> : null}
      </Banner>

      {lastResult ? (
        <Banner
          tone={lastResult.simulated ? 'warn' : 'info'}
          onClose={() => confirmed.reset()}
        >
          <span data-testid="network-iface-result">
            网卡 {String(lastResult.name ?? lastResult.interface?.name ?? '')}：{String(lastResult.message ?? '操作完成')}
            <span className="ml-2 font-mono text-[11px] text-ink-3">simulated:{String(Boolean(lastResult.simulated))} · executed:{String(Boolean(lastResult.executed))}{lastResult.requires_reconnect ? ' · 需要重新连接' : ''}</span>
          </span>
        </Banner>
      ) : null}

      {listQuery.error ? <OpsErrorBanner error={listQuery.error} title="网卡列表加载失败" onRetry={() => void listQuery.refetch()} /> : null}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-small text-ink-3">
          共 <span className="font-mono text-ink-1">{items.length}</span> 个网卡
          {data.generated_at ? <span className="ml-3">生成于 {formatDateTime(data.generated_at)}</span> : null}
        </div>
        <Button variant="ghost" size="sm" icon={<RefreshCw size={13} aria-hidden />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
      </div>

      {listQuery.isLoading ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((i) => <div key={i} className="h-44 animate-pulse rounded-lg border border-line-1 bg-bg-2" />)}
        </div>
      ) : items.length === 0 ? (
        <div className="rounded-lg border border-dashed border-line-2 bg-bg-2/50 px-6 py-12 text-center text-small text-ink-3">未发现可配置的网卡。</div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {items.map((iface) => {
            const name = String(iface.name ?? '');
            const up = iface.is_up ?? iface.state === 'up';
            const dns: string[] = Array.isArray(iface.dns_servers) ? iface.dns_servers.map(String) : [];
            return (
              <div key={name} className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-line-1 bg-bg-2 p-4" data-testid={`network-iface-card-${name}`}>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Network size={15} className="shrink-0 text-cyan-400" aria-hidden />
                      <span className="truncate font-mono text-h2 font-medium text-ink-1">{name}</span>
                      <Tag tone={up ? 'ok' : 'neutral'}>{up ? 'UP' : 'DOWN'}</Tag>
                    </div>
                    <div className="mt-0.5 truncate text-small text-ink-3">{String(iface.alias || iface.display_name || '未设置别名')}</div>
                  </div>
                  <div className="flex min-w-0 max-w-full flex-wrap justify-end gap-1">
                    <Tag tone={ROLE_TONE[String(iface.role)] ?? 'neutral'}>{ROLE_LABEL[String(iface.role)] ?? String(iface.role ?? '—')}</Tag>
                    {iface.is_management ? <Tag tone="gold">管理口</Tag> : null}
                    {iface.exists === false ? <Tag tone="gold">仅配置</Tag> : null}
                  </div>
                </div>
                <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-small">
                  <div className="col-span-2 flex items-baseline justify-between gap-2"><dt className="text-ink-3">地址</dt><dd className="truncate font-mono text-ink-1">{iface.ipv4_address ? `${iface.ipv4_address}/${iface.prefix_len ?? '?'}` : '—'}</dd></div>
                  <div className="flex items-baseline justify-between gap-2"><dt className="text-ink-3">模式</dt><dd className="font-mono text-ink-2">{iface.mode === 'static' ? 'static' : 'dhcp'}</dd></div>
                  <div className="flex items-baseline justify-between gap-2"><dt className="text-ink-3">网关</dt><dd className="truncate font-mono text-ink-2">{iface.gateway || '—'}</dd></div>
                  <div className="flex items-baseline justify-between gap-2"><dt className="text-ink-3">链路</dt><dd className="font-mono text-ink-2">{iface.is_up ? 'up' : 'down'}{iface.speed_mbps ? ` · ${iface.speed_mbps}M` : ''}{iface.mtu ? ` · MTU ${iface.mtu}` : ''}</dd></div>
                  <div className="flex items-baseline justify-between gap-2"><dt className="text-ink-3">MAC</dt><dd className="truncate font-mono text-[11px] text-ink-2">{iface.mac || '—'}</dd></div>
                  <div className="col-span-2 flex items-baseline justify-between gap-2"><dt className="shrink-0 text-ink-3">DNS</dt><dd className="truncate font-mono text-[11px] text-ink-2" title={dns.join(', ')}>{dns.length ? dns.join(', ') : '—'}</dd></div>
                </dl>
                <div className="flex flex-wrap gap-1.5">
                  <Tag tone={iface.capture_enabled ? 'cyan' : 'neutral'}>采集{iface.capture_enabled ? '已启用' : '未启用'}</Tag>
                  <Tag tone={iface.promiscuous ? 'cyan' : 'neutral'}>混杂模式{iface.promiscuous ? '开' : '关'}</Tag>
                </div>
                <div className="mt-auto flex items-center justify-end gap-1.5 border-t border-line-1 pt-2.5">
                  <RoleButton minRole="admin" variant="ghost" size="sm" icon={<Pencil size={13} aria-hidden />} onClick={() => openEdit(iface)}>编辑配置</RoleButton>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <Drawer
        open={Boolean(editing)}
        onOpenChange={(o) => { if (!o && !confirmed.confirming) closeEdit(); }}
        title={editing ? `编辑网卡 · ${String(editing.name)}` : '编辑网卡'}
        description="只提交变更字段：元数据直接保存；L3 字段变更可先演练预览，再走确认流程应用。"
        size="lg"
        footer={
          <>
            <Button variant="ghost" onClick={() => { setPreview(null); setFormError(null); handlePreview(); }} loading={previewMut.isPending} icon={<Eye size={14} aria-hidden />} disabled={!form}>演练预览</Button>
            <Button variant="primary" onClick={handleSave} loading={confirmed.running} icon={<Save size={14} aria-hidden />} disabled={!form}>保存并应用</Button>
          </>
        }
      >
        {editing && form ? (
          <div className="space-y-4">
            {formError ? <Banner tone="danger">{formError}</Banner> : null}
            {confirmed.error && !confirmed.open ? <Banner tone="danger">{confirmed.error}</Banner> : null}
            {String(editing.name) === 'lo' || (editing.is_management && editing.exists === false) ? (
              <Banner tone="info">回环接口通常不允许修改角色/地址；管理口会话地址变更需要勾选「允许重连」。</Banner>
            ) : null}

            <div className="space-y-1 text-ink-2">
              <div className="text-small font-medium text-cyan-400">元数据</div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="别名" htmlFor="if-alias"><Input id="if-alias" value={form.alias} maxLength={128} onChange={(e) => set({ alias: e.target.value })} placeholder="例如 外网采集口" /></Field>
                <Field label="角色" htmlFor="if-role">
                  <Select id="if-role" value={form.role} onChange={(e) => set({ role: e.target.value })}>
                    <option value="management">管理口（management）</option>
                    <option value="capture">采集口（capture）</option>
                    <option value="other">其他（other）</option>
                  </Select>
                </Field>
                <Field label="描述" htmlFor="if-desc" className="sm:col-span-2"><Textarea id="if-desc" rows={2} value={form.description} maxLength={1000} onChange={(e) => set({ description: e.target.value })} placeholder="用途说明（可选）" /></Field>
              </div>
              <div className="flex flex-wrap gap-x-5 gap-y-2 pt-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
                  <Checkbox checked={form.capture_enabled} onCheckedChange={(v) => set({ capture_enabled: v === true })} aria-label="启用采集" />启用采集
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
                  <Checkbox checked={form.promiscuous} onCheckedChange={(v) => set({ promiscuous: v === true })} aria-label="混杂模式" />混杂模式
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
                  <Checkbox checked={form.is_management} onCheckedChange={(v) => set({ is_management: v === true })} aria-label="标记为管理口" />标记为管理口
                </label>
              </div>
            </div>

            <div className="space-y-1 border-t border-line-1 pt-3 text-ink-2">
              <div className="text-small font-medium text-cyan-400">三层网络（L3）</div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="地址模式" htmlFor="if-mode">
                  <Select id="if-mode" value={form.mode} onChange={(e) => set({ mode: e.target.value })}>
                    <option value="dhcp">DHCP（自动获取）</option>
                    <option value="static">静态地址（static）</option>
                  </Select>
                </Field>
                <Field label="DNS 服务器" htmlFor="if-dns" hint="逗号或换行分隔，最多 8 个合法 IPv4/IPv6 地址">
                  <Input id="if-dns" value={form.dns_text} onChange={(e) => set({ dns_text: e.target.value })} placeholder="223.5.5.5, 119.29.29.29" />
                </Field>
                {form.mode === 'static' ? (
                  <>
                    <Field label="IPv4 地址" htmlFor="if-ip" required><Input id="if-ip" value={form.ipv4_address} onChange={(e) => set({ ipv4_address: e.target.value })} placeholder="192.168.10.5" className="font-mono" /></Field>
                    <Field label="前缀长度" htmlFor="if-prefix" required><Input id="if-prefix" type="number" min={1} max={32} value={form.prefix_len} onChange={(e) => set({ prefix_len: e.target.value })} placeholder="24" className="font-mono" /></Field>
                    <Field label="默认网关" htmlFor="if-gw" hint="可留空；填写时必须与接口 IP 同网段且不能相同" className="sm:col-span-2"><Input id="if-gw" value={form.gateway} onChange={(e) => set({ gateway: e.target.value })} placeholder="192.168.10.1（可选）" className="font-mono" /></Field>
                  </>
                ) : (
                  <div className="sm:col-span-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2 text-small text-ink-3">切换为 DHCP 时将清空静态地址、前缀与网关字段，仅保留 DNS 配置。</div>
                )}
              </div>
              {form.allow_reconnect ? null : (
                <label className="mt-2 inline-flex cursor-pointer items-center gap-2 text-small text-ink-2">
                  <Checkbox checked={form.allow_reconnect} onCheckedChange={(v) => set({ allow_reconnect: v === true })} aria-label="允许重连管理口" />允许重连管理口（管理口会话地址变更时使用）
                </label>
              )}
            </div>

            {preview ? (
              <div className="space-y-2 border-t border-line-1 pt-3" data-testid="network-iface-preview">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-small font-medium text-cyan-400">演练预览</span>
                  <Tag tone="neutral">dry_run</Tag>
                  <Tag tone={preview.simulated ? 'gold' : 'cyan'}>{preview.simulated ? '模拟' : '真实命令'}</Tag>
                  <Tag tone="neutral">executed:{String(Boolean(preview.executed))}</Tag>
                </div>
                <Banner tone="info" inline>{String(preview.message ?? '演练完成，未写入系统配置、未持久化。')}</Banner>
                {commands.length ? (
                  <CodeViewer code={commands.join('\n')} language="bash" maxHeight={180} />
                ) : (
                  <div className="text-small text-ink-3">本次变更无需执行命令（仅元数据）。</div>
                )}
                {preview.desired ? <CodeViewer code={JSON.stringify(preview.desired, null, 2)} language="json" maxHeight={160} /> : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      <ConfirmDialog
        open={confirmed.open}
        onOpenChange={(o) => { if (!o) confirmed.cancel(); }}
        title="确认应用网卡配置？"
        target={editing ? String(editing.name) : undefined}
        confirmLabel="应用网卡配置"
        tone="danger"
        loading={confirmed.confirming}
        error={confirmed.error}
        onConfirm={() => void confirmed.confirm()}
        impact={
          <>
            <div>将下发 L3 网络配置到 <span className="font-mono text-ink-1">{editing ? String(editing.name) : '—'}</span>：</div>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-small">
              <li>Linux 主机将真实修改系统网络配置，可能导致连接中断</li>
              <li>非 Linux 主机只保存数据库配置并返回模拟结果（不真实执行）</li>
              <li>真实请求需携带一次性确认令牌，有效期约 {Math.max(0, confirmed.remainingSeconds)} 秒</li>
            </ul>
          </>
        }
      >
        {confirmed.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2 text-small">
            <span className="text-cinnabar-400">确认令牌已过期</span>
            <Button size="sm" variant="secondary" loading={confirmed.issuing} onClick={() => void confirmed.reissue()}>重新获取令牌</Button>
          </div>
        ) : confirmed.issuing ? (
          <div className="text-small text-ink-3">正在申请确认令牌…</div>
        ) : (
          <div className="text-small text-ink-3">确认令牌剩余有效期约 {confirmed.remainingSeconds} 秒。</div>
        )}
      </ConfirmDialog>
    </div>
  );
}
