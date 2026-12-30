// DNS 配置：解析器 / 搜索域 / resolv.conf 演练预览 / 应用（428 确认令牌，非 Linux 模拟）
import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, RotateCcw, Save } from 'lucide-react';
import { Banner, Button, CodeViewer, ConfirmDialog, DescriptionList, Field, Tag, Textarea } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { networkApi } from '@/api/ops/network';
import { errorMessage } from '@/api/client';

type Rec = Record<string, any>;

function parseList(text: string): string[] {
  const out: string[] = [];
  for (const part of text.split(/[\s,;]+/)) {
    const v = part.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

function serversToText(value: unknown): string {
  return Array.isArray(value) ? value.map(String).join(', ') : '';
}

export function DnsTab() {
  const qc = useQueryClient();
  const [serversText, setServersText] = useState('');
  const [domainsText, setDomainsText] = useState('');
  const [dirty, setDirty] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [preview, setPreview] = useState<Rec | null>(null);
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;

  const dnsQuery = useQuery({ queryKey: ['ops', 'network', 'dns'], queryFn: () => networkApi.dns() });
  const data: Rec = dnsQuery.data ?? {};
  const servers: string[] = Array.isArray(data.servers) ? data.servers.map(String) : [];
  const searchDomains: string[] = Array.isArray(data.search_domains) ? data.search_domains.map(String) : [];
  const systemDns: string[] = Array.isArray(data.system_dns) ? data.system_dns.map(String) : [];
  const simulated = Boolean(data.simulated);

  useEffect(() => {
    if (!dnsQuery.data || dirtyRef.current) return;
    setServersText(serversToText(dnsQuery.data.servers));
    setDomainsText(serversToText(dnsQuery.data.search_domains));
  }, [dnsQuery.data]);

  const buildBody = (): { body: Rec | null; error: string | null } => {
    const serversList = parseList(serversText);
    if (serversList.length < 1) return { body: null, error: '至少需要 1 个 DNS 服务器地址' };
    if (serversList.length > 5) return { body: null, error: 'DNS 服务器最多 5 个' };
    const domains = parseList(domainsText);
    if (domains.length > 8) return { body: null, error: '搜索域最多 8 个' };
    return { body: { servers: serversList, search_domains: domains }, error: null };
  };

  const previewMut = useMutation({
    mutationFn: (body: Rec) => networkApi.previewDns(body),
    onSuccess: (res) => { setPreview(res); setFormError(null); },
    onError: (e) => { setPreview(null); setFormError(errorMessage(e, 'DNS 演练预览失败')); },
  });

  const confirmed = useConfirmedAction<[Rec], Rec>({
    action: 'dns.apply',
    target: 'system',
    purpose: 'ui:dns.apply',
    resolveTarget: () => 'system',
    execute: (args, token) => networkApi.updateDns(args[0], token),
    onSuccess: () => {
      setDirty(false);
      setPreview(null);
      setFormError(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'network', 'dns'] });
    },
  });

  const handlePreview = () => {
    const { body, error } = buildBody();
    if (error || !body) { setFormError(error); setPreview(null); return; }
    previewMut.mutate(body);
  };
  const handleSave = () => {
    const { body, error } = buildBody();
    if (error || !body) { setFormError(error); return; }
    setFormError(null);
    void confirmed.run(body);
  };
  const handleRevert = () => {
    setServersText(serversToText(data.servers));
    setDomainsText(serversToText(data.search_domains));
    setDirty(false);
    setFormError(null);
    setPreview(null);
    confirmed.reset();
  };

  const lastResult: Rec | null = confirmed.lastResult;
  const previewText = useMemo(() => (preview ? String(preview.content ?? '') : ''), [preview]);
  const currentItems = useMemo(() => [
    { label: '配置来源', value: <Tag tone="neutral">{String(data.source ?? 'settings')}</Tag> },
    { label: '配置服务器', value: servers.length ? <span className="font-mono text-[12px]">{servers.join(', ')}</span> : <span className="text-ink-3">未配置</span> },
    { label: '搜索域', value: searchDomains.length ? <span className="font-mono text-[12px]">{searchDomains.join(', ')}</span> : <span className="text-ink-3">—</span> },
    { label: '系统 DNS', value: systemDns.length ? <span className="font-mono text-[12px]">{systemDns.join(', ')}</span> : <span className="text-ink-3">—（非 Linux 或不可读）</span> },
    { label: '运行模式', value: simulated ? <Tag tone="gold">模拟（仅保存设置）</Tag> : <Tag tone="cyan">Linux 真实应用</Tag> },
  ], [data.source, servers, searchDomains, systemDns, simulated]);

  return (
    <div className="space-y-4" data-testid="network-dns-tab">
      {lastResult ? (
        <Banner tone={lastResult.simulated ? 'warn' : 'info'} onClose={() => confirmed.reset()}>
          <span data-testid="network-dns-result">
            {String(lastResult.message ?? 'DNS 配置已保存')}
            <span className="ml-2 font-mono text-[11px] text-ink-3">simulated:{String(Boolean(lastResult.simulated))} · executed:{String(Boolean(lastResult.executed))}{lastResult.restart_required ? ' · 需重启采集服务后完全生效' : ''}</span>
          </span>
        </Banner>
      ) : null}

      {dnsQuery.error ? <OpsErrorBanner error={dnsQuery.error} title="DNS 配置加载失败" onRetry={() => void dnsQuery.refetch()} /> : null}

      <Banner tone={simulated ? 'sim' : 'info'}>
        {simulated
          ? '当前主机为非 Linux 环境：保存 DNS 配置只会写入平台设置并以 simulated:true / executed:false 返回，不会修改系统 /etc/resolv.conf。'
          : 'Linux 主机保存时需管理员二次确认令牌（428），成功后写入 /etc/resolv.conf 并持久化设置。'}
      </Banner>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        <SectionCard title="DNS 配置" description="配置上游 DNS 服务器与搜索域，可先演练预览生成的 resolv.conf 内容。" padding="md">
          <div className="space-y-3">
            {formError ? <Banner tone="danger">{formError}</Banner> : null}
            {confirmed.error && !confirmed.open ? <Banner tone="danger">{confirmed.error}</Banner> : null}
            <Field label="DNS 服务器" htmlFor="dns-servers" required hint="1-5 个合法 IP 地址，可用逗号、空格或换行分隔">
              <Textarea
                id="dns-servers"
                rows={3}
                className="font-mono"
                value={serversText}
                onChange={(e) => { setServersText(e.target.value); setDirty(true); }}
                placeholder={'223.5.5.5\n119.29.29.29'}
              />
            </Field>
            <Field label="搜索域（search domains）" htmlFor="dns-domains" hint="最多 8 个域名，可选；例如 corp.example.com">
              <Textarea
                id="dns-domains"
                rows={2}
                className="font-mono"
                value={domainsText}
                onChange={(e) => { setDomainsText(e.target.value); setDirty(true); }}
                placeholder="corp.example.com, internal.local"
              />
            </Field>
            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-line-1 pt-3">
              <Button variant="ghost" onClick={handleRevert} disabled={!dirty && !preview && !formError} icon={<RotateCcw size={13} aria-hidden />}>还原</Button>
              <Button variant="secondary" icon={<Eye size={14} aria-hidden />} loading={previewMut.isPending} onClick={handlePreview}>演练预览</Button>
              <RoleButton minRole="admin" variant="primary" icon={<Save size={14} aria-hidden />} loading={confirmed.running} onClick={handleSave}>保存并应用 DNS</RoleButton>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="当前 DNS 状态" description="来自 GET /network/dns" padding="md">
          <DescriptionList items={currentItems} columns={1} />
        </SectionCard>
      </div>

      {preview ? (
        <SectionCard
          title="演练预览"
          description="仅生成 resolv.conf 文本，不写入系统配置、不持久化设置。"
          padding="md"
          actions={<div className="flex flex-wrap items-center gap-1.5"><Tag tone="neutral">dry_run</Tag><Tag tone={preview.simulated ? 'gold' : 'cyan'}>{preview.simulated ? '模拟环境' : 'Linux 将写入'} </Tag><Tag tone="neutral">executed:{String(Boolean(preview.executed))}</Tag></div>}
          bodyClassName="space-y-3"
        >
          <div data-testid="network-dns-preview" className="space-y-3">
            <Banner tone="info" inline>{String(preview.message ?? '演练模式：未写入系统配置、未持久化设置')}</Banner>
            <div className="flex flex-wrap items-center gap-2 text-small text-ink-3">
              <span>目标路径：</span><span className="font-mono text-ink-2">{preview.path ? String(preview.path) : '（非 Linux 不写文件）'}</span>
              {Array.isArray(preview.servers) ? <span className="font-mono text-[11px]">servers: {preview.servers.join(', ')}</span> : null}
            </div>
            {previewText ? <CodeViewer code={previewText} language="bash" maxHeight={220} /> : <div className="text-small text-ink-3">未生成 resolv.conf 内容。</div>}
          </div>
        </SectionCard>
      ) : null}

      <ConfirmDialog
        open={confirmed.open}
        onOpenChange={(o) => { if (!o) confirmed.cancel(); }}
        title="确认应用 DNS 配置？"
        target="system"
        confirmLabel="应用 DNS 配置"
        tone="danger"
        loading={confirmed.confirming}
        error={confirmed.error}
        onConfirm={() => void confirmed.confirm()}
        impact={
          <>
            <div>将更新系统 DNS 解析配置：</div>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-small">
              <li>Linux 主机将写入 /etc/resolv.conf 并保存平台设置，可能影响域名解析</li>
              <li>非 Linux 主机只保存平台设置并返回模拟结果（不写入系统文件）</li>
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
