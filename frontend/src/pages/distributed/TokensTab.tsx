// 分布式探针 · 注册令牌：一次性签发、吊销与探针接入示例（仅管理员）
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, KeyRound, Plus, RefreshCw, ShieldAlert, Ticket, Trash2 } from 'lucide-react';
import { Banner, Button, ConfirmDialog, DataTable, Field, Input, Modal, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { distributedApi } from '@/api/ops/distributed';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';

async function copyText(text: string, label: string) {
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
    else throw new Error('no clipboard');
    toast.success(`${label}已复制到剪贴板`);
  } catch {
    toast.error('复制失败，请手动选择文本复制');
  }
}

export default function TokensTab() {
  const qc = useQueryClient();
  const { isAdmin } = useOpsRole();
  const query = useQuery({ queryKey: ['ops', 'distributed', 'tokens'], queryFn: () => distributedApi.tokens(), enabled: isAdmin, refetchInterval: 60_000 });
  const items: Record<string, any>[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total = Number(query.data?.total ?? items.length);
  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({ description: '', group_name: '', max_uses: '1', expires_in_hours: '24' });
  const [formError, setFormError] = useState<string | null>(null);
  const [issued, setIssued] = useState<{ token: string; prefix: string; expires_at?: string | null; group_name?: string | null } | null>(null);
  const [copied, setCopied] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<Record<string, any> | null>(null);

  const invalidate = () => void qc.invalidateQueries({ queryKey: ['ops', 'distributed', 'tokens'] });

  const createMut = useMutation({
    mutationFn: () => {
      const maxUses = Number(form.max_uses); const hours = Number(form.expires_in_hours);
      if (!Number.isFinite(maxUses) || maxUses < 1 || maxUses > 1000 || !Number.isInteger(maxUses)) throw new Error('最大使用次数需为 1–1000 的整数');
      if (!Number.isFinite(hours) || hours < 1 || hours > 720 || !Number.isInteger(hours)) throw new Error('有效期需为 1–720 小时的整数');
      return distributedApi.createToken({ description: form.description.trim() || undefined, group_name: form.group_name.trim() || undefined, max_uses: maxUses, expires_in_hours: hours });
    },
    onSuccess: (res) => {
      setCreateOpen(false);
      setCopied(false);
      setIssued({ token: String(res.token ?? ''), prefix: String(res.token_prefix ?? ''), expires_at: res.expires_at, group_name: res.group_name });
      setForm({ description: '', group_name: '', max_uses: '1', expires_in_hours: '24' });
      invalidate();
    },
    onError: (e) => setFormError(errorMessage(e, '签发注册令牌失败')),
  });

  const revokeMut = useMutation({
    mutationFn: (row: Record<string, any>) => distributedApi.revokeToken(Number(row.id)),
    onSuccess: () => { toast.success('注册令牌已吊销'); setRevokeTarget(null); invalidate(); },
    onError: (e) => { toast.error(errorMessage(e, '吊销失败')); setRevokeTarget(null); },
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'id', header: 'ID', width: 60, cell: (r) => <span className="font-mono text-[12px] text-ink-3">#{String(r.id)}</span> },
    { id: 'prefix', header: '令牌前缀', cell: (r) => <span className="font-mono text-[12px] text-ink-1">{String(r.token_prefix ?? '—')}…</span> },
    { id: 'desc', header: '说明 / 分组', cell: (r) => (<div className="min-w-0"><div className="truncate text-small text-ink-1">{r.description ? String(r.description) : <Dash />}</div><div className="truncate text-[11px] text-ink-3">分组：{r.group_name ? String(r.group_name) : '—'}</div></div>) },
    { id: 'uses', header: '使用次数', align: 'right', cell: (r) => <span className="font-mono text-small text-ink-2">{Number(r.used_count ?? 0)} / {Number(r.max_uses ?? 0)}</span> },
    { id: 'status', header: '状态', cell: (r) => r.revoked_at ? <Tag tone="neutral">已吊销</Tag> : r.is_active ? <Tag tone="ok">有效</Tag> : <Tag tone="gold">已失效</Tag> },
    { id: 'expires_at', header: '过期时间', cell: (r) => r.expires_at ? (<div className="min-w-0"><div className="text-small text-ink-2">{formatRelativeTime(r.expires_at)}</div><div className="font-mono text-[11px] text-ink-3">{formatDateTime(r.expires_at)}</div></div>) : <Dash /> },
    { id: 'created_at', header: '创建时间', cell: (r) => <span className="font-mono text-[11px] text-ink-3">{formatDateTime(r.created_at)}</span> },
    { id: 'actions', header: '操作', align: 'right', width: 100, cell: (r) => (<RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} disabled={Boolean(r.revoked_at) || !r.is_active} onClick={(e) => { e.stopPropagation(); setRevokeTarget(r); }}>吊销</RoleButton>) },
  ], []);

  const enrollExample = issued ? [
    `curl -sS -X POST "${typeof window !== 'undefined' ? window.location.origin : 'http://center'}/api/v1/probe/enroll" \\`,
    `  -H "X-Enrollment-Token: ${issued.token}" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -d '{"name":"probe-01","hostname":"sensor-01","ip_address":"10.0.0.21","platform":"linux","version":"1.0.0","capture_interface":"eth0"${issued.group_name ? `,"group_name":"${issued.group_name}"` : ''}}'`,
  ].join('\n') : '';

  if (!isAdmin) {
    return (
      <div className="space-y-4" data-testid="distributed-tokens-tab">
        <SectionCard>
          <div className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-gold)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold)_10%,transparent)] text-[--tj-gold]"><ShieldAlert size={22} /></div>
            <div><div className="text-h3 font-semibold text-ink-1">仅管理员可管理注册令牌</div><p className="mt-1 text-small text-ink-3">注册令牌用于探针节点首次接入认证，普通用户与只读用户无权查看或签发。如需接入新探针，请联系管理员。</p></div>
          </div>
        </SectionCard>
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="distributed-tokens-tab">
      <Banner tone="info"><strong>令牌仅签发时显示一次：</strong>明文注册令牌只在创建成功的弹窗中展示一次，服务端仅保存哈希；请立即复制并通过安全渠道交付探针部署人员。令牌可设置使用次数与有效期，使用完毕或泄露后请及时吊销。</Banner>
      {query.error ? <OpsErrorBanner error={query.error} title="注册令牌加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <div className="flex items-center gap-2 text-small text-ink-2"><Ticket size={15} />注册令牌</div>
          <span className="text-caption text-ink-3">共 {total} 个</span>
          <div className="ml-auto flex items-center gap-2">
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
            <Button size="sm" icon={<Plus size={14} />} onClick={() => { setForm({ description: '', group_name: '', max_uses: '1', expires_in_hours: '24' }); setFormError(null); setCreateOpen(true); }}>签发注册令牌</Button>
          </div>
        </div>
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.id)}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          emptyTitle="尚未签发注册令牌" emptyDescription="签发一个带有效期与使用次数限制的令牌，交予探针部署人员通过 POST /api/v1/probe/enroll 完成接入。"
          emptyAction={<Button size="sm" icon={<Plus size={14} />} onClick={() => { setForm({ description: '', group_name: '', max_uses: '1', expires_in_hours: '24' }); setFormError(null); setCreateOpen(true); }}>签发注册令牌</Button>}
        />
      </SectionCard>

      <Modal open={createOpen} onOpenChange={(o) => { if (!o && !createMut.isPending) setCreateOpen(false); }} size="md" title="签发探针注册令牌" description="令牌用于探针首次注册（POST /api/v1/probe/enroll），注册成功后由中心颁发节点凭证。"
        footer={<><Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createMut.isPending}>取消</Button><Button icon={<KeyRound size={14} />} loading={createMut.isPending} onClick={() => createMut.mutate()}>生成令牌</Button></>}>
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <Field label="用途说明" hint="便于后续审计识别，如：华东机房边界探针"><Input value={form.description} maxLength={255} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} placeholder="例如：华东机房边界探针" /></Field>
          <Field label="默认分组"><Input value={form.group_name} maxLength={128} onChange={(e) => setForm((f) => ({ ...f, group_name: e.target.value }))} placeholder="仅作为提示，节点可按自身配置加入分组" /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="最大使用次数" hint="1–1000；每次成功注册消耗 1 次"><Input type="number" min={1} max={1000} value={form.max_uses} onChange={(e) => setForm((f) => ({ ...f, max_uses: e.target.value }))} /></Field>
            <Field label="有效期（小时）" hint="1–720（最长 30 天）"><Input type="number" min={1} max={720} value={form.expires_in_hours} onChange={(e) => setForm((f) => ({ ...f, expires_in_hours: e.target.value }))} /></Field>
          </div>
        </div>
      </Modal>

      <Modal open={issued != null} onOpenChange={(o) => { if (!o) setIssued(null); }} size="lg" title="注册令牌已签发" description="请立即复制并妥善保管；关闭后将无法再次查看完整令牌。"
        footer={<><Button variant="secondary" onClick={() => { void copyText(issued?.token ?? '', '注册令牌'); setCopied(true); }} icon={copied ? <Check size={14} /> : <Copy size={14} />}>{copied ? '已复制' : '复制令牌'}</Button><Button onClick={() => setIssued(null)}>我已保存，关闭</Button></>}>
        {issued ? (
          <div className="space-y-3">
            <div className="rounded-md border border-[color-mix(in_srgb,var(--tj-gold)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold)_8%,transparent)] px-3 py-2 text-small text-ink-2"><span className="font-medium text-ink-1">一次性提示：</span>令牌前缀 <span className="font-mono">{issued.prefix}…</span>，过期时间 {issued.expires_at ? formatDateTime(issued.expires_at) : '—'}。关闭本窗口后只能看到前缀。</div>
            <div><div className="mb-1 text-caption font-medium text-ink-2">完整注册令牌</div><div className="flex items-center gap-2 rounded-md border border-line-2 bg-bg-inset px-3 py-2"><code className="min-w-0 flex-1 select-all break-all font-mono text-[12px] text-ink-1">{issued.token}</code><Button size="sm" variant="ghost" icon={<Copy size={13} />} onClick={() => { void copyText(issued.token, '注册令牌'); setCopied(true); }}>复制</Button></div></div>
            <div><div className="mb-1 text-caption font-medium text-ink-2">探针接入示例</div><pre className="overflow-x-auto rounded-md border border-line-2 bg-bg-inset p-3 font-mono text-[11px] leading-relaxed text-ink-2">{enrollExample}</pre><div className="mt-1 text-[11px] text-ink-3">实际部署请将示例地址替换为探针可访问的中心地址（如 https://center:8443），并将令牌置于 X-Enrollment-Token 请求头。示例中的 IP/主机名仅为占位。</div></div>
          </div>
        ) : null}
      </Modal>

      <ConfirmDialog open={revokeTarget != null} onOpenChange={(o) => { if (!o) setRevokeTarget(null); }} tone="danger" title="确认吊销该注册令牌？" target={revokeTarget ? `#${String(revokeTarget.id)}（${String(revokeTarget.token_prefix ?? '')}…）` : undefined}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>吊销后该令牌立即失效，无法再用于新探针注册</li><li>不影响已注册节点及其已颁发的节点凭证</li><li>此操作不可恢复，需要时请重新签发</li></ul>}
        confirmLabel="吊销令牌" loading={revokeMut.isPending} onConfirm={() => { if (revokeTarget) revokeMut.mutate(revokeTarget); }} />
    </div>
  );
}
