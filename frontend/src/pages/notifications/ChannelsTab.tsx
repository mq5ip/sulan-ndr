// 通知渠道：企业微信 / 飞书 / 钉钉 / Webhook / 邮件
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, RefreshCw, Send, Trash2, Zap } from 'lucide-react';
import {
  Banner, Button, Checkbox, DataTable, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton, Dash } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { notificationsApi } from '@/api/ops/notifications';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';

export const CHANNEL_TYPES = ['wecom', 'feishu', 'dingtalk', 'webhook', 'email'] as const;
export type ChannelType = (typeof CHANNEL_TYPES)[number];
export const CHANNEL_TYPE_LABEL: Record<string, string> = { wecom: '企业微信', feishu: '飞书', dingtalk: '钉钉', webhook: '通用 Webhook', email: '邮件 SMTP' };
export const CHANNEL_TYPE_TONE: Record<string, 'cyan' | 'gold' | 'purple' | 'orange' | 'blue'> = { wecom: 'cyan', feishu: 'blue', dingtalk: 'purple', webhook: 'orange', email: 'gold' };
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' };
const EVENTS = ['alert.created', 'alert.updated', 'incident.created', 'incident.updated', 'incident.escalated', 'response.action.success', 'response.action.failed', 'response.action.pending_approval', 'log_source.error', 'probe.offline', 'broadcast.created', 'system.test'];

export interface ChannelForm {
  name: string; type: ChannelType; enabled: boolean; min_severity: string; events: string; timeout_seconds: string;
  webhook_url: string; secret: string; mention_mobiles: string; at_mobiles: string; mention_all: boolean; msg_type: string;
  url: string; method: string; headers: string; body_template: string; signing_secret: string;
  smtp_host: string; smtp_port: string; username: string; password: string; from_addr: string; to_addrs: string; use_tls: boolean; use_ssl: boolean;
}
const EMPTY: ChannelForm = {
  name: '', type: 'wecom', enabled: true, min_severity: 'high', events: '', timeout_seconds: '10',
  webhook_url: '', secret: '', mention_mobiles: '', at_mobiles: '', mention_all: false, msg_type: '',
  url: '', method: 'POST', headers: '', body_template: '', signing_secret: '',
  smtp_host: '', smtp_port: '465', username: '', password: '', from_addr: '', to_addrs: '', use_tls: true, use_ssl: false,
};

function splitList(v: string): string[] { return v.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean); }

function formFromChannel(ch: Record<string, any>): ChannelForm {
  const cfg = (ch.config ?? {}) as Record<string, any>;
  return {
    ...EMPTY,
    name: String(ch.name ?? ''), type: (ch.type as ChannelType) ?? 'wecom', enabled: Boolean(ch.enabled),
    min_severity: String(ch.min_severity ?? 'high'), events: Array.isArray(ch.events) ? ch.events.join(', ') : '',
    timeout_seconds: String(ch.timeout_seconds ?? 10),
    webhook_url: String(cfg.webhook_url ?? ''), secret: '', mention_mobiles: Array.isArray(cfg.mention_mobiles) ? cfg.mention_mobiles.join(', ') : '',
    at_mobiles: Array.isArray(cfg.at_mobiles) ? cfg.at_mobiles.join(', ') : '', mention_all: Boolean(cfg.mention_all), msg_type: String(cfg.msg_type ?? ''),
    url: String(cfg.url ?? ''), method: String(cfg.method ?? 'POST'), headers: cfg.headers ? JSON.stringify(cfg.headers, null, 2) : '',
    body_template: String(cfg.body_template ?? ''), signing_secret: '',
    smtp_host: String(cfg.smtp_host ?? ''), smtp_port: String(cfg.smtp_port ?? 465), username: String(cfg.username ?? ''), password: '',
    from_addr: String(cfg.from_addr ?? ''), to_addrs: Array.isArray(cfg.to_addrs) ? cfg.to_addrs.join(', ') : '',
    use_tls: cfg.use_tls !== false, use_ssl: Boolean(cfg.use_ssl),
  };
}

function buildConfig(f: ChannelForm, isEdit: boolean): Record<string, unknown> {
  const cfg: Record<string, unknown> = {};
  if (f.type === 'wecom' || f.type === 'feishu' || f.type === 'dingtalk') {
    if (!f.webhook_url.trim()) throw new Error('请填写 Webhook 地址');
    cfg.webhook_url = f.webhook_url.trim();
    if (f.secret.trim()) cfg.secret = f.secret.trim();
    if (f.type === 'wecom') {
      const mobiles = splitList(f.mention_mobiles); if (mobiles.length) cfg.mention_mobiles = mobiles;
      if (f.msg_type.trim()) cfg.msg_type = f.msg_type.trim();
    }
    if (f.type === 'feishu') cfg.mention_all = f.mention_all;
    if (f.type === 'dingtalk') { const m = splitList(f.at_mobiles); if (m.length) cfg.at_mobiles = m; }
  } else if (f.type === 'webhook') {
    if (!f.url.trim()) throw new Error('请填写回调 URL');
    cfg.url = f.url.trim(); cfg.method = f.method || 'POST';
    if (f.headers.trim()) {
      try { const h = JSON.parse(f.headers); if (!h || typeof h !== 'object' || Array.isArray(h)) throw new Error(); cfg.headers = h; }
      catch { throw new Error('自定义请求头必须是合法 JSON 对象'); }
    }
    if (f.body_template.trim()) cfg.body_template = f.body_template.trim();
    if (f.signing_secret.trim()) cfg.signing_secret = f.signing_secret.trim();
  } else {
    if (!f.smtp_host.trim()) throw new Error('请填写 SMTP 主机');
    const port = Number.parseInt(f.smtp_port, 10);
    if (!Number.isFinite(port) || port < 1 || port > 65535) throw new Error('SMTP 端口必须在 1–65535 之间');
    const to = splitList(f.to_addrs); if (!to.length) throw new Error('请填写至少一个收件人');
    cfg.smtp_host = f.smtp_host.trim(); cfg.smtp_port = port; cfg.username = f.username.trim();
    if (f.password) cfg.password = f.password;
    if (!isEdit && !f.password) throw new Error('请填写 SMTP 密码/授权码');
    cfg.from_addr = f.from_addr.trim() || f.username.trim(); cfg.to_addrs = to; cfg.use_tls = f.use_tls; cfg.use_ssl = f.use_ssl;
    if (!cfg.from_addr) throw new Error('请填写发件人地址');
  }
  return cfg;
}

export function ChannelsTab() {
  const qc = useQueryClient();
  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useMemo(() => { const p: Record<string, any> = { page, page_size: pageSize }; if (q.trim()) p.q = q.trim(); if (type) p.type = type; return p; }, [q, type, page, pageSize]);
  const listQuery = useQuery({ queryKey: ['ops', 'notifications', 'channels', query], queryFn: () => notificationsApi.channels(query) });
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const total: number = listQuery.data?.total ?? 0;

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: Record<string, any> } | null>(null);
  const [form, setForm] = useState<ChannelForm>(EMPTY);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Record<string, any> | null>(null);
  const [testResult, setTestResult] = useState<{ id: number; name: string; data: Record<string, any> } | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => notificationsApi.batchDeleteChannels(ids),
    onDeleted: () => { void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    entityLabel: '通知渠道',
  });

  const openCreate = () => { setForm(EMPTY); setFormError(null); setModal({ mode: 'create' }); };
  const openEdit = (row: Record<string, any>) => { setForm(formFromChannel(row)); setFormError(null); setModal({ mode: 'edit', row }); };
  const setF = (patch: Partial<ChannelForm>) => setForm((f) => ({ ...f, ...patch }));

  const saveMut = useMutation({
    mutationFn: () => {
      if (!modal) throw new Error('无表单');
      if (!form.name.trim()) throw new Error('请填写渠道名称');
      const isEdit = modal.mode === 'edit';
      const timeout = Number.parseInt(form.timeout_seconds, 10);
      if (!Number.isFinite(timeout) || timeout < 1 || timeout > 120) throw new Error('超时时间必须在 1–120 秒之间');
      const body: Record<string, unknown> = {
        name: form.name.trim(), enabled: form.enabled, config: buildConfig(form, isEdit), min_severity: form.min_severity || null,
        events: splitList(form.events), timeout_seconds: timeout,
      };
      if (!isEdit) body.type = form.type;
      return isEdit ? notificationsApi.updateChannel(Number(modal.row.id), body) : notificationsApi.createChannel(body);
    },
    onSuccess: () => { toast.success(modal?.mode === 'edit' ? '通知渠道已更新' : '通知渠道已创建'); setModal(null); void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    onError: (e) => setFormError(errorMessage(e, '保存失败')),
  });

  const deleteMut = useMutation({
    mutationFn: (row: Record<string, any>) => notificationsApi.deleteChannel(Number(row.id)),
    onSuccess: () => { toast.success('通知渠道已删除'); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });
  const testMut = useMutation({
    mutationFn: async (row: Record<string, any>) => ({ row, data: await notificationsApi.testChannel(Number(row.id)) }),
    onSuccess: ({ row, data }) => {
      setTestResult({ id: Number(row.id), name: String(row.name), data });
      const ok = data.ok ?? data.status === 'ok';
      if (ok) toast.success(`渠道「${row.name}」测试成功`); else toast.error(`渠道「${row.name}」测试未通过：${data.message || data.status || '未知原因'}`);
      void qc.invalidateQueries({ queryKey: ['ops', 'notifications', 'channels'] });
    },
    onError: (e) => toast.error(errorMessage(e, '测试请求失败')),
  });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'name', header: '渠道', cell: (r) => (<div className="min-w-0"><div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{r.name}</span><Tag tone={(CHANNEL_TYPE_TONE[r.type] as any) ?? 'neutral'}>{CHANNEL_TYPE_LABEL[r.type] ?? r.type}</Tag></div><div className="truncate text-[11px] text-ink-3">#{r.id} · 超时 {r.timeout_seconds ?? 10}s{r.has_config_secret ? ' · 已配置密钥' : ''}</div></div>) },
    { id: 'enabled', header: '启用', width: 76, cell: (r) => <Tag tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? '启用' : '停用'}</Tag> },
    { id: 'filter', header: '事件 / 级别', width: 220, cell: (r) => (<div className="space-y-0.5 text-[12px]"><div className="text-ink-2">最低级别：{SEV_LABEL[r.min_severity] ?? r.min_severity ?? '不限'}</div><div className="truncate text-[11px] text-ink-3" title={Array.isArray(r.events) ? r.events.join(', ') : ''}>{Array.isArray(r.events) && r.events.length ? `事件：${r.events.join(', ')}` : '接收全部事件'}</div></div>) },
    { id: 'last_test', header: '最近测试', width: 170, cell: (r) => r.last_test_at ? (<div className="min-w-0"><div className="flex items-center gap-1"><Tag tone={r.last_test_status === 'ok' ? 'ok' : r.last_test_status === 'failed' ? 'cinnabar' : 'neutral'}>{r.last_test_status === 'ok' ? '通过' : r.last_test_status === 'failed' ? '失败' : r.last_test_status || '—'}</Tag><span className="text-[11px] text-ink-3">{formatRelativeTime(r.last_test_at)}</span></div>{r.last_test_message ? <div className="truncate text-[11px] text-ink-3" title={String(r.last_test_message)}>{String(r.last_test_message)}</div> : null}</div>) : <span className="text-ink-3">尚未测试</span> },
    { id: 'actions', header: '操作', align: 'right', width: 260, cell: (r) => (
      <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
        <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Zap size={13} />} loading={testMut.isPending && Number(testMut.variables?.id) === Number(r.id)} onClick={() => testMut.mutate(r)}>测试</RoleButton>
        <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(r)}>编辑</RoleButton>
        <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
      </div>
    ) },
  ], [testMut.isPending, testMut.variables]);

  const isEdit = modal?.mode === 'edit';

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="通知渠道加载失败" /> : null}
      {testResult ? (
        <Banner tone={testResult.data.ok ?? testResult.data.status === 'ok' ? 'info' : 'danger'} onClose={() => setTestResult(null)}>
          渠道「{testResult.name}」测试结果：{testResult.data.ok ?? testResult.data.status === 'ok' ? '连通正常' : '未通过'}（{testResult.data.status || '—'}，{testResult.data.latency_ms != null ? `${testResult.data.latency_ms} ms` : '耗时未知'}）{testResult.data.message ? ` — ${testResult.data.message}` : ''}
        </Banner>
      ) : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索渠道名称 / 类型…" />
          <Select aria-label="渠道类型" className="w-36" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}>
            <option value="">全部类型</option>{CHANNEL_TYPES.map((t) => <option key={t} value={t}>{CHANNEL_TYPE_LABEL[t]}</option>)}
          </Select>
          {(q || type) ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setType(''); setPage(1); }}>重置筛选</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 个渠道</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建渠道</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="通知渠道" minRole="admin" busy={batch.busy} deniedTip="批量删除通知渠道需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          emptyTitle="尚未配置通知渠道" emptyDescription="添加企业微信、飞书、钉钉机器人、Webhook 或邮件渠道，把告警与事件推送给值守团队。" emptyAction={<RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建渠道</RoleButton>}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
        />
      </SectionCard>

      <Modal open={modal !== null} onOpenChange={(o) => { if (!o) { setModal(null); setFormError(null); } }}
        title={isEdit ? `编辑渠道 · ${modal?.row.name ?? ''}` : '新建通知渠道'} description="渠道密钥仅写不读：编辑时留空表示保持现有值不变。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setModal(null)}>取消</Button><Button variant="primary" loading={saveMut.isPending} onClick={() => { setFormError(null); saveMut.mutate(); }}>{isEdit ? '保存修改' : '创建渠道'}</Button></>}>
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="渠道名称" required><Input value={form.name} onChange={(e) => setF({ name: e.target.value })} placeholder="例如 安全值守群" maxLength={128} /></Field>
            <Field label="渠道类型" required hint={isEdit ? '创建后不可修改类型' : undefined}>
              <Select value={form.type} disabled={isEdit} onChange={(e) => setF({ type: e.target.value as ChannelType })}>{CHANNEL_TYPES.map((t) => <option key={t} value={t}>{CHANNEL_TYPE_LABEL[t]}</option>)}</Select>
            </Field>
          </div>
          {form.type === 'wecom' || form.type === 'feishu' || form.type === 'dingtalk' ? (
            <div className="space-y-3">
              <Field label="Webhook 地址" required hint="群机器人 Webhook URL，禁止指向回环/云元数据地址"><Input value={form.webhook_url} onChange={(e) => setF({ webhook_url: e.target.value })} placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…" className="font-mono text-[12px]" /></Field>
              <Field label="签名密钥" hint={isEdit ? '已配置则留空保持原值' : '可选：机器人开启签名校验时填写'}><Input type="password" value={form.secret} onChange={(e) => setF({ secret: e.target.value })} placeholder={isEdit ? '留空保持不变' : '可选'} autoComplete="new-password" /></Field>
              {form.type === 'wecom' ? (
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="@ 手机号" hint="逗号分隔，可选"><Input value={form.mention_mobiles} onChange={(e) => setF({ mention_mobiles: e.target.value })} placeholder="13800000000, 13900000000" /></Field>
                  <Field label="消息类型" hint="可选，默认 markdown"><Input value={form.msg_type} onChange={(e) => setF({ msg_type: e.target.value })} placeholder="markdown" /></Field>
                </div>
              ) : null}
              {form.type === 'dingtalk' ? <Field label="@ 手机号" hint="逗号分隔，可选"><Input value={form.at_mobiles} onChange={(e) => setF({ at_mobiles: e.target.value })} placeholder="13800000000" /></Field> : null}
              {form.type === 'feishu' ? <Checkbox checked={form.mention_all} onCheckedChange={(v) => setF({ mention_all: v === true })} label="@ 所有人（mention_all）" /> : null}
            </div>
          ) : null}
          {form.type === 'webhook' ? (
            <div className="space-y-3">
              <Field label="回调 URL" required hint="禁止指向回环/云元数据地址"><Input value={form.url} onChange={(e) => setF({ url: e.target.value })} placeholder="https://soar.example.internal/hooks/ndr" className="font-mono text-[12px]" /></Field>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="HTTP 方法"><Select value={form.method} onChange={(e) => setF({ method: e.target.value })}><option value="POST">POST</option><option value="PUT">PUT</option></Select></Field>
                <Field label="签名密钥" hint={isEdit ? '已配置则留空保持原值' : '可选'}><Input type="password" value={form.signing_secret} onChange={(e) => setF({ signing_secret: e.target.value })} placeholder={isEdit ? '留空保持不变' : '可选'} autoComplete="new-password" /></Field>
              </div>
              <Field label="自定义请求头（JSON）" hint="可选，键值对对象"><Textarea rows={2} value={form.headers} onChange={(e) => setF({ headers: e.target.value })} className="font-mono text-[12px]" placeholder='{"X-Source":"sulan-ndr"}' /></Field>
              <Field label="请求体模板" hint="可选，支持 {{text}} 等占位变量；留空使用默认 JSON"><Textarea rows={2} value={form.body_template} onChange={(e) => setF({ body_template: e.target.value })} className="font-mono text-[12px]" placeholder='{"msgtype":"text","text":{"content":"{{text}}"}}' /></Field>
            </div>
          ) : null}
          {form.type === 'email' ? (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label="SMTP 主机" required className="sm:col-span-2"><Input value={form.smtp_host} onChange={(e) => setF({ smtp_host: e.target.value })} placeholder="smtp.example.internal" /></Field>
                <Field label="SMTP 端口" required><Input type="number" value={form.smtp_port} onChange={(e) => setF({ smtp_port: e.target.value })} placeholder="465" /></Field>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="用户名"><Input value={form.username} onChange={(e) => setF({ username: e.target.value })} autoComplete="off" /></Field>
                <Field label="密码 / 授权码" required={!isEdit} hint={isEdit ? '留空保持原值' : undefined}><Input type="password" value={form.password} onChange={(e) => setF({ password: e.target.value })} placeholder={isEdit ? '留空保持不变' : '请输入密码'} autoComplete="new-password" /></Field>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="发件人地址" required hint="留空则使用用户名"><Input value={form.from_addr} onChange={(e) => setF({ from_addr: e.target.value })} placeholder="ndr-alert@example.internal" /></Field>
                <Field label="收件人" required hint="多个收件人用逗号分隔"><Input value={form.to_addrs} onChange={(e) => setF({ to_addrs: e.target.value })} placeholder="soc@example.internal, oncall@example.internal" /></Field>
              </div>
              <div className="flex items-center gap-4">
                <Checkbox checked={form.use_tls} onCheckedChange={(v) => setF({ use_tls: v === true })} label="启用 STARTTLS（use_tls）" />
                <Checkbox checked={form.use_ssl} onCheckedChange={(v) => setF({ use_ssl: v === true })} label="SSL 直连（use_ssl）" />
              </div>
            </div>
          ) : null}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="最低级别" hint="低于该级别的事件不推送">
              <Select value={form.min_severity} onChange={(e) => setF({ min_severity: e.target.value })}><option value="">不限</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}</Select>
            </Field>
            <Field label="超时（秒）" hint="1–120"><Input type="number" min={1} max={120} value={form.timeout_seconds} onChange={(e) => setF({ timeout_seconds: e.target.value })} /></Field>
            <Field label="启用状态">
              <Select value={form.enabled ? 'true' : 'false'} onChange={(e) => setF({ enabled: e.target.value === 'true' })}><option value="true">启用</option><option value="false">停用</option></Select>
            </Field>
          </div>
          <Field label="订阅事件" hint="逗号分隔；留空表示订阅全部事件">
            <Input value={form.events} onChange={(e) => setF({ events: e.target.value })} placeholder="alert.created, incident.created, response.action.failed" />
            <div className="mt-1.5 flex flex-wrap gap-1">
              {EVENTS.map((ev) => (<button key={ev} type="button" onClick={() => { const cur = splitList(form.events); if (cur.includes(ev)) return; setF({ events: [...cur, ev].join(', ') }); }} className="rounded-sm border border-line-2 bg-bg-1 px-1.5 py-0.5 font-mono text-[10px] text-ink-3 transition-colors hover:border-accent-cyan hover:text-cyan-400">+ {ev}</button>))}
            </div>
          </Field>
        </div>
      </Modal>

      <Modal open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }} title="删除通知渠道" description="删除渠道后引用该渠道的路由将失效，历史投递记录保留。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setDeleteTarget(null)}>取消</Button><Button variant="danger" loading={deleteMut.isPending} onClick={() => deleteTarget && deleteMut.mutate(deleteTarget)}>确认删除</Button></>}>
        {deleteTarget ? <p className="text-body text-ink-2">确定删除渠道 <span className="font-medium text-ink-1">{String(deleteTarget.name)}</span> 吗？</p> : null}
      </Modal>
      <Modal open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }} title={`批量删除 ${batch.count} 个通知渠道？`} description="删除渠道后引用该渠道的路由将一并删除或失效，历史投递记录保留。" size="sm"
        footer={<><Button variant="ghost" onClick={batch.cancel} disabled={batch.busy}>取消</Button><Button variant="danger" loading={batch.busy} onClick={() => void batch.confirm()}>确认删除 {batch.count} 个</Button></>}>
        {batch.error ? <Banner tone="danger">{batch.error}</Banner> : null}
        <p className="text-body text-ink-2">已选 <span className="font-mono font-medium text-ink-1">{batch.count}</span> 个通知渠道。</p>
      </Modal>
      <Dash />
    </div>
  );
}
