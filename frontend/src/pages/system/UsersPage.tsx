// 用户与令牌：账号管理（新建/编辑/启停/解锁/删除）与 API 令牌（签发/撤销）
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, LockKeyhole, Pencil, Plus, RefreshCw, ShieldCheck, ShieldOff, Trash2, UserPlus, Users } from 'lucide-react';
import {
  Banner, Button, CodeBlock, ConfirmDialog, CopyButton, DataTable, Field, Input, Modal, Select, Switch, Tag, Tabs, TabsContent, TabsList, TabsTrigger,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useTabParam } from '@/hooks/useUrlParam';
import { useListQuery } from '@/hooks/useListQuery';
import { FilterSearchInput, OpsErrorBanner, RoleButton, Dash, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { usersApi } from '@/api/ops/users';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { ROLE_LABEL, roleLabel } from '@/lib/permissions';
import { toast } from '@/stores/toast';
import { cn } from '@/lib/cn';
import type { Role } from '@/types/api';

interface UserRow {
  id: number; username: string; email?: string | null; display_name?: string | null; role: Role;
  is_active: boolean; must_change_password: boolean; failed_login_count: number;
  locked_until?: string | null; last_login_at?: string | null; last_login_ip?: string | null;
  created_at?: string | null; updated_at?: string | null;
}
interface TokenRow {
  id: number; name?: string | null; token_prefix: string; user_id: number; username?: string | null;
  role?: Role | null; scopes?: string[] | null; is_active: boolean; expires_at?: string | null;
  last_used_at?: string | null; last_used_ip?: string | null; revoked_at?: string | null; created_at?: string | null;
}

const ROLE_TONE: Record<string, 'cinnabar' | 'cyan' | 'neutral'> = { admin: 'cinnabar', analyst: 'cyan', viewer: 'neutral' };

function isLocked(u: UserRow): boolean {
  if (!u.locked_until) return false;
  const t = new Date(u.locked_until).getTime();
  return Number.isFinite(t) && t > Date.now();
}
function tokenState(t: TokenRow): { label: string; tone: 'ok' | 'cinnabar' | 'neutral' | 'warn' } {
  if (t.revoked_at) return { label: '已撤销', tone: 'cinnabar' };
  if (t.expires_at && new Date(t.expires_at).getTime() < Date.now()) return { label: '已过期', tone: 'neutral' };
  if (!t.is_active) return { label: '已停用', tone: 'warn' };
  return { label: '有效', tone: 'ok' };
}

export default function UsersPage() {
  useDocumentTitle('用户与令牌');
  const qc = useQueryClient();
  const { username: me } = useOpsRole();
  const [rawTab, setTab] = useTabParam('users');
  const tab = rawTab === 'tokens' ? 'tokens' : 'users';

  // ---------- 用户列表 ----------
  const list = useListQuery(
    { q: '', role: '', is_active: '' },
    { defaultSort: '-created_at', defaultPageSize: 20, sortFieldMap: { username: 'username', role: 'role', last_login_at: 'last_login_at', created_at: 'created_at' } },
  );
  const usersQuery = useQuery({
    queryKey: ['ops', 'users', list.query],
    queryFn: () => usersApi.list(list.query),
  });
  const users: UserRow[] = Array.isArray(usersQuery.data?.items) ? usersQuery.data.items : [];
  const usersTotal: number = usersQuery.data?.total ?? 0;

  const [userModal, setUserModal] = useState<{ mode: 'create' } | { mode: 'edit'; user: UserRow } | null>(null);
  const [form, setForm] = useState({ username: '', password: '', role: 'analyst' as Role, display_name: '', email: '', is_active: true, must_change_password: true });
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserRow | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => usersApi.batchRemove(ids),
    onDeleted: () => void qc.invalidateQueries({ queryKey: ['ops', 'users'] }),
    entityLabel: '用户',
  });
  const [reset2faTarget, setReset2faTarget] = useState<UserRow | null>(null);

  const openCreate = () => {
    setForm({ username: '', password: '', role: 'analyst', display_name: '', email: '', is_active: true, must_change_password: true });
    setFormError(null);
    setUserModal({ mode: 'create' });
  };
  const openEdit = (u: UserRow) => {
    setForm({ username: u.username, password: '', role: u.role, display_name: u.display_name ?? '', email: u.email ?? '', is_active: u.is_active, must_change_password: u.must_change_password });
    setFormError(null);
    setUserModal({ mode: 'edit', user: u });
  };

  const saveUser = useMutation({
    mutationFn: async () => {
      if (!userModal) throw new Error('no modal');
      if (userModal.mode === 'create') {
        if (form.username.trim().length < 3) throw new Error('用户名至少 3 个字符（字母/数字/_.-）');
        if (form.password.length < 8) throw new Error('初始密码至少 8 位');
        return usersApi.create({
          username: form.username.trim(), password: form.password, role: form.role, is_active: form.is_active,
          must_change_password: form.must_change_password, display_name: form.display_name.trim() || undefined, email: form.email.trim() || undefined,
        });
      }
      const body: Record<string, unknown> = { role: form.role, is_active: form.is_active, must_change_password: form.must_change_password };
      body.display_name = form.display_name.trim();
      body.email = form.email.trim();
      if (form.password) {
        if (form.password.length < 8) throw new Error('新密码至少 8 位');
        body.password = form.password;
      }
      return usersApi.update(userModal.user.id, body);
    },
    onSuccess: () => {
      toast.success(userModal?.mode === 'create' ? '用户已创建' : '用户已更新');
      setUserModal(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'users'] });
    },
    onError: (e) => setFormError(errorMessage(e, '保存失败')),
  });

  const unlockMut = useMutation({
    mutationFn: (u: UserRow) => usersApi.unlock(u.id),
    onSuccess: (_d, u) => { toast.success(`已解锁 ${u.username}`); void qc.invalidateQueries({ queryKey: ['ops', 'users'] }); },
    onError: (e) => toast.error(errorMessage(e, '解锁失败')),
  });
  const deleteMut = useMutation({
    mutationFn: (u: UserRow) => usersApi.remove(u.id),
    onSuccess: (_d, u) => { toast.success(`已删除用户 ${u.username}`); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'users'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });
  const reset2faMut = useMutation({
    mutationFn: (u: UserRow) => usersApi.reset2fa(u.id),
    onSuccess: (_d, u) => {
      toast.success('该用户的 TOTP 密钥与恢复码已清除，下次登录仅需密码。', { title: `已重置 ${u.username} 的两步验证` });
      setReset2faTarget(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'users'] });
    },
    onError: (e) => toast.error(errorMessage(e, '重置两步验证失败')),
  });

  const userColumns = useMemo<DataTableColumn<UserRow>[]>(() => [
    {
      id: 'username', header: '用户', accessor: 'username', sortable: true,
      cell: (u) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 font-medium text-ink-1">
            <span className="truncate">{u.username}</span>
            {u.username === me ? <Tag tone="cyan">当前</Tag> : null}
          </div>
          <div className="truncate text-[11px] text-ink-3">{u.display_name || u.email || `ID #${u.id}`}</div>
        </div>
      ),
    },
    { id: 'role', header: '角色', accessor: 'role', sortable: true, cell: (u) => <Tag tone={ROLE_TONE[u.role] ?? 'neutral'}>{roleLabel(u.role)} <span className="ml-1 text-ink-3">{u.role}</span></Tag> },
    {
      id: 'status', header: '状态', cell: (u) => {
        const locked = isLocked(u);
        return (
          <div className="flex flex-wrap items-center gap-1">
            <Tag tone={u.is_active ? 'ok' : 'neutral'}>{u.is_active ? '启用' : '停用'}</Tag>
            {locked ? <Tag tone="cinnabar">登录锁定</Tag> : null}
            {u.must_change_password ? <Tag tone="gold">首登改密</Tag> : null}
          </div>
        );
      },
    },
    { id: 'last_login_at', header: '最近登录', sortable: true, cell: (u) => u.last_login_at ? (<div><div className="text-ink-2">{formatRelativeTime(u.last_login_at)}</div><div className="font-mono text-[11px] text-ink-3">{u.last_login_ip || '—'}</div></div>) : <span className="text-ink-3">从未登录</span> },
    { id: 'created_at', header: '创建时间', sortable: true, cell: (u) => <span className="font-mono text-[12px] text-ink-3">{formatDateTime(u.created_at)}</span> },
    {
      id: 'actions', header: '操作', align: 'right', width: 290,
      cell: (u) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} onClick={() => openEdit(u)}>编辑</RoleButton>
          {isLocked(u) ? <RoleButton minRole="admin" size="sm" variant="ghost" icon={<LockKeyhole size={13} />} loading={unlockMut.isPending} onClick={() => unlockMut.mutate(u)}>解锁</RoleButton> : null}
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<ShieldOff size={13} />} disabled={u.username === me} disabledTip="当前账号请在「账户安全」页自助管理两步验证" onClick={() => setReset2faTarget(u)}>重置 2FA</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} disabled={u.username === me} disabledTip="不能删除当前登录账号" onClick={() => setDeleteTarget(u)}>删除</RoleButton>
        </div>
      ),
    },
  ], [me, unlockMut, unlockMut.isPending, setReset2faTarget]);

  // ---------- API 令牌 ----------
  const tokenList = useListQuery({ user_id: '', role: '', is_active: '' }, { defaultSort: '-created_at', defaultPageSize: 20 });
  const tokensQuery = useQuery({ queryKey: ['ops', 'api-tokens', tokenList.query], queryFn: () => usersApi.tokens(tokenList.query) });
  const tokens: TokenRow[] = Array.isArray(tokensQuery.data?.items) ? tokensQuery.data.items : [];
  const tokensTotal: number = tokensQuery.data?.total ?? 0;

  const [tokenModal, setTokenModal] = useState(false);
  const [tokenForm, setTokenForm] = useState({ name: '', user_id: '', role: '', scopes: '', expires_in_days: '30' });
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [issuedToken, setIssuedToken] = useState<{ token: string; record: TokenRow } | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<TokenRow | null>(null);

  const createToken = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = { expires_in_days: Number.parseInt(tokenForm.expires_in_days, 10) || 30 };
      if (tokenForm.name.trim()) body.name = tokenForm.name.trim();
      if (tokenForm.user_id) body.user_id = Number.parseInt(tokenForm.user_id, 10);
      if (tokenForm.role) body.role = tokenForm.role;
      const scopes = tokenForm.scopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      if (scopes.length) body.scopes = scopes;
      return usersApi.createToken(body);
    },
    onSuccess: (data) => {
      setTokenModal(false);
      setIssuedToken({ token: String(data?.token ?? ''), record: data as TokenRow });
      setTokenForm({ name: '', user_id: '', role: '', scopes: '', expires_in_days: '30' });
      void qc.invalidateQueries({ queryKey: ['ops', 'api-tokens'] });
    },
    onError: (e) => setTokenError(errorMessage(e, '签发令牌失败')),
  });
  const revokeMut = useMutation({
    mutationFn: (t: TokenRow) => usersApi.revokeToken(t.id),
    onSuccess: () => { toast.success('令牌已撤销'); setRevokeTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'api-tokens'] }); },
    onError: (e) => toast.error(errorMessage(e, '撤销失败')),
  });

  const tokenColumns = useMemo<DataTableColumn<TokenRow>[]>(() => [
    { id: 'name', header: '令牌', cell: (t) => (<div><div className="font-medium text-ink-1">{t.name || '未命名令牌'}</div><div className="font-mono text-[11px] text-ink-3">{t.token_prefix}…</div></div>) },
    { id: 'username', header: '归属用户', cell: (t) => (<div><span className="text-ink-1">{t.username || `用户 #${t.user_id}`}</span>{t.role ? <span className="ml-1.5 text-[11px] text-ink-3">{roleLabel(t.role)}</span> : null}</div>) },
    { id: 'scopes', header: '范围', cell: (t) => Array.isArray(t.scopes) && t.scopes.length ? <span className="flex flex-wrap gap-1">{t.scopes.map((s) => <Tag key={s} tone="outline">{s}</Tag>)}</span> : <Dash /> },
    { id: 'state', header: '状态', cell: (t) => { const s = tokenState(t); return <Tag tone={s.tone}>{s.label}</Tag>; } },
    { id: 'last_used_at', header: '最近使用', cell: (t) => t.last_used_at ? formatRelativeTime(t.last_used_at) : <span className="text-ink-3">未使用</span> },
    { id: 'expires_at', header: '过期时间', cell: (t) => t.expires_at ? <span className="font-mono text-[12px]">{formatDateTime(t.expires_at)}</span> : <span className="text-ink-3">永不过期</span> },
    { id: 'created_at', header: '签发时间', cell: (t) => <span className="font-mono text-[12px] text-ink-3">{formatDateTime(t.created_at)}</span> },
    {
      id: 'actions', header: '操作', align: 'right', width: 120,
      cell: (t) => (
        <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
          {t.revoked_at ? <span className="text-[11px] text-ink-3">已撤销</span> : (
            <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} disabled={!t.is_active && Boolean(t.revoked_at)} onClick={() => setRevokeTarget(t)}>撤销</RoleButton>
          )}
        </div>
      ),
    },
  ], []);

  const activeUsers = users.filter((u) => u.is_active).length;
  const adminUsers = users.filter((u) => u.role === 'admin' && u.is_active).length;
  const lockedUsers = users.filter((u) => isLocked(u)).length;

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="users-page">
      <PageHeader
        title="用户与令牌"
        icon={<Users size={20} />}
        description="账号、角色授权与 API 令牌管理。所有变更均写入审计日志；角色遵循 viewer < analyst < admin 三级授权。"
        actions={<Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={usersQuery.isFetching || tokensQuery.isFetching} onClick={() => { void usersQuery.refetch(); void tokensQuery.refetch(); }}>刷新</Button>}
      />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="账号总数" value={usersTotal} unit="个" icon={<Users size={16} />} hint={`启用 ${activeUsers} · 本页`} tone="cyan" loading={usersQuery.isLoading} />
        <StatCard label="管理员" value={adminUsers} unit="个" icon={<ShieldCheck size={16} />} hint="本页启用管理员" tone="gold" loading={usersQuery.isLoading} />
        <StatCard label="登录锁定" value={lockedUsers} unit="个" icon={<LockKeyhole size={16} />} hint="需管理员解锁" tone={lockedUsers > 0 ? 'cinnabar' : 'neutral'} loading={usersQuery.isLoading} />
        <StatCard label="API 令牌" value={tokensTotal} unit="个" icon={<KeyRound size={16} />} hint="已签发总数" tone="cyan" loading={tokensQuery.isLoading} />
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="users">用户账号</TabsTrigger>
          <TabsTrigger value="tokens">API 令牌</TabsTrigger>
        </TabsList>

        <TabsContent value="users" className="space-y-4">
          {usersQuery.error ? <OpsErrorBanner error={usersQuery.error} onRetry={() => void usersQuery.refetch()} title="用户列表加载失败" /> : null}
          <SectionCard padding="none">
            <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
              <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索用户名 / 显示名…" />
              <Select aria-label="角色筛选" className="w-32" value={list.filters.role} onChange={(e) => list.setFilter('role', e.target.value)}>
                <option value="">全部角色</option>
                <option value="admin">管理员</option>
                <option value="analyst">分析员</option>
                <option value="viewer">只读用户</option>
              </Select>
              <Select aria-label="状态筛选" className="w-28" value={list.filters.is_active} onChange={(e) => list.setFilter('is_active', e.target.value)}>
                <option value="">全部状态</option>
                <option value="true">启用</option>
                <option value="false">停用</option>
              </Select>
              {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
              <div className="ml-auto flex items-center gap-2">
                <span className="text-caption text-ink-3">共 {usersTotal} 个账号</span>
                <RoleButton minRole="admin" size="sm" icon={<UserPlus size={14} />} onClick={openCreate}>新建用户</RoleButton>
              </div>
            </div>
            <BatchDeleteBar
              count={batch.count}
              entityLabel="用户"
              minRole="admin"
              busy={batch.busy}
              deniedTip="批量停用用户需要管理员权限"
              onDelete={batch.ask}
              onClear={batch.clear}
            />
            <DataTable
              columns={userColumns} data={users} rowKey={(u) => String(u.id)}
              selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
              loading={usersQuery.isLoading} error={usersQuery.error ? errorMessage(usersQuery.error, '加载失败') : null} onRetry={() => void usersQuery.refetch()}
              emptyTitle="暂无用户" emptyDescription="调整筛选条件，或新建一个账号。"
              serverPagination={{ page: list.page, pageSize: list.pageSize, total: usersTotal, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
              sorting={list.sorting} onSortingChange={list.makeSortHandler({ username: 'username', role: 'role', last_login_at: 'last_login_at', created_at: 'created_at' })}
            />
          </SectionCard>
        </TabsContent>

        <TabsContent value="tokens" className="space-y-4">
          <Banner tone="info">API 令牌等同于账号凭据：仅在签发时显示一次明文，请妥善保存；令牌权限不超过所属用户角色。</Banner>
          {issuedToken ? (
            <SectionCard title="新令牌已签发" description="请立即复制保存，关闭后无法再次查看明文。" tone="gold">
              <div className="space-y-2">
                <CodeBlock code={issuedToken.token} language="text" wrap maxHeight={120} />
                <div className="flex items-center gap-2">
                  <CopyButton text={String(issuedToken.token ?? "")} label="复制令牌" />
                  <Button size="sm" variant="ghost" onClick={() => setIssuedToken(null)}>我已保存，关闭</Button>
                </div>
              </div>
            </SectionCard>
          ) : null}
          {tokensQuery.error ? <OpsErrorBanner error={tokensQuery.error} onRetry={() => void tokensQuery.refetch()} title="令牌列表加载失败" /> : null}
          <SectionCard padding="none">
            <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
              <Select aria-label="归属用户筛选" className="w-40" value={tokenList.filters.user_id} onChange={(e) => tokenList.setFilter('user_id', e.target.value)}>
                <option value="">全部用户</option>
                {users.map((u) => <option key={u.id} value={String(u.id)}>{u.username}</option>)}
              </Select>
              <Select aria-label="角色筛选" className="w-32" value={tokenList.filters.role} onChange={(e) => tokenList.setFilter('role', e.target.value)}>
                <option value="">全部角色</option>
                <option value="admin">管理员</option>
                <option value="analyst">分析员</option>
                <option value="viewer">只读用户</option>
              </Select>
              {tokenList.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={tokenList.reset}>重置筛选 ({tokenList.activeCount})</Button> : null}
              <div className="ml-auto flex items-center gap-2">
                <span className="text-caption text-ink-3">共 {tokensTotal} 个令牌</span>
                <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={() => { setTokenError(null); setTokenModal(true); }}>签发令牌</RoleButton>
              </div>
            </div>
            <DataTable
              columns={tokenColumns} data={tokens} rowKey={(t) => String(t.id)}
              loading={tokensQuery.isLoading} error={tokensQuery.error ? errorMessage(tokensQuery.error, '加载失败') : null} onRetry={() => void tokensQuery.refetch()}
              emptyTitle="暂无 API 令牌" emptyDescription="为自动化脚本或外部集成签发一个 API 令牌。"
              serverPagination={{ page: tokenList.page, pageSize: tokenList.pageSize, total: tokensTotal, onPageChange: tokenList.setPage, onPageSizeChange: tokenList.setPageSize }}
            />
          </SectionCard>
        </TabsContent>
      </Tabs>

      {/* 新建/编辑用户 */}
      <Modal
        open={userModal !== null} onOpenChange={(o) => { if (!o) { setUserModal(null); setFormError(null); } }}
        title={userModal?.mode === 'edit' ? `编辑用户 · ${userModal.user.username}` : '新建用户'}
        description={userModal?.mode === 'edit' ? '修改角色、启用状态或重置密码；留空密码表示不修改。' : '创建本地账号并分配角色，密码至少 8 位。'}
        size="md"
        footer={(
          <>
            <Button variant="ghost" onClick={() => setUserModal(null)}>取消</Button>
            <Button variant="primary" loading={saveUser.isPending} onClick={() => { setFormError(null); saveUser.mutate(); }}>{userModal?.mode === 'edit' ? '保存修改' : '创建用户'}</Button>
          </>
        )}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          {userModal?.mode === 'create' ? (
            <Field label="用户名" required hint="3–64 位，字母、数字、下划线、点或短横线">
              <Input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} placeholder="例如 sec_analyst_01" autoComplete="off" />
            </Field>
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="显示名" hint="可选">
              <Input value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} placeholder="例如 值班分析员" />
            </Field>
            <Field label="邮箱" hint="可选">
              <Input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="name@example.com" />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="角色" required>
              <Select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
                {(Object.keys(ROLE_LABEL) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}（{r}）</option>)}
              </Select>
            </Field>
            <Field label={userModal?.mode === 'edit' ? '重置密码（留空不改）' : '初始密码'} required={userModal?.mode === 'create'} hint="至少 8 位">
              <Input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="••••••••" autoComplete="new-password" />
            </Field>
          </div>
          <div className="flex flex-col gap-2 rounded-md border border-line-1 bg-bg-2/60 px-3 py-2.5">
            <label className="flex items-center justify-between gap-3 text-body text-ink-1">
              <span>启用账号</span>
              <Switch aria-label="启用账号" checked={form.is_active} onCheckedChange={(v) => setForm({ ...form, is_active: v })} />
            </label>
            <label className="flex items-center justify-between gap-3 text-body text-ink-1">
              <span>下次登录必须修改密码</span>
              <Switch aria-label="下次登录必须修改密码" checked={form.must_change_password} onCheckedChange={(v) => setForm({ ...form, must_change_password: v })} />
            </label>
          </div>
        </div>
      </Modal>

      {/* 签发令牌 */}
      <Modal
        open={tokenModal} onOpenChange={(o) => { setTokenModal(o); if (!o) setTokenError(null); }}
        title="签发 API 令牌" description="令牌仅显示一次；默认归属当前管理员账号，可指定其他用户或收紧角色。" size="md"
        footer={<><Button variant="ghost" onClick={() => setTokenModal(false)}>取消</Button><Button variant="primary" loading={createToken.isPending} onClick={() => { setTokenError(null); createToken.mutate(); }}>签发</Button></>}
      >
        <div className="space-y-3">
          {tokenError ? <Banner tone="danger">{tokenError}</Banner> : null}
          <Field label="令牌名称" hint="用于辨识用途，例如 soa-automation">
            <Input value={tokenForm.name} onChange={(e) => setTokenForm({ ...tokenForm, name: e.target.value })} placeholder="例如 soa-automation" />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="归属用户" hint="留空 = 当前账号">
              <Select value={tokenForm.user_id} onChange={(e) => setTokenForm({ ...tokenForm, user_id: e.target.value })}>
                <option value="">当前账号（{me || 'admin'}）</option>
                {users.map((u) => <option key={u.id} value={String(u.id)}>{u.username}（{roleLabel(u.role)}）</option>)}
              </Select>
            </Field>
            <Field label="令牌角色" hint="留空 = 跟随归属用户">
              <Select value={tokenForm.role} onChange={(e) => setTokenForm({ ...tokenForm, role: e.target.value })}>
                <option value="">跟随用户角色</option>
                <option value="admin">管理员（admin）</option>
                <option value="analyst">分析员（analyst）</option>
                <option value="viewer">只读用户（viewer）</option>
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="有效期（天）" hint="1–365，默认 30">
              <Input type="number" min={1} max={365} value={tokenForm.expires_in_days} onChange={(e) => setTokenForm({ ...tokenForm, expires_in_days: e.target.value })} />
            </Field>
            <Field label="权限范围" hint="可选，逗号分隔，例如 read write">
              <Input value={tokenForm.scopes} onChange={(e) => setTokenForm({ ...tokenForm, scopes: e.target.value })} placeholder="留空 = 不限制" />
            </Field>
          </div>
        </div>
      </Modal>

      {/* 删除用户确认 */}
      <Modal
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}
        title="删除用户" description="删除后该账号将无法登录，历史审计记录保留。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setDeleteTarget(null)}>取消</Button><Button variant="danger" loading={deleteMut.isPending} onClick={() => deleteTarget && deleteMut.mutate(deleteTarget)}>确认删除</Button></>}
      >
        {deleteTarget ? <p className="text-body text-ink-2">确定删除用户 <span className="font-medium text-ink-1">{deleteTarget.username}</span>（{roleLabel(deleteTarget.role)}）吗？此操作不可恢复。</p> : null}
      </Modal>

      {/* 撤销令牌确认 */}
      <Modal
        open={revokeTarget !== null} onOpenChange={(o) => { if (!o) setRevokeTarget(null); }}
        title="撤销 API 令牌" description="撤销后使用该令牌的集成将立即失效。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setRevokeTarget(null)}>取消</Button><Button variant="danger" loading={revokeMut.isPending} onClick={() => revokeTarget && revokeMut.mutate(revokeTarget)}>确认撤销</Button></>}
      >
        {revokeTarget ? <p className="text-body text-ink-2">确定撤销令牌 <span className="font-mono text-ink-1">{revokeTarget.name || revokeTarget.token_prefix}</span>（{revokeTarget.username || `用户 #${revokeTarget.user_id}`}）吗？</p> : null}
      </Modal>

      {/* 重置用户 2FA 确认 */}
      <Modal
        open={reset2faTarget !== null} onOpenChange={(o) => { if (!o && !reset2faMut.isPending) setReset2faTarget(null); }}
        title="重置两步验证（2FA）" description="用于用户遗失身份验证器且恢复码不可用时的账号恢复。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setReset2faTarget(null)} disabled={reset2faMut.isPending}>取消</Button><Button variant="danger" loading={reset2faMut.isPending} onClick={() => reset2faTarget && reset2faMut.mutate(reset2faTarget)} data-testid="reset-2fa-confirm">确认重置</Button></>}
      >
        {reset2faTarget ? (
          <div className="space-y-2 text-body text-ink-2">
            <p>确定重置用户 <span className="font-medium text-ink-1">{reset2faTarget.username}</span>（{roleLabel(reset2faTarget.role)}）的两步验证吗？</p>
            <p className="text-small text-ink-3">将清除该用户的 TOTP 密钥、恢复码与确认记录；该用户下次登录仅需用户名与密码，可在「账户安全」重新绑定。操作会写入审计日志。</p>
          </div>
        ) : null}
      </Modal>
      <ConfirmDialog
        open={batch.open}
        onOpenChange={(o) => {
          if (!o) batch.cancel();
        }}
        title={`批量停用用户（${batch.count} 个）？`}
        target={batch.ids.length > 0 ? `用户 ID：${batch.ids.join('、')}` : undefined}
        confirmLabel="确认停用"
        tone="danger"
        loading={batch.busy}
        error={batch.error}
        onConfirm={() => void batch.confirm()}
      >
        <p className="text-body text-ink-2">
          所选用户会被停用并撤销其全部会话与 API 令牌（不可登录）；当前登录账号与最后一个启用的管理员会自动跳过。该操作写入审计日志（user.batch_delete）。
        </p>
      </ConfirmDialog>
    </div>
  );
}
