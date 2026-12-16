// AI 助手：三栏对话工作台（会话列表 / 消息流 / 运行状态与快捷提示）· SSE 流式生成
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Archive, ArchiveRestore, Bot, Check, Cpu, MessageSquarePlus, Pencil, RefreshCw, Search, Send, ShieldAlert, Sparkles, Square, Trash2, X,
} from 'lucide-react';
import {
  Banner, Button, ConfirmDialog, EmptyState, Field, IconButton, Input, Modal, Select, SkeletonText, Tag, Textarea,
} from '@/components/ui';
import { SectionCard, StatCard } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { aiApi, streamChatMessage, type AiStreamDone, type Rec } from '@/api/ops/ai';
import { errorMessage } from '@/api/client';
import { useDebouncedValue } from '@/hooks/useDebouncedValue';
import { formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { cn } from '@/lib/cn';

const KIND_LABEL: Record<string, string> = { assistant: '安全助手', triage: '告警研判', report: '报告生成' };
const CONTEXT_TYPES = ['', 'alert', 'incident', 'asset', 'flow', 'file', 'pcap', 'ioc', 'report'];
const CONTEXT_LABEL: Record<string, string> = { alert: '告警', incident: '事件', asset: '资产', flow: '会话', file: '文件', pcap: 'PCAP', ioc: 'IOC', report: '报告' };

const QUICK_PROMPTS: { label: string; text: string }[] = [
  { label: '研判当前告警', text: '请基于当前告警态势，说明最需要优先处置的告警及理由，并给出研判步骤。' },
  { label: '梳理攻击链', text: '请总结最近发生的事件与攻击链阶段，指出攻击入口、横向移动路径与最终影响。' },
  { label: '生成处置建议', text: '请针对当前高危事件给出处置建议，并明确哪些操作需要人工确认后才能执行。' },
  { label: '汇总 24h 态势', text: '请汇总最近 24 小时的流量、告警与事件态势，列出关键风险与后续观察重点。' },
];

interface ConversationRow {
  id: number; conversation_uid?: string; title?: string | null; user_id?: number; kind?: string;
  context_type?: string | null; context_id?: string | null; provider?: string | null; model?: string | null;
  message_count?: number | null; is_archived?: boolean; meta?: Rec | null; created_at?: string | null; updated_at?: string | null;
}
interface ChatMessage {
  id: number | string; role: string; content: string; provider?: string | null; model?: string | null;
  tokens_prompt?: number | null; tokens_completion?: number | null; latency_ms?: number | null;
  is_fallback?: boolean; meta?: { notes?: string[]; degraded?: boolean } | null; sources?: unknown[]; created_at?: string | null;
}

export interface AiStatusLike {
  enabled?: boolean; degraded?: boolean; mode?: string; privacy_mode?: string; context_max_tokens?: number;
  default_provider?: { id?: number; name?: string; provider_type?: string; model?: string | null } | null;
  providers?: Rec[]; local_engine?: { available?: boolean; name?: string; description?: string } | null;
  features?: { chat?: boolean; triage?: boolean; report?: boolean; stream?: boolean } | null;
}

function msgText(sources: unknown[] | undefined): string[] {
  if (!Array.isArray(sources)) return [];
  return sources.map((s) => {
    if (typeof s === 'string') return s;
    if (s && typeof s === 'object') {
      const o = s as Rec;
      return String(o.title || o.name || o.label || o.ref || o.id || JSON.stringify(o));
    }
    return String(s);
  }).filter(Boolean).slice(0, 6);
}

function upsertPending(list: ChatMessage[], item: ChatMessage): ChatMessage[] {
  const idx = list.findIndex((m) => m.id === item.id);
  if (idx >= 0) { const next = list.slice(); next[idx] = item; return next; }
  return [...list, item];
}

export default function ChatTab({ status, statusLoading }: { status: AiStatusLike | undefined; statusLoading?: boolean }) {
  const qc = useQueryClient();
  const [q, setQ] = useState('');
  const dq = useDebouncedValue(q, 300);
  const [showArchived, setShowArchived] = useState(false);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [newOpen, setNewOpen] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [renameText, setRenameText] = useState('');
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [input, setInput] = useState('');
  const [pendingUser, setPendingUser] = useState<{ id: string; content: string } | null>(null);
  const [streamText, setStreamText] = useState('');
  const [streaming, setStreaming] = useState(false);
  const [streamMeta, setStreamMeta] = useState<AiStreamDone | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [sendingStage, setSendingStage] = useState<'creating' | 'streaming' | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);

  const listQuery = useQuery({
    queryKey: ['ops', 'ai', 'conversations', { q: dq, archived: showArchived }],
    queryFn: () => aiApi.conversations({ q: dq || undefined, is_archived: showArchived ? undefined : 'false', sort: '-updated_at', page: 1, page_size: 50 }),
  });
  const conversations: ConversationRow[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const total: number = listQuery.data?.total ?? conversations.length;

  // 默认选中第一条会话
  useEffect(() => {
    if (selectedId != null && conversations.some((c) => c.id === selectedId)) return;
    if (selectedId == null && conversations.length > 0 && !streaming) setSelectedId(conversations[0].id);
  }, [conversations, selectedId, streaming]);

  const detailKey = ['ops', 'ai', 'conversation', selectedId] as const;
  const detailQuery = useQuery({
    queryKey: detailKey,
    queryFn: () => aiApi.getConversation(selectedId as number, true),
    enabled: selectedId != null,
    refetchOnWindowFocus: false,
  });
  const active: ConversationRow | undefined = useMemo(() => {
    const d = detailQuery.data as Rec | undefined;
    if (d && typeof d.id === 'number') return d as ConversationRow;
    return conversations.find((c) => c.id === selectedId);
  }, [detailQuery.data, conversations, selectedId]);
  const serverMessages: ChatMessage[] = Array.isArray((detailQuery.data as Rec | undefined)?.messages)
    ? ((detailQuery.data as Rec).messages as ChatMessage[])
    : [];
  const messages: ChatMessage[] = useMemo(() => {
    if (!pendingUser) return serverMessages;
    if (serverMessages.some((m) => m.role === 'user' && m.content === pendingUser.content)) return serverMessages;
    return [...serverMessages, { id: pendingUser.id, role: 'user', content: pendingUser.content }];
  }, [serverMessages, pendingUser]);

  // 生成中/新消息时滚动到底部
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [messages.length, streamText, pendingUser, selectedId]);

  // 卸载或切换会话时中止在途流
  useEffect(() => () => { abortRef.current?.abort(); }, []);
  useEffect(() => {
    setStreamError(null);
    setStreamMeta(null);
  }, [selectedId]);

  const invalidateList = useCallback(() => { void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversations'] }); }, [qc]);

  const send = useCallback(async (rawText?: string) => {
    const content = (rawText ?? input).trim();
    if (!content || streaming) return;
    setStreamError(null);
    setStreamMeta(null);
    setStreamText('');
    const ac = new AbortController();
    abortRef.current = ac;
    let convId = selectedId;
    try {
      if (convId == null) {
        setSendingStage('creating');
        const created = await aiApi.createConversation({ title: content.slice(0, 40) || '新对话', kind: 'assistant' });
        convId = Number(created?.id);
        if (!Number.isFinite(convId)) throw new Error('创建会话失败');
        setSelectedId(convId);
        invalidateList();
      }
      setSendingStage('streaming');
      setStreaming(true);
      setInput('');
      setPendingUser({ id: `pending-${Date.now()}`, content });
      const done = await streamChatMessage(convId as number, content, {
        signal: ac.signal,
        onDelta: (t) => setStreamText((prev) => prev + t),
      });
      setStreamMeta(done);
      setPendingUser(null);
      setStreamText('');
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversation', convId] }),
        qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversations'] }),
      ]);
      if (done.is_fallback) toast.info('AI 服务降级：本次回答由本地降级引擎生成');
    } catch (e) {
      if (ac.signal.aborted) {
        toast.info('已停止生成');
        if (convId != null) {
          void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversation', convId] });
          invalidateList();
        }
      } else {
        setStreamError(errorMessage(e, 'AI 请求失败'));
      }
      setPendingUser(null);
    } finally {
      setStreaming(false);
      setSendingStage(null);
      abortRef.current = null;
    }
  }, [input, streaming, selectedId, qc, invalidateList]);

  const stop = () => { abortRef.current?.abort(); };

  // 新建会话
  const enabledProviders = (status?.providers ?? []).filter((p) => p.enabled !== false);
  const [form, setForm] = useState({ title: '', kind: 'assistant', context_type: '', context_id: '', provider: '' });
  const [formError, setFormError] = useState<string | null>(null);
  const openNew = () => { setForm({ title: '', kind: 'assistant', context_type: '', context_id: '', provider: '' }); setFormError(null); setNewOpen(true); };
  const createMut = useMutation({
    mutationFn: () => {
      const body: Rec = { kind: form.kind };
      if (form.title.trim()) body.title = form.title.trim();
      if (form.context_type) body.context_type = form.context_type;
      if (form.context_type && form.context_id.trim()) body.context_id = form.context_id.trim();
      if (form.provider) body.provider = form.provider;
      return aiApi.createConversation(body);
    },
    onSuccess: (data) => {
      toast.success('会话已创建');
      setNewOpen(false);
      invalidateList();
      if (data?.id != null) setSelectedId(Number(data.id));
    },
    onError: (e) => setFormError(errorMessage(e, '创建会话失败')),
  });

  const renameMut = useMutation({
    mutationFn: (title: string) => aiApi.updateConversation(selectedId as number, { title }),
    onSuccess: () => {
      setRenaming(false);
      toast.success('会话已重命名');
      void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversation', selectedId] });
      invalidateList();
    },
    onError: (e) => toast.error(errorMessage(e, '重命名失败')),
  });
  const archiveMut = useMutation({
    mutationFn: (archived: boolean) => aiApi.updateConversation(selectedId as number, { is_archived: archived }),
    onSuccess: (_d, archived) => {
      toast.success(archived ? '会话已归档' : '会话已恢复');
      void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'conversation', selectedId] });
      invalidateList();
    },
    onError: (e) => toast.error(errorMessage(e, '操作失败')),
  });
  const deleteMut = useMutation({
    mutationFn: () => aiApi.deleteConversation(selectedId as number),
    onSuccess: () => {
      toast.success('会话已删除');
      setDeleteOpen(false);
      setSelectedId(null);
      invalidateList();
    },
    onError: (e) => { setDeleteOpen(false); toast.error(errorMessage(e, '删除失败')); },
  });

  const fallbackActive = Boolean(status?.degraded) || Boolean(status?.mode && /fallback|degraded|local/.test(String(status.mode)) && status?.degraded);
  const defProvider = status?.default_provider;

  return (
    <div className="space-y-4" data-testid="ai-chat-tab">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="对话会话" value={total} unit="个" icon={<Bot size={16} />} hint={showArchived ? '含已归档' : '未归档会话'} tone="cyan" loading={listQuery.isLoading} />
        <StatCard label="消息总数" value={conversations.reduce((n, c) => n + Number(c.message_count ?? 0), 0)} unit="条" icon={<Sparkles size={16} />} hint="当前列表累计" tone="neutral" loading={listQuery.isLoading} />
        <StatCard label="运行模式" value={statusLoading ? '…' : fallbackActive ? '降级' : status?.enabled === false ? '未启用' : defProvider ? '模型服务' : '本地引擎'} icon={<Cpu size={16} />} hint={defProvider ? `${defProvider.name ?? '默认服务商'} · ${defProvider.model || '—'}` : '未配置外部服务商'} tone={fallbackActive ? 'gold' : 'cyan'} loading={statusLoading} />
        <StatCard label="上下文上限" value={status?.context_max_tokens ? formatNumber(status.context_max_tokens) : '—'} unit={status?.context_max_tokens ? 'tokens' : ''} icon={<ShieldAlert size={16} />} hint={status?.privacy_mode ? `隐私模式：${status.privacy_mode}` : 'AI 建议永不自动执行'} tone="neutral" loading={statusLoading} />
      </div>

      {status?.degraded ? (
        <Banner tone="warn"><strong>AI 服务处于降级模式：</strong>外部模型服务未就绪，对话与研判将由本地规则引擎生成并明确标注「本地降级」；建议仅供参考，不会自动执行任何处置动作。</Banner>
      ) : null}

      <div className="grid gap-3 xl:grid-cols-[260px_minmax(0,1fr)_280px]" data-testid="ai-chat-grid">
        {/* ---- 左栏：会话列表 ---- */}
        <SectionCard padding="none" className="min-h-[520px]" title="会话列表" actions={<Button size="sm" variant="secondary" icon={<MessageSquarePlus size={13} />} onClick={openNew}>新建</Button>} bodyClassName="flex min-h-0 flex-1 flex-col">
          <div className="space-y-2 border-b border-line-1 p-2.5">
            <FilterSearchInput value={q} onChange={setQ} placeholder="搜索会话标题…" className="w-full" />
            <div className="flex items-center justify-between gap-2">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-small text-ink-3">
                <input type="checkbox" className="accent-[var(--tj-cyan-500)]" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
                显示已归档
              </label>
              <IconButton label="刷新会话列表" size="sm" variant="ghost" loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}><RefreshCw size={13} /></IconButton>
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto p-2" role="list" aria-label="会话列表">
            {listQuery.error ? <div className="p-2"><OpsErrorBanner error={listQuery.error} title="会话加载失败" onRetry={() => void listQuery.refetch()} /></div> : null}
            {listQuery.isLoading ? <div className="space-y-2 p-2"><SkeletonText lines={3} /><SkeletonText lines={3} /><SkeletonText lines={3} /></div> : null}
            {!listQuery.isLoading && !listQuery.error && conversations.length === 0 ? (
              <EmptyState compact title="暂无会话" description="点击「新建」或直接在右侧输入问题，系统会自动创建会话。" />
            ) : null}
            <div className="space-y-1">
              {conversations.map((c) => {
                const isActive = c.id === selectedId;
                return (
                  <button
                    key={c.id} type="button" role="listitem"
                    onClick={() => { if (!streaming) setSelectedId(c.id); }}
                    className={cn(
                      'w-full rounded-md border px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:shadow-focus',
                      isActive ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_10%,transparent)]' : 'border-transparent hover:bg-bg-3',
                    )}
                    aria-current={isActive ? 'true' : undefined}
                    data-testid={`ai-conv-item-${c.id}`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span className={cn('min-w-0 flex-1 truncate text-small font-medium', isActive ? 'text-ink-1' : 'text-ink-2')}>{c.title || `会话 #${c.id}`}</span>
                      {c.is_archived ? <Tag tone="neutral">归档</Tag> : null}
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-ink-3">
                      <span>{KIND_LABEL[c.kind ?? ''] ?? c.kind ?? '助手'}</span>
                      <span>·</span>
                      <span>{c.message_count ?? 0} 条</span>
                      <span className="ml-auto shrink-0">{c.updated_at ? formatRelativeTime(c.updated_at) : ''}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </SectionCard>

        {/* ---- 中栏：消息流 + 输入 ---- */}
        <SectionCard
          padding="none"
          className="min-h-[520px]"
          title={renaming ? (
            <span className="flex items-center gap-1.5">
              <Input inputSize="sm" autoFocus className="w-56" value={renameText} onChange={(e) => setRenameText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && renameText.trim()) renameMut.mutate(renameText.trim()); if (e.key === 'Escape') setRenaming(false); }} aria-label="会话标题" />
              <IconButton label="保存标题" size="sm" variant="ghost" disabled={!renameText.trim()} loading={renameMut.isPending} onClick={() => renameMut.mutate(renameText.trim())}><Check size={14} /></IconButton>
              <IconButton label="取消重命名" size="sm" variant="ghost" onClick={() => setRenaming(false)}><X size={14} /></IconButton>
            </span>
          ) : (
            <span className="flex min-w-0 items-center gap-2">
              <span className="truncate">{active?.title || (selectedId == null ? 'AI 安全助手' : `会话 #${selectedId}`)}</span>
              {active?.kind ? <Tag tone="cyan">{KIND_LABEL[active.kind] ?? active.kind}</Tag> : null}
              {active?.is_archived ? <Tag tone="neutral">已归档</Tag> : null}
            </span>
          )}
          description={active ? `创建于 ${formatDateTime(active.created_at)} · 最近更新 ${formatRelativeTime(active.updated_at)}` : '面向安全运营的 AI 对话：告警研判、事件梳理、处置建议。AI 建议仅供参考，永不自动执行。'}
          actions={active ? (
            <span className="flex items-center gap-1">
              <IconButton label="重命名会话" size="sm" variant="ghost" onClick={() => { setRenameText(active.title || ''); setRenaming(true); }}><Pencil size={13} /></IconButton>
              <IconButton label={active.is_archived ? '恢复会话' : '归档会话'} size="sm" variant="ghost" loading={archiveMut.isPending} onClick={() => archiveMut.mutate(!active.is_archived)}>{active.is_archived ? <ArchiveRestore size={13} /> : <Archive size={13} />}</IconButton>
              <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteOpen(true)}>删除</RoleButton>
            </span>
          ) : null}
          bodyClassName="flex min-h-0 flex-1 flex-col"
        >
          <div ref={scrollRef} className="min-h-[340px] flex-1 space-y-4 overflow-y-auto p-4" data-testid="ai-message-list" aria-live="polite">
            {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} title="会话加载失败" onRetry={() => void detailQuery.refetch()} /> : null}
            {detailQuery.isLoading && selectedId != null ? <div className="space-y-3"><SkeletonText lines={4} /><SkeletonText lines={5} /></div> : null}
            {selectedId == null && !listQuery.isLoading ? (
              <div className="flex h-full min-h-[300px] flex-col items-center justify-center gap-3 text-center">
                <span className="flex h-12 w-12 items-center justify-center rounded-full border border-line-2 bg-bg-3 text-cyan-400"><Sparkles size={22} /></span>
                <div><div className="text-h3 font-medium text-ink-1">开始一次安全研判对话</div><p className="mt-1 max-w-[46ch] text-small text-ink-3">在下方输入问题，或选择右侧的快捷提示。支持 SSE 流式输出；模型不可用时自动降级为本地引擎并明确标注。</p></div>
              </div>
            ) : null}
            {selectedId != null && !detailQuery.isLoading && messages.length === 0 && !pendingUser ? (
              <EmptyState compact title="暂无消息" description="在下方输入你的问题，开始与 AI 安全助手对话。" />
            ) : null}
            {messages.map((m) => <MessageBubble key={String(m.id)} m={m} />)}
            {streaming ? (
              <div className="flex gap-2.5" data-testid="ai-streaming-bubble">
                <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-line-2 bg-bg-3 text-cyan-400"><Bot size={15} /></span>
                <div className="min-w-0 max-w-[85%] rounded-md border border-line-1 bg-bg-3 px-3.5 py-2.5">
                  {streamText ? (
                    <div className="whitespace-pre-wrap break-words text-body leading-relaxed text-ink-1">{streamText}<span className="ml-0.5 inline-block h-3.5 w-1.5 animate-pulse bg-cyan-400 align-middle" aria-hidden /></div>
                  ) : (
                    <div className="flex items-center gap-2 text-small text-ink-3"><span className="tj-inline-spinner" aria-hidden />{sendingStage === 'creating' ? '正在创建会话…' : '正在生成回答…'}</div>
                  )}
                </div>
              </div>
            ) : null}
          </div>

          <div className="shrink-0 space-y-2 border-t border-line-1 bg-bg-2 p-3">
            {streamError ? <Banner tone="danger" action={<Button size="sm" variant="secondary" icon={<RefreshCw size={12} />} onClick={() => { if (pendingUser) void send(pendingUser.content); else if (input.trim()) void send(); }}>重试</Button>}><strong>生成失败：</strong>{streamError}</Banner> : null}
            {streamMeta ? (
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-3" data-testid="ai-stream-meta">
                <Tag tone={streamMeta.is_fallback ? 'gold' : 'ok'}>{streamMeta.is_fallback ? '本地降级' : '模型生成'}</Tag>
                <span className="font-mono">{streamMeta.provider || '—'} / {streamMeta.model || '—'}</span>
                {streamMeta.usage ? <span>tokens {formatNumber(streamMeta.usage.total_tokens ?? 0)}</span> : null}
                {streamMeta.truncated ? <span className="text-gold-400">回答因长度上限被截断</span> : null}
              </div>
            ) : null}
            {!streaming && input.length === 0 && selectedId != null && messages.length === 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {QUICK_PROMPTS.slice(0, 3).map((p) => (
                  <button key={p.label} type="button" className="rounded-full border border-line-2 bg-bg-3 px-2.5 py-1 text-[11px] text-ink-2 transition-colors hover:border-cyan-500/50 hover:text-ink-1" onClick={() => { setInput(p.text); inputRef.current?.focus(); }}>{p.label}</button>
                ))}
              </div>
            ) : null}
            <Textarea
              ref={inputRef}
              aria-label="输入消息"
              placeholder="输入问题，Enter 发送，Shift+Enter 换行…"
              rows={2}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); if (!streaming && input.trim()) void send(); }
              }}
              className="min-h-[64px]"
              data-testid="ai-chat-input"
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-ink-3">AI 输出可能不准确，请结合原始证据研判；AI 建议永不自动执行。</span>
              <div className="flex items-center gap-2">
                {streaming ? <Button variant="secondary" size="sm" icon={<Square size={12} />} onClick={stop}>停止生成</Button> : null}
                <Button size="sm" icon={<Send size={13} />} loading={streaming} disabled={!input.trim()} onClick={() => void send()} data-testid="ai-chat-send">发送</Button>
              </div>
            </div>
          </div>
        </SectionCard>

        {/* ---- 右栏：运行状态与快捷提示 ---- */}
        <div className="flex min-w-0 flex-col gap-3">
          <SectionCard title="AI 服务状态" padding="sm">
            <div className="space-y-2 text-small">
              <div className="flex items-center justify-between gap-2"><span className="text-ink-3">服务状态</span>{statusLoading ? <span className="text-ink-3">…</span> : <Tag tone={status?.enabled === false ? 'neutral' : status?.degraded ? 'gold' : 'ok'}>{status?.enabled === false ? '未启用' : status?.degraded ? '降级运行' : '可用'}</Tag>}</div>
              <div className="flex items-center justify-between gap-2"><span className="text-ink-3">默认服务商</span><span className="truncate text-ink-1">{defProvider ? defProvider.name : '本地引擎'}</span></div>
              <div className="flex items-center justify-between gap-2"><span className="text-ink-3">模型</span><span className="truncate font-mono text-[12px] text-ink-2">{defProvider?.model || status?.local_engine?.name || '—'}</span></div>
              <div className="flex items-center justify-between gap-2"><span className="text-ink-3">流式输出</span><Tag tone={status?.features?.stream === false ? 'neutral' : 'cyan'}>{status?.features?.stream === false ? '不可用' : 'SSE'}</Tag></div>
              {status?.local_engine ? <p className="rounded-md bg-bg-3 px-2.5 py-2 text-[11px] leading-5 text-ink-3">{status.local_engine.description || '本地规则引擎：外部模型不可用时提供降级研判。'}</p> : null}
            </div>
          </SectionCard>
          <SectionCard title="当前会话" padding="sm">
            {active ? (
              <dl className="space-y-2 text-small">
                <div className="flex justify-between gap-2"><dt className="text-ink-3">类型</dt><dd>{KIND_LABEL[active.kind ?? ''] ?? active.kind ?? '—'}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-ink-3">关联上下文</dt><dd className="truncate">{active.context_type ? `${CONTEXT_LABEL[active.context_type] ?? active.context_type}${active.context_id ? ` #${active.context_id}` : ''}` : <Dash />}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-ink-3">服务商 / 模型</dt><dd className="truncate font-mono text-[12px]">{active.provider || '—'} / {active.model || '—'}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-ink-3">消息数</dt><dd>{active.message_count ?? messages.length}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-ink-3">会话 ID</dt><dd className="font-mono text-[12px]">#{active.id}{active.conversation_uid ? ` · ${String(active.conversation_uid).slice(0, 12)}` : ''}</dd></div>
              </dl>
            ) : <p className="text-small text-ink-3">未选择会话。新建或发送消息后显示会话信息。</p>}
          </SectionCard>
          <SectionCard title="快捷提示" description="点击填入输入框，可再编辑后发送" padding="sm">
            <div className="flex flex-col gap-1.5">
              {QUICK_PROMPTS.map((p) => (
                <button key={p.label} type="button" className="rounded-md border border-line-1 bg-bg-3 px-2.5 py-2 text-left text-small text-ink-2 transition-colors hover:border-cyan-500/50 hover:text-ink-1" onClick={() => { setInput(p.text); inputRef.current?.focus(); }}>
                  <div className="font-medium text-ink-1">{p.label}</div>
                  <div className="mt-0.5 line-clamp-2 text-[11px] leading-4 text-ink-3">{p.text}</div>
                </button>
              ))}
            </div>
          </SectionCard>
        </div>
      </div>

      {/* 新建会话 */}
      <Modal
        open={newOpen} onOpenChange={(o) => { if (!createMut.isPending) setNewOpen(o); }}
        title="新建 AI 会话" description="可选择关联的上下文对象，便于对告警/事件/资产进行针对性研判。"
        footer={<><Button variant="secondary" onClick={() => setNewOpen(false)} disabled={createMut.isPending}>取消</Button><Button icon={<MessageSquarePlus size={14} />} loading={createMut.isPending} onClick={() => createMut.mutate()}>创建会话</Button></>}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <Field label="标题" hint="留空将自动命名"><Input value={form.title} onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))} placeholder="例如：某失陷主机研判" maxLength={120} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="会话类型"><Select value={form.kind} onChange={(e) => setForm((f) => ({ ...f, kind: e.target.value }))}><option value="assistant">安全助手</option><option value="triage">告警研判</option><option value="report">报告生成</option></Select></Field>
            <Field label="指定服务商" hint="留空使用默认服务商"><Select value={form.provider} onChange={(e) => setForm((f) => ({ ...f, provider: e.target.value }))}><option value="">默认</option>{enabledProviders.map((p) => <option key={String(p.id)} value={String(p.name ?? p.id)}>{String(p.name ?? p.id)}</option>)}</Select></Field>
            <Field label="上下文类型"><Select value={form.context_type} onChange={(e) => setForm((f) => ({ ...f, context_type: e.target.value }))}>{CONTEXT_TYPES.map((t) => <option key={t} value={t}>{t ? CONTEXT_LABEL[t] ?? t : '无'}</option>)}</Select></Field>
            <Field label="上下文 ID"><Input value={form.context_id} disabled={!form.context_type} onChange={(e) => setForm((f) => ({ ...f, context_id: e.target.value }))} placeholder="如 12" /></Field>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteOpen} onOpenChange={setDeleteOpen} tone="danger" title="确认删除该 AI 会话？" target={active?.title || `会话 #${selectedId}`}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>将永久删除该会话及其全部消息记录</li><li>删除后不可恢复，相关审计日志保留</li></ul>}
        confirmLabel="删除会话" loading={deleteMut.isPending} onConfirm={() => deleteMut.mutate()}
      >
        <span className="text-small text-ink-3">仅影响你自己的会话，不影响告警、事件与审计数据。</span>
      </ConfirmDialog>
    </div>
  );
}

function MessageBubble({ m }: { m: ChatMessage }) {
  const role = m.role;
  const isUser = role === 'user';
  const isSystem = role === 'system';
  const notes = Array.isArray(m.meta?.notes) ? m.meta?.notes ?? [] : [];
  const srcs = msgText(m.sources);
  if (isSystem) {
    return <div className="mx-auto max-w-[80%] rounded-md border border-line-1 bg-bg-3 px-3 py-2 text-center text-small text-ink-3">{m.content}</div>;
  }
  return (
    <div className={cn('flex gap-2.5', isUser ? 'flex-row-reverse' : 'flex-row')} data-testid={`ai-message-${role}`}>
      <span className={cn('mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border', isUser ? 'border-line-2 bg-bg-3 text-ink-2' : 'border-line-2 bg-bg-3 text-cyan-400')}>
        {isUser ? <span className="text-[11px] font-semibold">我</span> : <Bot size={15} />}
      </span>
      <div className={cn('min-w-0 max-w-[85%] space-y-1.5', isUser && 'items-end text-right')}>
        <div className={cn('rounded-md border px-3.5 py-2.5 text-left', isUser ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)]' : 'border-line-1 bg-bg-3')}>
          <div className="whitespace-pre-wrap break-words text-body leading-relaxed text-ink-1" data-testid={isUser ? 'ai-user-content' : 'ai-assistant-content'}>{m.content}</div>
        </div>
        {!isUser ? (
          <div className="flex flex-wrap items-center gap-1.5 text-left text-[11px] text-ink-3">
            {m.is_fallback ? <Tag tone="gold">本地降级</Tag> : null}
            {m.provider ? <span className="font-mono">{m.provider}{m.model ? ` / ${m.model}` : ''}</span> : null}
            {m.latency_ms != null ? <span>{formatNumber(Math.round(Number(m.latency_ms)))} ms</span> : null}
            {(m.tokens_prompt != null || m.tokens_completion != null) ? <span>tokens {formatNumber(Number(m.tokens_prompt ?? 0))} + {formatNumber(Number(m.tokens_completion ?? 0))}</span> : null}
            {m.created_at ? <span>{formatDateTime(m.created_at)}</span> : null}
          </div>
        ) : null}
        {!isUser && notes.length > 0 ? (
          <div className="rounded-md border border-line-1 bg-bg-2 px-2.5 py-1.5 text-left text-[11px] leading-5 text-ink-3">
            {notes.map((n, i) => <div key={i}>· {n}</div>)}
          </div>
        ) : null}
        {!isUser && srcs.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {srcs.map((s, i) => <Tag key={i} tone="outline">{s}</Tag>)}
          </div>
        ) : null}
      </div>
    </div>
  );
}
