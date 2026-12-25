// AI 洞察：告警/事件/响应/载荷/IOC 研判结果列表、按需生成与详情
import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BrainCircuit, Eye, Plus, RefreshCw, Sparkles, Trash2 } from 'lucide-react';
import {
  Banner, Button, Checkbox, CodeViewer, ConfirmDialog, DataTable, DescriptionList, Drawer, Field, Input, Modal, Select, Tag,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { Dash, FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { aiApi, type Rec } from '@/api/ops/ai';
import { errorMessage } from '@/api/client';
import { useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { INSIGHT_PREFILL_PARAM_KEYS, parseInsightPrefill } from '@/lib/aiLinks';

export const INSIGHT_KINDS: { value: string; label: string; refTypes: string[] }[] = [
  { value: 'alert_triage', label: '告警研判', refTypes: ['alert'] },
  { value: 'incident_triage', label: '事件研判', refTypes: ['incident'] },
  { value: 'response_advice', label: '响应建议', refTypes: ['incident', 'alert'] },
  { value: 'payload_explain', label: '载荷解释', refTypes: ['file', 'flow', 'pcap'] },
  { value: 'ioc_explain', label: 'IOC 解释', refTypes: ['ioc'] },
  { value: 'summary', label: '综合摘要', refTypes: ['incident', 'alert'] },
];
const KIND_LABEL: Record<string, string> = Object.fromEntries(INSIGHT_KINDS.map((k) => [k.value, k.label]));
const INSIGHT_FILTER_DEFAULTS = { q: '', kind: '', ref_type: '', ref_id: '', is_fallback: '' };
function confidencePct(v: unknown): string {
  if (v == null) return '—';
  const n = Number(v);
  if (!Number.isFinite(n)) return '—';
  return `${formatNumber(n <= 1 ? n * 100 : n)}%`;
}
const REF_LABEL: Record<string, string> = { alert: '告警', incident: '事件', file: '样本文件', flow: '会话', pcap: 'PCAP', ioc: 'IOC' };
const VERDICT_META: Record<string, { label: string; tone: 'cinnabar' | 'gold' | 'cyan' | 'ok' | 'neutral' }> = {
  true_positive: { label: '真实威胁', tone: 'cinnabar' },
  likely_true_positive: { label: '高可信威胁', tone: 'gold' },
  suspicious: { label: '可疑', tone: 'gold' },
  false_positive: { label: '误报', tone: 'ok' },
  inconclusive: { label: '证据不足', tone: 'neutral' },
};

export default function InsightsTab({ onOpenChat }: { onOpenChat?: () => void }) {
  const qc = useQueryClient();
  const { canWrite } = useOpsRole();
  const [searchParams, setSearchParams] = useSearchParams();
  const list = useListQuery(
    INSIGHT_FILTER_DEFAULTS,
    { defaultSort: '-created_at', defaultPageSize: 20, sortFieldMap: { created_at: 'created_at', confidence: 'confidence', kind: 'kind' } },
  );
  const query = useQuery({ queryKey: ['ops', 'ai', 'insights', list.query], queryFn: () => aiApi.insights(list.query) });
  const items: Rec[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total: number = query.data?.total ?? 0;

  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({ kind: 'alert_triage', ref_type: 'alert', ref_id: '', force: false });
  const [formError, setFormError] = useState<string | null>(null);
  const [prefillNotice, setPrefillNotice] = useState<string | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Rec | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => aiApi.batchDeleteInsights(ids),
    onDeleted: () => {
      if (deleteTarget) setDeleteTarget(null);
      if (detailId != null && batch.selected.has(String(detailId))) setDetailId(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'insights'] });
    },
    entityLabel: 'AI 洞察',
  });
  const prefillHandledRef = useRef<string | null>(null);

  const detailQuery = useQuery({
    queryKey: ['ops', 'ai', 'insight', detailId],
    queryFn: () => aiApi.getInsight(detailId as number),
    enabled: detailId != null,
  });
  const detail: Rec | undefined = detailQuery.data;

  const openCreate = () => { setForm({ kind: 'alert_triage', ref_type: 'alert', ref_id: '', force: false }); setFormError(null); setPrefillNotice(null); setCreateOpen(true); };

  // 详情页「AI 研判」深链：/ai?tab=insights&kind=...&ref_type=...&ref_id=...
  // 预填并自动打开发起弹窗（不自动提交），随后用 replace 清理参数避免重复触发/刷新重开。
  useEffect(() => {
    const prefill = parseInsightPrefill(searchParams);
    if (!prefill) { prefillHandledRef.current = null; return; }
    const key = [prefill.kind, prefill.ref_type, prefill.ref_id, prefill.notice ?? '', searchParams.toString()].join('|');
    if (prefillHandledRef.current === key) return;
    prefillHandledRef.current = key;
    setForm({ kind: prefill.kind, ref_type: prefill.ref_type, ref_id: prefill.ref_id, force: false });
    setFormError(null);
    if (prefill.notice) {
      setPrefillNotice(`链接参数不完整或不匹配，已自动回退（${prefill.notice}）。请核对后点击「生成洞察」。`);
    } else {
      setPrefillNotice(`已从详情页预填：${KIND_LABEL[prefill.kind] ?? prefill.kind} · ${REF_LABEL[prefill.ref_type] ?? prefill.ref_type} #${prefill.ref_id}。确认信息后点击「生成洞察」才会开始生成。`);
    }
    setCreateOpen(true);
    const next = new URLSearchParams(searchParams);
    for (const k of INSIGHT_PREFILL_PARAM_KEYS) next.delete(k);
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams]);
  const kindDef = INSIGHT_KINDS.find((k) => k.value === form.kind) ?? INSIGHT_KINDS[0];
  const createMut = useMutation({
    mutationFn: () => {
      if (!/^\d+$/.test(form.ref_id.trim())) throw new Error('请输入数字形式的关联对象 ID');
      return aiApi.createInsight({ kind: form.kind, ref_type: form.ref_type, ref_id: Number(form.ref_id.trim()), force: form.force });
    },
    onSuccess: (data) => {
      toast.success(data?.cached ? '命中缓存，已返回既有洞察' : '洞察已生成');
      setCreateOpen(false);
      void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'insights'] });
      if (data?.id != null) setDetailId(Number(data.id));
    },
    onError: (e) => setFormError(errorMessage(e, '生成洞察失败')),
  });
  const deleteMut = useMutation({
    mutationFn: (id: number) => aiApi.deleteInsight(id),
    onSuccess: () => { toast.success('洞察已删除'); setDeleteTarget(null); if (detailId === deleteTarget?.id) setDetailId(null); void qc.invalidateQueries({ queryKey: ['ops', 'ai', 'insights'] }); },
    onError: (e) => { toast.error(errorMessage(e, '删除失败')); setDeleteTarget(null); },
  });

  const columns = useMemo<DataTableColumn<Rec>[]>(() => [
    { id: 'kind', header: '洞察类型', sortable: true, cell: (r) => <Tag tone="cyan">{KIND_LABEL[String(r.kind)] ?? String(r.kind)}</Tag> },
    { id: 'ref', header: '关联对象', cell: (r) => <span className="inline-flex items-center gap-1 text-small"><span className="text-ink-3">{REF_LABEL[String(r.ref_type)] ?? String(r.ref_type)}</span><span className="font-mono text-ink-1">#{String(r.ref_id ?? '—')}</span></span> },
    { id: 'verdict', header: '判定', cell: (r) => { const v = VERDICT_META[String(r.verdict)]; return v ? <Tag tone={v.tone}>{v.label}</Tag> : <Dash />; } },
    { id: 'confidence', header: '置信度', sortable: true, align: 'right', cell: (r) => r.confidence != null ? <span className="font-mono">{confidencePct(r.confidence)}</span> : <Dash /> },
    { id: 'summary', header: '摘要', cell: (r) => <div className="max-w-[420px] truncate text-small text-ink-2" title={String(r.summary ?? '')}>{String(r.summary ?? '—')}</div> },
    { id: 'provider', header: '来源', cell: (r) => <div className="flex items-center gap-1.5"><span className="font-mono text-[11px] text-ink-3">{String(r.provider || '—')}</span>{r.is_fallback ? <Tag tone="gold">本地降级</Tag> : null}</div> },
    { id: 'created_at', header: '生成时间', sortable: true, cell: (r) => r.created_at ? <span title={formatDateTime(r.created_at)} className="font-mono text-[12px] text-ink-3">{formatRelativeTime(r.created_at)}</span> : <Dash /> },
    {
      id: 'actions', header: '操作', align: 'right', width: 150,
      cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => setDetailId(Number(r.id))}>详情</Button>
          <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], []);

  const curRefId = list.filters.ref_id;
  const fallbackCount = items.filter((r) => r.is_fallback).length;

  return (
    <div className="space-y-4" data-testid="ai-insights-tab">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="洞察总数" value={total} unit="条" icon={<BrainCircuit size={16} />} hint="当前筛选结果" tone="cyan" loading={query.isLoading} />
        <StatCard label="本页真实威胁" value={items.filter((r) => r.verdict === 'true_positive' || r.verdict === 'likely_true_positive').length} unit="条" icon={<Sparkles size={16} />} hint="AI 研判为恶意的结论" tone="cinnabar" loading={query.isLoading} />
        <StatCard label="本页降级" value={fallbackCount} unit="条" icon={<Sparkles size={16} />} hint="本地降级引擎生成" tone={fallbackCount > 0 ? 'gold' : 'neutral'} loading={query.isLoading} />
        <StatCard label="累计 tokens" value={formatNumber(items.reduce((n, r) => n + Number(r.prompt_tokens ?? 0) + Number(r.completion_tokens ?? 0), 0))} icon={<Sparkles size={16} />} hint="本页洞察消耗" tone="neutral" loading={query.isLoading} />
      </div>
      <Banner tone="info">洞察由 AI 基于关联证据按需生成；同一对象在输入未变化时会命中缓存。所有结论均需分析师复核，响应建议不会自动执行。</Banner>
      {query.error ? <OpsErrorBanner error={query.error} title="洞察列表加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={list.filters.q} onChange={(v) => list.setFilter('q', v)} placeholder="搜索摘要 / 关键词…" />
          <Select aria-label="洞察类型筛选" className="w-36" value={list.filters.kind} onChange={(e) => list.setFilter('kind', e.target.value)}><option value="">全部类型</option>{INSIGHT_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}</Select>
          <Select aria-label="关联类型筛选" className="w-32" value={list.filters.ref_type} onChange={(e) => list.setFilter('ref_type', e.target.value)}><option value="">全部对象</option>{Object.entries(REF_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>
          <Input aria-label="关联对象 ID 筛选" className="w-28" inputSize="sm" placeholder="对象 ID" value={curRefId} onChange={(e) => list.setFilter('ref_id', e.target.value.trim())} />
          <Select aria-label="来源筛选" className="w-32" value={list.filters.is_fallback} onChange={(e) => list.setFilter('is_fallback', e.target.value)}><option value="">全部来源</option><option value="false">模型生成</option><option value="true">本地降级</option></Select>
          {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条洞察</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
            <RoleButton minRole="analyst" size="sm" icon={<Plus size={14} />} onClick={openCreate}>生成洞察</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="AI 洞察" minRole="analyst" busy={batch.busy} deniedTip="批量删除 AI 洞察需要分析员及以上权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          emptyTitle="暂无 AI 洞察" emptyDescription="选择告警、事件或样本生成研判结论，或从告警/事件详情页发起 AI 研判。"
          onRowClick={(r) => setDetailId(Number(r.id))}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          sorting={list.sorting} onSortingChange={list.makeSortHandler({ created_at: 'created_at', confidence: 'confidence', kind: 'kind' })}
        />
      </SectionCard>

      <Modal
        open={createOpen} onOpenChange={(o) => { if (!createMut.isPending) setCreateOpen(o); }}
        title="生成 AI 洞察" description="选择洞察类型与关联对象；系统会汇总该对象的证据并生成研判结论。"
        footer={<><Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createMut.isPending}>取消</Button><Button icon={<Sparkles size={14} />} loading={createMut.isPending} disabled={!canWrite} onClick={() => createMut.mutate()} data-testid="insight-create-submit">生成洞察</Button></>}
      >
        <div className="space-y-3">
          {prefillNotice ? <Banner tone="info" onClose={() => setPrefillNotice(null)} data-testid="insight-prefill-notice">{prefillNotice}</Banner> : null}
          {!canWrite ? <Banner tone="readonly" data-testid="insight-readonly-banner">当前账号为只读角色（viewer），没有生成 AI 洞察的权限；仅可查看已有洞察。请使用分析师（analyst）及以上角色账号。</Banner> : null}
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid grid-cols-2 gap-3">
            <Field label="洞察类型" required>
              <Select value={form.kind} onChange={(e) => { const k = INSIGHT_KINDS.find((x) => x.value === e.target.value) ?? INSIGHT_KINDS[0]; setPrefillNotice(null); setForm((f) => ({ ...f, kind: k.value, ref_type: k.refTypes[0] })); }} data-testid="insight-kind">
                {INSIGHT_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
              </Select>
            </Field>
            <Field label="关联对象类型" required>
              <Select value={form.ref_type} onChange={(e) => setForm((f) => ({ ...f, ref_type: e.target.value }))} data-testid="insight-ref-type">
                {kindDef.refTypes.map((t) => <option key={t} value={t}>{REF_LABEL[t] ?? t}</option>)}
              </Select>
            </Field>
          </div>
          <Field label="关联对象 ID" required hint="例如告警 ID、事件 ID 或样本文件 ID">
            <Input value={form.ref_id} onChange={(e) => setForm((f) => ({ ...f, ref_id: e.target.value.replace(/[^0-9]/g, '') }))} placeholder="如 12" inputMode="numeric" data-testid="insight-ref-id" />
          </Field>
          <label className="flex cursor-pointer items-center gap-2 text-small text-ink-2">
            <Checkbox checked={form.force} onCheckedChange={(v) => setForm((f) => ({ ...f, force: v === true }))} aria-label="强制重新生成" />
            忽略缓存，强制重新生成
          </label>
          <Banner tone="info">未配置外部模型服务时，将自动降级为本地规则引擎并标注「本地降级」。响应建议仅供人工参考，永不自动执行。</Banner>
        </div>
      </Modal>

      <Drawer
        open={detailId != null} onOpenChange={(o) => { if (!o) setDetailId(null); }} size="xl"
        title={<span className="flex items-center gap-2"><BrainCircuit size={17} className="text-cyan-400" />{detail ? `${KIND_LABEL[String(detail.kind)] ?? detail.kind} · #${detail.id}` : `洞察 #${detailId ?? ''}`}</span>}
        description={detail ? `${REF_LABEL[String(detail.ref_type)] ?? detail.ref_type} #${detail.ref_id} · 生成于 ${formatDateTime(detail.created_at)}` : '加载中…'}
        headerExtra={detail ? <span className="flex items-center gap-1.5">{detail.is_fallback ? <Tag tone="gold">本地降级</Tag> : <Tag tone="ok">模型生成</Tag>}<Tag tone="outline">{String(detail.provider || '—')}{detail.model ? ` / ${detail.model}` : ''}</Tag></span> : null}
        footer={<div className="flex w-full items-center justify-between gap-2"><span className="text-[11px] text-ink-3">AI 建议仅供参考，不自动执行任何操作。</span><div className="flex items-center gap-2">{onOpenChat ? <Button size="sm" variant="secondary" onClick={() => { setDetailId(null); onOpenChat(); }}>前往对话深入研判</Button> : null}<RoleButton minRole="analyst" size="sm" variant="secondary" icon={<Trash2 size={13} />} onClick={() => detail && setDeleteTarget(detail)}>删除洞察</RoleButton></div></div>}
      >
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} title="洞察详情加载失败" onRetry={() => void detailQuery.refetch()} /> : null}
        {detailQuery.isLoading ? <div className="space-y-3"><div className="tj-inline-spinner" /> 正在加载洞察详情…</div> : null}
        {detail ? <InsightDetail data={detail} /> : null}
      </Drawer>

      <ConfirmDialog
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }} tone="danger"
        title={`批量删除 ${batch.count} 条 AI 洞察？`} target={`已选 ${batch.count} 条洞察`}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>洞察结论与原始响应将被删除</li><li>不影响关联的告警、事件与证据</li></ul>}
        confirmLabel="批量删除洞察" loading={batch.busy} error={batch.error} onConfirm={() => void batch.confirm()}
      />
      <ConfirmDialog
        open={deleteTarget != null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }} tone="danger" title="确认删除该 AI 洞察？"
        target={deleteTarget ? `${KIND_LABEL[String(deleteTarget.kind)] ?? deleteTarget.kind} #${deleteTarget.id}` : undefined}
        impact={<ul className="list-disc space-y-1 pl-4 text-small"><li>洞察结论与原始响应将被删除</li><li>不影响关联的告警、事件与证据</li></ul>}
        confirmLabel="删除洞察" loading={deleteMut.isPending} onConfirm={() => { if (deleteTarget) deleteMut.mutate(Number(deleteTarget.id)); }}
      />
    </div>
  );
}

function InsightDetail({ data }: { data: Rec }) {
  const v = VERDICT_META[String(data.verdict)];
  const tactics: string[] = Array.isArray(data.mitre_tactics) ? data.mitre_tactics.map(String) : [];
  const nextSteps: unknown[] = Array.isArray(data.next_steps) ? data.next_steps : [];
  const suggestions: Rec[] = Array.isArray(data.response_suggestions) ? data.response_suggestions : [];
  return (
    <div className="space-y-4" data-testid="ai-insight-detail">
      <SectionCard title="综合研判" padding="sm">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {v ? <Tag tone={v.tone}>{v.label}</Tag> : null}
          <span className="text-small text-ink-3">置信度</span><span className="font-mono text-h3 text-ink-1">{confidencePct(data.confidence)}</span>
          {data.severity_assessment ? <Tag tone="outline">严重度评估：{String(data.severity_assessment)}</Tag> : null}
          {data.created_at ? <span className="ml-auto text-[11px] text-ink-3">{formatDateTime(data.created_at)}</span> : null}
        </div>
        <p className="whitespace-pre-wrap break-words text-body leading-relaxed text-ink-1" data-testid="ai-insight-summary">{String(data.summary ?? '—')}</p>
      </SectionCard>
      <div className="grid gap-3 md:grid-cols-2">
        <SectionCard title="影响分析" padding="sm"><p className="whitespace-pre-wrap break-words text-small leading-6 text-ink-2">{String(data.impact || '—')}</p></SectionCard>
        <SectionCard title="误报分析" padding="sm"><p className="whitespace-pre-wrap break-words text-small leading-6 text-ink-2">{String(data.false_positive_analysis || '—')}</p></SectionCard>
      </div>
      <SectionCard title="攻击链解读" padding="sm">
        <p className="whitespace-pre-wrap break-words text-small leading-6 text-ink-2">{String(data.attack_chain_interpretation || '—')}</p>
        {tactics.length > 0 ? <div className="mt-2 flex flex-wrap gap-1.5">{tactics.map((t, i) => <Tag key={`${t}-${i}`} tone="purple">{t}</Tag>)}</div> : null}
      </SectionCard>
      <SectionCard title="后续研判步骤" padding="sm">
        {nextSteps.length === 0 ? <span className="text-small text-ink-3">—</span> : (
          <ol className="list-decimal space-y-1.5 pl-5 text-small leading-6 text-ink-2">{nextSteps.map((s, i) => <li key={i} className="whitespace-pre-wrap break-words">{typeof s === 'string' ? s : JSON.stringify(s)}</li>)}</ol>
        )}
      </SectionCard>
      <SectionCard title="响应处置建议" description="建议永不自动执行；如需执行，请前往响应处置并完成审批与确认" padding="sm" tone="gold">
        {suggestions.length === 0 ? <span className="text-small text-ink-3">无响应建议</span> : (
          <div className="space-y-2">
            {suggestions.map((s, i) => (
              <div key={i} className="rounded-md border border-line-1 bg-bg-3 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Tag tone="cyan">{String(s.action_type ?? 'action')}</Tag>
                  <span className="font-mono text-small text-ink-1">{String(s.target ?? '—')}</span>
                  {s.requires_confirmation ? <Tag tone="gold">需人工确认</Tag> : null}
                </div>
                {s.rationale ? <p className="mt-1.5 whitespace-pre-wrap text-small leading-5 text-ink-3">{String(s.rationale)}</p> : null}
              </div>
            ))}
          </div>
        )}
      </SectionCard>
      <SectionCard title="元数据" padding="sm">
        <DescriptionList columns={2} items={[
          { label: '洞察 UID', value: String(data.insight_uid ?? '—'), mono: true },
          { label: '输入指纹', value: String(data.input_hash ?? '—'), mono: true },
          { label: '模型', value: String(data.model ?? '—'), mono: true },
          { label: 'tokens', value: `${formatNumber(Number(data.prompt_tokens ?? 0))} + ${formatNumber(Number(data.completion_tokens ?? 0))}` },
          { label: '过期时间', value: data.expires_at ? formatDateTime(data.expires_at) : '—' },
          { label: '创建人', value: String(data.created_by ?? '—') },
        ]} />
      </SectionCard>
      {data.raw ? (
        <SectionCard title="原始响应 (raw)" padding="sm"><CodeViewer code={typeof data.raw === 'string' ? data.raw : JSON.stringify(data.raw, null, 2)} language="json" maxHeight={320} /></SectionCard>
      ) : null}
    </div>
  );
}