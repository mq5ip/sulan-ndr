// 威胁情报 · 沙箱提交与报告（本地静态 / 模拟 / 远程 API；不执行样本）
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { FileSearch, FlaskConical, Play, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { Banner, Button, Checkbox, CodeBlock, DataTable, DescriptionList, Drawer, Field, FilterBar, Input, Select, SimBadge, Switch, Tag, Skeleton, type DataTableColumn } from '@/components/ui';
import { IocChip, SectionCard, Timeline, type TimelineItem } from '@/components/domain';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { useListQuery } from '@/hooks/useListQuery';
import { formatBytes, formatDateTime, formatRelativeTime } from '@/lib/format';
import { asArray, asStringArray } from '@/lib/arrays';
import { ApiError, errorMessage } from '@/api/client';
import { intelApi } from '@/api/ops/intel';
import { toast } from '@/stores/toast';
import { useIsReleaseEdition } from '@/lib/edition';
import type { SandboxSubmission } from '@/types/ops';

const SBX_DEFAULTS = { verdict: '', engine: '', status: '', is_simulated: '' };
const SBX_SORT_MAP: Record<string, string> = { created_at: 'created_at', score: 'score' };

const ENGINE_LABEL: Record<string, string> = { local_static: '本地静态分析', simulated: '模拟沙箱', remote_api: '远程沙箱 API' };
const VERDICT_LABEL: Record<string, string> = { malicious: '恶意', suspicious: '可疑', clean: '干净', unknown: '未知' };
const VERDICT_TONE: Record<string, 'cinnabar' | 'warn' | 'ok' | 'neutral'> = { malicious: 'cinnabar', suspicious: 'warn', clean: 'ok', unknown: 'neutral' };
const STATUS_LABEL: Record<string, string> = { pending: '排队中', queued: '排队中', running: '分析中', completed: '已完成', failed: '失败', error: '失败' };
const STATUS_TONE: Record<string, 'cyan' | 'ok' | 'cinnabar' | 'warn' | 'neutral'> = { pending: 'cyan', queued: 'cyan', running: 'cyan', completed: 'ok', failed: 'cinnabar', error: 'cinnabar' };
const SANDBOX_LIMITATION = '静态分析，未执行样本';

function SandboxDetail({ id }: { id: number }) {
  const isReleaseEdition = useIsReleaseEdition();
  const engineLabel = (e: string | null | undefined) => (isReleaseEdition && e === 'simulated' ? '兼容分析引擎' : ENGINE_LABEL[e ?? ''] ?? e ?? '—');
  const detailQuery = useQuery({
    queryKey: ['ops', 'intel', 'sandbox', 'detail', id],
    queryFn: () => intelApi.getSubmission(id),
    retry: 0,
  });
  const sub: SandboxSubmission | null = detailQuery.data ?? null;
  const report = sub?.report ?? null;
  const sa = report?.static_analysis;
  const ni = sub?.network_indicators ?? null;
  const embedded = sa?.embedded_iocs;

  if (detailQuery.isLoading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-8 w-1/2" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }
  if (detailQuery.isError) {
    return <OpsErrorBanner error={detailQuery.error} fallback="沙箱报告加载失败" onRetry={() => void detailQuery.refetch()} />;
  }
  if (!sub) return <Dash />;

  const embeddedIps = asStringArray(embedded?.ips);
  const embeddedDomains = asStringArray(embedded?.domains);
  const embeddedUrls = asStringArray(embedded?.urls);
  const embeddedHashes = asStringArray(embedded?.hashes);
  const niIps = asStringArray(ni?.ips);
  const niDomains = asStringArray(ni?.domains);
  const niUrls = asStringArray(ni?.urls);
  const heuristicHits = asArray<unknown>(sa?.heuristics_hits);
  const suspiciousStrings = asStringArray(sa?.suspicious_strings);
  const avMatches = asArray<unknown>(sa?.av_matches);

  const timelineItems: TimelineItem[] = asArray<NonNullable<SandboxSubmission['timeline']>[number]>(sub.timeline).map((t, i) => ({
    id: 'tl-' + i,
    time: t?.time || sub.created_at || new Date().toISOString(),
    title: t?.title || t?.event || '分析步骤',
    description: t?.description,
    tone: 'cyan',
  }));

  return (
    <div className="space-y-4">
      <Banner tone="sim" inline>
        沙箱边界：{report?.limitations || SANDBOX_LIMITATION}。{sub.is_simulated ? (isReleaseEdition ? '本结果由降级分析引擎生成，仅供辅助研判参考。' : '本结果由模拟引擎生成，仅用于流程演示与 UI 联调。') : '分析在隔离环境中以静态/启发式方式完成，不会运行可疑代码。'}
      </Banner>

      <SectionCard tone="gold" title="判定摘要" padding="sm">
        <div className="flex flex-wrap items-center gap-3">
          <Tag tone={VERDICT_TONE[sub.verdict ?? ''] ?? 'neutral'}>{VERDICT_LABEL[sub.verdict ?? ''] ?? sub.verdict ?? '未知'}</Tag>
          {!isReleaseEdition && sub.is_simulated ? <SimBadge /> : null}
          <Tag tone="outline">{engineLabel(sub.engine)}</Tag>
          <span className="text-small text-ink-2">
            评分 <span className="tj-nums font-mono text-ink-1">{sub.score != null ? sub.score : '—'}</span>
          </span>
          {sub.threat_family ? <Tag tone="cinnabar">家族：{sub.threat_family}</Tag> : null}
        </div>
        {report?.summary ? <p className="mt-2 text-body text-ink-2">{report.summary}</p> : null}
        <DescriptionList
          columns={2}
          className="mt-3"
          items={[
            { label: '样本文件', value: sub.filename || '—', span: 'full' },
            { label: '文件 ID', value: sub.file_id != null ? <Link to={'/capture?tab=files&file_id=' + sub.file_id} className="text-cyan-400 hover:underline">#{sub.file_id}</Link> : '—', span: 'full' },
            { label: 'SHA256', value: sub.sha256 || '—', mono: true, copyable: Boolean(sub.sha256), span: 'full' },
            { label: 'MD5', value: sub.md5 || '—', mono: true, copyable: Boolean(sub.md5), span: 'full' },
            { label: '文件大小', value: sub.file_size != null ? formatBytes(sub.file_size) : '—' },
            { label: '提交时间', value: formatDateTime(sub.created_at ?? null) },
            { label: '完成时间', value: formatDateTime(sub.completed_at ?? null) },
            { label: '提交编号', value: sub.submission_uid || '—', mono: true },
          ]}
        />
      </SectionCard>

      {sa ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <SectionCard title="静态特征" padding="sm">
            <DescriptionList
              columns={2}
              items={[
                { label: '文件类型', value: sa.file_type || '—' },
                { label: '熵值', value: sa.entropy != null ? String(sa.entropy) : '—' },
                { label: '可打印字符串', value: sa.strings_count != null ? String(sa.strings_count) : '—' },
                { label: '启发式命中', value: heuristicHits.length > 0 ? <div className="flex flex-wrap gap-1">{heuristicHits.map((h, i) => <Tag key={i} tone="warn">{typeof h === 'string' ? h : JSON.stringify(h)}</Tag>)}</div> : '无' },
              ]}
            />
            {suspiciousStrings.length > 0 ? (
              <div className="mt-3">
                <div className="mb-1 text-caption text-ink-3">可疑字符串（{suspiciousStrings.length}）</div>
                <CodeBlock code={suspiciousStrings.join('\n')} language="text" highlight="none" filename="suspicious-strings.txt" maxHeight={180} />
              </div>
            ) : null}
            {sa.pe_info || sa.elf_info ? (
              <div className="mt-3">
                <div className="mb-1 text-caption text-ink-3">{sa.pe_info ? 'PE 结构信息' : 'ELF 结构信息'}</div>
                <CodeBlock code={JSON.stringify(sa.pe_info ?? sa.elf_info, null, 2)} language="json" maxHeight={220} />
              </div>
            ) : null}
          </SectionCard>

          <SectionCard title="提取的 IOC" padding="sm">
            {(embeddedIps.length + embeddedDomains.length + embeddedUrls.length + embeddedHashes.length) > 0 ? (
              <div className="space-y-3">
                {embeddedIps.length > 0 ? (
                  <div>
                    <div className="mb-1 text-caption text-ink-3">IP 地址</div>
                    <div className="flex flex-wrap gap-1.5">{embeddedIps.map((v, i) => <IocChip key={'ip' + i} type="ip" value={v} maxChars={24} />)}</div>
                  </div>
                ) : null}
                {embeddedDomains.length > 0 ? (
                  <div>
                    <div className="mb-1 text-caption text-ink-3">域名</div>
                    <div className="flex flex-wrap gap-1.5">{embeddedDomains.map((v, i) => <IocChip key={'d' + i} type="domain" value={v} maxChars={28} />)}</div>
                  </div>
                ) : null}
                {embeddedUrls.length > 0 ? (
                  <div>
                    <div className="mb-1 text-caption text-ink-3">URL</div>
                    <div className="flex flex-wrap gap-1.5">{embeddedUrls.map((v, i) => <IocChip key={'u' + i} type="url" value={v} maxChars={36} />)}</div>
                  </div>
                ) : null}
                {embeddedHashes.length > 0 ? (
                  <div>
                    <div className="mb-1 text-caption text-ink-3">哈希</div>
                    <div className="flex flex-wrap gap-1.5">{embeddedHashes.map((v, i) => <IocChip key={'h' + i} type={v.length === 64 ? 'sha256' : v.length === 40 ? 'sha1' : 'md5'} value={v} maxChars={30} />)}</div>
                  </div>
                ) : null}
              </div>
            ) : (
              <p className="text-small text-ink-3">未从静态特征中提取到 IOC。</p>
            )}
            {avMatches.length > 0 ? (
              <div className="mt-3">
                <div className="mb-1 text-caption text-ink-3">AV 特征命中（{avMatches.length}）</div>
                <ul className="space-y-1 text-small text-ink-2">
                  {avMatches.map((m, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <ShieldAlert size={13} className="mt-0.5 shrink-0 text-cinnabar-500" />
                      <span className="min-w-0 break-words">{typeof m === 'string' ? m : (m as { name?: string; signature_id?: string }).name || (m as { signature_id?: string }).signature_id || JSON.stringify(m)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </SectionCard>
        </div>
      ) : null}

      {(niIps.length + niDomains.length + niUrls.length) > 0 ? (
        <SectionCard title="网络指标（沙箱推断）" padding="sm">
          <div className="grid gap-3 md:grid-cols-3">
            <div>
              <div className="mb-1 text-caption text-ink-3">IP 地址</div>
              <div className="flex flex-wrap gap-1.5">{niIps.length > 0 ? niIps.map((v, i) => <IocChip key={i} type="ip" value={v} maxChars={24} />) : <Dash />}</div>
            </div>
            <div>
              <div className="mb-1 text-caption text-ink-3">域名</div>
              <div className="flex flex-wrap gap-1.5">{niDomains.length > 0 ? niDomains.map((v, i) => <IocChip key={i} type="domain" value={v} maxChars={28} />) : <Dash />}</div>
            </div>
            <div>
              <div className="mb-1 text-caption text-ink-3">URL</div>
              <div className="flex flex-wrap gap-1.5">{niUrls.length > 0 ? niUrls.map((v, i) => <IocChip key={i} type="url" value={v} maxChars={36} />) : <Dash />}</div>
            </div>
          </div>
        </SectionCard>
      ) : null}

      {timelineItems.length > 0 ? (
        <SectionCard title="分析时间线" padding="sm">
          <Timeline items={timelineItems} emptyTitle="暂无分析步骤记录" />
        </SectionCard>
      ) : null}

      <SectionCard title="原始报告" padding="sm">
        <CodeBlock code={JSON.stringify(report ?? sub, null, 2)} language="json" maxHeight={320} filename="sandbox-report.json" />
      </SectionCard>
    </div>
  );
}

export function SandboxTab() {
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const engineLabel = (e: string | null | undefined) => (isReleaseEdition && e === 'simulated' ? '兼容分析引擎' : ENGINE_LABEL[e ?? ''] ?? e ?? '—');
  const { canWrite, isAdmin } = useOpsRole();
  const LQ = useListQuery(SBX_DEFAULTS, { defaultSort: '-created_at', sortFieldMap: SBX_SORT_MAP });

  const [fileId, setFileId] = useState('');
  const [engine, setEngine] = useState('local_static');
  const [force, setForce] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [detailId, setDetailId] = useState<number | null>(null);

  const apiParams = useMemo(() => {
    const p: Record<string, string | number | undefined> = { ...LQ.query };
    const f = LQ.filters;
    if (f.verdict) p.verdict = f.verdict;
    if (f.engine && !(isReleaseEdition && f.engine === 'simulated')) p.engine = f.engine;
    if (f.status) p.status = f.status;
    if (!isReleaseEdition) {
      if (f.is_simulated === 'true') p.is_simulated = 'true';
      else if (f.is_simulated === 'false') p.is_simulated = 'false';
    }
    return p;
  }, [LQ.query, LQ.filters, isReleaseEdition]);

  const listQuery = useQuery({
    queryKey: ['ops', 'intel', 'sandbox', 'list', apiParams],
    queryFn: () => intelApi.listSubmissions(apiParams),
    placeholderData: (prev) => prev,
    retry: 0,
  });
  const items = listQuery.data?.items ?? [];
  const total = listQuery.data?.total ?? 0;

  const submit = async () => {
    const raw = fileId.trim();
    const n = Number(raw);
    if (!raw || !Number.isInteger(n) || n <= 0) {
      setFileError('请输入有效的样本文件 ID（正整数）');
      return;
    }
    setFileError(null);
    setSubmitError(null);
    setBusy(true);
    try {
      const body: { file_id: number; engine?: string; force?: boolean } = { file_id: n, engine };
      if (force) body.force = true;
      const res = await intelApi.submitSandbox(body);
      if (res.cached) toast.info('命中缓存：返回该样本已有的沙箱分析结果（可勾选「忽略缓存」重新分析）', { title: '已返回缓存结果' });
      else toast.success('样本 #' + n + ' 已提交沙箱分析（引擎：' + engineLabel(res.engine ?? engine) + '）', { title: '已提交' });
      void qc.invalidateQueries({ queryKey: ['ops', 'intel', 'sandbox'] });
      if (res.id != null) setDetailId(res.id);
    } catch (err) {
      setSubmitError(err);
      if (err instanceof ApiError && err.status === 409) {
        void qc.invalidateQueries({ queryKey: ['ops', 'intel', 'sandbox'] });
      }
    } finally {
      setBusy(false);
    }
  };

  const columns: DataTableColumn<SandboxSubmission>[] = [
    { id: 'id', header: 'ID', width: '64px', cell: (r) => <span className="font-mono text-caption text-ink-2">#{r.id}</span> },
    {
      id: 'file',
      header: '样本',
      cell: (r) => (
        <div className="min-w-0">
          <div className="tj-truncate text-small text-ink-1" title={r.filename ?? ''}>{r.filename || (r.file_id != null ? '文件 #' + r.file_id : '未知样本')}</div>
          <div className="tj-truncate font-mono text-caption text-ink-4" title={r.sha256 ?? ''}>{r.sha256 ? r.sha256.slice(0, 24) + '…' : '—'}</div>
        </div>
      ),
    },
    { id: 'engine', header: '引擎', width: '128px', cell: (r) => <div className="flex flex-wrap items-center gap-1"><Tag tone="outline">{engineLabel(r.engine)}</Tag>{!isReleaseEdition && r.is_simulated ? <Tag tone="purple">模拟</Tag> : null}</div> },
    { id: 'status', header: '状态', width: '86px', cell: (r) => <Tag tone={STATUS_TONE[r.status ?? ''] ?? 'neutral'}>{STATUS_LABEL[r.status ?? ''] ?? r.status ?? '未知'}</Tag> },
    { id: 'verdict', header: '判定', width: '96px', cell: (r) => (r.verdict ? <Tag tone={VERDICT_TONE[r.verdict] ?? 'neutral'}>{VERDICT_LABEL[r.verdict] ?? r.verdict}</Tag> : <Dash />) },
    { id: 'score', header: '评分', width: '66px', align: 'right', accessor: 'score', sortable: true, cell: (r) => (r.score != null ? <span className="font-mono text-caption text-ink-2">{r.score}</span> : <Dash />) },
    { id: 'family', header: '家族', width: '130px', cell: (r) => <span className="tj-truncate block text-caption text-ink-2" title={r.threat_family ?? ''}>{r.threat_family || '—'}</span> },
    { id: 'created_at', header: '提交时间', width: '130px', accessor: 'created_at', sortable: true, cell: (r) => <span className="font-mono text-caption text-ink-2" title={formatDateTime(r.created_at ?? null)}>{r.created_at ? formatRelativeTime(r.created_at) : '—'}</span> },
  ];

  return (
    <div className="space-y-4">
      <SectionCard
        title="提交沙箱分析"
        description={isReleaseEdition ? '输入已采集/还原的样本文件 ID 提交分析。默认使用本地静态分析，不执行样本；远程沙箱需管理员先配置情报源。' : '输入已采集/还原的样本文件 ID 提交分析。默认使用本地静态分析，不执行样本；模拟引擎仅用于演示；远程沙箱需管理员先配置情报源。'}
        padding="sm"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <Field label="样本文件 ID" htmlFor="sbx-file-id" required error={fileError} className="lg:w-[200px]">
            <Input
              id="sbx-file-id"
              type="number"
              min={1}
              value={fileId}
              onChange={(e) => {
                setFileId(e.target.value);
                if (fileError) setFileError(null);
              }}
              placeholder="例如 1024"
              invalid={Boolean(fileError)}
            />
          </Field>
          <Field label="分析引擎" htmlFor="sbx-engine" className="lg:w-[190px]">
            <Select id="sbx-engine" value={engine} onChange={(e) => setEngine(e.target.value)}>
              <option value="local_static">本地静态分析（默认）</option>
              {!isReleaseEdition ? <option value="simulated">模拟引擎（演示）</option> : null}
              <option value="remote_api">远程沙箱 API</option>
            </Select>
          </Field>
          <div className="flex h-8 items-center pb-0.5">
            <Checkbox id="sbx-force" checked={force} onCheckedChange={(v) => setForce(v === true)} label="忽略缓存，强制重新分析" />
          </div>
          <div className="ml-auto">
            <RoleButton minRole="analyst" variant="primary" size="md" icon={<Play size={14} />} loading={busy} onClick={() => void submit()}>
              提交分析
            </RoleButton>
          </div>
        </div>
        {!isReleaseEdition && engine === 'simulated' ? (
          <Banner tone="sim" inline className="mt-3">
            模拟引擎生成的结果会标注 <Tag tone="purple">模拟</Tag>，仅用于流程验证，不代表真实样本行为。
          </Banner>
        ) : null}
        {engine === 'remote_api' && !isAdmin ? (
          <p className="mt-2 text-caption text-ink-3">远程沙箱 API 需管理员在「情报源配置」中完成接入，未接入时提交会返回 remote_sandbox_not_configured。</p>
        ) : null}
        {submitError ? (
          <div className="mt-3">
            <OpsErrorBanner error={submitError} fallback="沙箱提交失败" title="沙箱提交失败" />
            {submitError instanceof ApiError && submitError.status === 409 ? (
              <p className="mt-1 text-caption text-ink-3">
                样本文件不存在或尚未落盘（FILE_UNAVAILABLE）。可先到 <Link to="/capture" className="text-cyan-400 hover:underline">采集与解析</Link> 确认文件已还原，或使用其他文件 ID。
              </p>
            ) : null}
            {submitError instanceof ApiError && submitError.status === 422 ? (
              <p className="mt-1 text-caption text-ink-3">{isReleaseEdition ? '若提示 remote_sandbox_not_configured，请改用「本地静态分析」，或由管理员配置远程沙箱。' : '若提示 remote_sandbox_not_configured，请改用「本地静态分析」或「模拟引擎」，或由管理员配置远程沙箱。'}</p>
            ) : null}
          </div>
        ) : null}
        {!canWrite ? <p className="mt-2 text-caption text-ink-4">当前角色为只读用户，仅可查看提交记录与报告；提交沙箱需要分析员及以上角色。</p> : null}
      </SectionCard>

      <div className="rounded-md border border-line-1 bg-bg-2">
        <FilterBar
          loading={listQuery.isFetching}
          onRefresh={() => void listQuery.refetch()}
          stats={
            <span className="text-caption text-ink-3">
              共 <span className="tj-nums font-mono text-ink-1">{total}</span> 条提交记录
            </span>
          }
        >
          <Select aria-label="判定结果" selectSize="sm" value={LQ.filters.verdict} onChange={(e) => LQ.setFilter('verdict', e.target.value)} wrapperClassName="w-[108px]">
            <option value="">全部判定</option>
            <option value="malicious">恶意</option>
            <option value="suspicious">可疑</option>
            <option value="clean">干净</option>
            <option value="unknown">未知</option>
          </Select>
          <Select aria-label="分析引擎" selectSize="sm" value={LQ.filters.engine} onChange={(e) => LQ.setFilter('engine', e.target.value)} wrapperClassName="w-[136px]">
            <option value="">全部引擎</option>
            <option value="local_static">本地静态分析</option>
            {!isReleaseEdition ? <option value="simulated">模拟沙箱</option> : null}
            <option value="remote_api">远程沙箱 API</option>
          </Select>
          <Select aria-label="提交状态" selectSize="sm" value={LQ.filters.status} onChange={(e) => LQ.setFilter('status', e.target.value)} wrapperClassName="w-[104px]">
            <option value="">全部状态</option>
            <option value="pending">排队中</option>
            <option value="running">分析中</option>
            <option value="completed">已完成</option>
            <option value="failed">失败</option>
          </Select>
          {!isReleaseEdition ? (
            <Select aria-label="是否模拟" selectSize="sm" value={LQ.filters.is_simulated} onChange={(e) => LQ.setFilter('is_simulated', e.target.value)} wrapperClassName="w-[104px]">
              <option value="">真实/模拟</option>
              <option value="true">仅模拟结果</option>
              <option value="false">仅真实引擎</option>
            </Select>
          ) : null}
          {LQ.activeCount > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => LQ.reset()}>
              重置筛选
            </Button>
          ) : null}
        </FilterBar>
        {listQuery.isError ? (
          <div className="p-3">
            <OpsErrorBanner error={listQuery.error} fallback="沙箱提交记录加载失败" onRetry={() => void listQuery.refetch()} />
          </div>
        ) : (
          <DataTable<SandboxSubmission>
            columns={columns}
            data={items}
            rowKey={(r) => String(r.id)}
            loading={listQuery.isLoading}
            bare
            activeKey={detailId != null ? String(detailId) : undefined}
            onRowClick={(r) => setDetailId(r.id)}
            sorting={LQ.sorting}
            onSortingChange={LQ.makeSortHandler(SBX_SORT_MAP)}
            serverPagination={{ page: LQ.page, pageSize: LQ.pageSize, total, onPageChange: LQ.setPage, onPageSizeChange: LQ.setPageSize }}
            emptyTitle={LQ.activeCount > 0 ? '没有匹配的沙箱提交记录' : '暂无沙箱提交记录'}
            emptyDescription={LQ.activeCount > 0 ? '尝试重置筛选条件。' : '在上方输入样本文件 ID 提交分析；也可以先去「全流量检索」的文件结果中找到样本文件 ID。'}
          />
        )}
      </div>

      <Drawer
        open={detailId != null}
        onOpenChange={(o) => {
          if (!o) setDetailId(null);
        }}
        size="xl"
        title="沙箱分析报告"
        description={detailId != null ? '提交记录 #' + detailId : undefined}
        headerExtra={
          detailId != null ? (
            <Button variant="ghost" size="sm" icon={<RefreshCw size={12} />} onClick={() => void qc.invalidateQueries({ queryKey: ['ops', 'intel', 'sandbox', 'detail', detailId] })}>
              刷新
            </Button>
          ) : undefined
        }
      >
        {detailId != null ? <SandboxDetail id={detailId} /> : null}
      </Drawer>
    </div>
  );
}
