// TLS 会话：握手、SNI、证书与 JA3/JA4 指纹；T56 解密状态与 key-log 密钥库
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, KeyRound, Lock, RefreshCw } from 'lucide-react';
import { Banner, Button, CodeBlock, DataTable, DescriptionList, Drawer, Select, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner } from '@/components/ops/common';
import { captureApi, type CaptureTlsSession } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { asArray } from '@/lib/arrays';
import { recentRangeIso } from './captureUtils';
import { TlsKeyManager } from './TlsKeyManager';
import { DECRYPT_STATUS_OPTIONS, decryptErrorLabel, decryptStatusMeta, parseDecryptedHttp, type DecryptedHttpSummary } from './tlsDecrypt';

const TLS_TIME_PRESETS = [
  { key: 'all', label: '全部时间', hours: 0 },
  { key: '24h', label: '近 24 小时', hours: 24 },
  { key: '7d', label: '近 7 天', hours: 24 * 7 },
  { key: '30d', label: '近 30 天', hours: 24 * 30 },
];
const TLS_RISK_LABEL: Record<string, string> = {
  self_signed: '自签名证书',
  expired_cert: '证书已过期',
  expired: '证书已过期',
  weak_cipher: '弱加密套件',
  weak_cipher_suite: '弱加密套件',
  deprecated_tls: '旧版 TLS 协议',
  old_tls_version: '旧版 TLS 协议',
  suspicious_ja3: '可疑 JA3 指纹',
  no_sni: '缺少 SNI',
  cert_mismatch: '证书与域名不匹配',
};

function alpnText(value: unknown): string {
  if (Array.isArray(value)) return value.filter((v) => typeof v === 'string' && v).join(', ');
  if (typeof value === 'string') return value;
  return '';
}

export function TlsTab() {
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const [risk, setRisk] = useState('');
  const [selfSigned, setSelfSigned] = useState('');
  const [expired, setExpired] = useState('');
  const [preset, setPreset] = useState('all');
  const [range, setRange] = useState<{ start?: string; end?: string }>({});
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-handshake_time');
  const [decryptStatus, setDecryptStatus] = useState('');
  const [detailId, setDetailId] = useState<number | null>(null);
  const [keysOpen, setKeysOpen] = useState(false);

  const changePreset = (key: string) => {
    setPreset(key); const p = TLS_TIME_PRESETS.find((x) => x.key === key);
    if (p && p.hours > 0) setRange(recentRangeIso(p.hours)); else setRange({});
    setPage(1);
  };
  const query = useMemo(() => ({
    page, page_size: pageSize, sort, ...range,
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(risk ? { risk } : {}),
    ...(selfSigned ? { self_signed: selfSigned } : {}),
    ...(expired ? { expired } : {}),
  }), [page, pageSize, sort, range, q, risk, selfSigned, expired]);
  const tlsQuery = useQuery({ queryKey: ['ops', 'capture', 'tls', query], queryFn: () => captureApi.tls(query), placeholderData: (prev) => prev });
  const rows: CaptureTlsSession[] = Array.isArray(tlsQuery.data?.items) ? tlsQuery.data.items : [];
  const total = tlsQuery.data?.total ?? 0;
  // 后端 /capture/tls 无 decrypt_status 过滤参数：解密状态筛选仅作用于当前页（明确标注，不冒充全量过滤）。
  const visibleRows = useMemo(() => (decryptStatus ? rows.filter((r) => (r.decrypt_status || 'not_attempted') === decryptStatus) : rows), [rows, decryptStatus]);
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'tls-session', detailId], queryFn: () => captureApi.tlsSession(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;
  const detailDecrypted = Boolean(detail && (detail.decrypt_status === 'decrypted' || detail.decrypted_protocol));
  const flowQuery = useQuery({
    queryKey: ['ops', 'capture', 'flow', detail?.flow_id],
    queryFn: () => captureApi.flow(detail?.flow_id as number),
    enabled: detailId !== null && detailDecrypted && detail?.flow_id != null,
    staleTime: 30_000,
  });
  const plainHttp = useMemo(() => parseDecryptedHttp(flowQuery.data?.http), [flowQuery.data]);
  const plainHttpExchanges = asArray<DecryptedHttpSummary['exchanges'][number]>(plainHttp?.exchanges);

  const columns = useMemo<DataTableColumn<CaptureTlsSession>[]>(() => [
    { id: 'handshake_time', header: '握手时间', sortable: true, width: 150, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.handshake_time ?? r.created_at)}</div><div className="text-[11px] text-ink-3">{formatRelativeTime(r.handshake_time ?? r.created_at)}</div></div>) },
    { id: 'sni', header: 'SNI / 端点', width: 250, cell: (r) => (<div className="min-w-0"><div className="flex items-center gap-1.5"><Lock size={13} className="shrink-0 text-cyan-400" /><span className="truncate font-mono text-[12px] text-ink-1" title={r.sni || ''}>{r.sni || '（无 SNI）'}</span></div><div className="truncate font-mono text-[11px] text-ink-3">{r.src_ip || '—'}{r.src_port != null ? `:${r.src_port}` : ''} → {r.dst_ip || '—'}{r.dst_port != null ? `:${r.dst_port}` : ''}</div></div>) },
    { id: 'tls_version', header: '版本 / 套件', width: 200, cell: (r) => (<div className="min-w-0"><div><Tag tone="outline">{r.tls_version || '—'}</Tag>{alpnText(r.alpn) ? <Tag tone="neutral">{alpnText(r.alpn)}</Tag> : null}</div><div className="mt-0.5 truncate font-mono text-[11px] text-ink-3" title={r.cipher_suite || ''}>{r.cipher_suite || '—'}</div></div>) },
    { id: 'ja3', header: 'JA3 / JA4', width: 170, cell: (r) => (<div className="min-w-0 font-mono text-[11px]"><div className="truncate text-ink-2" title={r.ja3 || ''}>JA3 {r.ja3 || '—'}</div><div className="truncate text-ink-3" title={r.ja4 || ''}>JA4 {r.ja4 || '—'}</div></div>) },
    { id: 'cert', header: '证书', width: 150, cell: (r) => (<div className="flex flex-wrap gap-1">{r.cert_is_self_signed ? <Tag tone="gold">自签名</Tag> : null}{r.cert_is_expired ? <Tag tone="cinnabar">已过期</Tag> : null}{!r.cert_is_self_signed && !r.cert_is_expired ? <Tag tone="outline">{r.cert_subject ? '已见证书' : '无证书'}</Tag> : null}</div>) },
    { id: 'decrypt', header: '解密状态', width: 138, cell: (r) => {
      const meta = decryptStatusMeta(r.decrypt_status);
      const err = decryptErrorLabel(r.decrypt_error);
      return (<div className="min-w-0" title={r.decrypt_error ? err : meta.hint}><Tag tone={meta.tone}>{meta.label}</Tag>{r.decrypted_protocol ? <div className="mt-0.5 truncate text-[11px] text-ink-3">明文 {r.decrypted_protocol}</div> : r.decrypt_error ? <div className="mt-0.5 truncate font-mono text-[11px] text-ink-3" title={err}>{r.decrypt_error}</div> : null}</div>);
    } },
    { id: 'risk', header: '风险标记', width: 170, cell: (r) => {
      const flags = Array.isArray(r.risk_flags) ? r.risk_flags : [];
      if (flags.length === 0) return <span className="text-[11px] text-ink-3">无</span>;
      return <div className="flex flex-wrap gap-1">{flags.map((f) => <Tag key={f} tone="cinnabar">{TLS_RISK_LABEL[f] ?? f}</Tag>)}</div>;
    } },
  ], []);

  const filterCount = [q.trim(), risk, selfSigned, expired, decryptStatus].filter(Boolean).length + (preset !== 'all' ? 1 : 0);
  const dm = detail ? decryptStatusMeta(detail.decrypt_status) : null;
  return (
    <div className="space-y-4" data-testid="capture-tls-tab">
      {tlsQuery.error ? <OpsErrorBanner error={tlsQuery.error} onRetry={() => void tlsQuery.refetch()} title="TLS 会话加载失败" /> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索 SNI / JA3 / JA4 / 证书主题…" className="w-64" />
            <Select aria-label="TLS 时间窗" className="w-32" value={preset} onChange={(e) => changePreset(e.target.value)}>{TLS_TIME_PRESETS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}</Select>
            <Select aria-label="风险筛选" className="w-32" value={risk} onChange={(e) => { setRisk(e.target.value); setPage(1); }}><option value="">风险不限</option><option value="true">仅有风险标记</option><option value="false">无风险标记</option></Select>
            <Select aria-label="自签名证书筛选" className="w-32" value={selfSigned} onChange={(e) => { setSelfSigned(e.target.value); setPage(1); }}><option value="">自签名不限</option><option value="true">自签名证书</option><option value="false">非自签名</option></Select>
            <Select aria-label="过期证书筛选" className="w-32" value={expired} onChange={(e) => { setExpired(e.target.value); setPage(1); }}><option value="">有效期不限</option><option value="true">已过期</option><option value="false">未过期</option></Select>
            <Select aria-label="解密状态筛选（当前页）" className="w-40" value={decryptStatus} onChange={(e) => setDecryptStatus(e.target.value)} data-testid="tls-decrypt-filter">{DECRYPT_STATUS_OPTIONS.map((o) => <option key={o.value || 'all'} value={o.value}>{o.label}</option>)}</Select>
            <span className="text-caption text-ink-3">共 {total} 条会话{decryptStatus ? ` · 当前页符合 ${visibleRows.length}/${rows.length}` : ''}</span>
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <Button size="sm" variant="secondary" icon={<KeyRound size={13} />} onClick={() => setKeysOpen(true)} data-testid="tls-keys-open">会话密钥库</Button>
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={tlsQuery.isFetching} onClick={() => void tlsQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setRisk(''); setSelfSigned(''); setExpired(''); setDecryptStatus(''); setPreset('all'); setRange({}); setPage(1); }}>重置筛选</Button> : null}
            </div>
          </div>
          {decryptStatus ? <div className="mt-2 text-caption text-ink-3" data-testid="tls-decrypt-filter-hint">解密状态筛选仅作用于当前页（后端 /capture/tls 未提供 decrypt_status 查询参数），翻页后请重新核对；切换到其他筛选会保留本过滤。</div> : null}
        </div>
        <DataTable
          columns={columns} data={visibleRows} rowKey={(r) => String(r.id)}
          loading={tlsQuery.isLoading} error={tlsQuery.error ? errorMessage(tlsQuery.error, '加载失败') : null} onRetry={() => void tlsQuery.refetch()}
          emptyTitle={decryptStatus && rows.length > 0 ? '当前页没有该解密状态的会话' : filterCount > 0 ? '没有符合条件的 TLS 会话' : '暂无 TLS 握手会话'}
          emptyDescription={decryptStatus && rows.length > 0 ? '此筛选仅作用于当前页：可翻页查看或切换/清除解密状态筛选；导入对应会话密钥后需重新采集或回放流量才会解密。' : filterCount > 0 ? '尝试放宽筛选条件或调整时间窗。' : '采集或回放 TLS 流量后，握手、SNI、证书与指纹会在此展示。'}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={[{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }]}
          onSortingChange={(next) => { const first = next[0]; setSort(first ? `${first.desc ? '-' : ''}${first.id}` : '-handshake_time'); setPage(1); }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <Drawer open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }} title={detail ? `TLS 会话 #${detail.id}` : `TLS 会话 #${detailId ?? ''}`} description={detail?.sni || '（无 SNI）'} size="xl">
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="TLS 详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载 TLS 详情…</div> : null}
        {detail && dm ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone="outline">{detail.tls_version || '—'}</Tag>{alpnText(detail.alpn) ? <Tag tone="neutral">ALPN {alpnText(detail.alpn)}</Tag> : null}
              {detail.cert_is_self_signed ? <Tag tone="gold">自签名证书</Tag> : null}{detail.cert_is_expired ? <Tag tone="cinnabar">证书已过期</Tag> : null}
              {(Array.isArray(detail.risk_flags) ? detail.risk_flags : []).map((f) => <Tag key={f} tone="cinnabar">{TLS_RISK_LABEL[f] ?? f}</Tag>)}
            </div>
            <div className="rounded-md border border-line-2 bg-bg-2/60 p-3" data-testid="tls-decrypt-summary">
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <span className="text-caption font-medium uppercase tracking-wider text-ink-3">密钥解密</span>
                <Tag tone={dm.tone}>{dm.label}</Tag>
                {detail.decrypted_protocol ? <Tag tone="cyan">明文 {detail.decrypted_protocol}</Tag> : null}
              </div>
              <div className="text-small text-ink-3">{dm.hint}</div>
              {detail.decrypt_error ? (
                <div className="mt-1.5 text-small text-ink-2" data-testid="tls-decrypt-error">
                  <span className="text-ink-3">原因：</span>{decryptErrorLabel(detail.decrypt_error)} <span className="font-mono text-[11px] text-ink-3">({detail.decrypt_error})</span>
                </div>
              ) : null}
            </div>
            <DescriptionList columns={2} items={[
              { label: 'SNI', value: detail.sni || '—', mono: true, span: 2 },
              { label: '握手时间', value: formatDateTime(detail.handshake_time ?? detail.created_at) },
              { label: '入库时间', value: formatDateTime(detail.created_at) },
              { label: '源地址', value: `${detail.src_ip || '—'}${detail.src_port != null ? `:${detail.src_port}` : ''}`, mono: true },
              { label: '目的地址', value: `${detail.dst_ip || '—'}${detail.dst_port != null ? `:${detail.dst_port}` : ''}`, mono: true },
              { label: 'TLS 版本', value: detail.tls_version || '—', mono: true },
              { label: '加密套件', value: detail.cipher_suite || '—', mono: true },
              { label: 'JA3', value: detail.ja3 || '—', mono: true },
              { label: 'JA3S', value: detail.ja3s || '—', mono: true },
              { label: 'JA4', value: detail.ja4 || '—', mono: true },
              { label: 'JA4S', value: detail.ja4s || '—', mono: true },
              { label: '客户端 / 服务端字节', value: `${formatBytes(detail.client_bytes ?? 0)} / ${formatBytes(detail.server_bytes ?? 0)}` },
              { label: '关联会话', value: detail.flow_id != null ? `#${detail.flow_id}` : '—' },
              { label: '关联资产', value: detail.asset_id != null ? `#${detail.asset_id}` : '—' },
              { label: '探针', value: detail.probe_id != null ? `#${detail.probe_id}` : '—' },
            ]} />

            {detailDecrypted ? (
              <div className="space-y-3" data-testid="tls-decrypted-http">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-caption font-medium uppercase tracking-wider text-ink-3">解密后的应用层（明文摘要）</div>
                  {detail.flow_id != null ? (
                    <Button size="sm" variant="secondary" icon={<ExternalLink size={13} />} data-testid="tls-open-flow" onClick={() => navigate(`/capture?tab=flows&flow=${detail.flow_id}`)}>在会话流中查看</Button>
                  ) : null}
                </div>
                {detail.flow_id == null ? <Banner tone="warn">该 TLS 会话未关联会话流，无法读取明文 HTTP 摘要。</Banner> : null}
                {flowQuery.isLoading ? <div className="text-body text-ink-3">加载会话流中的明文 HTTP 摘要…</div> : null}
                {flowQuery.error ? <OpsErrorBanner error={flowQuery.error} onRetry={() => void flowQuery.refetch()} title="明文 HTTP 摘要加载失败" /> : null}
                {plainHttp ? (
                  <div className="space-y-3 rounded-md border border-line-1 bg-bg-2/60 p-3">
                    <DescriptionList columns={2} items={[
                      { label: '请求', value: `${plainHttp.method || '—'} ${plainHttp.host || ''}${plainHttp.uri || ''}`.trim() || '—', mono: true, span: 2 },
                      { label: '响应状态码', value: plainHttp.statusCode != null ? String(plainHttp.statusCode) : '—', mono: true },
                      { label: 'HTTP 交换次数', value: String(plainHttp.count ?? 0), mono: true },
                      { label: 'User-Agent', value: plainHttp.userAgent || '—', mono: true, span: 2 },
                      { label: '请求体 / 响应体大小', value: `${plainHttp.requestBodySize != null ? formatBytes(plainHttp.requestBodySize) : '—'} / ${plainHttp.responseBodySize != null ? formatBytes(plainHttp.responseBodySize) : '—'}`, mono: true },
                    ]} />
                    {plainHttpExchanges.length > 0 ? (
                      <div>
                        <div className="mb-1.5 text-caption text-ink-3">HTTP 请求 / 响应交换（{plainHttpExchanges.length}）</div>
                        <div className="overflow-x-auto rounded-md border border-line-1">
                          <table className="w-full min-w-[520px] text-left text-small">
                            <thead className="bg-bg-2 text-caption text-ink-3"><tr><th className="px-2.5 py-1.5 font-medium">方法</th><th className="px-2.5 py-1.5 font-medium">Host</th><th className="px-2.5 py-1.5 font-medium">URI</th><th className="px-2.5 py-1.5 font-medium">状态</th><th className="px-2.5 py-1.5 font-medium">请求/响应字节</th></tr></thead>
                            <tbody>
                              {plainHttpExchanges.map((ex, idx) => (
                                <tr key={idx} className="border-t border-line-1">
                                  <td className="px-2.5 py-1.5 font-mono text-[12px] text-ink-2">{ex.method || '—'}</td>
                                  <td className="px-2.5 py-1.5 font-mono text-[12px] text-ink-2">{ex.host || '—'}</td>
                                  <td className="break-all px-2.5 py-1.5 font-mono text-[12px] text-ink-1">{ex.uri || '—'}</td>
                                  <td className="px-2.5 py-1.5 font-mono text-[12px] text-ink-2">{ex.statusCode != null ? ex.statusCode : '—'}</td>
                                  <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[12px] text-ink-2">{ex.requestBodySize != null ? formatNumber(ex.requestBodySize) : '—'} / {ex.responseBodySize != null ? formatNumber(ex.responseBodySize) : '—'} B</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    ) : null}
                    {plainHttp.requestHeaders != null ? (<div><div className="mb-1.5 text-caption text-ink-3">请求头</div><CodeBlock code={JSON.stringify(plainHttp.requestHeaders, null, 2)} language="json" highlight="json" copyable maxHeight={180} /></div>) : null}
                    {plainHttp.responseHeaders != null ? (<div><div className="mb-1.5 text-caption text-ink-3">响应头</div><CodeBlock code={JSON.stringify(plainHttp.responseHeaders, null, 2)} language="json" highlight="json" copyable maxHeight={180} /></div>) : null}
                  </div>
                ) : null}
                {!flowQuery.isLoading && !flowQuery.error && detail.flow_id != null && !plainHttp ? (
                  <div className="text-small text-ink-3" data-testid="tls-no-http-summary">后端未返回该会话的明文 HTTP 解析摘要（可能仅解密了非 HTTP 协议或无应用层记录）；可在会话流中查看完整协议元数据。</div>
                ) : null}
              </div>
            ) : null}

            <div>
              <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">证书信息</div>
              <DescriptionList columns={2} items={[
                { label: '主题', value: detail.cert_subject || '—', mono: true, span: 2 },
                { label: '颁发者', value: detail.cert_issuer || '—', mono: true, span: 2 },
                { label: 'SHA-256 指纹', value: detail.cert_sha256 || '—', mono: true, span: 2 },
                { label: '证书序列号', value: detail.cert_serial || '—', mono: true, span: 2 },
                { label: '生效时间', value: formatDateTime(detail.cert_not_before) },
                { label: '到期时间', value: formatDateTime(detail.cert_not_after) },
              ]} />
            </div>
            <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">原始记录</div><CodeBlock code={JSON.stringify(detail, null, 2)} language="json" highlight="json" copyable maxHeight={280} /></div>
            <Banner tone="info">
              {detailDecrypted
                ? '本会话已使用导入的 key-log 会话密钥还原应用层明文摘要；明文仅在内存中用于检测与回溯展示，不另行落盘。'
                : 'TLS 会话默认仅记录握手与元数据（SNI、证书、指纹）。导入会话密钥并重新采集/回放对应流量后，服务端会尝试解密应用层（仅内存分析，不落盘明文）。'}
            </Banner>
          </div>
        ) : null}
      </Drawer>
      <TlsKeyManager open={keysOpen} onOpenChange={setKeysOpen} onChanged={() => { void tlsQuery.refetch(); }} />
      <Dash />
    </div>
  );
}
