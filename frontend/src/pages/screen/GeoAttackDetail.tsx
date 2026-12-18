import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ArrowRight, BellRing, Clock3, ExternalLink, Network, RefreshCw, ShieldAlert } from 'lucide-react';
import { captureApi, type CaptureFlow } from '@/api/ops/capture';
import { alertsOpsApi } from '@/api/ops/alerts';
import { incidentsApi } from '@/api/ops/incidents';
import type { AlertRecord, IncidentRecord } from '@/types/ops';
import type { GeoArc, GeoPoint, ScreenWindow } from '@/types/screen';
import { SeverityBadge } from '@/components/domain/SeverityBadge';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber, formatRelativeTime } from '@/lib/format';
import { ScreenDetailDialog } from './components/ScreenDetailDialog';
import { screenWindowRange } from './realtime';
import { THREAT_META, type ThreatTone } from './utils';

/** 明细查询覆盖可见窗口：30d 的聚合约定无 start/end，但明细接口必须显式限定 30×24h，避免退化为后端默认 24h。 */
export function geoDetailWindowRange(win: ScreenWindow, nowMs: number = Date.now()): { start: string; end: string } | null {
  const range = screenWindowRange(win, nowMs);
  if (range) return range;
  if (win === '30d') {
    return { start: new Date(nowMs - 30 * 24 * 60 * 60 * 1000).toISOString(), end: new Date(nowMs).toISOString() };
  }
  return null;
}

export interface GeoAttackDetailProps {
  arc: GeoArc | null;
  color: string;
  tone: ThreatTone;
  win: ScreenWindow;
  countryName: (code?: string | null) => string;
  pointByIp: Map<string, GeoPoint>;
  onClose: () => void;
}

const REFRESH_CLASS = 'inline-flex items-center gap-1 rounded-sm border border-line-1 px-2 py-1 text-[11px] text-ink-2 hover:border-line-2 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500';
const LINK_CLASS = 'inline-flex items-center gap-1 rounded-sm border border-line-1 bg-bg-2 px-2 py-1 text-[11px] text-cyan-400 hover:border-cyan-500 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500';

function valueOrDash(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  return String(value);
}

function endpoint(ip?: string | null, port?: number | null): string {
  return valueOrDash(ip) + ':' + valueOrDash(port);
}

/** 点击地球上的弧线或实时攻击流后，按需查询同时间窗内的流/告警/事件明细；缺失值明确显示 —。 */
export function GeoAttackDetail({ arc, color, tone, win, countryName, pointByIp, onClose }: GeoAttackDetailProps) {
  const key = arc ? arc.src_ip + '->' + arc.dst_ip : null;
  const range = geoDetailWindowRange(win);
  const baseParams = { ...(range ?? {}), page: 1, page_size: 5, sort: '-start_time' } as const;
  const flowQ = useQuery({
    queryKey: ['screen', 'geo-detail', win, key, 'flows'],
    enabled: Boolean(arc),
    staleTime: 5_000,
    retry: false,
    queryFn: async (): Promise<CaptureFlow[]> => {
      if (!arc) return [];
      const res = await captureApi.flows({ ...baseParams, src_ip: arc.src_ip, dst_ip: arc.dst_ip });
      return (res.items ?? []).slice(0, 5);
    },
  });
  const alertQ = useQuery({
    queryKey: ['screen', 'geo-detail', win, key, 'alerts'],
    enabled: Boolean(arc),
    staleTime: 5_000,
    retry: false,
    queryFn: async (): Promise<AlertRecord[]> => {
      if (!arc) return [];
      const pairs = arc.src_ip === arc.dst_ip ? [[arc.src_ip, arc.dst_ip]] : [[arc.src_ip, arc.dst_ip], [arc.dst_ip, arc.src_ip]];
      const pages = await Promise.all(pairs.map(([src, dst]) => alertsOpsApi.list({ ...(range ?? {}), src_ip: src, dst_ip: dst, page: 1, page_size: 5, sort: '-last_seen' })));
      const byId = new Map<number, AlertRecord>();
      for (const a of pages.flatMap((p) => p.items ?? [])) if (!byId.has(a.id)) byId.set(a.id, a);
      return Array.from(byId.values()).slice(0, 5);
    },
  });
  const incidentQ = useQuery({
    queryKey: ['screen', 'geo-detail', win, key, 'incidents'],
    enabled: Boolean(arc),
    staleTime: 5_000,
    retry: false,
    queryFn: async (): Promise<IncidentRecord[]> => {
      if (!arc) return [];
      const pairs = arc.src_ip === arc.dst_ip ? [[arc.src_ip, arc.dst_ip]] : [[arc.src_ip, arc.dst_ip], [arc.dst_ip, arc.src_ip]];
      const pages = await Promise.all(pairs.map(([src, dst]) => incidentsApi.list({ ...(range ?? {}), src_ip: src, dst_ip: dst, page: 1, page_size: 5, sort: '-last_seen' })));
      const byId = new Map<number, IncidentRecord>();
      for (const a of pages.flatMap((p) => p.items ?? [])) if (!byId.has(a.id)) byId.set(a.id, a);
      return Array.from(byId.values()).slice(0, 5);
    },
  });

  if (!arc) return null;
  const src = pointByIp.get(arc.src_ip);
  const dst = pointByIp.get(arc.dst_ip);
  const title = arc.src_ip + ' → ' + arc.dst_ip;
  const coords = (p?: GeoPoint): string =>
    p && typeof p.latitude === 'number' && typeof p.longitude === 'number' && Number.isFinite(p.latitude) && Number.isFinite(p.longitude)
      ? p.latitude.toFixed(4) + ', ' + p.longitude.toFixed(4) : '—';
  const place = (p?: GeoPoint, code?: string | null): string => countryName(code ?? p?.country_code) + (p?.city ? ' · ' + p.city : '');
  const errorText = (e: unknown): string => e instanceof Error ? e.message : '查询失败';

  return (
    <ScreenDetailDialog open title={title} eyebrow='GEO ATTACK DETAIL · 攻击链与事件联动' onClose={onClose} testId='geo-attack-detail' panelClassName='tj-geo-attack-detail'>
      <div className='tj-geo-detail-scroll flex max-h-[72vh] flex-col gap-3 overflow-y-auto overscroll-contain pr-1' data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
        <section className='rounded-md border border-line-1 bg-bg-2/70 p-3.5' aria-label='攻击弧线摘要'>
          <div className='flex flex-wrap items-center gap-2 text-[11px] text-ink-3'>
            <span className='inline-flex items-center gap-1.5 rounded-sm border px-2 py-0.5 font-medium' style={{ color, borderColor: color }}><span className='h-1.5 w-1.5 rounded-full' style={{ background: color }} aria-hidden />{THREAT_META[tone].label}</span>
            {arc.severity ? <SeverityBadge severity={arc.severity} size='sm' /> : null}
            <span>时间窗：{win === 'realtime' ? '实时（最近 60 秒）' : win}</span>
            <span>威胁类型：{(arc.attack_types ?? []).join('、') || '—'}</span>
          </div>
          <div className='mt-3 grid grid-cols-1 gap-3 md:grid-cols-[minmax(0,1fr)_36px_minmax(0,1fr)] md:items-center'>
            {[{ label: '攻击源', ip: arc.src_ip, p: src, cc: arc.src_country }, { label: '攻击目的', ip: arc.dst_ip, p: dst, cc: arc.dst_country }].map((x, i) => (
              <div key={x.label} className={cn('min-w-0 rounded-md border border-line-1 bg-bg-1/70 p-3', i === 1 && 'md:order-3')}>
                <div className='font-mono text-[10px] uppercase tracking-[0.18em] text-ink-4'>{x.label}</div>
                <div className='mt-1 break-all font-mono text-[16px] text-ink-1'>{x.ip}</div>
                <div className='mt-1.5 text-[12px] text-ink-2'>{place(x.p, x.cc)}</div>
                <dl className='mt-2 grid grid-cols-[62px_minmax(0,1fr)] gap-x-2 gap-y-1 text-[11px]'>
                  <dt className='text-ink-4'>经纬度</dt><dd className='font-mono text-ink-2' data-testid='geo-detail-coords'>{coords(x.p)}</dd>
                  <dt className='text-ink-4'>ASN / 组织</dt><dd className='break-words text-ink-2'>{[x.p?.asn, x.p?.as_org].filter(Boolean).join(' · ') || '—'}</dd>
                </dl>
              </div>
            ))}
            <div className='hidden justify-center text-cyan-400 md:order-2 md:flex'><ArrowRight size={22} aria-hidden /></div>
          </div>
          <div className='mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-[12px] text-ink-4'>
            <span>流量 <b className='tj-nums font-mono text-ink-1'>{formatBytes(arc.bytes)}</b></span>
            <span>会话 <b className='tj-nums font-mono text-ink-1'>{formatNumber(arc.flows)}</b></span>
            <span>告警 <b className='tj-nums font-mono text-cinnabar-400'>{formatNumber(arc.alert_count ?? 0)}</b></span>
            {arc.alert_only ? <span className='text-gold-500'>仅告警关联（无对应流统计）</span> : null}
          </div>
          <p className='mt-2 text-[11px] leading-relaxed text-ink-4'>弧线仅含地理流量聚合；下方明细在点击后按当前时间窗和 IP 对查询。端口、协议、时间以实际返回的记录为准，未返回时显示 —，不推断或编造。</p>
        </section>

        <div className='grid grid-cols-1 gap-3 lg:grid-cols-3'>
          <section className='rounded-md border border-line-1 bg-bg-2/50 p-3' aria-label='流明细'>
            <header className='flex items-center justify-between gap-2'><h3 className='inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-1'><Network size={14} aria-hidden />流明细</h3><span className='text-[10px] text-ink-4'>最新 5 条 · 同向</span></header>
            {flowQ.isLoading ? <p className='mt-3 text-[11px] text-ink-4' role='status'>正在查询流明细…</p> : flowQ.isError ? <div className='mt-2 text-[11px] text-gold-500'>流明细查询失败：{errorText(flowQ.error)} <button type='button' className={REFRESH_CLASS} onClick={() => void flowQ.refetch()}>重试</button></div> : (flowQ.data ?? []).length === 0 ? <p className='mt-3 text-[11px] leading-relaxed text-ink-4'>当前时间窗内未返回该方向的流明细。可能仅有关联告警或聚合数据；不代表未发生访问。</p> : (
              <div className='mt-2 flex flex-col gap-2'>{(flowQ.data ?? []).map((f) => (
                <article key={f.id} className='rounded-sm border border-line-1/70 bg-bg-1/60 p-2 text-[11px]' data-testid='geo-detail-flow'>
                  <div className='flex flex-wrap items-center gap-1.5 text-ink-2'><span className='rounded-sm bg-bg-3 px-1 font-mono'>{valueOrDash(f.protocol)}</span>{f.app_protocol ? <span className='rounded-sm border border-line-1 px-1'>{f.app_protocol}</span> : null}<span className='ml-auto font-mono text-ink-4'>#{f.id}</span></div>
                  <div className='mt-1 break-all font-mono text-ink-1'>{endpoint(f.src_ip, f.src_port)} → {endpoint(f.dst_ip, f.dst_port)}</div>
                  <div className='mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-ink-4'><span>{formatBytes(f.bytes_total ?? 0)}</span><span>告警 {formatNumber(f.alert_count ?? 0)}</span><span>{f.start_time ? formatRelativeTime(f.start_time) : '—'}</span></div>
                </article>
              ))}</div>
            )}
          </section>
          <section className='rounded-md border border-line-1 bg-bg-2/50 p-3' aria-label='关联告警'>
            <header className='flex items-center justify-between gap-2'><h3 className='inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-1'><BellRing size={14} aria-hidden />关联告警</h3><span className='text-[10px] text-ink-4'>双向 IP 对 · 最新 5 条</span></header>
            {alertQ.isLoading ? <p className='mt-3 text-[11px] text-ink-4' role='status'>正在查询关联告警…</p> : alertQ.isError ? <div className='mt-2 text-[11px] text-gold-500'>告警查询失败：{errorText(alertQ.error)} <button type='button' className={REFRESH_CLASS} onClick={() => void alertQ.refetch()}>重试</button></div> : (alertQ.data ?? []).length === 0 ? <p className='mt-3 text-[11px] leading-relaxed text-ink-4'>当前时间窗内未返回与该 IP 对关联的告警。</p> : (
              <div className='mt-2 flex flex-col gap-2'>{(alertQ.data ?? []).map((a) => (
                <article key={a.id} className='rounded-sm border border-line-1/70 bg-bg-1/60 p-2 text-[11px]' data-testid='geo-detail-alert'>
                  <div className='flex flex-wrap items-center gap-1.5'><SeverityBadge severity={a.severity} size='sm' /><span className='text-ink-3'>{a.status}</span><span className='ml-auto text-ink-4'>{a.last_seen ? formatRelativeTime(a.last_seen) : '—'}</span></div>
                  <div className='mt-1 break-words text-[12px] text-ink-1'>{a.title}</div>
                  <div className='mt-1 break-all font-mono text-ink-4'>{valueOrDash(a.protocol)}{a.app_protocol ? ' / ' + a.app_protocol : ''} · {endpoint(a.src_ip, a.src_port)} → {endpoint(a.dst_ip, a.dst_port)}</div>
                  <div className='mt-1 flex flex-wrap gap-2'><Link className={LINK_CLASS} to={'/alerts?q=' + encodeURIComponent(a.alert_uid || String(a.id))}>查看告警<ExternalLink size={11} aria-hidden /></Link>{a.incident_id ? <Link className={LINK_CLASS} to={'/events/' + a.incident_id + '?tab=attack-chain'}>攻击链详情</Link> : null}</div>
                </article>
              ))}</div>
            )}
          </section>
          <section className='rounded-md border border-line-1 bg-bg-2/50 p-3' aria-label='关联事件与攻击链'>
            <header className='flex items-center justify-between gap-2'><h3 className='inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-1'><ShieldAlert size={14} aria-hidden />关联事件与攻击链</h3><span className='text-[10px] text-ink-4'>最新 5 条</span></header>
            {incidentQ.isLoading ? <p className='mt-3 text-[11px] text-ink-4' role='status'>正在查询关联事件…</p> : incidentQ.isError ? <div className='mt-2 text-[11px] text-gold-500'>事件查询失败：{errorText(incidentQ.error)} <button type='button' className={REFRESH_CLASS} onClick={() => void incidentQ.refetch()}>重试</button></div> : (incidentQ.data ?? []).length === 0 ? <p className='mt-3 text-[11px] leading-relaxed text-ink-4'>当前时间窗内未返回与该 IP 对关联的事件；可前往事件工作台按 IP 扩大时间范围检索。</p> : (
              <div className='mt-2 flex flex-col gap-2'>{(incidentQ.data ?? []).map((inc) => (
                <article key={inc.id} className='rounded-sm border border-line-1/70 bg-bg-1/60 p-2 text-[11px]' data-testid='geo-detail-incident'>
                  <div className='flex flex-wrap items-center gap-1.5'><SeverityBadge severity={inc.severity} size='sm' /><span className='text-ink-3'>{inc.status}</span><span className='ml-auto inline-flex items-center gap-1 text-ink-4'><Clock3 size={10} aria-hidden />{inc.last_seen ? formatRelativeTime(inc.last_seen) : '—'}</span></div>
                  <div className='mt-1 break-words text-[12px] text-ink-1'>{inc.title}</div>
                  <div className='mt-1 text-ink-4'>攻击类型：{inc.attack_type || '—'} · 告警 {formatNumber(inc.alert_count ?? 0)}</div>
                  <div className='mt-1.5 flex flex-wrap gap-2'><Link className={LINK_CLASS} to={'/events/' + inc.id + '?tab=attack-chain'} data-testid='geo-detail-chain-link'>查看攻击链<ExternalLink size={11} aria-hidden /></Link><Link className={LINK_CLASS} to={'/screen/attack-chain?incident=' + inc.id}>大屏攻击链</Link></div>
                </article>
              ))}</div>
            )}
          </section>
        </div>

        <footer className='flex flex-wrap items-center gap-2 rounded-md border border-line-1 bg-bg-2/50 p-3' aria-label='处置入口'>
          <span className='mr-auto text-[11px] text-ink-4'>处置入口：前往现有工作台进一步核验、研判与响应</span>
          <Link className={REFRESH_CLASS} to={'/search?q=' + encodeURIComponent('ip:' + arc.src_ip)}>检索源 IP 全流量</Link>
          <Link className={REFRESH_CLASS} to={'/search?q=' + encodeURIComponent('ip:' + arc.dst_ip)}>检索目的 IP 全流量</Link>
          <Link className={REFRESH_CLASS} to={'/alerts?src_ip=' + encodeURIComponent(arc.src_ip) + '&dst_ip=' + encodeURIComponent(arc.dst_ip)}><BellRing size={11} aria-hidden />告警工作台</Link>
          <Link className={REFRESH_CLASS} to='/events'><ShieldAlert size={11} aria-hidden />事件工作台</Link>
          <button type='button' className={REFRESH_CLASS} onClick={() => { void flowQ.refetch(); void alertQ.refetch(); void incidentQ.refetch(); }} disabled={flowQ.isFetching || alertQ.isFetching || incidentQ.isFetching}><RefreshCw size={11} aria-hidden />刷新明细</button>
        </footer>
      </div>
    </ScreenDetailDialog>
  );
}
