// 语音播报：浏览器 TTS 队列消费、手动播报、抑制与重播
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BellRing, Clock, Play, Plus, RefreshCw, RotateCcw, SlidersHorizontal, Square, Volume2, VolumeX } from 'lucide-react';
import {
  Banner, Button, DataTable, DescriptionList, Drawer, Field, Input, Modal, Select, Slider, Spinner, Switch, Tabs, TabsContent, TabsList, TabsTrigger, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import QuietHoursEditor from '@/components/ops/QuietHoursEditor';
import { TtsServiceSettings } from '@/components/ops/TtsServiceSettings';
import { notificationsApi } from '@/api/ops/notifications';
import { TTS_AVAILABILITY_KEY, ttsApi } from '@/api/ops/tts';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { normalizeQuietHours, type QuietHoursValues } from '@/lib/quietHours';
import { DEFAULT_TTS_PREFS, TTS_RATE_MAX, TTS_RATE_MIN, TTS_VOLUME_MAX, TTS_VOLUME_MIN, getTtsPrefsSnapshot, hasChineseVoice, listTtsVoices, resetTtsPrefs, sanitizeSpeechText, voiceLabel } from '@/lib/tts';
import { TtsOutput } from '@/lib/ttsOutput';
import { ttsReasonText } from '@/lib/ttsService';
import { TTS_PREVIEW_TEXT, useLocalTts } from '@/hooks/useLocalTts';
import { useSystemInfo } from '@/hooks/useSystemInfo';
import { toast } from '@/stores/toast';
import { useUiStore } from '@/stores/ui';

const STATUS_LABEL: Record<string, string> = { pending: '待播报', queued: '已排队', spoken: '已播报', suppressed: '已抑制', expired: '已过期' };
const STATUS_TONE: Record<string, 'neutral' | 'cyan' | 'ok' | 'gold' | 'cinnabar'> = { pending: 'cyan', queued: 'cyan', spoken: 'ok', suppressed: 'gold', expired: 'neutral' };
const PRIORITY_LABEL: Record<string, string> = { low: '低', normal: '普通', high: '高', urgent: '紧急' };
const PRIORITY_TONE: Record<string, 'neutral' | 'cyan' | 'gold' | 'cinnabar'> = { low: 'neutral', normal: 'cyan', high: 'gold', urgent: 'cinnabar' };
const MODE_LABEL: Record<string, string> = { tts: '语音朗读', text: '文字提示', chime: '提示音' };
const TYPE_LABEL: Record<string, string> = { alert: '告警播报', incident: '事件播报', system: '系统播报', manual: '手动播报' };
const TYPE_TONE: Record<string, 'cinnabar' | 'gold' | 'blue' | 'cyan'> = { alert: 'cinnabar', incident: 'gold', system: 'blue', manual: 'cyan' };
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const MODES = ['tts', 'text', 'chime'];
const TYPES = ['alert', 'incident', 'system', 'manual'];
const STATUSES = ['pending', 'queued', 'spoken', 'suppressed', 'expired'];

function playChime(): Promise<void> {
  return new Promise((resolve) => {
    try {
      const Ctx: typeof AudioContext | undefined = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!Ctx) { resolve(); return; }
      const ctx = new Ctx();
      const start = ctx.currentTime;
      const beep = (freq: number, at: number, dur: number) => {
        const osc = ctx.createOscillator(); const gain = ctx.createGain();
        osc.type = 'sine'; osc.frequency.setValueAtTime(freq, start + at);
        gain.gain.setValueAtTime(0.0001, start + at);
        gain.gain.exponentialRampToValueAtTime(0.18, start + at + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, start + at + dur);
        osc.connect(gain); gain.connect(ctx.destination); osc.start(start + at); osc.stop(start + at + dur + 0.02);
      };
      beep(880, 0, 0.22); beep(1174.66, 0.26, 0.32);
      window.setTimeout(() => { void ctx.close().catch(() => undefined); resolve(); }, 720);
    } catch { resolve(); }
  });
}

interface VoiceState { speakingId: number | null; lastError: string | null }

export function BroadcastsTab() {
  const qc = useQueryClient();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [priority, setPriority] = useState('');
  const [btype, setBtype] = useState('');
  const [mode, setMode] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [selected, setSelected] = useState<Record<string, any> | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [suppressTarget, setSuppressTarget] = useState<Record<string, any> | null>(null);
  const [suppressReason, setSuppressReason] = useState('');
  const [form, setForm] = useState({ text: '', tts_text: '', priority: 'normal', mode: 'tts', broadcast_type: 'manual', ttl_seconds: '600' });
  const [formError, setFormError] = useState<string | null>(null);
  // 与顶栏语音开关共用同一份偏好（默认静音，用户显式开启后才自动朗读并回报已播报）
  const broadcastMuted = useUiStore((s) => s.broadcastMuted);
  const setBroadcastMuted = useUiStore((s) => s.setBroadcastMuted);
  const voiceOn = !broadcastMuted;
  const { isAdmin } = useOpsRole();
  const { ttsEnabled, isLoading: infoLoading } = useSystemInfo();
  const localTts = useLocalTts();
  const [voiceModalOpen, setVoiceModalOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<'local' | 'external'>('local');
  const [ttsOutput] = useState(() => new TtsOutput());
  const [quietOpen, setQuietOpen] = useState(false);
  const [quietSaving, setQuietSaving] = useState(false);
  const [voice, setVoice] = useState<VoiceState>({ speakingId: null, lastError: null });
  const handledRef = useRef<Set<number>>(new Set());
  const speakingRef = useRef<number | null>(null);
  const timerRef = useRef<number | null>(null);
  const requestRef = useRef(0);

  const query = useMemo(() => {
    const p: Record<string, any> = { page, page_size: pageSize };
    if (q.trim()) p.q = q.trim(); if (status) p.status = status; if (priority) p.priority = priority; if (btype) p.broadcast_type = btype; if (mode) p.mode = mode;
    return p;
  }, [q, status, priority, btype, mode, page, pageSize]);
  const listQuery = useQuery({ queryKey: ['ops', 'notifications', 'broadcasts', query], queryFn: () => notificationsApi.broadcasts(query) });
  const queueQuery = useQuery({ queryKey: ['ops', 'notifications', 'queue'], queryFn: () => notificationsApi.broadcastQueue(), refetchInterval: 10_000, refetchIntervalInBackground: false });
  const quietQ = useQuery({ queryKey: ['ops', 'system', 'settings', 'broadcast'], queryFn: () => systemOpsApi.settings('broadcast'), enabled: quietOpen, staleTime: 15_000 });
  const availabilityQuery = useQuery({ queryKey: TTS_AVAILABILITY_KEY, queryFn: ({ signal }) => ttsApi.availability(signal), staleTime: 10_000 });
  const externalConfigured = availabilityQuery.data?.configured_provider === 'openai_compatible' || availabilityQuery.data?.configured_provider === 'azure_speech';
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const total: number = listQuery.data?.total ?? 0;
  const queueItems: Record<string, any>[] = Array.isArray(queueQuery.data?.items) ? queueQuery.data!.items : [];
  const quietRow = useMemo(() => {
    const items: Record<string, any>[] = Array.isArray((quietQ.data as any)?.items) ? (quietQ.data as any).items : [];
    return items.find((it) => it && it.key === 'broadcast.quiet_hours');
  }, [quietQ.data]);
  const quietValue = useMemo(() => normalizeQuietHours(quietRow?.value), [quietRow]);
  const quietReadOnly = !isAdmin || quietRow?.readonly === true;

  const saveQuiet = useCallback(async (payload: QuietHoursValues) => {
    setQuietSaving(true);
    try {
      await systemOpsApi.updateSettings([{ key: 'broadcast.quiet_hours', value: payload }]);
      toast.success('静默时段配置已保存');
      await qc.invalidateQueries({ queryKey: ['ops', 'system', 'settings'] });
      void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] });
    } catch (e) {
      toast.error(errorMessage(e, '保存静默时段失败'));
      throw e;
    } finally {
      setQuietSaving(false);
    }
  }, [qc]);

  const invalidate = () => void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] });

  const ackMut = useMutation({
    mutationFn: ({ id, body }: { id: number; body: Record<string, any> }) => notificationsApi.ackBroadcast(id, body),
    onSuccess: (data) => { toast.success(data.status === 'spoken' ? '播报已标记为已播报' : data.status === 'suppressed' ? '播报已抑制' : '播报状态已更新'); invalidate(); },
    onError: (e) => { toast.error(errorMessage(e, '更新播报状态失败')); invalidate(); },
  });
  const ackRef = useRef(ackMut.mutate);
  ackRef.current = ackMut.mutate;

  const stopPlayback = useCallback(() => {
    requestRef.current += 1;
    if (timerRef.current != null) { window.clearTimeout(timerRef.current); timerRef.current = null; }
    ttsOutput.stop();
    speakingRef.current = null;
    setVoice((v) => ({ ...v, speakingId: null }));
  }, [ttsOutput]);

  const playItem = useCallback((item: Record<string, any>) => {
    const id = Number(item.id);
    if (speakingRef.current === id) return;
    if (availabilityQuery.isPending) { toast.info('正在确认播报服务模式，请稍后重试'); return; }
    stopPlayback();
    const token = requestRef.current;
    handledRef.current.add(id);
    let startedAt = performance.now();
    const finish = (extra?: string) => {
      if (token !== requestRef.current || speakingRef.current !== id) return;
      const duration = Math.max(0, Math.round((performance.now() - startedAt) / 100) / 10);
      speakingRef.current = null;
      setVoice((v) => ({ ...v, speakingId: null, lastError: extra ?? null }));
      ackRef.current({ id, body: { status: 'spoken', duration_seconds: duration } });
    };
    const fail = (message: string) => {
      if (token !== requestRef.current || speakingRef.current !== id) return;
      speakingRef.current = null;
      setVoice((v) => ({ ...v, speakingId: null, lastError: message }));
      toast.warning(message);
    };
    const itemMode = String(item.mode ?? 'tts');
    if (itemMode === 'text') { toast.info('该播报为文字模式，无需语音朗读'); return; }
    if (itemMode === 'chime') {
      speakingRef.current = id; setVoice((v) => ({ ...v, speakingId: id, lastError: null }));
      void playChime().then(() => finish());
      return;
    }
    const text = sanitizeSpeechText(String(item.tts_text || item.text || ''));
    if (!text) { toast.warning('播报内容为空，无法朗读'); return; }
    const prefs = getTtsPrefsSnapshot();
    const voices = listTtsVoices();
    const noChinese = voices.length > 0 && !hasChineseVoice(voices);
    const chineseWarning = noChinese ? '未检测到中文音色，已使用系统默认音色朗读；可在「本地语音」中检查音色。' : null;
    const rateMultiplier = item.priority === 'urgent' ? 1.05 : 1;
    if (externalConfigured) {
      speakingRef.current = id; setVoice((v) => ({ ...v, speakingId: id, lastError: null }));
      void ttsApi.synthesize({ text }).then((result) => {
        if (token !== requestRef.current || speakingRef.current !== id) return;
        startedAt = performance.now();
        const localNote = result.mode === 'local'
          ? (result.fallback_used ? '外部 TTS 未就绪，已回退为本地浏览器语音' + (result.reason ? '：' + ttsReasonText(result.reason) : '') : chineseWarning)
          : null;
        const kind = ttsOutput.playResult(result, {
          prefs, volume: prefs.volume, rateMultiplier,
          onEnded: () => finish(localNote ?? undefined),
          onError: (message) => fail(message),
        });
        if (token !== requestRef.current || speakingRef.current !== id) return;
        if (kind === 'text') {
          speakingRef.current = null;
          const msg = '外部 TTS 未就绪：' + ttsReasonText(result.reason) + '。当前仅显示文字提示，未自动标记已播报，请手动标记已读。';
          setVoice((v) => ({ ...v, speakingId: null, lastError: msg })); toast.warning(msg);
        } else if (kind === 'local') {
          setVoice((v) => ({ ...v, speakingId: id, lastError: localNote }));
          if (result.fallback_used) toast.warning(localNote ?? '外部 TTS 未就绪，已回退为本地浏览器语音。');
        }
      }).catch((e) => fail('外部 TTS 播报失败：' + errorMessage(e, '外部 TTS 请求失败')));
      return;
    }
    if (!localTts.supported) {
      const msg = '当前浏览器不支持语音合成（speechSynthesis），无法朗读；可手动标记已读。';
      setVoice((v) => ({ ...v, lastError: msg })); toast.warning(msg); return;
    }
    speakingRef.current = id;
    const uncertain = availabilityQuery.isError ? '无法读取播报服务模式，已沿用本地浏览器语音。' : null;
    setVoice((v) => ({ ...v, speakingId: id, lastError: [chineseWarning, uncertain].filter(Boolean).join(' ') || null }));
    ttsOutput.playLocal(text, { prefs, volume: prefs.volume, rateMultiplier, onEnded: () => finish(), onError: (message) => fail(message) });
  }, [stopPlayback, localTts.supported, externalConfigured, ttsOutput, availabilityQuery.isPending, availabilityQuery.isError]);

  // 顶栏或本页关闭语音时，必须立即停止正在进行的朗读/兜底计时，避免关闭后仍被回报为已播报
  useEffect(() => {
    if (!voiceOn) stopPlayback();
  }, [voiceOn, stopPlayback]);

  useEffect(() => {
    if (!voiceOn || voiceModalOpen || availabilityQuery.isPending) return;
    if (speakingRef.current != null) return;
    const next = queueItems.find((b) => !handledRef.current.has(Number(b.id)) && String(b.mode ?? 'tts') !== 'text');
    if (next) playItem(next);
  }, [queueItems, voiceOn, voiceModalOpen, availabilityQuery.isPending, playItem]);

  useEffect(() => () => {
    requestRef.current += 1;
    if (timerRef.current != null) window.clearTimeout(timerRef.current);
    ttsOutput.stop();
  }, [ttsOutput]);

  const toggleVoice = () => {
    const next = !voiceOn;
    setBroadcastMuted(!next);
    if (!next) stopPlayback();
  };

  const handlePreview = () => {
    stopPlayback();
    localTts.clearError();
    const started = localTts.preview(TTS_PREVIEW_TEXT);
    if (!started) toast.warning('无法试听：当前浏览器不支持语音合成或没有可用音色');
  };

  const handleResetTts = () => {
    resetTtsPrefs();
    localTts.clearError();
    toast.success('已恢复默认本地语音偏好（自动音色、语速 1.0、音量 100%）');
  };

  const createMut = useMutation({
    mutationFn: () => {
      if (!form.text.trim()) throw new Error('请填写播报正文');
      if (form.text.trim().length > 1000) throw new Error('播报正文最长 1000 字符');
      if (form.tts_text.trim().length > 1000) throw new Error('朗读文本最长 1000 字符');
      const ttl = Number(form.ttl_seconds);
      if (!Number.isFinite(ttl) || ttl < 10 || ttl > 86400) throw new Error('有效期必须在 10–86400 秒之间');
      const body: Record<string, unknown> = {
        text: form.text.trim(), tts_text: form.tts_text.trim() || undefined, priority: form.priority, mode: form.mode, broadcast_type: form.broadcast_type,
        expires_at: new Date(Date.now() + ttl * 1000).toISOString(), source: 'console',
      };
      return notificationsApi.createBroadcast(body);
    },
    onSuccess: (b) => {
      if (b.status === 'suppressed') toast.warning('播报已创建，但当前处于静默时段已被抑制'); else toast.success('播报已提交到队列');
      setCreateOpen(false); setForm({ text: '', tts_text: '', priority: 'normal', mode: 'tts', broadcast_type: 'manual', ttl_seconds: '600' }); setFormError(null); invalidate();
    },
    onError: (e) => setFormError(errorMessage(e, '创建播报失败')),
  });

  const suppressMut = useMutation({
    mutationFn: () => { if (!suppressTarget) throw new Error('无目标'); return notificationsApi.suppressBroadcast(Number(suppressTarget.id), { reason: suppressReason.trim() || undefined }); },
    onSuccess: () => { toast.success('播报已抑制'); setSuppressTarget(null); setSuppressReason(''); invalidate(); },
    onError: (e) => toast.error(errorMessage(e, '抑制失败')),
  });
  const replayMut = useMutation({
    mutationFn: (id: number) => notificationsApi.replayBroadcast(id),
    onSuccess: () => { toast.success('已生成重播播报并进入队列'); invalidate(); },
    onError: (e) => toast.error(errorMessage(e, '重播失败')),
  });

  const handleSuppress = (item: Record<string, any>) => { setSuppressTarget(item); setSuppressReason(''); };
  const markSpoken = (item: Record<string, any>) => ackMut.mutate({ id: Number(item.id), body: { status: 'spoken' } });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'text', header: '播报内容', cell: (r) => (<div className="min-w-0"><div className="line-clamp-2 text-ink-1" title={String(r.text ?? '')}>{r.text}</div><div className="truncate font-mono text-[11px] text-ink-3">{r.broadcast_uid ?? `#${r.id}`}{r.ref_type ? ` · ${r.ref_type} #${r.ref_id ?? '—'}` : ''}</div></div>) },
    { id: 'type', header: '类型', width: 100, cell: (r) => <Tag tone={TYPE_TONE[r.broadcast_type] ?? 'neutral'}>{TYPE_LABEL[r.broadcast_type] ?? r.broadcast_type ?? '—'}</Tag> },
    { id: 'priority', header: '优先级', width: 84, cell: (r) => <Tag tone={PRIORITY_TONE[r.priority] ?? 'neutral'}>{PRIORITY_LABEL[r.priority] ?? r.priority ?? '—'}</Tag> },
    { id: 'mode', header: '方式', width: 100, cell: (r) => <span className="text-[12px] text-ink-2">{MODE_LABEL[r.mode] ?? r.mode ?? '—'}</span> },
    { id: 'status', header: '状态', width: 110, cell: (r) => (<div className="flex flex-col gap-0.5"><Tag tone={STATUS_TONE[r.status] ?? 'neutral'}>{STATUS_LABEL[r.status] ?? r.status}</Tag>{r.suppressed_reason ? <span className="truncate text-[10px] text-ink-3" title={String(r.suppressed_reason)}>{String(r.suppressed_reason)}</span> : null}</div>) },
    { id: 'time', header: '创建 / 播报时间', width: 160, cell: (r) => (<div className="font-mono text-[11px] text-ink-3"><div>{formatDateTime(r.created_at)}</div><div>{r.spoken_at ? `播报 ${formatDateTime(r.spoken_at)}` : r.expires_at ? `过期 ${formatDateTime(r.expires_at)}` : '—'}</div></div>) },
  ], []);

  const detailItems = selected ? [
    { label: '播报编号', value: String(selected.broadcast_uid ?? `#${selected.id}`), mono: true },
    { label: '状态', value: <Tag tone={STATUS_TONE[selected.status] ?? 'neutral'}>{STATUS_LABEL[selected.status] ?? selected.status}</Tag> },
    { label: '类型', value: TYPE_LABEL[selected.broadcast_type] ?? selected.broadcast_type ?? '—' },
    { label: '优先级', value: PRIORITY_LABEL[selected.priority] ?? selected.priority ?? '—' },
    { label: '播报方式', value: MODE_LABEL[selected.mode] ?? selected.mode ?? '—' },
    { label: '来源', value: String(selected.source ?? '—'), mono: true },
    { label: '关联对象', value: selected.ref_type || selected.ref_id ? `${selected.ref_type ?? '—'} #${selected.ref_id ?? '—'}` : '—', mono: true },
    { label: '抑制原因', value: selected.suppressed_reason ? String(selected.suppressed_reason) : '—' },
    { label: '创建时间', value: formatDateTime(selected.created_at), mono: true },
    { label: '计划播报', value: selected.scheduled_at ? formatDateTime(selected.scheduled_at) : '—', mono: true },
    { label: '播报耗时', value: selected.duration_seconds != null ? `${selected.duration_seconds} 秒` : '—', mono: true },
    { label: '过期时间', value: selected.expires_at ? formatDateTime(selected.expires_at) : '—', mono: true },
  ] : [];

  const speakingItem = queueItems.find((b) => Number(b.id) === voice.speakingId);

  return (
    <div className="space-y-4">
      {queueQuery.error ? <OpsErrorBanner error={queueQuery.error} onRetry={() => void queueQuery.refetch()} title="实时播报队列加载失败" /> : null}
      <SectionCard
        title="实时播报队列"
        description="按优先级排序的待播报条目。开启语音后，浏览器会自动朗读队列中的语音/提示音播报并回报已播报。"
        tone="gold"
        actions={(
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" icon={<SlidersHorizontal size={13} />} onClick={() => { stopPlayback(); setSettingsTab('local'); setVoiceModalOpen(true); }} data-testid="broadcast-local-voice-open">语音播报设置</Button>
            <Button size="sm" variant="secondary" icon={<Clock size={13} />} onClick={() => setQuietOpen(true)} data-testid="broadcast-quiet-hours-open">静默时段</Button>
            <Tag tone={queueQuery.data ? 'cyan' : 'neutral'}>队列 {queueItems.length} 条</Tag>
            <Tag tone={voiceOn ? 'ok' : 'neutral'}>{voiceOn ? '自动语音 开' : '自动语音 关'}</Tag>
            <Button size="sm" variant={voiceOn ? 'secondary' : 'ghost'} icon={voiceOn ? <Volume2 size={14} /> : <VolumeX size={14} />} onClick={toggleVoice}>{voiceOn ? '关闭语音' : '开启语音'}</Button>
            {voice.speakingId != null ? <Button size="sm" variant="ghost" icon={<Square size={13} />} onClick={stopPlayback}>停止朗读</Button> : null}
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={queueQuery.isFetching} onClick={() => void queueQuery.refetch()}>刷新队列</Button>
          </div>
        )}
      >
        <div className="space-y-3">
          {availabilityQuery.error ? <Banner tone="warn">无法读取播报服务模式，队列暂时沿用本地浏览器语音；外部配置请打开「语音播报设置」检查后重试。</Banner> : null}
          {!localTts.supported && !externalConfigured ? <Banner tone="warn">当前浏览器不支持语音合成（speechSynthesis），播报将以文字方式展示，可手动标记已读。</Banner> : null}
          {voice.lastError ? <Banner tone="warn">{voice.lastError}</Banner> : null}
          {speakingItem ? (
            <div className="flex items-center gap-2 rounded-md border border-accent-gold/50 bg-gold-500/10 px-3 py-2 text-body text-ink-1" data-testid="broadcast-speaking">
              <BellRing size={15} className="shrink-0 animate-pulse text-gold-400" /><span className="shrink-0 text-gold-400">正在播报：</span><span className="line-clamp-1">{speakingItem.tts_text || speakingItem.text}</span>
            </div>
          ) : null}
          {queueItems.length === 0 ? (
            <div className="rounded-md border border-dashed border-line-2 px-3 py-6 text-center text-body text-ink-3" data-testid="broadcast-queue-empty">当前没有待播报条目</div>
          ) : (
            <div className="space-y-2" data-testid="broadcast-queue">
              {queueItems.map((b) => {
                const id = Number(b.id);
                const speaking = voice.speakingId === id;
                return (
                  <div key={id} className={`flex flex-wrap items-center gap-3 rounded-md border px-3 py-2 ${speaking ? 'border-accent-gold/60 bg-gold-500/10' : 'border-line-1 bg-bg-1/60'}`} data-testid={`queue-item-${id}`}>
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <Tag tone={PRIORITY_TONE[b.priority] ?? 'neutral'}>{PRIORITY_LABEL[b.priority] ?? b.priority}</Tag>
                      <Tag tone={TYPE_TONE[b.broadcast_type] ?? 'neutral'}>{TYPE_LABEL[b.broadcast_type] ?? b.broadcast_type}</Tag>
                      <Tag tone="outline">{MODE_LABEL[b.mode] ?? b.mode}</Tag>
                      <span className="min-w-0 flex-1 truncate text-ink-1" title={String(b.text ?? '')}>{b.text}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {String(b.mode ?? 'tts') !== 'text' ? <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<Volume2 size={13} />} disabled={speaking || availabilityQuery.isPending} onClick={() => playItem(b)}>{speaking ? '朗读中' : '朗读'}</RoleButton> : null}
                      <RoleButton minRole="analyst" size="sm" variant="ghost" onClick={() => markSpoken(b)} disabled={ackMut.isPending}>标记已读</RoleButton>
                      <RoleButton minRole="analyst" size="sm" variant="ghost" onClick={() => handleSuppress(b)}>抑制</RoleButton>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </SectionCard>

      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索播报内容 / UID…" className="w-56" />
          <Select aria-label="播报状态" className="w-28" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">全部状态</option>{STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</Select>
          <Select aria-label="优先级" className="w-28" value={priority} onChange={(e) => { setPriority(e.target.value); setPage(1); }}><option value="">全部级别</option>{PRIORITIES.map((p) => <option key={p} value={p}>{PRIORITY_LABEL[p]}</option>)}</Select>
          <Select aria-label="播报类型" className="w-32" value={btype} onChange={(e) => { setBtype(e.target.value); setPage(1); }}><option value="">全部类型</option>{TYPES.map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}</Select>
          <Select aria-label="播报方式" className="w-28" value={mode} onChange={(e) => { setMode(e.target.value); setPage(1); }}><option value="">全部方式</option>{MODES.map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}</Select>
          {(q || status || priority || btype || mode) ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setStatus(''); setPriority(''); setBtype(''); setMode(''); setPage(1); }}>重置筛选</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条播报</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            <RoleButton minRole="analyst" size="sm" icon={<Plus size={14} />} onClick={() => { setForm({ text: '', tts_text: '', priority: 'normal', mode: 'tts', broadcast_type: 'manual', ttl_seconds: '600' }); setFormError(null); setCreateOpen(true); }}>手动播报</RoleButton>
          </div>
        </div>
        <DataTable columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()} onRowClick={(r) => setSelected(r)}
          emptyTitle="暂无播报记录" emptyDescription="严重告警与事件的自动播报，以及手动创建的播报都会记录在这里。"
          emptyAction={<RoleButton minRole="analyst" size="sm" icon={<Plus size={14} />} onClick={() => { setForm({ text: '', tts_text: '', priority: 'normal', mode: 'tts', broadcast_type: 'manual', ttl_seconds: '600' }); setFormError(null); setCreateOpen(true); }}>手动播报</RoleButton>}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
        />
      </SectionCard>

      <Modal open={createOpen} onOpenChange={(o) => { if (!o) { setCreateOpen(false); setFormError(null); } }} title="手动播报" description="播报会立即进入实时队列；若命中静默时段且优先级未放行，将被自动抑制。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setCreateOpen(false)}>取消</Button><Button variant="primary" icon={<BellRing size={14} />} loading={createMut.isPending} onClick={() => { setFormError(null); createMut.mutate(); }}>提交播报</Button></>}>
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <Field label="播报正文" required hint="1–1000 字符；显示在播报列表与文字提示中">
            <Textarea rows={3} value={form.text} onChange={(e) => setForm((f) => ({ ...f, text: e.target.value }))} placeholder="例如：注意，检测到来自 203.0.113.66 的高危告警，请立即研判。" maxLength={1000} />
          </Field>
          <Field label="朗读文本（tts_text，可选）" hint="留空则朗读正文；建议改写为更适合语音播报的短句">
            <Textarea rows={2} value={form.tts_text} onChange={(e) => setForm((f) => ({ ...f, tts_text: e.target.value }))} placeholder="留空使用正文" maxLength={1000} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="优先级"><Select value={form.priority} onChange={(e) => setForm((f) => ({ ...f, priority: e.target.value }))}>{PRIORITIES.map((p) => <option key={p} value={p}>{PRIORITY_LABEL[p]}</option>)}</Select></Field>
            <Field label="播报方式"><Select value={form.mode} onChange={(e) => setForm((f) => ({ ...f, mode: e.target.value }))}>{MODES.map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}</Select></Field>
            <Field label="播报类型"><Select value={form.broadcast_type} onChange={(e) => setForm((f) => ({ ...f, broadcast_type: e.target.value }))}>{TYPES.map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}</Select></Field>
            <Field label="有效期（秒）" hint="10–86400"><Input type="number" value={form.ttl_seconds} onChange={(e) => setForm((f) => ({ ...f, ttl_seconds: e.target.value }))} /></Field>
          </div>
          <div className="text-[11px] text-ink-3">语音朗读使用浏览器内置 speechSynthesis（离线可用，不依赖外网）；提示音模式使用 Web Audio 播放双音提示。</div>
        </div>
      </Modal>

      <Drawer open={selected !== null} onOpenChange={(o) => { if (!o) setSelected(null); }} title={selected ? `播报详情 · ${selected.broadcast_uid ?? `#${selected.id}`}` : '播报详情'} description="播报内容、时间线与状态" size="lg"
        headerExtra={selected ? (
          <div className="flex items-center gap-1.5">
            {(selected.status === 'pending' || selected.status === 'queued') ? <RoleButton minRole="analyst" size="sm" variant="ghost" onClick={() => handleSuppress(selected)}>抑制</RoleButton> : null}
            <RoleButton minRole="analyst" size="sm" variant="secondary" icon={<RotateCcw size={13} />} loading={replayMut.isPending} onClick={() => replayMut.mutate(Number(selected.id))}>重播</RoleButton>
          </div>
        ) : undefined}>
        {selected ? (
          <div className="space-y-4">
            <DescriptionList items={detailItems} columns={2} />
            <div>
              <div className="mb-1.5 text-[12px] font-medium tracking-wide text-ink-1">播报正文</div>
              <div className="whitespace-pre-wrap rounded-md border border-line-1 bg-bg-0/50 p-3 text-body text-ink-1">{String(selected.text ?? '')}</div>
            </div>
            {selected.tts_text ? (
              <div>
                <div className="mb-1.5 text-[12px] font-medium tracking-wide text-ink-1">朗读文本</div>
                <div className="whitespace-pre-wrap rounded-md border border-line-1 bg-bg-0/50 p-3 text-body text-ink-2">{String(selected.tts_text)}</div>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      <Modal open={voiceModalOpen} onOpenChange={(o) => { if (!o) { stopPlayback(); setVoiceModalOpen(false); setSettingsTab('local'); } }} title="语音播报设置" description="默认使用浏览器本地语音；管理员可按需启用外部 TTS 服务，未配置或外部不可用时按策略降级。" size="lg"
        footer={<>{settingsTab === 'local' ? <Button variant="ghost" onClick={handleResetTts} data-testid="broadcast-local-voice-reset">恢复默认</Button> : null}<Button variant="primary" onClick={() => { stopPlayback(); setVoiceModalOpen(false); setSettingsTab('local'); }}>完成</Button></>}>
        <div className="space-y-4" data-testid="broadcast-local-voice-modal">
          <Tabs value={settingsTab} onValueChange={(v) => setSettingsTab(v === 'external' ? 'external' : 'local')}>
            <TabsList aria-label="语音播报设置分类">
              <TabsTrigger value="local" data-testid="tts-settings-tab-local">本地语音</TabsTrigger>
              <TabsTrigger value="external" data-testid="tts-settings-tab-external">外部 TTS 服务</TabsTrigger>
            </TabsList>
            <TabsContent value="local" className="space-y-4">
          <Banner tone="info">{externalConfigured ? '当前已选择外部 TTS 服务。此页签配置本机浏览器语音的回退偏好与播放音量；队列播报会将文本发送到已保存的外部服务。' : '当前为默认本地浏览器语音，无需配置 TTS 服务；音色来自操作系统或浏览器，播报文本仅在本地朗读，不会发送到外部语音服务。'}</Banner>
          {!localTts.supported ? <Banner tone="warn" data-testid="broadcast-local-voice-unsupported">当前浏览器不支持语音合成（speechSynthesis），自动朗读与试听已禁用；播报仍可手动标记已读。</Banner> : null}
          {localTts.supported && localTts.voices.length === 0 ? <Banner tone="warn" data-testid="broadcast-local-voice-no-voices">未检测到可用音色（浏览器语音列表为空）。部分系统需要安装语音包或稍后重试；试听暂不可用。</Banner> : null}
          {localTts.supported && localTts.voices.length > 0 && !localTts.hasChinese ? <Banner tone="warn" data-testid="broadcast-local-voice-no-zh">未检测到中文音色，将使用系统默认音色朗读，发音可能不准确。</Banner> : null}
          {!infoLoading && !ttsEnabled ? <Banner tone="warn" data-testid="broadcast-local-voice-feature-off">服务端 features.tts_enabled 当前为关闭：后端不会生成新的语音播报；此处偏好仅影响浏览器已收到播报条目的本地朗读。</Banner> : (
            <div className="text-[11px] text-ink-3">服务端 features.tts_enabled 控制是否生成语音播报；本地语音偏好保存在本浏览器（localStorage），不会同步到其它设备。</div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-line-1 bg-bg-1/50 px-3 py-2.5">
            <div className="min-w-0">
              <div className="text-body font-medium text-ink-1">自动语音播报</div>
              <div className="text-small text-ink-3">与顶栏语音开关同步；默认关闭（静音），开启后自动朗读队列中的语音/提示音播报。当前：{voiceOn ? '开启' : '关闭（默认静音）'}</div>
            </div>
            <Switch checked={voiceOn} disabled={!localTts.supported} onCheckedChange={(v) => { const next = v === true; setBroadcastMuted(!next); if (!next) stopPlayback(); }} data-testid="broadcast-local-voice-auto" aria-label="自动语音播报" />
          </div>
          <Field label="音色" hint="自动：优先 zh-CN/中文音色；列表来自浏览器 speechSynthesis.getVoices()">
            <Select value={localTts.prefs.voiceURI} disabled={!localTts.supported || localTts.voices.length === 0} onChange={(e) => localTts.setVoiceURI(e.target.value)} data-testid="broadcast-local-voice-select" aria-label="播报音色">
              <option value="">自动（优先中文音色）</option>
              {localTts.voices.map((v) => <option key={v.voiceURI} value={v.voiceURI}>{voiceLabel(v)}</option>)}
            </Select>
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="语速" hint={`${TTS_RATE_MIN}–${TTS_RATE_MAX}；紧急播报自动略快 5%`}>
              <Slider value={localTts.prefs.rate} min={TTS_RATE_MIN} max={TTS_RATE_MAX} step={0.05} disabled={!localTts.supported} onChange={localTts.setRate} aria-label="播报语速" data-testid="broadcast-local-voice-rate" />
              <div className="text-right font-mono text-[11px] text-ink-3">{localTts.prefs.rate.toFixed(2)}×</div>
            </Field>
            <Field label="音量" hint={`${Math.round(TTS_VOLUME_MIN * 100)}–${Math.round(TTS_VOLUME_MAX * 100)}%`}>
              <Slider value={localTts.prefs.volume} min={TTS_VOLUME_MIN} max={TTS_VOLUME_MAX} step={0.05} disabled={!localTts.supported} onChange={localTts.setVolume} aria-label="播报音量" data-testid="broadcast-local-voice-volume" />
              <div className="text-right font-mono text-[11px] text-ink-3">{Math.round(localTts.prefs.volume * 100)}%</div>
            </Field>
          </div>
          <div className="flex flex-wrap items-center gap-3 rounded-md border border-line-1 bg-bg-0/40 px-3 py-2.5">
            <Button variant="secondary" size="sm" icon={<Play size={13} />} disabled={!localTts.supported || localTts.voices.length === 0} onClick={handlePreview} data-testid="broadcast-local-voice-preview">试听</Button>
            <span className="text-small text-ink-3">示例：{TTS_PREVIEW_TEXT}</span>
          </div>
          {localTts.error ? <Banner tone="warn" onClose={localTts.clearError} data-testid="broadcast-local-voice-error">{localTts.error}</Banner> : null}
          <div className="text-[11px] text-ink-3">默认音色、语速 {DEFAULT_TTS_PREFS.rate.toFixed(1)}×、音量 {Math.round(DEFAULT_TTS_PREFS.volume * 100)}%；无头环境或没有音频输出设备时试听不发声，但偏好保存不受影响。</div>
            </TabsContent>
            <TabsContent value="external">
              <TtsServiceSettings canManage={isAdmin} availability={availabilityQuery.data} localVolume={localTts.prefs.volume} localVolumeDisabled={false} onLocalVolumeChange={localTts.setVolume} />
            </TabsContent>
          </Tabs>
        </div>
      </Modal>

      <Drawer open={quietOpen} onOpenChange={setQuietOpen} title="静默时段" description="静默时段内新创建的普通播报会被自动抑制；放行优先级不受静默限制。" size="lg"
        headerExtra={<Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={quietQ.isFetching} onClick={() => void quietQ.refetch()}>刷新配置</Button>}>
        <div className="space-y-4" data-testid="broadcast-quiet-hours-drawer">
          <Banner tone="info">
            静默时段只影响<b>新建播报</b>的判定：命中静默且优先级未被放行的播报会被标记为「已抑制」（reason=quiet_hours）；保存后立即对之后创建的播报生效，不会追溯修改已有队列。{isAdmin ? '' : '当前账号为只读，仅管理员可修改并保存。'}
          </Banner>
          {quietQ.isLoading ? (
            <div className="flex items-center gap-2 rounded-md border border-line-1 bg-bg-1/50 px-3 py-6 text-body text-ink-3" data-testid="broadcast-quiet-hours-loading"><Spinner size={16} /> 正在读取静默时段配置…</div>
          ) : quietQ.error ? (
            <OpsErrorBanner error={quietQ.error} title="静默时段配置加载失败" onRetry={() => void quietQ.refetch()} />
          ) : (
            <QuietHoursEditor value={quietValue} onSave={saveQuiet} readOnly={quietReadOnly} saving={quietSaving} testId="quiet-hours" />
          )}
        </div>
      </Drawer>

      <Modal open={suppressTarget !== null} onOpenChange={(o) => { if (!o) { setSuppressTarget(null); setSuppressReason(''); } }} title="抑制播报" description="抑制后该条播报不再朗读，状态变为已抑制。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setSuppressTarget(null)}>取消</Button><Button variant="danger" loading={suppressMut.isPending} onClick={() => suppressMut.mutate()}>确认抑制</Button></>}>
        <div className="space-y-3">
          {suppressTarget ? <p className="text-body text-ink-2">确定抑制播报「<span className="text-ink-1">{String(suppressTarget.text ?? '').slice(0, 60)}</span>」吗？</p> : null}
          <Field label="抑制原因（可选）"><Input value={suppressReason} onChange={(e) => setSuppressReason(e.target.value)} placeholder="例如：演练测试 / 重复播报" maxLength={200} /></Field>
        </div>
      </Modal>
    </div>
  );
}
