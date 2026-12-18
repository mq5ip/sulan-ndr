import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  CheckCircle2,
  Clock,
  CloudDownload,
  FileArchive,
  FileText,
  History,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { PageHeader } from '@/components/domain/PageHeader';
import { SectionCard } from '@/components/domain/SectionCard';
import {
  Banner,
  Button,
  ConfirmDialog,
  CopyButton,
  DataTable,
  DescriptionList,
  Modal,
  Progress,
  Skeleton,
  Tag,
  type DataTableColumn,
} from '@/components/ui';
import { useOpsRole } from '@/components/ops/common';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { ApiError, errorMessage } from '@/api/client';
import { systemOpsApi } from '@/api/ops/system';
import type {
  OfflineUpgradeJob,
  OfflineUpgradeLimits,
  OfflineUpgradeStatus,
  OfflineUpgradeSubmitResponse,
  OnlineUpgradeCheckResult,
  OnlineUpgradeStatus,
  OnlineUpgradeSubmitResponse,
} from '@/types/system';
import { formatBytes, formatDateTime } from '@/lib/format';
import { computeFileSha256, type Sha256Progress } from './sha256';
import {
  buildCliGuidance,
  describeOnlineUpgradeError,
  digestsMatch,
  errorDetailString,
  formatElapsed,
  isTerminalUpgradeStatus,
  mapOnlineUpgradeError,
  onlineSignatureMeta,
  onlineUpgradeReasonLabel,
  readShaFileText,
  resolveShaText,
  shaByLength,
  shortSha,
  upgradeReasonLabel,
  upgradeStatusMeta,
  validateZipFile,
} from './upgradeUtils';
import { useUpgradeJob } from './upgradePolling';

const PAGE_SIZE_OPTIONS = [10, 20, 50];
const STATUS_QUERY_KEY = ['ops', 'system', 'upgrade', 'status'] as const;
const JOBS_QUERY_KEY = ['ops', 'system', 'upgrade', 'jobs'] as const;
const ONLINE_STATUS_QUERY_KEY = ['ops', 'system', 'upgrade', 'online', 'status'] as const;
const DEFAULT_LIMITS: OfflineUpgradeLimits = {
  max_zip_bytes: 500 * 1024 * 1024,
  max_uncompressed_bytes: 2 * 1024 * 1024 * 1024,
  max_entries: 20000,
};

interface UpgradeSubmitPayload {
  file: File;
  sha256?: string;
  sha256File?: File;
}

interface ActiveRunMeta {
  jobId: string;
  startedAt: number;
  targetVersion?: string;
  targetBuild?: string;
  filename: string;
  size: number | null;
  sha256: string;
}

function editionText(edition: string | null | undefined): string {
  if (edition === 'release') return '正式版（release）';
  if (edition === 'standard') return '标准版（standard）';
  return edition || '—';
}

function joinVersion(version: string | null | undefined, build: string | null | undefined): string {
  const v = version || '—';
  const b = build && build !== version ? ' · 构建 ' + build : '';
  return v + b;
}

function describeSubmitError(err: unknown): string {
  if (err instanceof ApiError) {
    const code = err.code;
    const base = err.message || errorMessage(err, '提交升级作业失败');
    if (code === 'SHA256_MISMATCH') {
      return 'SHA256 校验不匹配：' + base + '。请核对升级包与校验和文件后重试（已选文件已保留）。';
    }
    if (code === 'VERSION_TOO_OLD') {
      return '不允许降级：' + base + '。请选择版本不低于当前系统的升级包。';
    }
    if (code === 'PACKAGE_INVALID') {
      return '升级包无效：' + base + '。请确认 ZIP 完整且包含合法的 RELEASE.json。';
    }
    if (code === 'UPGRADE_IN_PROGRESS') {
      const details = (err.details || {}) as Record<string, unknown>;
      const activeId = typeof details.active_job_id === 'string' ? details.active_job_id : '';
      return '已有升级作业正在进行中' + (activeId ? '（' + activeId + '）' : '') + '：' + base + '。请等待当前作业结束后再提交。';
    }
    if (code === 'OFFLINE_UPGRADE_UNSUPPORTED') {
      return '当前部署不支持站内离线升级：' + base + '。请参考下方不支持原因与 CLI 指引。';
    }
    if (code === 'PAYLOAD_TOO_LARGE') {
      return '升级包超过服务端大小限制：' + base + '。';
    }
    return base;
  }
  return errorMessage(err, '提交升级作业失败');
}

export default function UpgradePage() {
  useDocumentTitle('系统升级');
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();

  const [file, setFile] = useState<File | null>(null);
  const [shaInput, setShaInput] = useState('');
  const [shaFile, setShaFile] = useState<File | null>(null);
  const [shaFileText, setShaFileText] = useState('');
  const [shaFileError, setShaFileError] = useState<string | null>(null);
  const [computedSha, setComputedSha] = useState<string | null>(null);
  const [hashProgress, setHashProgress] = useState<Sha256Progress | null>(null);
  const [hashing, setHashing] = useState(false);
  const [hashError, setHashError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [trackedJobId, setTrackedJobId] = useState<string | null>(null);
  const [activeRun, setActiveRun] = useState<ActiveRunMeta | null>(null);
  const [detailJob, setDetailJob] = useState<OfflineUpgradeJob | null>(null);
  const [jobsPage, setJobsPage] = useState(1);
  const [jobsPageSize, setJobsPageSize] = useState(20);
  const [now, setNow] = useState(() => Date.now());

  const zipInputRef = useRef<HTMLInputElement>(null);
  const shaFileInputRef = useRef<HTMLInputElement>(null);

  const statusQ = useQuery({
    queryKey: STATUS_QUERY_KEY,
    queryFn: ({ signal }) => systemOpsApi.offlineUpgradeStatus({ signal }),
    staleTime: 10_000,
    refetchOnWindowFocus: true,
  });
  const status: OfflineUpgradeStatus | undefined = statusQ.data;
  const limits = status?.limits ?? DEFAULT_LIMITS;
  const supported = status?.supported === true;
  const activeJobFromStatus = status?.active_job ?? null;

  // ---- 在线自动升级（Gitee Releases） ----
  const onlineStatusQ = useQuery({
    queryKey: ONLINE_STATUS_QUERY_KEY,
    queryFn: ({ signal }) => systemOpsApi.onlineUpgradeStatus({ signal }),
    staleTime: 10_000,
    refetchOnWindowFocus: true,
  });
  const onlineStatus: OnlineUpgradeStatus | undefined = onlineStatusQ.data;
  const onlineAvailable = onlineStatus?.available === true;
  const [onlineChecking, setOnlineChecking] = useState(false);
  const [onlineCheckResult, setOnlineCheckResult] = useState<OnlineUpgradeCheckResult | null>(null);
  const [onlineCheckError, setOnlineCheckError] = useState<string | null>(null);
  const [onlineActionError, setOnlineActionError] = useState<string | null>(null);
  const onlineLastCheck: OnlineUpgradeCheckResult | null = onlineCheckResult ?? onlineStatus?.last_check ?? null;
  const onlineSignature = onlineLastCheck?.signature ?? onlineStatus?.signature ?? null;
  const onlineLatest = onlineLastCheck?.latest ?? onlineStatus?.latest ?? null;
  const onlineSelectedAsset = onlineLatest?.asset ?? onlineLatest?.assets?.[0] ?? null;
  const onlineUpdateAvailable = onlineLastCheck
    ? onlineLastCheck.ok === true && onlineLastCheck.update_available === true
    : onlineStatus?.update_available === true;
  const onlineCheckFailed = Boolean(onlineLastCheck && onlineLastCheck.ok === false);
  const onlineLastCheckAt = onlineLastCheck?.checked_at ?? onlineSignature?.checked_at ?? null;

  const fileError = useMemo(() => (file ? validateZipFile(file, limits) : null), [file, limits]);

  // 若刷新页面时有进行中的作业，自动接管并继续轮询
  useEffect(() => {
    if (!trackedJobId && activeJobFromStatus?.job_id) {
      setTrackedJobId(activeJobFromStatus.job_id);
    }
  }, [trackedJobId, activeJobFromStatus]);

  // 选择 ZIP 文件后用 Web Crypto / 分片增量算法计算 SHA256（不阻塞 UI，可取消）
  useEffect(() => {
    if (!file || fileError) {
      setComputedSha(null);
      setHashProgress(null);
      setHashing(false);
      setHashError(null);
      return undefined;
    }
    const controller = new AbortController();
    setComputedSha(null);
    setHashError(null);
    setHashing(true);
    setHashProgress({ loaded: 0, total: file.size, percent: 0 });
    computeFileSha256(file, {
      signal: controller.signal,
      onProgress: (p) => {
        if (!controller.signal.aborted) setHashProgress(p);
      },
    })
      .then((hex) => {
        if (controller.signal.aborted) return;
        setComputedSha(hex);
        setHashing(false);
        setHashProgress({ loaded: file.size, total: file.size, percent: 100 });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if ((err as { name?: string } | null)?.name === 'AbortError') return;
        setHashing(false);
        setHashError(errorMessage(err, '计算文件 SHA256 失败'));
      });
    return () => controller.abort();
  }, [file, fileError]);

  const parsedSha = useMemo(() => resolveShaText(shaInput, file?.name ?? ''), [shaInput, file]);
  const parsedShaFile = useMemo(
    () => (shaFile ? resolveShaText(shaFileText, file?.name ?? '') : null),
    [shaFile, shaFileText, file],
  );
  const useFileChecksum = !shaInput.trim() && Boolean(shaFile);
  const shaValidation = useFileChecksum ? parsedShaFile! : parsedSha;
  const shaError = useFileChecksum
    ? (shaFileError || parsedShaFile?.error || null)
    : (shaInput.trim() ? parsedSha.error : null);
  const expectedSha = shaValidation.digest;
  const hashMatches = computedSha && expectedSha ? digestsMatch(computedSha, expectedSha) : null;
  const shaBlocked = Boolean(expectedSha && hashMatches === false);

  const clearChecksumFile = useCallback(() => {
    setShaFile(null);
    setShaFileText('');
    setShaFileError(null);
    if (shaFileInputRef.current) shaFileInputRef.current.value = '';
  }, []);

  const clearSelection = useCallback(() => {
    setFile(null);
    setShaInput('');
    setShaFile(null);
    setShaFileText('');
    setShaFileError(null);
    setSubmitError(null);
    if (zipInputRef.current) zipInputRef.current.value = '';
    if (shaFileInputRef.current) shaFileInputRef.current.value = '';
  }, []);

  const onPickZip = (picked: File | null) => {
    setSubmitError(null);
    if (!picked) {
      setFile(null);
      return;
    }
    setFile(picked);
  };

  const onPickShaFile = async (picked: File | null) => {
    if (!picked) {
      clearChecksumFile();
      return;
    }
    setShaFileError(null);
    setSubmitError(null);
    try {
      const result = await readShaFileText(picked);
      if (result.error || result.text === null) {
        setShaFile(null);
        setShaFileText('');
        setShaFileError(result.error || '读取校验和文件失败');
        return;
      }
      setShaFile(picked);
      setShaFileText(result.text);
    } catch (err) {
      setShaFile(null);
      setShaFileText('');
      setShaFileError(errorMessage(err, '读取校验和文件失败'));
    }
  };

  const handleSubmitSuccess = useCallback(
    (res: OfflineUpgradeSubmitResponse) => {
      setSubmitError(null);
      setTrackedJobId(res.job_id);
      setActiveRun({
        jobId: res.job_id,
        startedAt: Date.now(),
        targetVersion: res.package?.version,
        targetBuild: res.package?.build,
        filename: res.package?.filename || file?.name || '升级包',
        size: file?.size ?? null,
        sha256: res.package?.sha256 || computedSha || '',
      });
      clearSelection();
      setJobsPage(1);
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: JOBS_QUERY_KEY });
    },
    [file, computedSha, clearSelection, qc],
  );

  const handleSubmitError = useCallback(
    (err: unknown) => {
      setSubmitError(describeSubmitError(err));
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: JOBS_QUERY_KEY });
    },
    [qc],
  );

  const submitAction = useConfirmedAction<[UpgradeSubmitPayload], OfflineUpgradeSubmitResponse>({
    action: 'system.offline_upgrade',
    target: 'system',
    purpose: 'ui:system.offline_upgrade',
    execute: (args, token) => {
      const payload = args[0];
      return systemOpsApi.submitOfflineUpgrade(
        payload.file,
        { sha256: payload.sha256, sha256File: payload.sha256File },
        token ?? undefined,
      );
    },
    successMessage: (res) => '升级作业已提交：' + (res.job_id || '已排队'),
    onSuccess: handleSubmitSuccess,
    onError: handleSubmitError,
  });

  const handleOnlineCheck = useCallback(async () => {
    if (onlineChecking) return;
    setOnlineChecking(true);
    setOnlineCheckError(null);
    setOnlineActionError(null);
    try {
      const res = await systemOpsApi.onlineUpgradeCheck({});
      setOnlineCheckResult(res ?? null);
      void qc.invalidateQueries({ queryKey: ONLINE_STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
    } catch (err) {
      setOnlineCheckError(describeOnlineUpgradeError(err, 'check'));
    } finally {
      setOnlineChecking(false);
    }
  }, [onlineChecking, qc]);

  const handleOnlineSubmitSuccess = useCallback(
    (res: OnlineUpgradeSubmitResponse) => {
      setOnlineActionError(null);
      setOnlineCheckResult(null);
      const pkg = res.package ?? null;
      setTrackedJobId(res.job_id);
      setActiveRun({
        jobId: res.job_id,
        startedAt: Date.now(),
        targetVersion: pkg?.version ?? onlineLatest?.version ?? undefined,
        targetBuild: pkg?.build ?? onlineLatest?.build ?? undefined,
        filename: pkg?.filename || onlineSelectedAsset?.name || '在线升级包',
        size: pkg ? null : (onlineSelectedAsset?.size ?? null),
        sha256: pkg?.sha256 || onlineSelectedAsset?.sha256 || '',
      });
      setJobsPage(1);
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: JOBS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: ONLINE_STATUS_QUERY_KEY });
    },
    [qc, onlineLatest, onlineSelectedAsset],
  );

  const handleOnlineSubmitError = useCallback(
    (err: unknown) => {
      setOnlineActionError(describeOnlineUpgradeError(err, 'upgrade'));
      if (err instanceof ApiError && err.code === 'UPGRADE_IN_PROGRESS') {
        const activeId = errorDetailString(err, 'active_job_id');
        if (activeId) setTrackedJobId(activeId);
      }
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: ONLINE_STATUS_QUERY_KEY });
    },
    [qc],
  );

  const onlineSubmitAction = useConfirmedAction<[], OnlineUpgradeSubmitResponse>({
    action: 'system.online_upgrade',
    target: 'system',
    purpose: 'ui:system.online_upgrade',
    execute: async (_args, token) => {
      try {
        return await systemOpsApi.onlineUpgradeSubmit(token ?? undefined);
      } catch (err) {
        throw mapOnlineUpgradeError(err, 'upgrade');
      }
    },
    successMessage: (res) => '在线升级作业已提交：' + (res.job_id || '已排队'),
    onSuccess: handleOnlineSubmitSuccess,
    onError: handleOnlineSubmitError,
  });

  const shownJobId = trackedJobId ?? activeJobFromStatus?.job_id ?? null;

  const onTerminal = useCallback(
    (job: OfflineUpgradeJob) => {
      setJobsPage(1);
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: JOBS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: ['public', 'version'] });
      void qc.invalidateQueries({ queryKey: ['public', 'health'] });
      if (job && job.job_id) {
        // 保留结束时间用于已用时长展示
        setNow(Date.now());
      }
    },
    [qc],
  );

  const onRecovered = useCallback(
    (_job: OfflineUpgradeJob) => {
      void qc.invalidateQueries({ queryKey: STATUS_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: JOBS_QUERY_KEY });
    },
    [qc],
  );

  const poller = useUpgradeJob(shownJobId, {
    enabled: Boolean(shownJobId),
    onTerminal,
    onRecovered,
  });

  const job: OfflineUpgradeJob | null =
    poller.job ??
    (activeJobFromStatus && activeJobFromStatus.job_id === shownJobId ? activeJobFromStatus : null);
  const jobMeta = job ? upgradeStatusMeta(job.status) : null;
  const jobTerminal = job ? isTerminalUpgradeStatus(job.status, job.terminal) : false;
  const jobActive = Boolean(job && !jobTerminal) || (Boolean(shownJobId) && !job && !poller.restartTimedOut && !poller.error);
  const runMeta = activeRun && activeRun.jobId === shownJobId ? activeRun : null;

  // 1s 时钟，驱动已用时长与重启等待时间
  useEffect(() => {
    if (!shownJobId) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [shownJobId]);

  const elapsedStart = useMemo(() => {
    if (runMeta) return runMeta.startedAt;
    if (job?.created_at) {
      const t = Date.parse(job.created_at);
      if (Number.isFinite(t)) return t;
    }
    return null;
  }, [runMeta, job?.created_at]);
  const elapsedEnd = job?.finished_at
    ? Date.parse(job.finished_at) || undefined
    : jobTerminal
      ? now
      : job
        ? now
        : undefined;
  const elapsedText = elapsedStart ? formatElapsed(elapsedStart, elapsedEnd, now) : '—';

  const jobsQ = useQuery({
    queryKey: [...JOBS_QUERY_KEY, jobsPage, jobsPageSize],
    queryFn: ({ signal }) => systemOpsApi.offlineUpgradeJobs({ page: jobsPage, page_size: jobsPageSize }, { signal }),
    enabled: isAdmin,
    retry: false,
  });

  const refreshAll = () => {
    void statusQ.refetch();
    void onlineStatusQ.refetch();
    if (isAdmin) void jobsQ.refetch();
  };

  const hasOtherActiveJob = Boolean(
    activeJobFromStatus?.job_id && (!shownJobId || activeJobFromStatus.job_id !== shownJobId) && activeJobFromStatus.active !== false,
  );

  const blockedReason = (() => {
    if (!isAdmin) return '仅管理员可上传并执行离线整机升级。';
    if (!supported) return '当前部署不支持站内离线升级，请使用 CLI 指引。';
    if (submitAction.running || submitAction.confirming) return '正在提交升级作业…';
    if (hasOtherActiveJob) return '已有一个升级作业进行中，请等待其结束后再提交新的升级包。';
    if (!file) return '请先选择要上传的 .zip 升级包。';
    if (fileError) return fileError;
    if (hashing) return '正在计算升级包 SHA256，请稍候…';
    if (shaError) return shaError;
    if (submitError) return null;
    if (shaBlocked) return 'SHA256 校验不匹配，请核对升级包或校验和文件；确认匹配后才能提交。';
    return null;
  })();

  const canSubmit =
    isAdmin &&
    supported &&
    Boolean(file) &&
    !fileError &&
    !hashing &&
    !hashError &&
    !shaError &&
    !shaBlocked &&
    !hasOtherActiveJob &&
    !submitAction.running &&
    !submitAction.confirming;

  const onSubmit = () => {
    if (!file || !canSubmit) return;
    setSubmitError(null);
    const payload: UpgradeSubmitPayload = {
      file,
      sha256: expectedSha ?? undefined,
      sha256File: !expectedSha && shaFile ? shaFile : undefined,
    };
    void submitAction.run(payload);
  };

  const cli = status ? buildCliGuidance(status) : null;
  const current = status?.current;

  // ---- 在线升级展示派生值（空值安全，不伪造数据） ----
  const onlineCurrent = onlineStatus?.current ?? current ?? null;
  const onlineSource = onlineStatus?.source ?? onlineLastCheck?.source ?? null;
  const onlineSig = onlineSignatureMeta(onlineSignature);
  const onlineActiveJob = status?.active_job ?? onlineStatus?.active_job ?? null;
  const onlineBlockedByActiveJob = Boolean(onlineActiveJob && onlineActiveJob.active !== false);
  const onlineBusy = onlineSubmitAction.running || onlineSubmitAction.confirming;
  const onlineReleaseNotes = (() => {
    const notes = onlineLatest?.release_notes ?? onlineLatest?.body;
    return typeof notes === 'string' && notes.trim() ? notes.trim() : null;
  })();
  const onlineManifestSummary = onlineLatest
    ? [
        'product=' + (onlineLatest.product || '—'),
        'version=' + (onlineLatest.version || '—'),
        'build=' + (onlineLatest.build || '—'),
        'edition=' + (onlineLatest.edition || '—'),
        '资产=' + (Array.isArray(onlineLatest.assets) ? onlineLatest.assets.length : onlineSelectedAsset ? 1 : 0) + ' 个',
      ].join(' · ')
    : null;
  const onlineUpgradeBlockedNote = (() => {
    if (!isAdmin) return null;
    if (onlineSubmitAction.running || onlineSubmitAction.confirming) return '正在提交在线升级…';
    if (!onlineAvailable) {
      const reason = onlineStatus?.reason ? '：' + onlineUpgradeReasonLabel(onlineStatus.reason) : '';
      return '在线升级当前不可用' + reason + '。';
    }
    if (onlineBlockedByActiveJob) return '已有升级作业正在进行中，请等待其结束后再操作。';
    if (onlineCheckFailed) return '更新检查未通过，请先处理上方提示后重新检查。';
    if (!onlineUpdateAvailable) return onlineLastCheck?.ok === true ? '当前已是最新版本，无需升级。' : '请先点击「检查更新」确认有可用新版本。';
    return null;
  })();
  const canOnlineUpgrade =
    isAdmin &&
    onlineAvailable &&
    onlineUpdateAvailable &&
    !onlineCheckFailed &&
    !onlineBlockedByActiveJob &&
    !onlineSubmitAction.running &&
    !onlineSubmitAction.confirming;
  const onOnlineUpgrade = () => {
    if (!canOnlineUpgrade) return;
    setOnlineActionError(null);
    void onlineSubmitAction.run();
  };

  const historyColumns: DataTableColumn<OfflineUpgradeJob>[] = [
    {
      id: 'status',
      header: '状态',
      cell: (row) => {
        const meta = upgradeStatusMeta(row.status);
        return (
          <span className="inline-flex flex-col gap-0.5">
            <Tag tone={meta.tone}>{meta.label}</Tag>
            {row.stage ? <span className="font-mono text-caption text-ink-4">{row.stage}</span> : null}
          </span>
        );
      },
    },
    {
      id: 'target',
      header: '目标版本',
      cell: (row) =>
        row.target ? (
          <span className="font-mono text-small text-ink-1">{joinVersion(row.target.version, row.target.build)}</span>
        ) : (
          <span className="text-ink-4">—</span>
        ),
    },
    {
      id: 'current',
      header: '原版本',
      cell: (row) =>
        row.current ? (
          <span className="font-mono text-small text-ink-2">{joinVersion(row.current.version, row.current.build)}</span>
        ) : (
          <span className="text-ink-4">—</span>
        ),
    },
    {
      id: 'created_at',
      header: '开始时间',
      cell: (row) => <span className="whitespace-nowrap text-small">{formatDateTime(row.created_at)}</span>,
    },
    {
      id: 'finished_at',
      header: '结束时间',
      cell: (row) => <span className="whitespace-nowrap text-small">{formatDateTime(row.finished_at)}</span>,
    },
    {
      id: 'filename',
      header: '升级包',
      cell: (row) => (
        <span className="block max-w-[220px] truncate font-mono text-small text-ink-2" title={row.filename}>
          {row.filename || '—'}
        </span>
      ),
    },
    {
      id: 'zip_sha256',
      header: 'SHA256',
      cell: (row) => (
        <span className="font-mono text-small text-ink-3" title={row.zip_sha256 || ''}>
          {row.zip_sha256 ? shortSha(row.zip_sha256, 8, 6) : '—'}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '操作',
      align: 'right',
      cell: (row) => (
        <Button
          size="sm"
          variant="secondary"
          data-testid={'upgrade-history-detail-' + row.job_id}
          onClick={() => setDetailJob(row)}
        >
          详情
        </Button>
      ),
    },
  ];

  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="upgrade-page">
      <PageHeader
        icon={<ArrowUpCircle size={20} aria-hidden />}
        title="系统升级"
        breadcrumb={[{ label: '平台运维' }, { label: '系统升级' }]}
        description="在当前系统内完成离线或在线整机升级：从 Gitee Releases 检查更新（Ed25519 签名校验）或上传官方升级包 ZIP，服务端校验后由 root 升级助手原子替换，失败自动回滚。"
        meta={
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>
              当前版本：<span className="font-mono text-ink-2">v{current?.version ?? '—'}</span>
            </span>
            <span>
              构建：<span className="font-mono text-ink-2">{current?.build ?? '—'}</span>
            </span>
            <span>
              版本类型：<span className="text-ink-2">{editionText(current?.edition)}</span>
            </span>
            {current?.arch ? (
              <span>
                架构：<span className="font-mono text-ink-2">{current.arch}</span>
              </span>
            ) : null}
            {status?.deployment ? (
              <span>
                部署形态：<span className="font-mono text-ink-2">{status.deployment}</span>
              </span>
            ) : null}
          </span>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={refreshAll}
              loading={statusQ.isFetching}
              data-testid="upgrade-refresh-status"
            >
              <RefreshCw size={13} aria-hidden />
              刷新状态
            </Button>
            <Link
              to="/system"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-2 bg-bg-2 px-2.5 text-small text-ink-2 transition-colors hover:border-line-3 hover:text-ink-1"
            >
              返回系统设置
            </Link>
            <Link
              to="/about"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-2 bg-bg-2 px-2.5 text-small text-ink-2 transition-colors hover:border-line-3 hover:text-ink-1"
            >
              关于与版本
            </Link>
          </>
        }
      />

      {statusQ.isError ? (
        <div data-testid="upgrade-status-error">
          <Banner tone={status ? 'warn' : 'danger'} title={status ? '刷新升级状态失败，已保留上次结果' : '无法读取离线升级状态'}>
            <div className="flex flex-wrap items-center gap-2">
              <span>{errorMessage(statusQ.error, '请求升级状态接口失败')}</span>
              <Button size="sm" variant="secondary" onClick={() => void statusQ.refetch()} loading={statusQ.isFetching}>
                重试
              </Button>
            </div>
          </Banner>
        </div>
      ) : null}

      {statusQ.isLoading && !status ? (
        <SectionCard title="升级状态" loading loadingRows={4}>
          <span />
        </SectionCard>
      ) : null}

      <SectionCard
        data-testid="online-upgrade-section"
        title={
          <span className="inline-flex items-center gap-2">
            <CloudDownload size={16} className="text-cyan-400" aria-hidden />
            在线升级
            <span className="font-normal text-small text-ink-3">Gitee Releases</span>
          </span>
        }
        description="从 Gitee Releases 检查并下载官方正式版升级包：先校验 Ed25519 分离签名与更新清单，再校验 SHA-256、版本与架构；复用升级作业队列与失败自动回滚。"
        actions={isAdmin ? <Tag tone="cyan">管理员</Tag> : <Tag tone="warn">需管理员</Tag>}
      >
        {onlineStatusQ.isLoading && !onlineStatus ? (
          <div className="flex flex-col gap-2" data-testid="online-upgrade-loading">
            <Skeleton className="h-4 w-48" />
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-2 w-2/3" />
          </div>
        ) : (
          <div className="flex min-w-0 flex-col gap-4" data-testid="online-upgrade-content">
            {onlineStatusQ.isError ? (
              <div data-testid="online-status-error">
                <Banner
                  tone={onlineStatus ? 'warn' : 'danger'}
                  title={onlineStatus ? '刷新在线升级状态失败，已保留上次结果' : '无法读取在线升级状态'}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span>{errorMessage(onlineStatusQ.error, '请求在线升级状态接口失败')}</span>
                    <Button size="sm" variant="secondary" onClick={() => void onlineStatusQ.refetch()} loading={onlineStatusQ.isFetching}>
                      重试
                    </Button>
                  </div>
                </Banner>
              </div>
            ) : null}
            {onlineStatus ? (
              <div className="flex min-w-0 flex-col gap-4">
                {!onlineAvailable ? (
                  <div data-testid="online-upgrade-unavailable">
                    <Banner tone="warn" title="在线升级当前不可用">
                      <div className="flex min-w-0 flex-col gap-1">
                        <span>
                          原因：<span className="text-ink-1">{onlineUpgradeReasonLabel(onlineStatus.reason)}</span>
                          {onlineStatus.reason ? (
                            <span className="ml-2 font-mono text-caption text-ink-4">{onlineStatus.reason}</span>
                          ) : null}
                        </span>
                        {onlineStatus.guidance ? <span>{onlineStatus.guidance}</span> : null}
                        {onlineStatus.reason === 'public_key_unavailable' ? (
                          <span>
                            在线升级按 fail-closed 设计：需由发布方在本机放入受信 Ed25519 公钥 trusted_release_key.pub 并重启后端后才会启用；当前不会发起任何联网请求。
                          </span>
                        ) : null}
                      </div>
                    </Banner>
                  </div>
                ) : null}

                <DescriptionList
                  columns={2}
                  items={[
                    {
                      label: '当前版本',
                      value: joinVersion(onlineCurrent?.version, onlineCurrent?.build),
                      mono: true,
                    },
                    {
                      label: '版本类型 / 架构',
                      value: [editionText(onlineCurrent?.edition), onlineCurrent?.arch || '—'].join(' · '),
                    },
                    {
                      label: '更新源（Gitee Releases）',
                      value: (
                        <span className="flex min-w-0 flex-col gap-1">
                          <span className="break-all font-mono text-small text-ink-1" data-testid="online-source-url">
                            {onlineSource?.url || '—'}
                          </span>
                          <span className="flex flex-wrap items-center gap-1.5">
                            {onlineSource?.repository ? (
                              <span className="font-mono text-caption text-ink-3">{onlineSource.repository}</span>
                            ) : null}
                            {onlineSource?.default === true ? <Tag tone="neutral">默认源</Tag> : null}
                            {onlineSource?.override === true ? <Tag tone="warn">环境变量覆盖</Tag> : null}
                          </span>
                        </span>
                      ),
                      span: 'full',
                    },
                    {
                      label: '上次检查时间',
                      value: onlineLastCheckAt ? formatDateTime(onlineLastCheckAt) : '尚未检查',
                    },
                    {
                      label: '签名校验状态',
                      value: (
                        <span className="flex flex-wrap items-center gap-1.5" data-testid="online-signature-status">
                          <Tag tone={onlineSig.tone}>{onlineSig.label}</Tag>
                          <span className="font-mono text-caption text-ink-4">
                            {onlineSignature?.algorithm || 'ed25519'}
                            {onlineSignature?.key_configured === false ? ' · 未配置公钥' : ''}
                          </span>
                          {onlineSignature?.key_fingerprint ? (
                            <span className="font-mono text-caption text-ink-4" title={onlineSignature.key_fingerprint}>
                              指纹 {shortSha(onlineSignature.key_fingerprint, 10, 8)}
                            </span>
                          ) : null}
                        </span>
                      ),
                    },
                  ]}
                />
                {onlineSignature?.message ? (
                  <p className="break-words text-small text-ink-3" data-testid="online-signature-message">
                    {onlineSignature.message}
                  </p>
                ) : null}

                {onlineCheckFailed ? (
                  <div data-testid="online-check-failure" role="alert">
                    <Banner tone={onlineSig.ok ? 'warn' : 'danger'} title="更新检查未通过">
                      <div className="flex min-w-0 flex-col gap-1">
                        <span>
                          {onlineUpgradeReasonLabel(onlineLastCheck?.reason)}
                          {onlineLastCheck?.reason ? (
                            <span className="ml-2 font-mono text-caption text-ink-4">{onlineLastCheck.reason}</span>
                          ) : null}
                        </span>
                        {onlineLastCheck?.message ? (
                          <span className="break-words">{onlineLastCheck.message}</span>
                        ) : null}
                      </div>
                    </Banner>
                  </div>
                ) : null}
                {onlineCheckError ? (
                  <div data-testid="online-check-error" role="alert">
                    <Banner tone="danger" title="检查更新失败">
                      <div className="flex flex-wrap items-center gap-2">
                        <span>{onlineCheckError}</span>
                        {isAdmin ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => void handleOnlineCheck()}
                            loading={onlineChecking}
                            data-testid="online-check-retry"
                          >
                            重试检查
                          </Button>
                        ) : null}
                      </div>
                    </Banner>
                  </div>
                ) : null}
                {!onlineCheckFailed && !onlineLastCheck ? (
                  <p className="text-small text-ink-3" data-testid="online-not-checked">
                    尚未检查更新。{isAdmin ? '点击「检查更新」从 Gitee Releases 获取最新版本与签名清单。' : '请等待管理员检查更新。'}
                  </p>
                ) : null}
                {!onlineCheckFailed && onlineUpdateAvailable && onlineLatest ? (
                  <div data-testid="online-update-available" role="status">
                    <Banner tone="info" title={'发现新版本 v' + (onlineLatest.version || '—')}>
                      <div className="flex min-w-0 flex-col gap-1">
                        <span>
                          目标版本：<span className="font-mono text-ink-1">{joinVersion(onlineLatest.version, onlineLatest.build)}</span>
                          {' · '}版本类型：{editionText(onlineLatest.edition)}
                        </span>
                        {onlineLatest.tag ? (
                          <span>
                            发布标签：<span className="font-mono text-ink-1">{onlineLatest.tag}</span>
                          </span>
                        ) : null}
                        <span data-testid="online-release-notes">
                          发布说明：{onlineReleaseNotes || '更新源未提供发布说明（仅提供签名清单与发布资产）。'}
                        </span>
                      </div>
                    </Banner>
                  </div>
                ) : null}
                {!onlineCheckFailed && onlineLastCheck?.ok === true && !onlineUpdateAvailable ? (
                  <div data-testid="online-up-to-date" role="status">
                    <Banner tone="info" title="当前已是最新版本">
                      更新源中未发现高于当前版本 v{onlineCurrent?.version ?? '—'} 的正式版发布包，无需升级。
                    </Banner>
                  </div>
                ) : null}

                {onlineLatest ? (
                  <div className="flex min-w-0 flex-col gap-2" data-testid="online-latest-detail">
                    <h3 className="flex items-center gap-1.5 text-body font-medium text-ink-1">
                      <ShieldCheck size={14} className="text-cyan-400" aria-hidden />
                      最新发布与签名清单
                    </h3>
                    <DescriptionList
                      columns={2}
                      items={[
                        {
                          label: '最新版本',
                          value: joinVersion(onlineLatest.version, onlineLatest.build),
                          mono: true,
                        },
                        {
                          label: '版本类型 / 产品',
                          value: [editionText(onlineLatest.edition), onlineLatest.product || '—'].join(' · '),
                        },
                        {
                          label: '清单摘要（受 Ed25519 签名保护）',
                          value: <span className="break-all font-mono text-small">{onlineManifestSummary || '—'}</span>,
                          span: 'full',
                        },
                        {
                          label: '升级包资产',
                          value: onlineSelectedAsset ? (
                            <span className="flex min-w-0 flex-col gap-1">
                              <span className="break-all font-mono text-small text-ink-1" data-testid="online-asset-name">
                                {onlineSelectedAsset.name || '—'}
                              </span>
                              <span className="text-caption text-ink-3">
                                架构 {onlineSelectedAsset.arch || '—'} · 大小{' '}
                                {typeof onlineSelectedAsset.size === 'number' ? formatBytes(onlineSelectedAsset.size) : '—'}
                              </span>
                              {onlineSelectedAsset.sha256 ? (
                                <span
                                  className="break-all font-mono text-caption text-ink-3"
                                  title={onlineSelectedAsset.sha256}
                                >
                                  SHA-256 {onlineSelectedAsset.sha256}
                                </span>
                              ) : null}
                            </span>
                          ) : (
                            <span className="text-ink-4">—</span>
                          ),
                          span: 'full',
                        },
                      ]}
                    />
                  </div>
                ) : null}

                {onlineActionError ? (
                  <div data-testid="online-upgrade-error" role="alert">
                    <Banner tone="danger" title="在线升级提交失败">
                      <div className="flex flex-wrap items-center gap-2">
                        <span>{onlineActionError}</span>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => void onlineStatusQ.refetch()}
                          loading={onlineStatusQ.isFetching}
                        >
                          刷新在线升级状态
                        </Button>
                      </div>
                    </Banner>
                  </div>
                ) : null}

                {isAdmin ? (
                  <div className="flex flex-wrap items-center gap-2" data-testid="online-upgrade-actions">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => void handleOnlineCheck()}
                      loading={onlineChecking}
                      disabled={onlineBusy}
                      data-testid="online-upgrade-check-btn"
                    >
                      <RefreshCw size={13} aria-hidden />
                      检查更新
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={onOnlineUpgrade}
                      loading={onlineSubmitAction.running || onlineSubmitAction.confirming}
                      disabled={!canOnlineUpgrade}
                      data-testid="online-upgrade-now-btn"
                    >
                      <CloudDownload size={13} aria-hidden />
                      立即升级
                    </Button>
                    {onlineUpgradeBlockedNote ? (
                      <span className="text-caption text-ink-3" data-testid="online-upgrade-blocked-note">
                        {onlineUpgradeBlockedNote}
                      </span>
                    ) : null}
                  </div>
                ) : (
                  <div data-testid="online-upgrade-admin-required">
                    <Banner tone="readonly" title="当前账号无在线升级权限">
                      仅管理员可检查更新并执行在线升级。你仍可查看当前版本、更新源与签名校验状态；所有写请求仍由服务端按管理员权限校验并拦截。
                    </Banner>
                  </div>
                )}
              </div>
            ) : null}
          </div>
        )}
      </SectionCard>

      {status ? (
        <>
          {!supported ? (
            <section
              className="flex min-w-0 flex-col gap-4 rounded-md border border-line-1 bg-bg-2 p-4"
              data-testid="upgrade-unsupported"
              aria-label="当前部署不支持站内离线升级"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <h2 className="flex items-center gap-2 text-h2 font-medium text-ink-1">
                    <ShieldAlert size={18} className="text-warn" aria-hidden />
                    当前部署不支持站内离线整机升级
                  </h2>
                  <p className="mt-1 text-small text-ink-3">
                    原因：<span className="text-ink-1">{upgradeReasonLabel(status.reason)}</span>
                    {status.reason ? <span className="ml-2 font-mono text-caption text-ink-4">{status.reason}</span> : null}
                  </p>
                </div>
                <Tag tone="warn">仅 CLI 升级</Tag>
              </div>
              <Banner tone="warn" title="为何不能在此页面上传">
                <span data-testid="upgrade-unsupported-guidance">
                  {status.guidance ||
                    '站内离线升级仅支持 Linux 上通过官方安装包部署的系统，且需要 root 离线升级助手处于运行状态；当前环境不满足条件，服务端会拒绝上传（409 OFFLINE_UPGRADE_UNSUPPORTED）。'}
                </span>
              </Banner>
              {cli ? (
                <div className="flex min-w-0 flex-col gap-2" data-testid="upgrade-cli-guidance">
                  <h3 className="flex items-center gap-1.5 text-body font-medium text-ink-1">
                    <Terminal size={14} className="text-cyan-400" aria-hidden />
                    {cli.title}
                  </h3>
                  <ol className="list-decimal space-y-1 pl-5 text-small text-ink-2">
                    {cli.steps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ol>
                  <div className="relative min-w-0 rounded-md border border-line-1 bg-bg-0">
                    <div className="absolute right-2 top-2 z-10">
                      <CopyButton text={cli.commands.join('\n')} label="复制 CLI 升级命令" />
                    </div>
                    <pre
                      className="tj-scroll max-w-full overflow-x-auto p-3 pr-12 font-mono text-small leading-6 text-ink-2"
                      data-testid="upgrade-cli-commands"
                    >
                      {cli.commands.join('\n')}
                    </pre>
                  </div>
                  <p className="text-caption text-ink-3">
                    请在目标服务器以 root 身份执行上述命令；升级包与 CLI 使用的官方离线升级包格式一致。CLI 升级同样校验版本、架构、SHA256 并支持失败自动回滚。
                  </p>
                  <p className="text-caption text-ink-3">
                    说明：Windows 本地部署、容器部署、未通过安装包部署或升级助手未安装/未运行时，站内升级不可用；本站内上传入口已禁用，不会发送任何升级请求。
                  </p>
                </div>
              ) : null}
              <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
                <Tag tone="neutral">当前版本 {joinVersion(current?.version, current?.build)}</Tag>
                {current?.arch ? <Tag tone="neutral">架构 {current.arch}</Tag> : null}
                {status.deployment ? <Tag tone="neutral">部署形态 {status.deployment}</Tag> : null}
              </div>
            </section>
          ) : null}

          {supported ? (
            <>
              {hasOtherActiveJob ? (
                <div data-testid="upgrade-active-job-note">
                  <Banner tone="warn" title="已有升级作业正在进行中">
                    作业 {activeJobFromStatus?.job_id} 尚未结束，请等待其完成后再提交新的升级包。下方「升级作业」区域会显示进度。
                  </Banner>
                </div>
              ) : null}

              <SectionCard
                title="上传离线升级包"
                description="仅管理员可提交；服务端会重新校验版本、架构、解压限制与 SHA256，客户端哈希仅用于提交前预检。"
                actions={
                  isAdmin ? <Tag tone="cyan">管理员</Tag> : <Tag tone="warn">需管理员</Tag>
                }
              >
                {!isAdmin ? (
                  <div data-testid="upgrade-admin-required">
                    <Banner tone="readonly" title="当前账号无升级权限">
                      仅管理员可上传并执行离线整机升级。你仍可查看当前版本、部署状态、进行中的作业与 CLI 指引；如需升级请联系管理员。
                    </Banner>
                  </div>
                ) : (
                  <div className="flex min-w-0 flex-col gap-4" data-testid="upgrade-upload-form">
                    <div className="flex flex-col gap-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label htmlFor="upgrade-zip-input" className="text-small font-medium text-ink-1">
                          升级包 ZIP <span className="text-cinnabar-400">*</span>
                        </label>
                        <span className="text-caption text-ink-3">
                          单个 ZIP ≤ {formatBytes(limits.max_zip_bytes)} · 解压后 ≤ {formatBytes(limits.max_uncompressed_bytes)} · 最多 {limits.max_entries} 个条目
                        </span>
                      </div>
                      <input
                        id="upgrade-zip-input"
                        ref={zipInputRef}
                        type="file"
                        accept=".zip,application/zip"
                        className="sr-only"
                        data-testid="upgrade-zip-input"
                        onChange={(e) => {
                          const picked = e.target.files?.[0] ?? null;
                          e.currentTarget.value = '';
                          onPickZip(picked);
                        }}
                      />
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => zipInputRef.current?.click()}
                          data-testid="upgrade-pick-zip"
                        >
                          <Upload size={13} aria-hidden />
                          {file ? '更换升级包' : '选择 ZIP 升级包'}
                        </Button>
                        {file ? (
                          <>
                            <span
                              className="inline-flex min-w-0 items-center gap-1.5 rounded border border-line-1 bg-bg-3 px-2 py-1 font-mono text-small text-ink-1"
                              data-testid="upgrade-file-info"
                              title={file.name}
                            >
                              <FileArchive size={13} className="shrink-0 text-cyan-400" aria-hidden />
                              <span className="max-w-[320px] truncate">{file.name}</span>
                              <span className="shrink-0 text-ink-3">{formatBytes(file.size)}</span>
                            </span>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={clearSelection}
                              disabled={submitAction.running || submitAction.confirming}
                              data-testid="upgrade-clear-file"
                            >
                              清除
                            </Button>
                          </>
                        ) : (
                          <span className="text-small text-ink-3">尚未选择升级包</span>
                        )}
                      </div>
                      {fileError ? (
                        <div data-testid="upgrade-file-error" role="alert" className="text-small text-cinnabar-400">
                          {fileError}
                        </div>
                      ) : null}
                    </div>

                    {file && !fileError ? (
                      <div className="flex min-w-0 flex-col gap-1.5 rounded-md border border-line-1 bg-bg-1 p-3" data-testid="upgrade-hash-block">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 text-small font-medium text-ink-1">
                            <CheckCircle2 size={14} className="text-cyan-400" aria-hidden />
                            升级包 SHA256（浏览器本地计算，仅预检）
                          </span>
                          {computedSha ? <CopyButton text={computedSha} label="复制实际 SHA256" /> : null}
                        </div>
                        {hashing ? (
                          <div className="flex flex-col gap-1.5" data-testid="upgrade-hash-progress">
                            <span className="text-small text-ink-3">
                              正在计算 SHA256… {hashProgress?.percent ?? 0}%（{formatBytes(hashProgress?.loaded ?? 0)} / {formatBytes(file.size)}）
                            </span>
                            <Progress value={hashProgress?.percent ?? 0} tone="cyan" />
                            <span className="text-caption text-ink-4">大文件将分片计算并让出主线程，可继续操作页面；计算完成前无法提交。</span>
                          </div>
                        ) : null}
                        {!hashing && computedSha ? (
                          <code
                            className="block break-all rounded bg-bg-0 px-2 py-1 font-mono text-small text-ink-2"
                            data-testid="upgrade-computed-sha"
                          >
                            {computedSha}
                          </code>
                        ) : null}
                        {!hashing && hashError ? (
                          <div role="alert" className="text-small text-cinnabar-400" data-testid="upgrade-hash-error">
                            无法在浏览器计算 SHA256：{hashError}。你仍可提交升级包，由服务端计算并校验。
                          </div>
                        ) : null}
                      </div>
                    ) : null}

                    <div className="grid min-w-0 gap-4 md:grid-cols-2">
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <label htmlFor="upgrade-sha-input" className="text-small font-medium text-ink-1">
                          期望 SHA256（可选）
                        </label>
                        <textarea
                          id="upgrade-sha-input"
                          className="tj-scroll min-h-[76px] w-full resize-y rounded-md border border-line-2 bg-bg-1 px-2.5 py-2 font-mono text-small text-ink-1 placeholder:text-ink-4 focus:border-cyan-500 focus:outline-none"
                          placeholder="粘贴 64 位 SHA256，或选择 .sha256 / SHA256SUMS 文件"
                          spellCheck={false}
                          value={shaInput}
                          onChange={(e) => {
                            setShaInput(e.target.value);
                            setSubmitError(null);
                            if (shaFile) clearChecksumFile();
                          }}
                          data-testid="upgrade-sha-input"
                          aria-invalid={Boolean(!useFileChecksum && shaError)}
                          aria-describedby="upgrade-sha-help"
                        />
                        <p id="upgrade-sha-help" className="text-caption text-ink-3">
                          可留空：服务端仍会计算并校验升级包 SHA256；提供后可提前发现下载损坏或包不匹配。
                        </p>
                      </div>
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <label htmlFor="upgrade-sha-file-input" className="text-small font-medium text-ink-1">
                          或上传校验和文件（.sha256 / SHA256SUMS）
                        </label>
                        <input
                          id="upgrade-sha-file-input"
                          ref={shaFileInputRef}
                          type="file"
                          accept=".sha256,.txt,text/plain"
                          className="sr-only"
                          data-testid="upgrade-sha-file-input"
                          onChange={(e) => {
                            const picked = e.target.files?.[0] ?? null;
                            e.currentTarget.value = '';
                            void onPickShaFile(picked);
                          }}
                        />
                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => shaFileInputRef.current?.click()}
                            data-testid="upgrade-pick-sha-file"
                          >
                            <FileText size={13} aria-hidden />
                            选择校验和文件
                          </Button>
                          {shaFile ? (
                            <>
                              <span
                                className="max-w-[240px] truncate rounded border border-line-1 bg-bg-3 px-2 py-1 font-mono text-small text-ink-1"
                                data-testid="upgrade-sha-file-info"
                                title={shaFile.name}
                              >
                                {shaFile.name}
                              </span>
                              <Button variant="ghost" size="sm" onClick={clearChecksumFile} data-testid="upgrade-clear-sha-file">
                                清除校验文件
                              </Button>
                            </>
                          ) : (
                            <span className="text-small text-ink-3">未选择校验和文件</span>
                          )}
                        </div>
                        <p className="text-caption text-ink-3">
                          单行 64 位十六进制，或 sha256sum 格式多行（自动按升级包文件名匹配）；校验和文件 ≤ 256 KiB。
                        </p>
                      </div>
                    </div>

                    <div className="flex min-w-0 flex-col gap-2" data-testid="upgrade-sha-status" aria-live="polite">
                      {shaError ? (
                        <div role="alert" className="text-small text-cinnabar-400" data-testid="upgrade-sha-error">
                          {shaError}
                        </div>
                      ) : null}
                      {!shaError && expectedSha ? (
                        <div className="flex flex-wrap items-center gap-2 text-small" data-testid="upgrade-sha-match">
                          <span className="text-ink-3">期望 SHA256：</span>
                          <code className="break-all font-mono text-small text-ink-2">{expectedSha}</code>
                          {computedSha && hashMatches === true ? (
                            <Tag tone="ok">校验值匹配{useFileChecksum ? '（来自校验和文件）' : '（手动输入）'}</Tag>
                          ) : null}
                          {computedSha && hashMatches === false ? (
                            <Tag tone="cinnabar">校验值不匹配</Tag>
                          ) : null}
                          {hashing ? <Tag tone="warn">等待本地哈希完成…</Tag> : null}
                        </div>
                      ) : null}
                      {!shaError && !expectedSha && !shaInput.trim() && !shaFile ? (
                        <p className="text-small text-ink-3" data-testid="upgrade-sha-empty">
                          未提供期望 SHA256：提交后由服务端计算并校验；建议提供以提前确认升级包完整。
                        </p>
                      ) : null}
                      {shaBlocked ? (
                        <div role="alert" className="text-small text-cinnabar-400" data-testid="upgrade-sha-mismatch-note">
                          浏览器计算的 SHA256 与提供的期望值不一致。请重新下载升级包或核对校验和文件；校验匹配前不会提交升级请求。
                        </div>
                      ) : null}
                      {!shaError && !shaBlocked && expectedSha && (hashMatches === true || !file) ? (
                        <p className="text-caption text-ink-3" data-testid="upgrade-sha-note">
                          前端匹配仅用于提交前预检，不替代服务端 SHA256 校验；最终以服务端校验与升级日志为准。
                        </p>
                      ) : null}
                    </div>

                    {submitError ? (
                      <div role="alert" data-testid="upgrade-submit-error">
                        <Banner tone="danger" title="提交升级作业失败">
                          {submitError}
                        </Banner>
                      </div>
                    ) : null}

                    {submitAction.error && !submitError && !submitAction.open ? (
                      <div role="alert" data-testid="upgrade-submit-error">
                        <Banner tone="danger" title="提交升级作业失败">
                          {submitAction.error}
                        </Banner>
                      </div>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="primary"
                        onClick={onSubmit}
                        loading={submitAction.running || submitAction.confirming}
                        disabled={!canSubmit}
                        data-testid="upgrade-submit-btn"
                      >
                        <ArrowUpCircle size={15} aria-hidden />
                        提交升级包
                      </Button>
                      <span className="text-caption text-ink-3">
                        提交前会要求二次确认；已选文件与校验值失败后保留，可修正后重试。
                      </span>
                    </div>
                    {blockedReason && file ? (
                      <p className="text-small text-warn" data-testid="upgrade-submit-blocked-note">
                        {blockedReason}
                      </p>
                    ) : null}
                  </div>
                )}
              </SectionCard>
            </>
          ) : null}

          {shownJobId ? (
            <SectionCard
              data-testid="upgrade-progress-card"
              title={
                <span className="inline-flex items-center gap-2">
                  <Clock size={16} className="text-cyan-400" aria-hidden />
                  升级作业
                  <span className="font-mono text-small font-normal text-ink-3">{shownJobId}</span>
                </span>
              }
              description={
                jobActive
                  ? '正在跟踪升级作业进度；活跃期间每 2 秒轮询一次，页面隐藏时暂停。请勿关闭或刷新页面。'
                  : '作业已进入终态，轮询已停止；升级历史中仍可查看详情与日志摘要。'
              }
              actions={
                jobTerminal ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setTrackedJobId(null);
                      setActiveRun(null);
                    }}
                    data-testid="upgrade-dismiss-result"
                  >
                    关闭结果
                  </Button>
                ) : null
              }
            >
              <div className="flex min-w-0 flex-col gap-4" aria-live="polite">
                {poller.restarting ? (
                  <div data-testid="upgrade-restart-banner" role="status">
                    <Banner tone="warn" title="服务正在重启，等待恢复后继续…">
                      <div className="flex flex-col gap-1">
                        <span>
                          升级助手正在重启 NDR 服务，轮询暂时失败（第 {poller.failureCount} 次）；将按指数退避自动重试
                          {poller.failureCount > 0
                            ? '（下次等待 ' + Math.round(Math.min(2000 * 2 ** Math.min(poller.failureCount - 1, 4), 30000) / 1000) + ' 秒）'
                            : ''}
                          ，最多等待约 10 分钟。
                        </span>
                        <span>
                          已等待：{poller.restartSince ? formatElapsed(poller.restartSince, now, now) : '—'} · 恢复后将自动刷新作业终态、状态与版本信息。
                        </span>
                      </div>
                    </Banner>
                  </div>
                ) : null}
                {poller.restartTimedOut ? (
                  <div role="alert" data-testid="upgrade-restart-timeout">
                    <Banner tone="danger" title="服务重启等待超时">
                      <div className="flex flex-wrap items-center gap-2">
                        <span>
                          已超过 10 分钟未恢复响应，自动重试已停止。请检查 NDR 服务状态（系统设置 → 服务管理 / 主机监控）后再手动重试。
                        </span>
                        <Button size="sm" variant="secondary" onClick={poller.retry} data-testid="upgrade-poll-retry">
                          <RotateCcw size={12} aria-hidden />
                          重试轮询
                        </Button>
                      </div>
                    </Banner>
                  </div>
                ) : null}
                {poller.error && !poller.restarting && !poller.restartTimedOut ? (
                  <div role="alert" data-testid="upgrade-poll-error">
                    <Banner tone="danger" title="读取升级作业进度失败">
                      <div className="flex flex-wrap items-center gap-2">
                        <span>{errorMessage(poller.error, '轮询作业详情失败')}</span>
                        <Button size="sm" variant="secondary" onClick={poller.retry} data-testid="upgrade-poll-retry">
                          重试轮询
                        </Button>
                      </div>
                    </Banner>
                  </div>
                ) : null}

                {!job && !poller.error ? (
                  <div className="flex flex-col gap-2" data-testid="upgrade-job-loading">
                    <Skeleton className="h-4 w-40" />
                    <Skeleton className="h-2 w-full" />
                    <Skeleton className="h-4 w-2/3" />
                  </div>
                ) : null}

                {job ? (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      {jobMeta ? <span data-testid="upgrade-job-status" className="inline-flex"><Tag tone={jobMeta.tone}>{jobMeta.label}</Tag></span> : null}
                      <span className="font-mono text-small text-ink-3" data-testid="upgrade-job-stage">
                        阶段：{job.stage || '—'}
                      </span>
                      <span className="text-small text-ink-3">进度 {Math.max(0, Math.min(100, Number(job.progress) || 0))}%</span>
                      {job.message ? <span className="text-small text-ink-2">{job.message}</span> : null}
                    </div>
                    <Progress
                      value={Math.max(0, Math.min(100, Number(job.progress) || 0))}
                      tone={jobMeta?.progressTone ?? 'cyan'}
                      size="md"
                    />

                    {jobTerminal && job.status === 'succeeded' ? (
                      <div
                        className="flex min-w-0 flex-col gap-2 rounded-md border p-3"
                        style={{
                          borderColor: 'color-mix(in srgb, var(--tj-ok) 40%, transparent)',
                          background: 'color-mix(in srgb, var(--tj-ok) 10%, transparent)',
                        }}
                        role="status"
                        data-testid="upgrade-result-succeeded"
                      >
                        <div className="flex items-center gap-2 text-h2 font-medium text-ink-1">
                          <CheckCircle2 size={18} className="text-ok" aria-hidden />
                          升级成功，系统已切换到新版本
                        </div>
                        <p className="text-small text-ink-2">
                          目标版本：<span className="font-mono text-ink-1">{joinVersion(job.target?.version, job.target?.build)}</span>
                          {' '}（原版本 {joinVersion(job.current?.version, job.current?.build)}）。
                        </p>
                        <p className="text-small text-ink-2">
                          请刷新页面（必要时重新登录）以加载新版本前端资源；刷新后可在「关于」页面确认运行版本。
                        </p>
                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => window.location.reload()}
                            data-testid="upgrade-reload-btn"
                          >
                            <RefreshCw size={13} aria-hidden />
                            刷新页面
                          </Button>
                          <Link
                            to="/about"
                            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-2 bg-bg-2 px-2.5 text-small text-ink-2 transition-colors hover:border-line-3 hover:text-ink-1"
                          >
                            前往关于页
                          </Link>
                        </div>
                      </div>
                    ) : null}

                    {jobTerminal && job.status === 'failed' ? (
                      <div role="alert" data-testid="upgrade-result-failed" className="flex flex-col gap-2">
                        <Banner tone="danger" title="升级失败">
                          <div className="flex flex-col gap-1">
                            <span className="break-words">{job.error || job.message || '升级助手执行失败，请查看日志摘要与系统服务状态。'}</span>
                            <span>系统已保留/恢复至原版本 {joinVersion(job.current?.version, job.current?.build)}；可参考下方日志与 CLI 指引排查后重试。</span>
                          </div>
                        </Banner>
                      </div>
                    ) : null}

                    {jobTerminal && job.status === 'rolled_back' ? (
                      <div role="alert" data-testid="upgrade-result-rolled_back" className="flex flex-col gap-2">
                        <Banner tone="warn" title="升级失败，已自动回滚">
                          <div className="flex flex-col gap-1">
                            <span className="break-words">
                              {job.error || job.message || '升级过程中止，升级助手已自动回滚到原版本。'}
                            </span>
                            <span>已回滚至原版本 {joinVersion(job.current?.version, job.current?.build)}；请查看日志摘要定位原因后重试。</span>
                          </div>
                        </Banner>
                      </div>
                    ) : null}

                    <DescriptionList
                      columns={3}
                      items={[
                        { label: '作业 ID', value: job.job_id, mono: true, copyable: true },
                        {
                          label: '状态 / 阶段',
                          value: (jobMeta?.label ?? job.status) + (job.stage ? ' · ' + job.stage : ''),
                        },
                        { label: '进度', value: String(Math.max(0, Math.min(100, Number(job.progress) || 0))) + '%' },
                        { label: '升级包', value: job.filename || runMeta?.filename || '—', mono: true },
                        {
                          label: '升级包大小',
                          value: runMeta?.size != null ? formatBytes(runMeta.size) : '—',
                        },
                        {
                          label: '升级包 SHA256',
                          value: job.zip_sha256 ? (
                            <span className="break-all" title={job.zip_sha256}>{shortSha(job.zip_sha256, 12, 8)}</span>
                          ) : (
                            runMeta?.sha256 ? <span className="break-all">{runMeta.sha256}</span> : '—'
                          ),
                          mono: true,
                          copyable: Boolean(job.zip_sha256),
                        },
                        {
                          label: '原版本 → 目标版本',
                          value: (
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono">{joinVersion(job.current?.version, job.current?.build)}</span>
                              <ArrowRight size={12} className="text-ink-4" aria-hidden />
                              <span className="font-mono">
                                {joinVersion(job.target?.version ?? runMeta?.targetVersion, job.target?.build ?? runMeta?.targetBuild)}
                              </span>
                            </span>
                          ),
                        },
                        {
                          label: '版本类型 / 架构',
                          value: job.target?.edition || job.target?.arch
                            ? [job.target?.edition ? editionText(job.target.edition) : null, job.target?.arch || null]
                                .filter(Boolean)
                                .join(' · ')
                            : '—',
                        },
                        { label: '开始时间', value: formatDateTime(job.created_at || (runMeta ? new Date(runMeta.startedAt).toISOString() : null)) },
                        { label: '已用时间', value: elapsedText, mono: true },
                        { label: '结束时间', value: formatDateTime(job.finished_at) },
                        {
                          label: '退出码 / 回滚备份',
                          value:
                            [job.exit_code != null ? 'exit=' + job.exit_code : null, job.backup_name ? '备份 ' + job.backup_name : null]
                              .filter(Boolean)
                              .join(' · ') || '—',
                          mono: true,
                        },
                      ]}
                    />

                    {job.error && job.status !== 'failed' && job.status !== 'rolled_back' ? (
                      <div role="alert" className="text-small text-cinnabar-400">
                        {job.error}
                      </div>
                    ) : null}

                    {jobActive ? (
                      <p className="text-small text-ink-3">
                        作业仍在执行：活跃期间每 2 秒自动刷新；服务重启时会自动等待恢复；升级完成后会在此显示结果与日志摘要。
                      </p>
                    ) : null}

                    {isAdmin && jobTerminal ? (
                      <details className="rounded-md border border-line-1 bg-bg-1 p-3" data-testid="upgrade-log-details">
                        <summary className="cursor-pointer select-none text-small font-medium text-ink-2 hover:text-ink-1">
                          查看升级日志摘要（管理员）{Array.isArray(job.log_tail) && job.log_tail.length > 0 ? ' · ' + job.log_tail.length + ' 行' : ''}
                        </summary>
                        {Array.isArray(job.log_tail) && job.log_tail.length > 0 ? (
                          <pre
                            className="tj-scroll mt-2 max-h-[280px] max-w-full overflow-auto rounded bg-bg-0 p-2 font-mono text-caption leading-5 text-ink-2"
                            data-testid="upgrade-log-tail"
                          >
                            {job.log_tail.join('\n')}
                          </pre>
                        ) : (
                          <p className="mt-2 text-small text-ink-3" data-testid="upgrade-log-empty">
                            暂无日志摘要（作业可能尚未结束或助手未返回日志）。
                          </p>
                        )}
                      </details>
                    ) : null}
                  </>
                ) : null}
              </div>
            </SectionCard>
          ) : null}

          {supported ? (
            <SectionCard
              title="升级前检查"
              description="升级助手执行前会再次校验以下限制；升级失败会自动回滚并保留备份。"
              actions={
                <Tag tone={statusQ.isFetching ? 'warn' : 'neutral'}>
                  {statusQ.isFetching ? '正在刷新…' : '状态已同步'}
                </Tag>
              }
            >
              <DescriptionList
                columns={2}
                items={[
                  { label: '当前版本', value: joinVersion(current?.version, current?.build), mono: true },
                  { label: '版本类型 / 架构', value: [editionText(current?.edition), current?.arch || '—'].join(' · ') },
                  {
                    label: '升级包限制',
                    value:
                      'ZIP ≤ ' + formatBytes(limits.max_zip_bytes) +
                      ' · 解压后 ≤ ' + formatBytes(limits.max_uncompressed_bytes) +
                      ' · 最多 ' + limits.max_entries + ' 个条目',
                  },
                  {
                    label: '站内升级支持状态',
                    value: (
                      <span className="flex flex-wrap items-center gap-1.5">
                        <Tag tone={supported ? 'ok' : 'warn'}>{supported ? '支持站内离线升级' : '仅 CLI 升级'}</Tag>
                        {status.deployment ? <span className="font-mono text-small text-ink-3">{status.deployment}</span> : null}
                      </span>
                    ),
                  },
                  {
                    label: '升级流程',
                    value: '提交升级包 → 服务端校验 → 旧服务在线并行备份与准备新版本 → 短停切换/数据库迁移/重启 → 健康检查 → 成功确认或失败自动回滚',
                    span: 'full',
                  },
                ]}
              />
              {status.guidance ? (
                <p className="mt-3 text-small text-ink-3" data-testid="upgrade-status-guidance">
                  {status.guidance}
                </p>
              ) : null}
            </SectionCard>
          ) : null}

          {isAdmin ? (
            <SectionCard
              title={
                <span className="inline-flex items-center gap-2">
                  <History size={16} className="text-cyan-400" aria-hidden />
                  升级历史
                </span>
              }
              description="最近离线升级作业记录（管理员可见）；点击详情查看阶段、版本、校验值与日志摘要。"
              actions={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void jobsQ.refetch()}
                  loading={jobsQ.isFetching}
                  data-testid="upgrade-jobs-refresh"
                >
                  <RefreshCw size={13} aria-hidden />
                  刷新历史
                </Button>
              }
              padding="sm"
            >
              <DataTable<OfflineUpgradeJob>
                columns={historyColumns}
                data={jobsQ.data?.items ?? []}
                rowKey={(row) => row.job_id}
                loading={jobsQ.isLoading}
                error={jobsQ.isError ? errorMessage(jobsQ.error, '升级历史加载失败') : null}
                onRetry={() => void jobsQ.refetch()}
                emptyTitle="暂无升级历史"
                emptyDescription="提交离线升级包后，升级作业会记录在此处。"
                serverPagination={{
                  page: jobsPage,
                  pageSize: jobsPageSize,
                  total: jobsQ.data?.total ?? 0,
                  onPageChange: (p) => setJobsPage(p),
                  onPageSizeChange: (size) => {
                    setJobsPageSize(size);
                    setJobsPage(1);
                  },
                }}
                pageSizes={PAGE_SIZE_OPTIONS}
                density="compact"
                bare
              />
            </SectionCard>
          ) : null}
        </>
      ) : null}

      <ConfirmDialog
        open={submitAction.open}
        onOpenChange={(next) => {
          if (!next) submitAction.cancel();
        }}
        title="确认执行离线整机升级？"
        target={
          submitAction.pendingArgs?.[0]
            ? (submitAction.pendingArgs[0].file.name || '升级包') +
              (submitAction.pendingArgs[0].sha256 ? ' · SHA256 ' + shortSha(submitAction.pendingArgs[0].sha256, 8, 6) : '')
            : undefined
        }
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>系统将进入升级流程：备份与新版本准备在旧服务在线时并行完成，随后服务短暂停止并重启，采集、告警与页面访问可能短暂中断。</li>
            <li>升级助手会先创建当前版本备份；若备份或准备工作失败，旧服务保持运行；若切换、迁移或启动失败，将自动回滚到原版本。</li>
            <li>升级期间请不要重复提交或关闭相关终端；提交后会进入进度跟踪并可查看日志摘要。</li>
            <li>服务端会再次校验升级包版本、架构、大小与 SHA256；客户端预检不替代服务端校验。</li>
          </ul>
        }
        confirmLabel="确认升级"
        cancelLabel="取消"
        tone="danger"
        loading={submitAction.confirming || submitAction.issuing}
        error={submitAction.error}
        onConfirm={() => void submitAction.confirm()}
      >
        <div className="flex flex-col gap-2 text-small text-ink-2" data-testid="upgrade-confirm-body">
          {submitAction.issuing ? <span>正在申请确认令牌…</span> : null}
          {submitAction.token ? (
            <span>
              确认令牌有效，剩余 <span className="font-mono text-ink-1">{submitAction.remainingSeconds}</span> 秒；点击「确认升级」后携带令牌重试同一升级包。
            </span>
          ) : null}
          {submitAction.expired ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-warn">确认令牌已过期，请重新获取后再确认。</span>
              <Button size="sm" variant="secondary" onClick={() => void submitAction.reissue()} loading={submitAction.issuing}>
                重新获取确认令牌
              </Button>
            </div>
          ) : null}
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={onlineSubmitAction.open}
        onOpenChange={(next) => {
          if (!next) onlineSubmitAction.cancel();
        }}
        title="确认执行在线自动升级？"
        target={
          onlineLatest
            ? '版本 ' +
              joinVersion(onlineLatest.version, onlineLatest.build) +
              (onlineLatest.tag ? ' · ' + onlineLatest.tag : '')
            : 'Gitee Releases 在线升级'
        }
        impact={
          <ul className="list-disc space-y-1 pl-4">
            <li>将从更新源实时复查版本、校验 Ed25519 发布清单签名，并下载匹配当前架构的正式版升级包。</li>
            <li>下载后会核对清单 SHA-256、大小、版本、构建号、架构与产品名；任何校验失败都会拒绝升级并清理临时文件。</li>
            <li>提交后，root 升级助手会在旧服务在线时并行完成备份与新版本准备，再短停切换、迁移、重启并做健康检查；切换或启动失败会自动回滚到原版本。</li>
            <li>升级期间服务仅短暂中断，请不要重复提交或关闭页面；提交后会进入进度跟踪。</li>
          </ul>
        }
        confirmLabel="确认升级"
        cancelLabel="取消"
        tone="danger"
        loading={onlineSubmitAction.confirming || onlineSubmitAction.issuing}
        error={onlineSubmitAction.error}
        onConfirm={() => void onlineSubmitAction.confirm()}
      >
        <div className="flex flex-col gap-2 text-small text-ink-2" data-testid="online-upgrade-confirm-body">
          {onlineSubmitAction.issuing ? <span>正在申请确认令牌…</span> : null}
          {onlineSubmitAction.token ? (
            <span>
              确认令牌有效，剩余 <span className="font-mono text-ink-1">{onlineSubmitAction.remainingSeconds}</span> 秒；点击「确认升级」后携带令牌提交在线升级（action=system.online_upgrade）。
            </span>
          ) : null}
          {onlineSubmitAction.expired ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-warn">确认令牌已过期，请重新获取后再确认。</span>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void onlineSubmitAction.reissue()}
                loading={onlineSubmitAction.issuing}
              >
                重新获取确认令牌
              </Button>
            </div>
          ) : null}
        </div>
      </ConfirmDialog>

      <Modal
        open={Boolean(detailJob)}
        onOpenChange={(next) => {
          if (!next) setDetailJob(null);
        }}
        title="升级作业详情"
        description={detailJob ? detailJob.job_id : undefined}
        size="lg"
        footer={
          <Button variant="secondary" onClick={() => setDetailJob(null)}>
            关闭
          </Button>
        }
      >
        {detailJob ? (
          <div className="flex min-w-0 flex-col gap-4" data-testid="upgrade-history-detail">
            <div className="flex flex-wrap items-center gap-2">
              <Tag tone={upgradeStatusMeta(detailJob.status).tone}>{upgradeStatusMeta(detailJob.status).label}</Tag>
              <span className="font-mono text-small text-ink-3">{detailJob.stage || '—'}</span>
              <span className="text-small text-ink-3">{detailJob.progress != null ? String(detailJob.progress) + '%' : '—'}</span>
              {detailJob.message ? <span className="text-small text-ink-2">{detailJob.message}</span> : null}
            </div>
            <DescriptionList
              columns={2}
              items={[
                { label: '作业 ID', value: detailJob.job_id, mono: true, copyable: true },
                { label: '状态', value: upgradeStatusMeta(detailJob.status).label },
                { label: '升级包', value: detailJob.filename || '—', mono: true },
                {
                  label: '升级包 SHA256',
                  value: detailJob.zip_sha256 || '—',
                  mono: true,
                  copyable: Boolean(detailJob.zip_sha256),
                  span: 'full',
                },
                {
                  label: '原版本 → 目标版本',
                  value:
                    joinVersion(detailJob.current?.version, detailJob.current?.build) +
                    ' → ' +
                    (detailJob.target
                      ? joinVersion(detailJob.target.version, detailJob.target.build)
                      : '—'),
                },
                {
                  label: '版本类型 / 架构',
                  value:
                    detailJob.target && (detailJob.target.edition || detailJob.target.arch)
                      ? [detailJob.target.edition ? editionText(detailJob.target.edition) : null, detailJob.target.arch || null]
                          .filter(Boolean)
                          .join(' · ')
                      : '—',
                },
                { label: '开始时间', value: formatDateTime(detailJob.created_at) },
                { label: '结束时间', value: formatDateTime(detailJob.finished_at) },
                { label: '已用时间', value: formatElapsed(detailJob.created_at, detailJob.finished_at || undefined, Date.now()) || '—', mono: true },
                { label: '退出码 / 回滚备份', value: [detailJob.exit_code != null ? 'exit=' + detailJob.exit_code : null, detailJob.backup_name || null].filter(Boolean).join(' · ') || '—', mono: true },
                { label: '错误信息', value: detailJob.error || '—', span: 'full' },
              ]}
            />
            {Array.isArray(detailJob.log_tail) && detailJob.log_tail.length > 0 ? (
              <div className="flex flex-col gap-1">
                <span className="text-small font-medium text-ink-1">日志摘要（{detailJob.log_tail.length} 行）</span>
                <pre className="tj-scroll max-h-[300px] max-w-full overflow-auto rounded-md border border-line-1 bg-bg-0 p-2 font-mono text-caption leading-5 text-ink-2">
                  {detailJob.log_tail.join('\n')}
                </pre>
              </div>
            ) : (
              <p className="text-small text-ink-3">暂无日志摘要。</p>
            )}
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
