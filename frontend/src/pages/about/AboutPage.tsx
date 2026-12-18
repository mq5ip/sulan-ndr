import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Activity, ArrowUpCircle, Cpu, Database, HardDrive, Info, RefreshCw, ShieldCheck } from 'lucide-react';
import { PageHeader } from '@/components/domain/PageHeader';
import { SectionCard } from '@/components/domain/SectionCard';
import { StatCard } from '@/components/domain/StatCard';
import { DescriptionList } from '@/components/ui/DescriptionList';
import { Banner } from '@/components/ui/Banner';
import { Button } from '@/components/ui/Button';
import { Tag, SimBadge } from '@/components/ui/Tag';
import { Skeleton } from '@/components/ui/Skeleton';
import { CompassMark } from '@/components/BrandMark';
import { APP_INTRO, APP_NAME, APP_NAME_EN, APP_SUBTITLE, APP_TAGLINE, APP_VERSION } from '@/lib/version';
import { RUNTIME_VERSION_KEY, useRuntimeVersion } from '@/components/RuntimeVersion';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { systemApi } from '@/api/system';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatUptime } from '@/lib/format';
import type { SystemFeatures, SystemInfo, VersionInfo } from '@/types/api';
import { useEdition, editionLabel } from '@/lib/edition';

interface FeatureRow {
  key: keyof SystemFeatures;
  label: string;
  hint: string;
}

const FEATURE_ROWS: FeatureRow[] = [
  { key: 'demo_mode', label: '演示模式', hint: '合成 / 模拟数据' },
  { key: 'real_capture', label: '真实流量采集', hint: '旁路镜像抓包' },
  { key: 'simulated_capture', label: '模拟采集', hint: '无抓包权限时降级' },
  { key: 'live_response', label: '真实响应执行', hint: '防火墙 / 主机联动' },
  { key: 'host_ops', label: '主机运维操作', hint: '重启 / 网络配置' },
  { key: 'raw_socket', label: '原始套接字', hint: 'IP 分片重组' },
  { key: 'ai_remote', label: '远端 AI 模型', hint: '外部 / 私有化大模型' },
  { key: 'ai_enabled', label: 'AI 研判', hint: '不可用时自动降级' },
  { key: 'tts_enabled', label: '服务端语音合成', hint: 'TTS（前端语音由浏览器承担）' },
  { key: 'notifications_enabled', label: '通知渠道', hint: 'Webhook / 邮件等' },
  { key: 'offline_signature_upgrade', label: '离线特征库升级', hint: '导入 / 导出 / 激活 / 回滚' },
  { key: 'sandbox_dynamic', label: '沙箱动态分析', hint: '默认仅静态分析' },
  { key: 'tls_cert_parse', label: 'TLS 证书解析', hint: 'X.509 证书主题 / 颁发者 / 指纹' },
  { key: 'tls_decrypt', label: 'TLS 密钥解密', hint: 'NSS key-log 会话密钥，仅内存分析' },
  { key: 'ssh_cli', label: 'SSH CLI 适配器', hint: '国产防火墙命令行联动能力' },
];

const CAPABILITIES = [
  '旁路镜像全流量采集与深度解析',
  '多引擎威胁检测（IDS / AV / 情报 / 异常 / 沙箱 / 自定义）',
  '事件关联与攻击链还原',
  '全流量回溯与 PCAP 取证',
  '响应处置与国产防火墙联动',
  '资产与日志融合分析',
  'TLS 证书解析与 key-log 会话密钥解密（仅内存明文，不落盘）',
  'AI 研判（可降级，建议永不自动执行）',
  '告警播报（浏览器语音）',
  '分布式探针部署',
  '一键部署与特征库自动升级',
];

function FeatureState({ value }: { value: boolean }) {
  return value ? <Tag tone="cyan">开启</Tag> : <Tag tone="neutral">关闭</Tag>;
}

/** 关于页：版本、运行能力与平台信息（读取 /version 与 /system/info）。 */
export default function AboutPage() {
  const navigate = useNavigate();
  useDocumentTitle('关于');
  const { edition, isRelease } = useEdition();
  const runtime = useRuntimeVersion();
  const versionQuery = runtime.query;
  const infoQuery = useQuery<SystemInfo>({
    queryKey: ['about', 'info'],
    queryFn: () => systemApi.info(),
    staleTime: 60_000,
    retry: 1,
  });

  const version = versionQuery.data;
  const resolvedVersion = runtime;
  const info = infoQuery.data;
  const features = info?.features ?? null;
  const infoEdition = info?.edition ?? info?.app?.edition;
  const serverInfoEdition = infoEdition === 'release' || infoEdition === 'standard' ? infoEdition : null;
  const effectiveEdition = serverInfoEdition ?? (isRelease ? 'release' : edition);
  const isReleaseView = effectiveEdition === 'release';
  const featureRows = isReleaseView
    ? FEATURE_ROWS.filter((row) => row.key !== 'demo_mode' && row.key !== 'simulated_capture')
    : FEATURE_ROWS;
  const refreshing = versionQuery.isFetching || infoQuery.isFetching;

  const refresh = () => {
    void versionQuery.refetch();
    void infoQuery.refetch();
  };

  const versionItems = [
    { label: '产品名称', value: version?.name ?? APP_NAME_EN },
    { label: '版本号', value: `v${runtime.version}（${runtime.source === 'runtime' ? '运行时' : '前端回退'}）`, mono: true },
    { label: '版本类型', value: editionLabel(effectiveEdition === 'release' ? 'release' : 'standard') + (effectiveEdition === 'release' ? '（release）' : '（standard）') },
    { label: 'API 版本', value: version?.api_version ? `${version.api_version}` : 'v1', mono: true },
    { label: '构建编号', value: runtime.build ?? '—', mono: true },
    { label: 'Git 提交', value: version?.git_commit || '—', mono: true, copyable: !!version?.git_commit },
    { label: '运行环境', value: version?.python_version ? `Python ${version.python_version}` : '—', mono: true },
    { label: '启动时间', value: version?.started_at ? formatDateTime(version.started_at) : '—' },
    { label: '运行时长', value: info ? formatUptime(info.app.uptime_seconds) : version?.started_at ? formatUptime((Date.now() - new Date(version.started_at).getTime()) / 1000) : '—' },
  ];

  const platformItems = info
    ? [
        { label: '主机名', value: info.platform.hostname || info.host.hostname, mono: true },
        { label: '操作系统', value: [info.platform.system, info.platform.release].filter(Boolean).join(' ') || '—' },
        { label: '架构', value: info.platform.machine || '—', mono: true },
        { label: 'CPU 核心', value: String(info.host.cpu_count ?? '—'), mono: true },
        { label: '内存', value: `${formatBytes(info.host.memory_used_bytes ?? 0)} / ${formatBytes(info.host.memory_total_bytes)}` },
        { label: '磁盘', value: `${formatBytes(info.host.disk_used_bytes ?? 0)} / ${formatBytes(info.host.disk_total_bytes)}` },
        { label: '数据目录', value: info.host.data_dir || '—', mono: true, span: 'full' as const },
        { label: '本机地址', value: (info.host.ip_addresses ?? []).join(', ') || '—', mono: true, span: 'full' as const },
        { label: '服务器时间', value: info.time?.server_time ? formatDateTime(info.time.server_time) : '—' },
        { label: '时区', value: info.time?.timezone || '—', mono: true },
      ]
    : [];

  return (
    <div className="animate-tj-fade-in" data-testid="about-page">
      <PageHeader
        title="关于"
        description={`溯澜 NDR —— ${APP_SUBTITLE}`}
        icon={<Info size={18} />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              icon={<ArrowUpCircle size={14} />}
              onClick={() => navigate('/system/upgrade')}
              data-testid="about-open-upgrade"
            >
              系统升级
            </Button>
            <Button variant="secondary" size="sm" icon={<RefreshCw size={14} className={refreshing ? 'animate-spin' : undefined} />} onClick={refresh} loading={refreshing}>
              刷新
            </Button>
          </div>
        }
      />

      {/* 品牌 + 版本 */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-5">
          <SectionCard tone="gold" className="h-full">
            <div className="flex items-start gap-4">
              <CompassMark size={56} />
              <div className="min-w-0">
                <div className="font-display text-[28px] leading-tight tracking-[0.16em] text-ink-1">
                  溯澜 <span className="font-mono text-[13px] tracking-[0.24em] text-cyan-400">NDR</span>
                </div>
                <div className="mt-1 font-mono text-[10px] uppercase tracking-[0.28em] text-ink-4">{APP_NAME_EN}</div>
                <div className="mt-2 font-display text-body tracking-[0.2em] text-gold-500">{APP_TAGLINE}</div>
              </div>
            </div>
            <p className="mt-4 text-body leading-relaxed text-ink-2" data-testid="about-intro">{APP_INTRO}</p>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <Tag tone="cyan">v{runtime.version}</Tag>
              {!isReleaseView && features?.demo_mode && <SimBadge />}
              <Tag tone="outline">{editionLabel(effectiveEdition === 'release' ? 'release' : 'standard')}</Tag>
              <Tag tone="outline">离线可用 · 无外部 CDN</Tag>
              <Tag tone="outline">国产化友好</Tag>
            </div>
            <ul className="mt-5 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {CAPABILITIES.map((c) => (
                <li key={c} className="flex items-start gap-1.5 text-small text-ink-2">
                  <ShieldCheck size={13} className="mt-0.5 shrink-0 text-cyan-400" />
                  <span>{c}</span>
                </li>
              ))}
            </ul>
          </SectionCard>
        </div>

        <div className="xl:col-span-7">
          <SectionCard
            title="版本信息"
            description="来自 GET /version；后端不可达时回退到前端构建版本。"
            className="h-full"
          >
            {versionQuery.isError && (
              <Banner tone="warn" inline className="mb-3">
                无法读取后端版本信息（{errorMessage(versionQuery.error)}），以下仅展示前端已知版本 v{APP_VERSION}，build 与运行时字段未知。
              </Banner>
            )}
            {versionQuery.isLoading ? (
              <div className="grid grid-cols-2 gap-x-6 gap-y-3">
                {Array.from({ length: 8 }).map((_, i) => (
                  <Skeleton key={i} className="h-9" />
                ))}
              </div>
            ) : (
              <DescriptionList items={versionItems} columns={2} />
            )}
            <div className="mt-4 rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_60%,transparent)] px-3 py-2 text-caption leading-relaxed text-ink-3">
              {isReleaseView
                ? '安全边界：AI 建议永不自动执行；响应动作默认模拟（simulated），真实执行受环境变量、设置与审批双门控约束；沙箱与样本分析以受控静态分析为主，不执行真实样本；TLS 解密仅在内存中进行、不落盘明文，密钥接口永不回显密钥材料；非 Linux 特权操作返回「simulated / executed=false」。'
                : '安全边界：AI 建议永不自动执行；响应动作默认模拟（simulated），真实执行受环境变量、设置与审批约束；沙箱与样本分析仅在受控环境做静态/模拟分析，不执行真实样本；TLS 解密仅在内存中进行、不落盘明文，密钥接口永不回显密钥材料；非 Linux 特权操作返回「simulated / executed=false」。'}
            </div>
          </SectionCard>
        </div>
      </div>

      {/* 能力开关 */}
      <SectionCard
        title="运行能力与安全开关"
        description="来自 GET /system/info 的 features 字段，实时反映当前部署形态。"
        className="mt-4"
      >
        {infoQuery.isError ? (
          <Banner tone="warn" inline>
            无法读取系统能力（{errorMessage(infoQuery.error)}）。请确认后端服务已启动并已登录。
          </Banner>
        ) : infoQuery.isLoading || !features ? (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-4">
            {Array.from({ length: featureRows.length }).map((_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-md border border-line-1 bg-line-1 sm:grid-cols-2 xl:grid-cols-3">
            {featureRows.map((row) => (
              <div key={row.key} className="flex items-center justify-between gap-3 bg-bg-2 px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="text-body text-ink-1">{row.label}</div>
                  <div className="tj-truncate text-caption text-ink-4">{row.hint}</div>
                </div>
                <FeatureState value={features[row.key] === true} />
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      {/* 平台与主机 */}
      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <SectionCard title="平台与主机" className="xl:col-span-8">
          {infoQuery.isLoading ? (
            <div className="grid grid-cols-2 gap-x-6 gap-y-3">
              {Array.from({ length: 8 }).map((_, i) => (
                <Skeleton key={i} className="h-9" />
              ))}
            </div>
          ) : info ? (
            <DescriptionList items={platformItems} columns={2} />
          ) : (
            <Banner tone="warn" inline>
              平台信息暂不可用。
            </Banner>
          )}
        </SectionCard>
        <div className="grid grid-cols-1 gap-4 xl:col-span-4">
          <StatCard label="系统版本" value={`v${runtime.version}`} icon={<Info size={15} />} tone={runtime.source === 'runtime' ? 'cyan' : 'gold'} hint={runtime.source === 'runtime' ? `运行时 /version · build ${runtime.buildLabel}` : '后端 /version 不可用，显示前端构建版本'} />
          <StatCard
            label="运行时长"
            value={info ? formatUptime(info.app.uptime_seconds) : '—'}
            icon={<Activity size={15} />}
            tone="cyan"
            hint={info ? `启动于 ${formatDateTime(info.app.started_at)}` : '后端不可达'}
          />
          <StatCard
            label="内存占用"
            value={info ? formatBytes(info.host.memory_used_bytes ?? 0) : '—'}
            icon={<Cpu size={15} />}
            tone="gold"
            hint={info ? `共 ${formatBytes(info.host.memory_total_bytes)} · ${info.host.cpu_count} 核` : undefined}
          />
          <StatCard
            label="数据目录剩余"
            value={info && info.host.data_dir_free_bytes !== undefined ? formatBytes(info.host.data_dir_free_bytes) : '—'}
            icon={<HardDrive size={15} />}
            tone="ok"
            hint={info?.host.data_dir}
          />
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-caption text-ink-4">
        <span className="inline-flex items-center gap-1.5">
          <Database size={12} /> {APP_NAME} · 以镜观流，以鉴断链
        </span>
        <span className="font-mono">{runtime.source === 'runtime' ? `build ${runtime.buildLabel}` : `前端版本 v${APP_VERSION}（未取得后端 build）`}</span>
      </div>
    </div>
  );
}
