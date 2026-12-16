// 分布式探针部署指南：读取 GET /distributed/probe-deploy-info 渲染分步安装命令（不编造包名/命令）
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, BookOpen, KeyRound, RadioTower, RefreshCw, ShieldAlert, Terminal } from 'lucide-react';
import { Banner, Button, CodeBlock, CopyButton, Drawer, Skeleton, Tag } from '@/components/ui';
import { useOpsRole } from '@/components/ops/common';
import { distributedApi, type ProbeDeployInfo } from '@/api/ops/distributed';
import { errorMessage } from '@/api/client';
import {
  DEPLOY_FALLBACK_DOCS_PATH,
  DEPLOY_FALLBACK_DOCS_SECONDARY,
  buildInstallCommand,
  buildInstallTemplate,
  buildScpCommand,
  buildSelfSignedCommands,
  buildUnpackCommand,
  deployDocPath,
  deployPackages,
  isDeployInfoUsable,
} from './deployGuide';

export interface DeployGuideDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onGoTokens: () => void;
  onGoNodes: () => void;
}

const REQUIREMENT_LABEL: Record<string, string> = {
  os: '操作系统',
  python: 'Python 运行时',
  privilege: '权限要求',
  disk_mb: '磁盘空间',
  memory_mb: '内存',
  network: '网络连通性',
};

const OPTION_LABEL: Record<string, string> = {
  center: '中心地址',
  enrollment_token: '注册令牌',
  tls: 'TLS 证书',
  capture: '采集与网卡',
  uninstall: '卸载',
};

function StepBadge({ n }: { n: number }) {
  return (
    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)] font-mono text-caption font-semibold text-cyan-300">
      {n}
    </span>
  );
}

function StepCard({ n, title, testId, children }: { n: number; title: string; testId?: string; children: ReactNode }) {
  return (
    <section data-testid={testId} className="rounded-lg border border-line-2 bg-bg-2/60 p-4">
      <div className="mb-3 flex items-center gap-2">
        <StepBadge n={n} />
        <h3 className="text-body font-medium text-ink-1">{title}</h3>
      </div>
      <div className="space-y-3 pl-8">{children}</div>
    </section>
  );
}

function CmdBlock({ code, filename, testId }: { code: string; filename: string; testId?: string }) {
  return (
    <div data-testid={testId}>
      <CodeBlock code={code} filename={filename} language="bash" highlight="none" copyable wrap maxHeight={180} />
    </div>
  );
}

export default function DeployGuideDrawer({ open, onOpenChange, onGoTokens, onGoNodes }: DeployGuideDrawerProps) {
  const { isAdmin } = useOpsRole();
  const [arch, setArch] = useState('');
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const q = useQuery({
    queryKey: ['ops', 'distributed', 'probe-deploy-info'],
    queryFn: () => distributedApi.probeDeployInfo(),
    enabled: open,
    staleTime: 30_000,
    retry: 1,
  });
  const info: ProbeDeployInfo | undefined = q.data;
  const packages = useMemo(() => deployPackages(info), [info]);
  useEffect(() => {
    if (!packages.some((p) => p.arch === arch)) setArch(packages[0]?.arch ?? '');
  }, [packages, arch]);
  const pkg = packages.find((p) => p.arch === arch) ?? packages[0];
  const usable = isDeployInfoUsable(info);
  const docsPath = deployDocPath(info);

  const cmds = useMemo(() => {
    if (!info || !pkg) return null;
    const selfSigned = buildSelfSignedCommands(info, origin);
    return {
      scp: buildScpCommand(pkg),
      unpack: buildUnpackCommand(info, pkg),
      install: buildInstallCommand(info, origin),
      installTemplate: buildInstallTemplate(info, origin),
      caCert: selfSigned.caCert,
      insecure: selfSigned.insecure,
    };
  }, [info, pkg, origin]);

  const reqEntries = info?.requirements && typeof info.requirements === 'object' ? Object.entries(info.requirements) : [];
  const optionEntries = info?.options && typeof info.options === 'object' ? Object.entries(info.options).filter(([, v]) => typeof v === 'string' && v.trim()) : [];
  const notes = Array.isArray(info?.notes) ? info!.notes.filter((n) => typeof n === 'string' && n.trim()) : [];

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title="探针部署指南"
      description="按步骤在探针主机安装并接入中心；命令基于当前中心地址与版本自动生成，不含任何真实令牌。"
      size="xl"
      footer={<Button variant="secondary" onClick={() => onOpenChange(false)}>关闭</Button>}
    >
      <div className="space-y-4" data-testid="distributed-deploy-guide">
        {q.isLoading ? (
          <div className="space-y-3" data-testid="deploy-guide-loading" aria-busy="true">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-28 w-full" />
            <Skeleton className="h-28 w-full" />
            <Skeleton className="h-28 w-full" />
          </div>
        ) : q.isError ? (
          <div className="space-y-3" data-testid="deploy-guide-error">
            <Banner tone="danger" icon={<AlertTriangle size={14} aria-hidden />}>
              <div className="flex flex-col gap-1">
                <div className="font-medium">加载探针部署信息失败</div>
                <div className="text-caption text-ink-2">{errorMessage(q.error, '无法读取部署元数据')}</div>
              </div>
            </Banner>
            <div className="rounded-md border border-line-2 bg-bg-2 px-3 py-2.5 text-small text-ink-2" data-testid="deploy-guide-docs-hint">
              <div className="flex items-center gap-1.5 font-medium text-ink-1"><BookOpen size={14} aria-hidden /> 离线文档指引</div>
              <div className="mt-1">请查看仓库文档 <code className="font-mono text-cyan-300">{docsPath}</code> 与 <code className="font-mono text-cyan-300">{DEPLOY_FALLBACK_DOCS_SECONDARY}</code> 完成探针安装；本页不展示未经接口返回的包名或命令。</div>
            </div>
            <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => void q.refetch()} data-testid="deploy-guide-retry">重试</Button>
          </div>
        ) : !usable || !cmds || !pkg ? (
          <div className="space-y-3" data-testid="deploy-guide-incomplete">
            <Banner tone="danger" icon={<AlertTriangle size={14} aria-hidden />}>
              探针部署信息不完整：接口未返回可用的探针包列表，无法生成安装命令。
            </Banner>
            <div className="rounded-md border border-line-2 bg-bg-2 px-3 py-2.5 text-small text-ink-2">
              请查看文档 <code className="font-mono text-cyan-300">{docsPath}</code> 或稍后重试；如需排查请联系管理员检查中心构建版本。
            </div>
            <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={q.isFetching} onClick={() => void q.refetch()} data-testid="deploy-guide-retry">重试</Button>
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3" data-testid="deploy-guide-meta">
              <Tag tone="cyan">{String(info?.product ?? 'Sulan NDR Probe')}</Tag>
              <span>版本 <span className="font-mono text-ink-1">{String(info?.version ?? '—')}</span></span>
              <span>构建 <span className="font-mono text-ink-1">{String(info?.build ?? '—')}</span></span>
              <span>当前中心 <code className="font-mono text-cyan-300" data-testid="deploy-guide-origin">{origin}</code></span>
            </div>

            <StepCard n={1} title="创建注册令牌" testId="deploy-guide-step-tokens">
              <p className="text-small text-ink-2">
                {isAdmin ? '在「注册令牌」页签创建一次性注册令牌（设置有效期与可使用次数）。' : '注册令牌由管理员在「注册令牌」页签创建（当前账号为只读角色，可查看流程但不能创建）。'}
                令牌明文仅创建时显示一次，请写入探针主机仅 root 可读的文件（如 <code className="font-mono text-ink-1">/root/probe-token</code>，权限 600），不要直接写入命令行或 shell 历史。
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="secondary" size="sm" icon={<KeyRound size={13} />} onClick={onGoTokens} data-testid="deploy-guide-go-tokens">前往注册令牌</Button>
                <span className="text-caption text-ink-3">令牌接口：<code className="font-mono text-ink-2">{String(info?.token_endpoint ?? '/api/v1/distributed/enrollment-tokens')}</code></span>
              </div>
            </StepCard>

            <StepCard n={2} title="下载对应架构探针包并复制到探针主机" testId="deploy-guide-step-package">
              <div className="flex flex-wrap items-center gap-2" role="group" aria-label="探针包架构" data-testid="deploy-guide-arch">
                {packages.map((p) => (
                  <button
                    key={p.arch}
                    type="button"
                    aria-pressed={p.arch === pkg.arch}
                    data-testid={`deploy-package-${p.arch}`}
                    onClick={() => setArch(p.arch)}
                    className={
                      'rounded-md border px-2.5 py-1 font-mono text-caption transition-colors ' +
                      (p.arch === pkg.arch
                        ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-300'
                        : 'border-line-2 bg-bg-1 text-ink-3 hover:border-line-3 hover:text-ink-1')
                    }
                  >
                    {p.arch}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-small text-ink-2" data-testid="deploy-guide-package-info">
                <Tag tone="gold">{pkg.arch}</Tag>
                <code className="break-all font-mono text-ink-1">{pkg.filename}</code>
                <span className="text-caption text-ink-3">格式 {pkg.format || 'tar.gz'} · 安装器 {pkg.installer || info?.install_script || 'install-probe.sh'}</span>
              </div>
              <p className="text-small text-ink-3">在中心发布/部署包目录中找到与中心同版本的探针包并核对 SHA256SUMS，然后复制到探针主机（将占位符替换为实际主机与目录）：</p>
              <CmdBlock code={cmds.scp} filename="scp（中心 → 探针主机）" testId="deploy-guide-scp" />
            </StepCard>

            <StepCard n={3} title="解包并以当前中心地址安装" testId="deploy-guide-step-install">
              <p className="text-small text-ink-2">登录探针主机（root）后在探针包所在目录执行。命令中的中心地址取自当前页面地址：<code className="font-mono text-cyan-300">{origin}</code>；&lt;token-file&gt;、&lt;probe-name&gt;、&lt;interface&gt; 需替换为实际值。</p>
              <CmdBlock code={cmds.unpack} filename="1) 解包并进入安装目录" testId="deploy-guide-unpack" />
              <CmdBlock code={cmds.install} filename="2) 安装、注册并启动探针" testId="deploy-guide-install" />
              <div className="rounded-md border border-line-2 bg-bg-1 p-3 text-small text-ink-2" data-testid="deploy-guide-tls">
                <div className="mb-1.5 flex items-center gap-1.5 font-medium text-ink-1"><ShieldAlert size={14} aria-hidden /> 自签证书与 TLS 校验</div>
                <p className="text-caption text-ink-3">默认校验中心证书。中心使用自签证书时，将中心 CA 复制到探针主机后用 --ca-cert 指定：</p>
                <CommandLine code={cmds.caCert} />
                <p className="mt-2 text-caption text-ink-3">仅在明确知情时使用 <code className="font-mono text-ink-1">--insecure</code>（跳过证书校验，存在中间人风险且安装器会告警）：</p>
                <div className="mt-1"><code className="break-all font-mono text-small text-ink-2">{cmds.insecure}</code></div>
                {info?.options?.tls ? <p className="mt-2 text-caption text-ink-3">{String(info.options.tls)}</p> : null}
              </div>
              <details className="rounded-md border border-line-2 bg-bg-1 px-3 py-2">
                <summary className="cursor-pointer text-small text-ink-2">完整参数模板（含 --group / --ca-cert / --insecure 可选参数）</summary>
                <div className="mt-2">
                  <CmdBlock code={cmds.installTemplate} filename="install-probe.sh 参数模板" testId="deploy-guide-install-template" />
                </div>
              </details>
            </StepCard>

            <StepCard n={4} title="确认节点上线与心跳" testId="deploy-guide-step-verify">
              <p className="text-small text-ink-2">安装完成后回到本页「探针节点」页签，确认新节点状态为在线、最近心跳与同步游标正常推进；探针上报的数据会按批次幂等入库，可在「入库批次」查看。</p>
              <Button variant="secondary" size="sm" icon={<RadioTower size={13} />} onClick={onGoNodes} data-testid="deploy-guide-go-nodes">查看探针节点</Button>
            </StepCard>

            {reqEntries.length > 0 ? (
              <section className="rounded-lg border border-line-2 bg-bg-2/60 p-4" data-testid="deploy-guide-requirements">
                <div className="mb-2 flex items-center gap-1.5 text-body font-medium text-ink-1"><Terminal size={14} aria-hidden /> 探针主机要求</div>
                <dl className="grid gap-2 text-small sm:grid-cols-[120px_1fr]">
                  {reqEntries.map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-ink-3">{REQUIREMENT_LABEL[k] ?? k}</dt>
                      <dd className="break-words text-ink-2">{String(v)}{k === 'disk_mb' || k === 'memory_mb' ? ' MB' : ''}</dd>
                    </div>
                  ))}
                </dl>
              </section>
            ) : null}

            {optionEntries.length > 0 ? (
              <section className="rounded-lg border border-line-2 bg-bg-2/60 p-4" data-testid="deploy-guide-options">
                <div className="mb-2 text-body font-medium text-ink-1">安装选项说明</div>
                <ul className="space-y-2 text-small text-ink-2">
                  {optionEntries.map(([k, v]) => (
                    <li key={k}><span className="font-medium text-ink-1">{OPTION_LABEL[k] ?? k}：</span>{String(v)}</li>
                  ))}
                </ul>
              </section>
            ) : null}

            {notes.length > 0 ? (
              <section className="rounded-lg border border-line-2 bg-bg-2/60 p-4" data-testid="deploy-guide-notes">
                <div className="mb-2 text-body font-medium text-ink-1">注意事项</div>
                <ul className="list-disc space-y-1.5 pl-5 text-small text-ink-2">
                  {notes.map((n) => <li key={n}>{n}</li>)}
                </ul>
              </section>
            ) : null}

            <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3" data-testid="deploy-guide-docs">
              <BookOpen size={13} aria-hidden />
              <span>详细步骤：<code className="font-mono text-cyan-300">{docsPath}</code></span>
              <span>· {DEPLOY_FALLBACK_DOCS_SECONDARY}</span>
            </div>
          </>
        )}
      </div>
    </Drawer>
  );
}

function CommandLine({ code }: { code: string }) {
  return (
    <div className="mt-1.5 flex items-start gap-2 rounded-md border border-line-1 bg-bg-0 px-2.5 py-2">
      <code className="min-w-0 flex-1 break-all font-mono text-caption text-ink-2">{code}</code>
      <CopyLineButton text={code} />
    </div>
  );
}

function CopyLineButton({ text }: { text: string }) {
  return <CopyButton text={text} label="复制自签证书安装命令" />;
}