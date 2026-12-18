import { useEffect, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import {
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
} from 'lucide-react';
import {
  Banner,
  Button,
  Checkbox,
  CodeBlock,
  CopyButton,
  DescriptionList,
  Field,
  Input,
  Modal,
  Skeleton,
  Tag,
} from '@/components/ui';
import { PageHeader, SectionCard } from '@/components/domain';
import { authApi } from '@/api/auth';
import { ApiError } from '@/api/client';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuthStore } from '@/stores/auth';
import { toast } from '@/stores/toast';
import { formatDateTime } from '@/lib/format';
import {
  describeTwoFactorActionError,
  downloadTextFile,
  normalizeSecondFactorCode,
  normalizeTotpInput,
  recoveryCodesText,
  validateSecondFactorCode,
} from '@/lib/twoFactor';
import type { TwoFactorSetupOut } from '@/types/api';

const ROLE_LABEL: Record<string, string> = {
  admin: '管理员',
  analyst: '分析员',
  viewer: '只读用户',
};

const BRAND_ISSUER = '溯澜 NDR';
const STATUS_KEY = ['auth', '2fa', 'status'] as const;

interface RecoveryMeta {
  account?: string;
  issuer?: string;
  generatedAt?: string;
}

interface CredentialModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  tone?: 'danger' | 'primary';
  testId?: string;
  onConfirm: (password: string, code: string) => Promise<void>;
}

/** 停用两步验证 / 重新生成恢复码共用的凭据确认弹窗（密码 + 动态码或恢复码） */
function CredentialModal({ open, onOpenChange, title, description, confirmLabel, tone = 'primary', testId, onConfirm }: CredentialModalProps) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPassword('');
      setCode('');
      setError(null);
      setSubmitting(false);
    }
  }, [open]);

  const submit = async () => {
    if (submitting) return;
    if (!password) {
      setError('请输入当前账号密码');
      return;
    }
    const normalized = normalizeSecondFactorCode(code);
    const invalid = validateSecondFactorCode(normalized);
    if (invalid) {
      setError(invalid);
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      await onConfirm(password, normalized);
    } catch (err) {
      setError(describeTwoFactorActionError(err));
      setSubmitting(false);
    }
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void submit();
  };

  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!submitting) onOpenChange(next);
      }}
      title={title}
      description={description}
      size="md"
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={submitting}>
            取消
          </Button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            loading={submitting}
            onClick={() => void submit()}
            data-testid={testId}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <form className="space-y-4" onSubmit={onSubmit} noValidate data-testid="two-factor-credential-form">
        <Banner tone="warn" inline>
          为确认是本人操作，请输入当前账号密码以及身份验证器动态码（6 位数字）或一个未使用的恢复码。
        </Banner>
        <Field label="当前密码" htmlFor="two-factor-action-password" required>
          <div className="relative">
            <LockKeyhole size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
            <Input
              id="two-factor-action-password"
              name="password"
              type="password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (error) setError(null);
              }}
              placeholder="请输入当前登录密码"
              autoComplete="current-password"
              maxLength={128}
              invalid={!!error}
              aria-invalid={!!error}
              className="h-9 text-body"
              style={{ paddingLeft: 34 }}
              data-testid="two-factor-action-password"
            />
          </div>
        </Field>
        <Field label="动态码或恢复码" htmlFor="two-factor-action-code" required hint="6 位纯数字按 TOTP 动态码处理；其余按恢复码处理（不区分大小写，忽略连字符）。">
          <div className="relative">
            <KeyRound size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
            <Input
              id="two-factor-action-code"
              name="code"
              value={code}
              onChange={(e) => {
                setCode(e.target.value.toUpperCase().replace(/[^A-Z0-9\- ]/g, '').slice(0, 40));
                if (error) setError(null);
              }}
              placeholder="6 位动态码，或 XXXXX-XXXXX"
              inputMode="text"
              autoComplete="one-time-code"
              autoCapitalize="characters"
              autoCorrect="off"
              spellCheck={false}
              maxLength={40}
              invalid={!!error}
              aria-invalid={!!error}
              className="h-9 font-mono text-body tracking-[0.08em]"
              style={{ paddingLeft: 34 }}
              data-testid="two-factor-action-code"
            />
          </div>
        </Field>
        {error ? (
          <p role="alert" className="flex items-start gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_45%,transparent)] bg-cinnabar-soft px-3 py-2 text-small leading-5 text-ink-1" data-testid="two-factor-action-error">
            <TriangleAlert size={14} className="mt-0.5 shrink-0 text-cinnabar-400" aria-hidden="true" />
            <span className="min-w-0">{error}</span>
          </p>
        ) : null}
      </form>
    </Modal>
  );
}

/**
 * 账户安全（/account/security）：登录用户自助管理 TOTP 两步验证与恢复码。
 * - 读取 GET /auth/2fa/status；启用走 /auth/2fa/setup → /auth/2fa/enable；
 * - 停用 / 重新生成恢复码需要密码 + 动态码（或恢复码）；
 * - 密钥仅在绑定过程中显示于内存；恢复码仅在生成后的当前页面一次性展示，不写入本地存储、不打印日志。
 */
export function AccountSecurityPage() {
  useDocumentTitle('账户安全');
  const navigate = useNavigate();
  const qc = useQueryClient();
  const user = useAuthStore((s) => s.user);

  const statusQ = useQuery({
    queryKey: STATUS_KEY,
    queryFn: ({ signal }) => authApi.twoFactorStatus(signal),
    staleTime: 10_000,
    retry: 1,
    refetchOnWindowFocus: false,
  });
  const status = statusQ.data;

  // 绑定流程（secret 仅保存在内存）
  const [setup, setSetup] = useState<TwoFactorSetupOut | null>(null);
  const [setupCode, setSetupCode] = useState('');
  const [setupBusy, setSetupBusy] = useState(false);
  const [enabling, setEnabling] = useState(false);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [enableError, setEnableError] = useState<string | null>(null);

  // 一次性恢复码展示（启用成功或重新生成后）
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [recoveryMeta, setRecoveryMeta] = useState<RecoveryMeta>({});
  const [codesAcked, setCodesAcked] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);

  const [regenOpen, setRegenOpen] = useState(false);
  const [disableOpen, setDisableOpen] = useState(false);

  // 恢复码尚未确认保存时阻止误关页面
  useEffect(() => {
    if (!recoveryCodes || codesAcked) return undefined;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [recoveryCodes, codesAcked]);

  const refreshStatus = async () => {
    await qc.invalidateQueries({ queryKey: STATUS_KEY });
  };

  const startSetup = async () => {
    if (setupBusy) return;
    setSetupBusy(true);
    setSetupError(null);
    setEnableError(null);
    try {
      const res = await authApi.twoFactorSetup();
      setSetup(res);
      setSetupCode('');
      setRecoveryCodes(null);
      setCodesAcked(false);
      void refreshStatus();
    } catch (err) {
      setSetupError(describeTwoFactorActionError(err));
      if (err instanceof ApiError && (err.reason === 'already_enabled' || err.reason === 'two_factor_disabled')) {
        void refreshStatus();
      }
    } finally {
      setSetupBusy(false);
    }
  };

  const cancelSetup = () => {
    setSetup(null);
    setSetupCode('');
    setSetupError(null);
    setEnableError(null);
    void refreshStatus();
  };

  const submitEnable = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (enabling || !setup) return;
    const code = normalizeTotpInput(setupCode);
    if (!/^\d{6}$/.test(code)) {
      setEnableError('请输入身份验证器显示的 6 位动态码');
      return;
    }
    setEnabling(true);
    setEnableError(null);
    try {
      const res = await authApi.twoFactorEnable(code);
      const codes = Array.isArray(res.recovery_codes) ? res.recovery_codes : [];
      setRecoveryMeta({
        account: user?.username || setup.account,
        issuer: setup.issuer || BRAND_ISSUER,
        generatedAt: new Date().toISOString(),
      });
      setRecoveryCodes(codes);
      setCodesAcked(false);
      setSetup(null);
      setSetupCode('');
      toast.success('请立即保存一次性恢复码，它们不会再次显示。', { title: '两步验证已启用' });
      await refreshStatus();
    } catch (err) {
      if (err instanceof ApiError && err.reason === 'invalid_code') {
        setEnableError('验证码不正确或已失效，请确认设备时间准确后重新输入。');
      } else {
        setEnableError(describeTwoFactorActionError(err));
      }
      if (err instanceof ApiError && (err.reason === 'already_enabled' || err.reason === 'setup_required' || err.reason === 'two_factor_disabled')) {
        void refreshStatus();
        if (err.reason === 'already_enabled') setSetup(null);
      }
    } finally {
      setEnabling(false);
    }
  };

  const recoveryText = recoveryCodes ? recoveryCodesText(recoveryCodes, recoveryMeta) : '';

  const copyRecoveryCodes = async () => {
    if (!recoveryCodes) return;
    try {
      await navigator.clipboard.writeText(recoveryText);
      setCopiedCodes(true);
      toast.success('请立即粘贴到安全的离线位置，并尽快清空剪贴板。', { title: '已复制全部恢复码' });
      window.setTimeout(() => setCopiedCodes(false), 1800);
    } catch {
      toast.error('当前浏览器不允许访问剪贴板，请手动选择文本或下载 TXT 文件。', { title: '复制失败' });
    }
  };

  const downloadRecoveryCodes = () => {
    if (!recoveryCodes) return;
    const safeAccount = (recoveryMeta.account || 'account').replace(/[^A-Za-z0-9_.-]/g, '_');
    downloadTextFile('sulan-ndr-recovery-codes-' + safeAccount + '.txt', recoveryText);
  };

  const dismissRecoveryCodes = () => {
    setRecoveryCodes(null);
    setRecoveryMeta({});
    setCodesAcked(false);
    setCopiedCodes(false);
  };

  const handleRegenerate = async (password: string, code: string) => {
    const res = await authApi.regenerateRecoveryCodes({ password, code });
    const codes = Array.isArray(res.recovery_codes) ? res.recovery_codes : [];
    setRecoveryMeta({
      account: user?.username,
      issuer: status?.issuer || BRAND_ISSUER,
      generatedAt: new Date().toISOString(),
    });
    setRecoveryCodes(codes);
    setCodesAcked(false);
    setRegenOpen(false);
    toast.success('旧恢复码已全部失效，请保存新恢复码。', { title: '恢复码已重新生成' });
    await refreshStatus();
  };

  const handleDisable = async (password: string, code: string) => {
    await authApi.twoFactorDisable({ password, code });
    setDisableOpen(false);
    setSetup(null);
    setSetupError(null);
    toast.success('下次登录仅需用户名与密码；可随时重新启用。', { title: '两步验证已停用' });
    await refreshStatus();
  };

  const userItems = [
    { label: '用户名', value: user?.username || '—', mono: true },
    { label: '账号 ID', value: user ? `#${user.id}` : '—', mono: true },
    { label: '角色', value: user ? (ROLE_LABEL[user.role] || user.role) : '—' },
    { label: '最近登录', value: user?.last_login_at ? formatDateTime(user.last_login_at) : '—' },
  ];

  const enabled = status?.enabled === true;
  const available = status?.available !== false;
  const remaining = typeof status?.recovery_codes_remaining === 'number' ? status.recovery_codes_remaining : 0;

  return (
    <div className="space-y-4" data-testid="account-security-page">
      <PageHeader
        title="账户安全"
        icon={<ShieldCheck size={18} aria-hidden="true" />}
        description="管理当前账号的两步验证（TOTP）与一次性恢复码，降低口令泄露带来的登录风险。"
        breadcrumb={[{ label: '控制台', to: '/dashboard' }, { label: '账户安全' }]}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<LockKeyhole size={13} aria-hidden="true" />}
              onClick={() => navigate('/change-password')}
            >
              修改密码
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={13} aria-hidden="true" />}
              loading={statusQ.isFetching && !statusQ.isLoading}
              onClick={() => void statusQ.refetch()}
              data-testid="two-factor-refresh"
            >
              刷新状态
            </Button>
          </>
        }
        meta={
          <span>
            端点 GET /api/v1/auth/2fa/status · 密钥与恢复码不落盘、不回显 · 两步验证与登录口令相互独立
          </span>
        }
      />

      {recoveryCodes ? (
        <section
          className="rounded-lg border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-gold-soft p-4 shadow-card sm:p-5"
          data-testid="two-factor-recovery-panel"
          aria-label="一次性恢复码"
        >
          <div className="flex items-start gap-2.5">
            <KeyRound size={18} className="mt-0.5 shrink-0 text-gold-500" aria-hidden="true" />
            <div className="min-w-0">
              <h2 className="text-[16px] font-medium leading-6 text-ink-1">一次性恢复码（仅显示一次）</h2>
              <p className="mt-1 text-small leading-5 text-ink-2">
                请立即保存以下 <b className="font-mono text-ink-1">{recoveryCodes.length}</b> 个恢复码。
                离开或刷新本页后将无法再次查看；每个恢复码仅可使用一次，旧恢复码在重新生成后立即失效。
              </p>
            </div>
          </div>
          <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2" data-testid="two-factor-recovery-codes">
            {recoveryCodes.map((c, i) => (
              <div
                key={c + '-' + i}
                className="flex items-center gap-2 rounded-md border border-line-2 bg-bg-1 px-3 py-2 font-mono text-body text-ink-1"
              >
                <span className="w-5 shrink-0 select-none text-caption text-ink-4">{String(i + 1).padStart(2, '0')}</span>
                <span className="min-w-0 flex-1 select-all tracking-[0.1em]">{c}</span>
                <CopyButton text={c} label={'复制恢复码 ' + (i + 1)} />
              </div>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              icon={copiedCodes ? <CheckCircle2 size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
              onClick={() => void copyRecoveryCodes()}
            >
              {copiedCodes ? '已复制全部' : '复制全部'}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Download size={13} aria-hidden="true" />}
              onClick={downloadRecoveryCodes}
              data-testid="two-factor-recovery-download"
            >
              下载 TXT
            </Button>
          </div>
          <div className="mt-4 flex items-start gap-2">
            <Checkbox
              id="two-factor-recovery-ack"
              checked={codesAcked}
              onCheckedChange={(v) => setCodesAcked(v === true)}
              aria-label="确认已保存恢复码"
            />
            <label htmlFor="two-factor-recovery-ack" className="cursor-pointer text-small leading-5 text-ink-2">
              我已将恢复码保存在安全的位置（离线密码管理器或纸质保管），并了解丢失后需要联系管理员重置两步验证。
            </label>
          </div>
          <div className="mt-4 flex items-center justify-between gap-2">
            <span className="text-caption text-ink-4">
              {codesAcked ? '已确认保存，关闭后将不再显示这些恢复码。' : '请先勾选确认已保存，再关闭本面板。'}
            </span>
            <Button
              variant="primary"
              size="sm"
              disabled={!codesAcked}
              onClick={dismissRecoveryCodes}
              data-testid="two-factor-recovery-done"
            >
              我已完成保存
            </Button>
          </div>
        </section>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="min-w-0 space-y-4 xl:col-span-8">
          <SectionCard
            title="两步验证（TOTP）"
            description="使用身份验证器（Microsoft Authenticator、Google Authenticator、1Password 等）生成的一次性动态码保护账号登录。"
            padding="md"
          >
            {statusQ.isLoading && !status ? (
              <div className="space-y-3" aria-busy="true" data-testid="two-factor-loading">
                <div className="flex items-center gap-2">
                  <Skeleton className="h-6 w-20" />
                  <Skeleton className="h-4 w-40" />
                </div>
                <Skeleton className="h-4 w-3/4" />
                <Skeleton className="h-4 w-1/2" />
                <Skeleton className="h-9 w-36" />
              </div>
            ) : statusQ.isError && !status ? (
              <div data-testid="two-factor-status-error">
                <Banner
                  tone="danger"
                  action={
                    <Button variant="secondary" size="sm" icon={<RefreshCw size={13} aria-hidden="true" />} onClick={() => void statusQ.refetch()} loading={statusQ.isFetching}>
                      重试
                    </Button>
                  }
                >
                  无法读取两步验证状态：{statusQ.error instanceof Error ? statusQ.error.message : '请稍后重试。'}
                </Banner>
              </div>
            ) : status ? (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2" data-testid="two-factor-status">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-line-2 bg-bg-2 text-cyan-400" aria-hidden="true">
                      {enabled ? <ShieldCheck size={18} /> : <ShieldOff size={18} />}
                    </span>
                    <div>
                      <div className="text-body font-medium text-ink-1">{enabled ? '两步验证已启用' : '两步验证未启用'}</div>
                      <div className="mt-0.5 text-small text-ink-3" data-testid="two-factor-state-text">
                        {enabled
                          ? '密码校验通过后，登录时还需输入身份验证器动态码或一次性恢复码。'
                          : '仅使用密码登录。建议启用两步验证以提升账号安全性。'}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Tag
                      tone={enabled ? 'ok' : 'neutral'}
                    >
                      {enabled ? '已启用' : '未启用'}
                    </Tag>
                    {!available ? <Tag tone="warn">系统已禁用</Tag> : null}
                    {enabled ? (
                      <Tag tone={remaining <= 2 ? 'cinnabar' : remaining <= 5 ? 'gold' : 'cyan'}>
                        {'恢复码剩余 ' + remaining}
                      </Tag>
                    ) : null}
                  </div>
                </div>

                {!available ? (
                  <Banner tone="warn">
                    两步验证当前已被系统管理员禁用（security.two_factor.enabled=false），暂时无法启用或重新配置；已启用账号的登录校验以服务端设置为准。
                  </Banner>
                ) : null}

                {enabled ? (
                  <>
                    {remaining <= 2 ? (
                      <Banner tone={remaining === 0 ? 'danger' : 'warn'}>
                        {remaining === 0
                          ? '恢复码已全部用完：若身份验证器不可用将无法自助登录，请立即重新生成恢复码。'
                          : '恢复码即将用尽（剩余 ' + remaining + ' 个），建议重新生成并妥善保存。'}
                      </Banner>
                    ) : null}
                    <div className="rounded-md border border-line-1 bg-bg-2/60 p-3.5 text-small leading-6 text-ink-2">
                      <div className="flex items-center gap-1.5 font-medium text-ink-1">
                        <CheckCircle2 size={14} className="text-ok" aria-hidden="true" /> 已开启保护
                      </div>
                      <ul className="mt-2 list-disc space-y-1 pl-5 marker:text-ink-4">
                        <li>停用两步验证或重新生成恢复码都需要同时验证当前密码与动态码/恢复码。</li>
                        <li>身份验证器遗失或恢复码用尽时，请联系管理员在「用户与令牌」中重置你的两步验证。</li>
                      </ul>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 border-t border-line-1 pt-4">
                      <Button
                        variant="secondary"
                        icon={<RefreshCw size={14} aria-hidden="true" />}
                        onClick={() => setRegenOpen(true)}
                        data-testid="two-factor-regenerate-btn"
                      >
                        重新生成恢复码
                      </Button>
                      <Button
                        variant="outline-danger"
                        icon={<ShieldOff size={14} aria-hidden="true" />}
                        onClick={() => setDisableOpen(true)}
                        disabled={!available}
                        data-testid="two-factor-disable-btn"
                      >
                        停用两步验证
                      </Button>
                      <span className="text-caption text-ink-4">重置恢复码后，旧恢复码立即全部失效。</span>
                    </div>
                  </>
                ) : setup ? (
                  <div
                    className="space-y-5 rounded-lg border border-line-1 bg-bg-2/50 p-4 sm:p-5"
                    data-testid="two-factor-setup-panel"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <h3 className="text-body font-medium text-ink-1">第 1 步 · 扫码或手动输入密钥</h3>
                        <p className="mt-1 text-small leading-5 text-ink-3">
                          使用身份验证器扫描二维码，或手动输入下方密钥（TOTP 基于时间，
                          {setup.digits} 位数字、每 {setup.period} 秒更新、算法 {setup.algorithm}）。
                        </p>
                      </div>
                      <Button variant="ghost" size="sm" onClick={cancelSetup} disabled={enabling} data-testid="two-factor-setup-cancel">
                        取消绑定
                      </Button>
                    </div>

                    <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
                      <div className="flex shrink-0 flex-col items-center gap-2">
                        <div
                          className="rounded-lg border border-line-2 bg-white p-2.5"
                          role="img"
                          aria-label="两步验证绑定二维码"
                          data-testid="two-factor-qr"
                        >
                          <QRCodeSVG
                            value={setup.otpauth_uri}
                            size={168}
                            bgColor="#ffffff"
                            fgColor="#0b1420"
                            level="M"
                            marginSize={0}
                          />
                        </div>
                        <span className="text-caption text-ink-4">二维码在本机离线生成，不访问外网</span>
                      </div>
                      <div className="min-w-0 flex-1 space-y-3">
                        <div>
                          <div className="mb-1 flex items-center justify-between gap-2 text-small text-ink-2">
                            <span>手动输入密钥</span>
                            <CopyButton text={setup.secret} label="复制密钥" />
                          </div>
                          <code
                            className="block break-all rounded-md border border-line-2 bg-bg-1 px-3 py-2 font-mono text-body tracking-[0.14em] text-ink-1"
                            data-testid="two-factor-secret"
                          >
                            {setup.secret}
                          </code>
                        </div>
                        <div data-testid="two-factor-uri">
                          <div className="mb-1 flex items-center justify-between gap-2 text-small text-ink-2">
                            <span>otpauth URI（可复制到身份验证器）</span>
                            <CopyButton text={setup.otpauth_uri} label="复制 URI" />
                          </div>
                          <CodeBlock
                            code={setup.otpauth_uri}
                            language="text"
                            copyable={false}
                            maxHeight={96}
                            wrap
                            className="bg-bg-1"
                          />
                        </div>
                        <p className="text-caption leading-5 text-ink-4">
                          账号 {setup.account || user?.username || '—'} · 发行方 {setup.issuer || BRAND_ISSUER} · 密钥仅本次绑定展示，请勿截图外传。
                        </p>
                      </div>
                    </div>

                    <div className="border-t border-line-1 pt-4">
                      <form onSubmit={submitEnable} className="flex flex-col gap-3 sm:flex-row sm:items-start" noValidate>
                        <Field
                          label="第 2 步 · 输入身份验证器显示的 6 位动态码"
                          htmlFor="two-factor-setup-code"
                          required
                          className="min-w-0 flex-1"
                        >
                          <Input
                            id="two-factor-setup-code"
                            name="setup_code"
                            value={setupCode}
                            onChange={(e) => {
                              setSetupCode(normalizeTotpInput(e.target.value));
                              if (enableError) setEnableError(null);
                            }}
                            placeholder="6 位数字"
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            autoFocus
                            maxLength={6}
                            invalid={!!enableError}
                            aria-invalid={!!enableError}
                            className="h-11 font-mono text-[18px] tracking-[0.4em] sm:max-w-[240px]"
                            data-testid="two-factor-code-input"
                          />
                        </Field>
                        <Button
                          type="submit"
                          variant="primary"
                          className="sm:mt-[26px]"
                          loading={enabling}
                          disabled={enabling}
                          icon={<ShieldCheck size={15} aria-hidden="true" />}
                          data-testid="two-factor-enable-submit"
                        >
                          验证并启用
                        </Button>
                      </form>
                      {enableError ? (
                        <p role="alert" className="mt-2 flex items-start gap-1.5 text-small leading-5 text-cinnabar-400" data-testid="two-factor-enable-error">
                          <TriangleAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                          <span className="min-w-0">{enableError}</span>
                        </p>
                      ) : null}
                      <p className="mt-2 text-caption leading-5 text-ink-4">
                        启用后将一次性显示 10 个恢复码；在此之前两步验证尚未生效，可随时取消。
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {setupError ? (
                      <Banner
                        tone="danger"
                        action={
                          <Button variant="secondary" size="sm" onClick={() => void startSetup()} loading={setupBusy}>
                            重试
                          </Button>
                        }
                      >
                        {setupError}
                      </Banner>
                    ) : null}
                    {status.setup_pending ? (
                      <Banner tone="info">
                        存在一次尚未完成的绑定设置。重新开始会生成新的密钥并覆盖未确认的旧密钥（旧密钥从未生效）。
                      </Banner>
                    ) : null}
                    <div className="rounded-md border border-line-1 bg-bg-2/60 p-3.5 text-small leading-6 text-ink-2">
                      <div className="flex items-center gap-1.5 font-medium text-ink-1">
                        <ShieldCheck size={14} className="text-cyan-400" aria-hidden="true" /> 启用后
                      </div>
                      <ul className="mt-2 list-disc space-y-1 pl-5 marker:text-ink-4">
                        <li>密码校验通过后进入第二步验证：输入 6 位动态码或一次性恢复码。</li>
                        <li>系统将生成 10 个一次性恢复码，仅在启用成功时显示一次。</li>
                        <li>绑定二维码完全在本机离线生成，不依赖任何外部 CDN。</li>
                      </ul>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 border-t border-line-1 pt-4">
                      <Button
                        variant="primary"
                        icon={<ShieldCheck size={15} aria-hidden="true" />}
                        loading={setupBusy}
                        disabled={!available || setupBusy}
                        onClick={() => void startSetup()}
                        data-testid="two-factor-enable-btn"
                      >
                        {setupBusy ? '正在生成密钥…' : '启用两步验证'}
                      </Button>
                      <span className="text-caption text-ink-4">
                        {available ? '点击后生成密钥与二维码，按向导完成绑定。' : '系统已禁用两步验证，暂不可启用。'}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            ) : null}
          </SectionCard>
        </div>

        <div className="min-w-0 space-y-4 xl:col-span-4">
          <SectionCard title="当前账号" padding="md">
            <DescriptionList columns={1} items={userItems} />
          </SectionCard>
          <SectionCard title="安全提示" padding="md">
            <ul className="space-y-2.5 text-small leading-5 text-ink-2">
              <li className="flex items-start gap-2"><span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-cyan-400" aria-hidden="true" />动态码每 30 秒更新一次，请确保身份验证器所在设备时间准确。</li>
              <li className="flex items-start gap-2"><span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-gold-500" aria-hidden="true" />恢复码与动态码同等重要，每个恢复码仅可使用一次，请离线保管。</li>
              <li className="flex items-start gap-2"><span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-cyan-400" aria-hidden="true" />密钥与恢复码不会写入浏览器本地存储或日志；离开页面后仅保留哈希/密文于服务端。</li>
              <li className="flex items-start gap-2"><span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-cyan-400" aria-hidden="true" />若身份验证器遗失且恢复码不可用，请联系管理员在用户管理中重置两步验证。</li>
            </ul>
          </SectionCard>
        </div>
      </div>

      <CredentialModal
        open={disableOpen}
        onOpenChange={setDisableOpen}
        title="停用两步验证"
        description="停用后再次登录只需用户名与密码，账号安全性会降低。"
        confirmLabel="确认停用"
        tone="danger"
        testId="two-factor-disable-confirm"
        onConfirm={handleDisable}
      />
      <CredentialModal
        open={regenOpen}
        onOpenChange={setRegenOpen}
        title="重新生成恢复码"
        description="确认后将生成 10 个新的恢复码，旧恢复码立即全部失效并仅显示一次。"
        confirmLabel="生成新恢复码"
        tone="primary"
        testId="two-factor-regenerate-confirm"
        onConfirm={handleRegenerate}
      />
    </div>
  );
}

export default AccountSecurityPage;
