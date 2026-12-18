import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  CircleAlert,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  ShieldQuestion,
  Smartphone,
  UserRound,
} from 'lucide-react';
import { Button, Checkbox, Field, Input, Spinner, Tag } from '@/components/ui';
import { CompassMark, StarCompass } from '@/components/BrandMark';
import { systemApi } from '@/api/system';
import { authApi } from '@/api/auth';
import { ApiError } from '@/api/client';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { sanitizeNext } from '@/lib/search';
import { readString, writeString, removeStorage } from '@/lib/storage';
import { RuntimeVersionLabel } from '@/components/RuntimeVersion';
import { useAuthStore } from '@/stores/auth';
import { AuthLayout } from '@/layouts/AuthLayout';
import { ThemeQuickSwitch } from '@/components/ThemeQuickSwitch';
import { APP_SUBTITLE } from '@/lib/version';
import { useIsReleaseEdition } from '@/lib/edition';
import {
  captchaImageSrc,
  describeLoginError,
  describeTwoFactorError,
  formatRemaining,
  normalizeRecoveryInput,
  normalizeTotpInput,
  readCaptchaHint,
  validateTwoFactorInput,
  type LoginErrorView,
  type TwoFactorInputMode,
} from '@/lib/twoFactor';

const REMEMBER_KEY = 'login.username';
const DEMO_ACCOUNT = { username: 'admin' };
const BRAND_NAME = '溯澜';

type LoginStep = 'password' | 'two_factor';

interface TwoFactorChallengeState {
  token: string;
  expiresAt: number;
  methods: string[];
}

/**
 * 登录页（DESIGN_SYSTEM §7）：
 * 左：品牌题头 + 星图罗盘 + 版本号
 * 右：密码登录（失败达到阈值后显示图形验证码）→ 二次身份验证（TOTP / 恢复码）
 * 密码步骤与 2FA 步骤共用同一张卡片；挑战令牌仅保存在内存，不持久化。
 */
export function LoginPage() {
  useDocumentTitle('登录');
  const navigate = useNavigate();
  const location = useLocation();
  const login = useAuthStore((s) => s.login);
  const loginTwoFactor = useAuthStore((s) => s.loginTwoFactor);

  const nextRaw = useMemo(() => new URLSearchParams(location.search).get('next'), [location.search]);
  const [step, setStep] = useState<LoginStep>('password');
  const [challenge, setChallenge] = useState<TwoFactorChallengeState | null>(null);
  const [username, setUsername] = useState(() => readString(REMEMBER_KEY));
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [remember, setRemember] = useState(true);
  const [captchaRequired, setCaptchaRequired] = useState(false);
  const [captchaCode, setCaptchaCode] = useState('');
  const [captchaNonce, setCaptchaNonce] = useState(0);
  const [twoFactorMode, setTwoFactorMode] = useState<TwoFactorInputMode>('totp');
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<LoginErrorView | null>(null);
  const [twoFactorError, setTwoFactorError] = useState<LoginErrorView | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const passwordRef = useRef<HTMLInputElement>(null);
  const captchaInputRef = useRef<HTMLInputElement>(null);
  const twoFactorInputRef = useRef<HTMLInputElement>(null);
  const captchaFocusPending = useRef(false);

  // 演示环境提示：正式版（release）永不显示；标准版优先 /health 的 demo_mode（若后端暴露），否则仅开发环境按 VITE_DEMO_HINT 显示
  const isReleaseEdition = useIsReleaseEdition();
  const healthQ = useQuery({
    queryKey: ['public', 'health'],
    queryFn: () => systemApi.health(),
    enabled: !isReleaseEdition,
    retry: 0,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });
  const healthDemo = healthQ.data?.demo_mode;
  const demoHint = !isReleaseEdition && (healthDemo === true || (healthDemo === undefined && import.meta.env.DEV && import.meta.env.VITE_DEMO_HINT === 'true'));

  // 图形验证码：仅在服务端要求时加载；每次刷新用新 nonce 取一次性验证码，不缓存
  const captchaQ = useQuery({
    queryKey: ['auth', 'captcha', captchaNonce],
    queryFn: ({ signal }) => authApi.captcha(signal),
    enabled: captchaRequired && step === 'password',
    staleTime: 0,
    gcTime: 0,
    retry: 1,
    refetchOnWindowFocus: false,
  });
  const captcha = captchaQ.data ?? null;
  const captchaExpiresAt = captcha ? captchaQ.dataUpdatedAt + captcha.expires_in * 1000 : 0;
  const captchaRemaining = captcha ? Math.max(0, Math.ceil((captchaExpiresAt - now) / 1000)) : 0;

  const twoFactorRemaining = challenge ? Math.max(0, Math.ceil((challenge.expiresAt - now) / 1000)) : 0;
  const twoFactorExpired = step === 'two_factor' && (!challenge || twoFactorRemaining <= 0);
  const canToggleTwoFactorMode = !!challenge && challenge.methods.includes('totp') && challenge.methods.includes('recovery_code');

  // 秒级时钟：验证码 / 二次验证倒计时（仅相关步骤运行）
  useEffect(() => {
    if (!(step === 'two_factor' || (step === 'password' && captchaRequired))) return undefined;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [step, captchaRequired]);

  const refreshCaptcha = useCallback((focus = false) => {
    if (focus) captchaFocusPending.current = true;
    setCaptchaCode('');
    setCaptchaNonce((n) => n + 1);
  }, []);

  /** 进入/保持验证码必填状态并强制获取一张新验证码（旧验证码可能已被消费） */
  const beginCaptcha = useCallback((focus: boolean) => {
    setCaptchaRequired(true);
    if (focus) captchaFocusPending.current = true;
    setCaptchaCode('');
    setCaptchaNonce((n) => n + 1);
  }, []);

  // 验证码加载完成后如需聚焦则聚焦输入框
  useEffect(() => {
    if (captchaRequired && captcha && captchaFocusPending.current) {
      captchaFocusPending.current = false;
      captchaInputRef.current?.focus();
    }
  }, [captchaRequired, captcha]);

  // 本地有效期到达后自动换一张（服务端 TTL 到期必然校验失败）
  useEffect(() => {
    if (!captcha || captchaQ.isFetching) return;
    if (captchaExpiresAt > 0 && now >= captchaExpiresAt) {
      refreshCaptcha(false);
    }
  }, [captcha, captchaQ.isFetching, captchaExpiresAt, now, refreshCaptcha]);

  // 进入二次验证步骤或切换输入方式时聚焦验证码输入框
  useEffect(() => {
    if (step !== 'two_factor') return undefined;
    const id = window.requestAnimationFrame(() => twoFactorInputRef.current?.focus());
    return () => window.cancelAnimationFrame(id);
  }, [step, twoFactorMode]);

  useEffect(() => {
    document.documentElement.dataset.page = 'login';
    return () => {
      delete document.documentElement.dataset.page;
    };
  }, []);

  const goAfterLogin = (mustChangePassword: boolean) => {
    if (mustChangePassword) {
      const q = nextRaw ? '?next=' + encodeURIComponent(nextRaw) : '';
      navigate('/change-password' + q, { replace: true });
    } else {
      navigate(sanitizeNext(nextRaw), { replace: true });
    }
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (submitting) return;
    const u = username.trim();
    if (!u) {
      setError({ title: '请输入用户名' });
      return;
    }
    if (!password) {
      setError({ title: '请输入密码' });
      return;
    }
    if (captchaRequired) {
      if (!captcha) {
        if (captchaQ.isFetching) return;
        setError({ title: '图形验证码尚未就绪', hint: '请点击「换一张」重试加载验证码。' });
        return;
      }
      if (captchaExpiresAt > 0 && now >= captchaExpiresAt) {
        beginCaptcha(true);
        setError({ title: '验证码已过期', hint: '已自动刷新图形验证码，请重新输入。' });
        return;
      }
      const code = captchaCode.trim().replace(/\s+/g, '').toUpperCase();
      if (!code) {
        setError({ title: '请输入图形验证码', hint: '请输入右侧图片中的字符，不区分大小写。' });
        captchaInputRef.current?.focus();
        return;
      }
    }
    setError(null);
    setSubmitting(true);
    try {
      const outcome = await login(
        u,
        password,
        captchaRequired && captcha
          ? { captcha_id: captcha.captcha_id, captcha_code: captchaCode.trim().replace(/\s+/g, '').toUpperCase() }
          : undefined,
      );
      if (remember) writeString(REMEMBER_KEY, u);
      else removeStorage(REMEMBER_KEY);
      if (outcome.status === 'two_factor_required') {
        const methods = outcome.methods;
        setChallenge({
          token: outcome.token,
          expiresAt: Date.now() + outcome.expiresIn * 1000,
          methods,
        });
        setTwoFactorMode(methods.includes('totp') ? 'totp' : 'recovery');
        setTwoFactorCode('');
        setTwoFactorError(null);
        setPassword('');
        setShowPassword(false);
        setNow(Date.now());
        setStep('two_factor');
        setSubmitting(false);
        return;
      }
      goAfterLogin(outcome.user.must_change_password);
    } catch (err) {
      const hint = readCaptchaHint(err);
      const view = describeLoginError(err);
      const wasRequired = captchaRequired;
      if (hint.required) {
        const captchaInvalid = hint.reason === 'captcha_invalid';
        // 验证码错误/过期，或已处于验证码步骤（本次验证码已被服务端消费）→ 换新图
        if (captchaInvalid || wasRequired) beginCaptcha(true);
        else beginCaptcha(true);
      } else if (wasRequired) {
        // 已处于验证码步骤但本次响应未明确要求：旧验证码可能已消费，保守刷新
        refreshCaptcha(false);
      }
      setError(view);
      setSubmitting(false);
    }
  };

  const handleTwoFactorSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (submitting || !challenge) return;
    if (twoFactorExpired) {
      setTwoFactorError({ title: '验证会话已过期', hint: '请返回上一步重新登录。' });
      return;
    }
    const normalized = twoFactorMode === 'totp'
      ? normalizeTotpInput(twoFactorCode)
      : normalizeRecoveryInput(twoFactorCode);
    const invalid = validateTwoFactorInput(twoFactorMode, normalized);
    if (invalid) {
      setTwoFactorError({ title: invalid });
      twoFactorInputRef.current?.focus();
      return;
    }
    setTwoFactorError(null);
    setSubmitting(true);
    try {
      const user = await loginTwoFactor(challenge.token, normalized);
      goAfterLogin(user.must_change_password);
    } catch (err) {
      setTwoFactorError(describeTwoFactorError(err));
      setTwoFactorCode('');
      setSubmitting(false);
      window.requestAnimationFrame(() => twoFactorInputRef.current?.focus());
    }
  };

  const handleBackToPassword = () => {
    const wasRequired = captchaRequired;
    setStep('password');
    setChallenge(null);
    setTwoFactorCode('');
    setTwoFactorError(null);
    setError(null);
    setSubmitting(false);
    setPassword('');
    setShowPassword(false);
    if (wasRequired) {
      // 密码步骤的验证码已在成功校验时被消费，返回后必须换新图
      beginCaptcha(true);
    } else {
      window.requestAnimationFrame(() => passwordRef.current?.focus());
    }
  };

  const activeError = step === 'password' ? error : twoFactorError;
  const clearError = () => {
    if (step === 'password' && error) setError(null);
    if (step === 'two_factor' && twoFactorError) setTwoFactorError(null);
  };

  return (
    <AuthLayout>
      {/* 登录前快捷主题切换：即时生效，偏好保存在本浏览器 */}
      <div
        className="fixed right-4 top-4 z-20 hidden items-center gap-2 rounded-full border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_78%,transparent)] py-1 pl-3 pr-1.5 shadow-overlay backdrop-blur-md sm:flex"
        data-testid="login-theme-quick"
      >
        <span className="text-caption tracking-[0.08em] text-ink-3">界面风格</span>
        <ThemeQuickSwitch testIdPrefix="login-theme" />
      </div>
      <div className="grid w-full max-w-[1140px] grid-cols-1 items-center gap-10 px-5 py-10 sm:px-8 lg:grid-cols-[1.08fr_0.92fr] lg:gap-16 lg:py-12">
        {/* ── 品牌题头 ───────────────────────────────────────────── */}
        <section className="relative hidden min-w-0 flex-col items-start lg:flex" aria-label={BRAND_NAME + ' NDR'}>
          <div className="flex items-center gap-3 font-mono text-caption tracking-[0.34em] text-gold-500">
            <span className="h-px w-10 bg-[color-mix(in_srgb,var(--tj-gold-500)_60%,transparent)]" aria-hidden="true" />
            SULAN · NDR
          </div>
          <h1
            className="mt-7 font-display text-[60px] leading-none tracking-[0.1em] text-ink-1"
      style={{ textShadow: '0 0 44px color-mix(in srgb, var(--tj-cyan-500) 28%, transparent)' }}
          >
            {BRAND_NAME}
          </h1>
          <p className="mt-6 font-display text-[26px] leading-9 tracking-[0.16em] text-cyan-400">
            以镜观流 <span className="mx-1 text-ink-4">·</span> 以鉴断链
          </p>
          <p className="mt-5 max-w-[440px] text-body leading-7 text-ink-2">
            观流量之镜，断威胁之链。旁路镜像全流量采集、多引擎威胁检测、攻击链还原与 PCAP 取证，
            支持 TLS 证书解析与 key-log 会话密钥解密，在一方星图上尽览每一次潜伏与响应。
          </p>
          <div className="pointer-events-none relative mt-4 w-[300px] xl:w-[340px]">
            <StarCompass className="w-full" />
          </div>
          <div className="mt-3 flex items-center gap-3 text-small text-ink-3">
            <RuntimeVersionLabel testId="login-brand-version" className="font-mono text-ink-2" />
            <span className="h-3 w-px bg-line-2" aria-hidden="true" />
            <span>{APP_SUBTITLE}</span>
          </div>
        </section>

        {/* ── 登录表单 ───────────────────────────────────────────── */}
        <section className="relative mx-auto w-full min-w-0 max-w-[430px]" aria-label="登录">
          {/* 移动端品牌 */}
          <div className="mb-6 flex items-center gap-3 lg:hidden">
            <CompassMark size={42} />
            <div>
              <div className="font-display text-[24px] leading-7 tracking-[0.14em] text-ink-1">
                {BRAND_NAME} <span className="ml-0.5 font-mono text-small tracking-[0.22em] text-gold-500">NDR</span>
              </div>
              <div className="mt-0.5 text-small tracking-[0.08em] text-cyan-400">以镜观流 · 以鉴断链</div>
            </div>
          </div>

          <div className="tj-glass relative overflow-hidden rounded-lg border border-line-1 shadow-overlay">
            <span
              aria-hidden="true"
              className="absolute inset-x-0 top-0 h-px bg-[linear-gradient(90deg,transparent,var(--tj-gold-500),var(--tj-cyan-400),transparent)] opacity-80"
            />
            <div className="tj-corners pointer-events-none absolute inset-0 rounded-lg" aria-hidden="true">
              <span className="tj-corner-tr" />
              <span className="tj-corner-bl" />
            </div>

            <div className="relative px-7 pb-7 pt-8 sm:px-9 sm:pb-8">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="font-mono text-caption tracking-[0.28em] text-cyan-400">
                    {step === 'password' ? 'SECURE CONSOLE' : 'TWO-FACTOR AUTH'}
                  </p>
                  <h2 className="mt-2 text-[24px] font-medium leading-8 text-ink-1">
                    {step === 'password' ? '登录指挥控制台' : '二次身份验证'}
                  </h2>
                  <p className="mt-1.5 text-small leading-5 text-ink-3">
                    {step === 'password'
                      ? '使用分配的账号进入' + BRAND_NAME + ' NDR，所有操作均写入审计日志。'
                      : '该账号已启用两步验证，请输入身份验证器动态码或恢复码完成登录。'}
                  </p>
                </div>
                <CompassMark size={40} className="mt-1 hidden shrink-0 sm:block" />
              </div>

              {activeError ? (
                <div
                  id="login-error"
                  role="alert"
                  aria-live="assertive"
                  className="mt-5 flex items-start gap-2.5 rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_45%,transparent)] bg-cinnabar-soft px-3 py-2.5"
                >
                  <CircleAlert size={16} className="mt-0.5 shrink-0 text-cinnabar-400" aria-hidden="true" />
                  <div className="min-w-0">
                    <p className="text-body font-medium text-ink-1">{activeError.title}</p>
                    {activeError.hint ? <p className="mt-0.5 text-small leading-5 text-ink-2">{activeError.hint}</p> : null}
                  </div>
                </div>
              ) : null}

              {step === 'password' ? (
                <form className="mt-6 space-y-4" onSubmit={handleSubmit} noValidate data-testid="login-password-form">
                  <Field label="用户名" htmlFor="login-username" required>
                    <div className="relative">
                      <UserRound size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
                      <Input
                        id="login-username"
                        name="username"
                        value={username}
                        onChange={(e) => {
                          setUsername(e.target.value);
                          clearError();
                        }}
                        placeholder="请输入用户名"
                        autoComplete="username"
                        autoCapitalize="off"
                        autoCorrect="off"
                        spellCheck={false}
                        maxLength={64}
                        invalid={!!error}
                        aria-invalid={!!error}
                        className="h-9 text-body"
                        style={{ paddingLeft: 34 }}
                      />
                    </div>
                  </Field>

                  <Field label="密码" htmlFor="login-password" required>
                    <div className="relative">
                      <LockKeyhole size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
                      <Input
                        id="login-password"
                        ref={passwordRef}
                        name="password"
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => {
                          setPassword(e.target.value);
                          clearError();
                        }}
                        placeholder="请输入密码"
                        autoComplete="current-password"
                        maxLength={128}
                        invalid={!!error && !captchaRequired}
                        aria-invalid={!!error}
                        className="h-9 text-body"
                        style={{ paddingLeft: 34, paddingRight: 40 }}
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? '隐藏密码' : '显示密码'}
                        aria-pressed={showPassword}
                        title={showPassword ? '隐藏密码' : '显示密码'}
                        className="absolute right-1 top-1/2 flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-sm text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1 focus-visible:shadow-focus"
                      >
                        {showPassword ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
                      </button>
                    </div>
                  </Field>

                  {captchaRequired ? (
                    <Field label="图形验证码" htmlFor="login-captcha" required>
                      <div data-testid="login-captcha-block">
                        <div className="flex items-center gap-2">
                          <div className="relative min-w-0 flex-1">
                            <ShieldQuestion size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
                            <Input
                              id="login-captcha"
                              ref={captchaInputRef}
                              name="captcha_code"
                              value={captchaCode}
                              onChange={(e) => {
                                setCaptchaCode(e.target.value.toUpperCase());
                                clearError();
                              }}
                              placeholder={captcha ? '输入 ' + captcha.length + ' 位字符' : '请输入验证码'}
                              autoComplete="off"
                              autoCapitalize="characters"
                              autoCorrect="off"
                              spellCheck={false}
                              maxLength={12}
                              invalid={!!error}
                              aria-invalid={!!error}
                              aria-describedby="login-captcha-status"
                              className="h-[50px] font-mono text-body uppercase tracking-[0.18em]"
                              style={{ paddingLeft: 34 }}
                            />
                          </div>
                          <div className="shrink-0">
                            {captcha ? (
                              <button
                                type="button"
                                onClick={() => refreshCaptcha(true)}
                                title="点击刷新验证码"
                                aria-label="刷新图形验证码"
                                className="relative block overflow-hidden rounded-md border border-line-2 bg-bg-2 transition-colors hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_55%,transparent)] focus-visible:shadow-focus"
                              >
                                <img
                                  src={captchaImageSrc(captcha.image_svg)}
                                  alt="图形验证码"
                                  width={150}
                                  height={50}
                                  draggable={false}
                                  className="block h-[50px] w-[150px] select-none object-contain"
                                  data-testid="login-captcha-image"
                                />
                                {captchaQ.isFetching ? (
                                  <span className="absolute inset-0 flex items-center justify-center bg-bg-0/70">
                                    <Spinner size={16} />
                                  </span>
                                ) : null}
                              </button>
                            ) : captchaQ.isError && !captchaQ.isFetching ? (
                              <button
                                type="button"
                                onClick={() => refreshCaptcha(true)}
                                className="flex h-[50px] w-[150px] flex-col items-center justify-center gap-1 rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_45%,transparent)] bg-cinnabar-soft text-caption text-ink-2 transition-colors hover:text-ink-1 focus-visible:shadow-focus"
                                data-testid="login-captcha-retry"
                              >
                                <span className="inline-flex items-center gap-1 text-cinnabar-400"><CircleAlert size={12} aria-hidden="true" /> 验证码加载失败</span>
                                <span className="inline-flex items-center gap-1 text-cyan-400"><RefreshCw size={11} aria-hidden="true" /> 点击重试</span>
                              </button>
                            ) : (
                              <div
                                className="flex h-[50px] w-[150px] items-center justify-center gap-1.5 rounded-md border border-line-2 bg-bg-2 text-caption text-ink-3"
                                data-testid="login-captcha-loading"
                              >
                                <Spinner size={14} /> 正在加载验证码…
                              </div>
                            )}
                          </div>
                        </div>
                        <div id="login-captcha-status" className="mt-1.5 flex items-center justify-between gap-2 text-caption text-ink-3">
                          <span>
                            {captcha
                              ? captchaRemaining > 0
                                ? '不区分大小写 · 剩余有效期 ' + formatRemaining(captchaRemaining)
                                : '验证码已过期，正在刷新…'
                              : captchaQ.isError
                                ? '验证码加载失败，可点击右侧重试，不影响查看登录提示。'
                                : '正在获取图形验证码…'}
                          </span>
                          <button
                            type="button"
                            onClick={() => refreshCaptcha(true)}
                            disabled={captchaQ.isFetching && !captcha}
                            className="inline-flex shrink-0 items-center gap-1 rounded-sm text-caption text-cyan-400 transition-colors hover:text-cyan-300 disabled:cursor-not-allowed disabled:text-ink-3 focus-visible:shadow-focus"
                          >
                            <RefreshCw size={11} aria-hidden="true" /> 换一张
                          </button>
                        </div>
                        <p className="mt-1 text-caption leading-5 text-ink-4">
                          连续登录失败达到阈值后需要输入图形验证码；验证码一次性有效，错误或过期会自动刷新。
                        </p>
                      </div>
                    </Field>
                  ) : null}

                  <div className="flex items-center justify-between gap-3 pt-0.5">
                    <Checkbox id="login-remember" checked={remember} onCheckedChange={(v) => setRemember(v === true)} label="记住用户名" />
                    <span className="text-caption text-ink-4" title="请联系系统管理员重置密码">
                      忘记密码？请联系管理员
                    </span>
                  </div>

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="mt-1 w-full"
                    loading={submitting}
                    disabled={captchaRequired && !captcha && captchaQ.isFetching}
                    iconRight={!submitting ? <ArrowRight size={15} aria-hidden="true" /> : undefined}
                  >
                    {submitting ? '正在验证…' : '进入控制台'}
                  </Button>
                </form>
              ) : (
                <form className="mt-6 space-y-4" onSubmit={handleTwoFactorSubmit} noValidate data-testid="login-2fa-form">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line-1 bg-bg-2/70 px-3 py-2">
                    <span className="inline-flex min-w-0 items-center gap-1.5 text-small text-ink-2">
                      <UserRound size={13} className="shrink-0 text-ink-3" aria-hidden="true" />
                      <span className="truncate" data-testid="login-2fa-user">{username.trim()}</span>
                    </span>
                    <Tag tone={twoFactorExpired ? 'cinnabar' : twoFactorRemaining <= 30 ? 'gold' : 'cyan'}>
                      {twoFactorExpired ? '验证会话已过期' : '剩余 ' + formatRemaining(twoFactorRemaining)}
                    </Tag>
                  </div>

                  {twoFactorExpired ? (
                    <div
                      role="alert"
                      data-testid="login-2fa-expired"
                      className="flex items-start gap-2.5 rounded-md border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-gold-soft px-3 py-2.5"
                    >
                      <CircleAlert size={16} className="mt-0.5 shrink-0 text-gold-500" aria-hidden="true" />
                      <div className="min-w-0">
                        <p className="text-body font-medium text-ink-1">验证会话已过期</p>
                        <p className="mt-0.5 text-small leading-5 text-ink-2">为保护账号安全，请返回上一步重新输入密码登录。</p>
                      </div>
                    </div>
                  ) : null}

                  <Field
                    label={twoFactorMode === 'totp' ? '身份验证器动态码' : '恢复码'}
                    htmlFor="login-2fa-code"
                    required
                    extra={<span className="font-mono text-caption text-ink-4">{twoFactorMode === 'totp' ? '6 位数字' : '一次性使用'}</span>}
                  >
                    <div className="relative">
                      {twoFactorMode === 'totp' ? (
                        <Smartphone size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
                      ) : (
                        <KeyRound size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" aria-hidden="true" />
                      )}
                      <Input
                        id="login-2fa-code"
                        ref={twoFactorInputRef}
                        name="code"
                        value={twoFactorCode}
                        onChange={(e) => {
                          const next = twoFactorMode === 'totp'
                            ? normalizeTotpInput(e.target.value)
                            : normalizeRecoveryInput(e.target.value);
                          setTwoFactorCode(next);
                          if (twoFactorError) setTwoFactorError(null);
                        }}
                        placeholder={twoFactorMode === 'totp' ? '请输入 6 位动态码' : '请输入恢复码（如 XXXXX-XXXXX）'}
                        inputMode={twoFactorMode === 'totp' ? 'numeric' : 'text'}
                        autoComplete="one-time-code"
                        autoCapitalize="characters"
                        autoCorrect="off"
                        spellCheck={false}
                        maxLength={twoFactorMode === 'totp' ? 6 : 32}
                        disabled={twoFactorExpired}
                        invalid={!!twoFactorError}
                        aria-invalid={!!twoFactorError}
                        className={
                          twoFactorMode === 'totp'
                            ? 'h-12 text-center font-mono text-[22px] tracking-[0.5em]'
                            : 'h-12 font-mono text-body tracking-[0.12em]'
                        }
                        style={twoFactorMode === 'totp' ? { paddingLeft: 12, paddingRight: 12 } : { paddingLeft: 34 }}
                        data-testid="login-2fa-input"
                      />
                    </div>
                  </Field>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    {canToggleTwoFactorMode ? (
                      <button
                        type="button"
                        onClick={() => {
                          setTwoFactorMode((m) => (m === 'totp' ? 'recovery' : 'totp'));
                          setTwoFactorCode('');
                          setTwoFactorError(null);
                        }}
                        className="rounded-sm text-small text-cyan-400 transition-colors hover:text-cyan-300 focus-visible:shadow-focus"
                        data-testid="login-2fa-toggle-mode"
                      >
                        {twoFactorMode === 'totp' ? '使用恢复码登录' : '使用动态码登录'}
                      </button>
                    ) : <span />}
                    <span className="text-caption text-ink-4">
                      {twoFactorMode === 'totp' ? '打开身份验证器查看当前 6 位动态码' : '每个恢复码仅可使用一次，使用后即失效'}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 pt-0.5">
                    <Button
                      type="button"
                      variant="secondary"
                      size="lg"
                      className="shrink-0"
                      icon={<ArrowLeft size={15} aria-hidden="true" />}
                      onClick={handleBackToPassword}
                      data-testid="login-2fa-back"
                    >
                      上一步
                    </Button>
                    <Button
                      type="submit"
                      variant="primary"
                      size="lg"
                      className="min-w-0 flex-1"
                      loading={submitting}
                      disabled={twoFactorExpired || !challenge}
                      iconRight={!submitting ? <ArrowRight size={15} aria-hidden="true" /> : undefined}
                      data-testid="login-2fa-submit"
                    >
                      {submitting ? '正在验证…' : '验证并进入控制台'}
                    </Button>
                  </div>

                  <p className="text-caption leading-5 text-ink-4">
                    验证会话有效期 5 分钟；动态码每 30 秒更新一次，若提示不正确请等待下一组动态码或改用恢复码。
                  </p>
                </form>
              )}

              {demoHint ? (
                <div className="mt-5 rounded-md border border-[color-mix(in_srgb,var(--tj-gold-500)_30%,transparent)] bg-gold-soft px-3 py-2.5">
                  <div className="flex items-center gap-1.5 text-caption font-medium tracking-[0.08em] text-gold-500">
                    <Info size={12} aria-hidden="true" /> 演示环境
                  </div>
                  <p className="mt-1 text-small leading-5 text-ink-2">
                    初始账号 <code className="font-mono text-gold-500">{DEMO_ACCOUNT.username}</code>；初始密码为随机生成，请查看服务器{' '}
                    <code className="font-mono text-gold-500">data/initial_admin_password.txt</code>（或部署时设置的 NDR_INITIAL_ADMIN_PASSWORD），首次登录需修改密码。
                  </p>
                </div>
              ) : null}
            </div>

            <div className="relative flex items-center justify-between gap-2 border-t border-line-1 px-7 py-3 text-caption text-ink-4 sm:px-9">
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck size={12} className="text-ok" aria-hidden="true" /> 操作留痕 · 审计可溯
              </span>
              <RuntimeVersionLabel testId="login-card-version" className="font-mono" />
            </div>
          </div>

          <p className="mt-4 text-center text-caption leading-5 text-ink-4">
            登录即表示您知晓：本系统所有操作均会被记录并用于安全审计。
          </p>
        </section>
      </div>
    </AuthLayout>
  );
}

export default LoginPage;
