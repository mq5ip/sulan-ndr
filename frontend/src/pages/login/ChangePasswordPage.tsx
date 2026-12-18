import { useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { CheckCircle2, Circle, CircleAlert, KeyRound, LockKeyhole, LogOut, RotateCcw, ShieldCheck } from 'lucide-react';
import { Banner, Button, Field, Input } from '@/components/ui';
import { CompassMark } from '@/components/BrandMark';
import { authApi } from '@/api/auth';
import { systemApi } from '@/api/system';
import { ApiError, errorMessage } from '@/api/client';
import { tokenStore } from '@/api/session';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { cn } from '@/lib/cn';
import {
  DEFAULT_PASSWORD_POLICY,
  parsePasswordPolicy,
  passwordChecks,
  passwordStrength,
  validatePassword,
} from '@/lib/password';
import { APP_VERSION } from '@/lib/version';
import { toast } from '@/stores/toast';
import { useAuthStore } from '@/stores/auth';
import { AuthLayout } from '@/layouts/AuthLayout';

interface FieldErrors {
  current?: string;
  next?: string;
  confirm?: string;
  general?: string;
}

const STRENGTH_BG: Record<number, string> = {
  1: 'bg-danger',
  2: 'bg-sev-high',
  3: 'bg-warn',
  4: 'bg-ok',
};

const STRENGTH_TEXT: Record<number, string> = {
  1: 'text-cinnabar-400',
  2: 'text-sev-high',
  3: 'text-warn',
  4: 'text-ok',
};

/**
 * 修改密码页：
 * - 首次登录 must_change_password=true 时全屏强制（不可跳过，仅可退出登录）
 * - 主动改密（/change-password）可返回控制台
 * - 读取 security 类设置生成实时规则校验与强度条；成功后清空会话并要求重新登录
 */
export function ChangePasswordPage() {
  useDocumentTitle('修改密码');
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const nextRaw = searchParams.get('next');
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const forced = !!user?.must_change_password;

  const [current, setCurrent] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [touched, setTouched] = useState<{ current?: boolean; next?: boolean; confirm?: boolean }>({});
  const [serverErrors, setServerErrors] = useState<FieldErrors>({});
  const [submitting, setSubmitting] = useState(false);

  // 密码策略（security.password.*）：viewer+ 可读；失败时回退默认策略
  const policyQ = useQuery({
    queryKey: ['system', 'settings', 'security'],
    queryFn: () => systemApi.settings('security'),
    retry: 0,
    staleTime: 300_000,
    refetchOnWindowFocus: false,
  });
  const policy = useMemo(
    () => (policyQ.data?.items ? parsePasswordPolicy(policyQ.data.items) : DEFAULT_PASSWORD_POLICY),
    [policyQ.data],
  );
  const checks = useMemo(() => passwordChecks(newPassword, policy), [newPassword, policy]);
  const strength = useMemo(() => passwordStrength(newPassword, policy), [newPassword, policy]);

  const clientErrors = useMemo(() => {
    const e: FieldErrors = {};
    if (!current) e.current = '请输入当前密码';
    if (newPassword) {
      const v = validatePassword(newPassword, policy);
      if (v) e.next = v;
    }
    if (confirmPassword && confirmPassword !== newPassword) e.confirm = '两次输入的新密码不一致';
    return e;
  }, [current, newPassword, confirmPassword, policy]);

  const currentError = touched.current ? clientErrors.current : serverErrors.current;
  const newError = touched.next || newPassword ? clientErrors.next ?? (touched.next ? undefined : serverErrors.next) : serverErrors.next;
  const confirmError = touched.confirm || confirmPassword ? clientErrors.confirm : serverErrors.confirm;

  const clearServer = (key: keyof FieldErrors) => {
    setServerErrors((prev) => {
      if (!prev[key] && !prev.general) return prev;
      const nextErr = { ...prev };
      delete nextErr[key];
      delete nextErr.general;
      return nextErr;
    });
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (submitting) return;
    setTouched({ current: true, next: true, confirm: true });
    const e1 = !current ? '请输入当前密码' : undefined;
    const e2 = validatePassword(newPassword, policy);
    const e3 = !confirmPassword ? '请再次输入新密码' : confirmPassword !== newPassword ? '两次输入的新密码不一致' : undefined;
    if (e1 || e2 || e3) {
      setServerErrors({});
      return;
    }
    if (current === newPassword) {
      setServerErrors({ next: '新密码不能与当前密码相同' });
      return;
    }
    setSubmitting(true);
    setServerErrors({});
    try {
      await authApi.changePassword({ current_password: current, new_password: newPassword });
      toast.success('密码已修改，请使用新密码重新登录', { title: '修改成功' });
      // 会话失效：清空令牌并回到登录页（按 API 约定改密后需重新登录）
      tokenStore.clear();
      useAuthStore.setState({ status: 'anonymous', user: null, bootError: null });
      const q = nextRaw ? `?next=${encodeURIComponent(nextRaw)}` : '';
      navigate(`/login${q}`, { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 422) {
          const fe = err.fieldErrors;
          const nextErrors: FieldErrors = {};
          for (const [field, message] of Object.entries(fe)) {
            if (field === 'current_password') nextErrors.current = message;
            else if (field === 'new_password') nextErrors.next = message;
            else if (field === 'confirm_password') nextErrors.confirm = message;
            else nextErrors.general = nextErrors.general ? `${nextErrors.general}；${message}` : message;
          }
          if (nextErrors.current || nextErrors.next || nextErrors.confirm || nextErrors.general) {
            setServerErrors(nextErrors);
            setTouched({});
            setSubmitting(false);
            return;
          }
        }
        if (err.status === 400 || err.status === 401 || err.status === 403) {
          setServerErrors({ current: err.message || '当前密码不正确' });
          setTouched({});
          setSubmitting(false);
          return;
        }
        setServerErrors({ general: err.message || '修改密码失败，请稍后重试' });
      } else {
        setServerErrors({ general: errorMessage(err, '修改密码失败，请稍后重试') });
      }
      setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <AuthLayout>
      <div className="w-full max-w-[520px] px-5 py-12">
        <div className="mb-5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <CompassMark size={38} />
            <div>
              <div className="font-display text-[20px] leading-6 tracking-[0.12em] text-ink-1">
                溯澜 <span className="ml-0.5 font-mono text-caption tracking-[0.22em] text-gold-500">NDR</span>
              </div>
              <div className="mt-0.5 text-caption tracking-[0.06em] text-ink-3">账号安全 · 修改密码</div>
            </div>
          </div>
          <span className="font-mono text-caption text-ink-4">v{APP_VERSION}</span>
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

          <div className="relative px-7 py-7 sm:px-8">
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_35%,transparent)] bg-cyan-soft text-cyan-400">
                <KeyRound size={17} aria-hidden="true" />
              </span>
              <div>
                <p className="font-mono text-caption tracking-[0.24em] text-ink-4">ACCOUNT SECURITY</p>
                <h1 className="font-display text-[24px] leading-8 text-ink-1">
                  {forced ? '首次登录 · 请修改初始密码' : '修改密码'}
                </h1>
              </div>
            </div>
            <p className="mt-3 text-small leading-6 text-ink-2">
              {forced
                ? '为保障平台安全，请先修改管理员分配的初始密码，完成后才能继续使用溯澜 NDR。'
                : '定期更换密码可降低账号泄露风险。修改成功后将使用新密码重新登录。'}
            </p>

            {forced ? (
              <Banner tone="warn" inline className="mt-4">
                当前账号处于「必须修改密码」状态，在完成修改前无法访问其他页面。
              </Banner>
            ) : null}

            {serverErrors.general ? (
              <div
                role="alert"
                className="mt-4 flex items-start gap-2.5 rounded-md border border-[color-mix(in_srgb,var(--tj-danger)_45%,transparent)] bg-cinnabar-soft px-3 py-2.5"
              >
                <CircleAlert size={16} className="mt-0.5 shrink-0 text-cinnabar-400" aria-hidden="true" />
                <div className="min-w-0">
                  <p className="text-body font-medium text-ink-1">修改密码失败</p>
                  <p className="mt-0.5 text-small leading-5 text-ink-2">{serverErrors.general}</p>
                </div>
              </div>
            ) : null}

            <form className="mt-5 space-y-4" onSubmit={handleSubmit} noValidate>
              <Field label="当前密码" htmlFor="cp-current" required error={currentError}>
                <div className="relative">
                  <LockKeyhole
                    size={15}
                    className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3"
                    aria-hidden="true"
                  />
                  <Input
                    id="cp-current"
                    name="current_password"
                    type="password"
                    value={current}
                    onChange={(e) => {
                      setCurrent(e.target.value);
                      clearServer('current');
                    }}
                    placeholder="请输入当前使用的密码"
                    autoComplete="current-password"
                    maxLength={128}
                    invalid={!!currentError}
                    className="h-9 text-body"
                    style={{ paddingLeft: 34 }}
                  />
                </div>
              </Field>

              <Field
                label="新密码"
                htmlFor="cp-new"
                required
                error={newError}
                hint={`至少 ${policy.minLength} 位${policy.requireComplexity ? '，且包含大写字母、小写字母、数字、符号中至少 3 类' : ''}；不能与当前密码相同。`}
              >
                <Input
                  id="cp-new"
                  name="new_password"
                  type="password"
                  value={newPassword}
                  onChange={(e) => {
                    setNewPassword(e.target.value);
                    if (e.target.value && confirmPassword) setTouched((t) => ({ ...t, confirm: true }));
                    clearServer('next');
                  }}
                  placeholder="请设置新密码"
                  autoComplete="new-password"
                  maxLength={128}
                  invalid={!!newError}
                  className="h-9 font-mono text-body"
                />
                <div className="mt-1">
                  <ul className="grid gap-1" aria-label="密码规则校验">
                    {checks.map((c) => (
                      <li
                        key={c.id}
                        className={cn('flex items-center gap-1.5 text-caption', c.ok ? 'text-ok' : 'text-ink-3')}
                      >
                        {c.ok ? <CheckCircle2 size={12} aria-hidden="true" /> : <Circle size={12} aria-hidden="true" />}
                        <span>{c.label}</span>
                        <span className="sr-only">{c.ok ? '（已满足）' : '（未满足）'}</span>
                      </li>
                    ))}
                  </ul>
                  <div className="mt-2 flex items-center gap-2.5" aria-live="polite">
                    <div className="flex flex-1 gap-1" aria-hidden="true">
                      {[0, 1, 2, 3].map((i) => (
                        <span
                          key={i}
                          className={cn(
                            'h-1 flex-1 rounded-sm transition-colors duration-200',
                            newPassword && i < strength.score ? STRENGTH_BG[strength.score] : 'bg-bg-4',
                          )}
                        />
                      ))}
                    </div>
                    <span
                      className={cn(
                        'w-16 text-right text-caption',
                        newPassword ? STRENGTH_TEXT[strength.score] ?? 'text-ink-3' : 'text-ink-4',
                      )}
                    >
                      {newPassword ? `强度：${strength.label}` : '密码强度'}
                    </span>
                  </div>
                </div>
              </Field>

              <Field label="确认新密码" htmlFor="cp-confirm" required error={confirmError}>
                <Input
                  id="cp-confirm"
                  name="confirm_password"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    clearServer('confirm');
                  }}
                  onBlur={() => setTouched((t) => ({ ...t, confirm: true }))}
                  placeholder="请再次输入新密码"
                  autoComplete="new-password"
                  maxLength={128}
                  invalid={!!confirmError}
                  className="h-9 font-mono text-body"
                />
              </Field>

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="mt-1 w-full"
                loading={submitting}
                icon={<ShieldCheck size={15} aria-hidden="true" />}
              >
                {submitting ? '正在提交…' : '修改密码并重新登录'}
              </Button>
            </form>

            <div className="mt-5 flex items-center justify-between gap-3 border-t border-line-1 pt-4">
              {forced ? (
                <span className="text-caption text-ink-4">此步骤不可跳过</span>
              ) : (
                <Button variant="ghost" size="sm" icon={<RotateCcw size={13} aria-hidden="true" />} onClick={() => navigate('/dashboard')}>
                  返回控制台
                </Button>
              )}
              <Button variant="ghost" size="sm" icon={<LogOut size={13} aria-hidden="true" />} onClick={handleLogout}>
                退出登录
              </Button>
            </div>
          </div>
        </div>

        <p className="mt-4 text-center text-caption leading-5 text-ink-4">
          密码修改记录将写入审计日志。如非本人操作，请立即联系系统管理员。
        </p>
      </div>
    </AuthLayout>
  );
}

export default ChangePasswordPage;
