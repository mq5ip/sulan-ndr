// 登录验证码 / 2FA 相关的纯函数与错误文案（便于单测与复用）。
import { ApiError, errorMessage } from '@/api/client';
import type { LoginResult, TwoFactorChallenge } from '@/types/api';

export interface LoginErrorView {
  title: string;
  hint?: string;
}

export type TwoFactorInputMode = 'totp' | 'recovery';

/** 判断 POST /auth/login 的响应是否为 2FA 挑战（不签发令牌） */
export function isTwoFactorChallenge(res: LoginResult | null | undefined): res is TwoFactorChallenge {
  if (!res || typeof res !== 'object') return false;
  const r = res as unknown as Record<string, unknown>;
  return r.two_factor_required === true && typeof r.two_factor_token === 'string' && r.two_factor_token.length > 0;
}

export interface CaptchaHint {
  /** 本次失败后是否必须携带图形验证码才能继续登录 */
  required: boolean;
  /** 服务端 details.reason（captcha_required | captcha_invalid | invalid_credentials …） */
  reason?: string;
}

/** 从登录错误中提取验证码提示（以服务端 details.captcha_required / CAPTCHA_REQUIRED 为准） */
export function readCaptchaHint(err: unknown): CaptchaHint {
  if (!(err instanceof ApiError)) return { required: false };
  const d = err.details && typeof err.details === 'object' && !Array.isArray(err.details)
    ? (err.details as Record<string, unknown>)
    : {};
  const codeRequired = err.code === 'CAPTCHA_REQUIRED';
  const required = d.captcha_required === true || codeRequired;
  const reason = typeof d.reason === 'string'
    ? d.reason
    : codeRequired
      ? 'captcha_required'
      : undefined;
  return { required, reason };
}

/** 把服务端生成的 SVG 验证码编码为 data URL（以图片渲染，不向 DOM 注入原始 SVG） */
export function captchaImageSrc(imageSvg: string): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(imageSvg)}`;
}

/** 把登录失败翻译成面向用户的一等提示（锁定 / 凭据错误 / 验证码 / 限流 / 网络） */
export function describeLoginError(err: unknown): LoginErrorView {
  if (err instanceof ApiError) {
    const details = (err.details && typeof err.details === 'object' && !Array.isArray(err.details))
      ? (err.details as Record<string, unknown>)
      : {};
    const captchaReason = typeof details.reason === 'string' ? details.reason : undefined;
    if (err.status === 400 && (err.code === 'CAPTCHA_REQUIRED' || details.captcha_required === true)) {
      if (captchaReason === 'captcha_invalid') {
        return { title: '验证码错误或已过期', hint: '已自动刷新图形验证码，请重新输入。' };
      }
      return { title: '请输入图形验证码', hint: '请完成图形验证码校验后重试。' };
    }
    if (err.status === 401) {
      if (err.reason === 'locked' || details.locked === true) {
        const untilRaw = details.locked_until ?? details.until ?? details.retry_at;
        const until = typeof untilRaw === 'string' ? untilRaw : '';
        return {
          title: '账号已被临时锁定',
          hint: until
            ? `请于 ${formatLockTime(until)} 后重试，或联系管理员解锁。`
            : '连续登录失败次数过多，请稍后重试，或联系管理员解锁。',
        };
      }
      return {
        title: '用户名或密码错误',
        hint: details.captcha_required === true
          ? '请输入图形验证码后重试；连续失败多次将临时锁定账号。'
          : '请检查大小写与输入法后重试；连续失败多次将临时锁定账号。',
      };
    }
    if (err.status === 429) {
      const wait = err.retryAfter ? `请 ${err.retryAfter} 秒后重试。` : '请稍后再试。';
      return { title: '尝试过于频繁', hint: wait };
    }
    if (err.status === 403) {
      return { title: '登录被拒绝', hint: err.message || '该账号当前不可登录，请联系管理员。' };
    }
    if (err.isNetworkError) {
      return { title: '无法连接服务器', hint: err.message };
    }
    return { title: err.message || '登录失败', hint: err.code ? `错误代码：${err.code}` : undefined };
  }
  return { title: errorMessage(err, '登录失败，请稍后重试') };
}

/** 本地时间格式化（避免 lib 层依赖 UI 工具） */
function formatLockTime(iso: string): string {
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  return `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())} ${p(t.getHours())}:${p(t.getMinutes())}`;
}

/** 二次验证失败提示：服务端对错误码/过期/重放统一 401 invalid_two_factor */
export function describeTwoFactorError(err: unknown): LoginErrorView {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      if (err.reason === 'invalid_two_factor') {
        return {
          title: '验证码不正确或已失效',
          hint: '请检查身份验证器动态码或恢复码后重试；若验证会话已过期，请返回上一步重新登录。',
        };
      }
      return { title: '二次验证失败', hint: err.message || '请返回上一步重新登录。' };
    }
    if (err.status === 429) {
      const wait = err.retryAfter ? `请 ${err.retryAfter} 秒后重试。` : '请稍后再试。';
      return { title: '尝试过于频繁', hint: wait };
    }
    if (err.status === 400) {
      return { title: '验证码不正确', hint: err.message || '请输入 6 位动态码或有效的恢复码。' };
    }
    if (err.status === 403) {
      return { title: '验证被拒绝', hint: err.message || '请返回上一步重新登录。' };
    }
    if (err.isNetworkError) {
      return { title: '无法连接服务器', hint: err.message };
    }
    return { title: err.message || '二次验证失败，请重试', hint: err.code ? `错误代码：${err.code}` : undefined };
  }
  return { title: errorMessage(err, '二次验证失败，请重试') };
}

/** 动态码输入：仅保留数字，最多 6 位 */
export function normalizeTotpInput(raw: string): string {
  return raw.replace(/\D/g, '').slice(0, 6);
}

/** 恢复码输入：去空白、转大写（后端忽略大小写与连字符） */
export function normalizeRecoveryInput(raw: string): string {
  return raw.replace(/\s+/g, '').toUpperCase().slice(0, 64);
}

/** 校验二次验证输入；返回 null 表示通过 */
export function validateTwoFactorInput(mode: TwoFactorInputMode, raw: string): string | null {
  const v = raw.trim();
  if (!v) return mode === 'totp' ? '请输入 6 位动态码' : '请输入恢复码';
  if (mode === 'totp') return /^\d{6}$/.test(v) ? null : '动态码为 6 位数字';
  const compact = v.replace(/[\s-]+/g, '');
  if (compact.length < 8 || !/^[A-Za-z0-9]+$/.test(compact)) return '恢复码格式不正确，请检查后重试';
  return null;
}

/** 把剩余秒数格式化为 mm:ss */
export function formatRemaining(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
}

/** 生成恢复码下载文本（仅包含恢复码与必要说明，不含密钥/口令） */
export function recoveryCodesText(codes: string[], opts: { account?: string; issuer?: string; generatedAt?: string } = {}): string {
  const lines = [
    `${opts.issuer || '溯澜 NDR'} · 二次身份验证恢复码`,
    opts.account ? `账号：${opts.account}` : '',
    opts.generatedAt ? `生成时间：${opts.generatedAt}` : '',
    '说明：每个恢复码仅可使用一次；请离线妥善保管，不要通过明文渠道发送。',
    '',
    ...codes,
    '',
  ];
  return lines.filter((l, i) => !(l === '' && (i === 1 || i === 2))).join('\n');
}

/** 触发浏览器下载纯文本文件（恢复码一次性保存用） */
export function downloadTextFile(filename: string, text: string): void {
  if (typeof document === 'undefined' || typeof URL === 'undefined') return;
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** 账户安全操作（启用/停用/重置恢复码/管理员重置）的错误文案 */
export function describeTwoFactorActionError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 400) {
      if (err.reason === 'invalid_credentials') return '密码不正确，请重新输入。';
      if (err.reason === 'invalid_code') return '验证码不正确或已失效，请重新输入。';
      return err.message || '请求失败，请检查输入后重试。';
    }
    if (err.status === 409) {
      if (err.reason === 'already_enabled') return '两步验证已启用，已刷新为最新状态。';
      if (err.reason === 'not_enabled') return '两步验证当前未启用，已刷新为最新状态。';
      if (err.reason === 'setup_required') return '请先发起绑定设置并扫描二维码。';
      if (err.reason === 'two_factor_disabled') return '两步验证功能已被系统管理员禁用。';
      return err.message || '当前状态不允许此操作，请刷新后重试。';
    }
    if (err.status === 401) return '登录状态已失效，请重新登录后再试。';
    if (err.status === 403) return err.message || '当前账号无权执行此操作。';
    if (err.status === 429) {
      return err.retryAfter ? `操作过于频繁，请 ${err.retryAfter} 秒后重试。` : '操作过于频繁，请稍后重试。';
    }
    if (err.isNetworkError) return err.message;
    return err.message || '请求失败，请重试。';
  }
  return errorMessage(err, '请求失败，请重试。');
}

/** 停用 / 重置恢复码时输入的凭据：6 位纯数字视为 TOTP，否则按恢复码规范处理 */
export function normalizeSecondFactorCode(raw: string): string {
  const v = raw.trim();
  if (/^\d+$/.test(v)) return v.slice(0, 6);
  return normalizeRecoveryInput(v);
}

/** 校验停用 / 重置恢复码输入（支持 TOTP 6 位码或恢复码）；返回 null 表示通过 */
export function validateSecondFactorCode(raw: string): string | null {
  const v = raw.trim();
  if (!v) return '请输入动态码或恢复码';
  if (/^\d+$/.test(v)) return /^\d{6}$/.test(v) ? null : '动态码为 6 位数字';
  return validateTwoFactorInput('recovery', v);
}
