import { apiFetch } from './client';
import type {
  CaptchaOut,
  ChangePasswordRequest,
  LoginRequest,
  LoginResult,
  LoginTwoFactorRequest,
  RecoveryCodesOut,
  TokenResponse,
  TwoFactorActionRequest,
  TwoFactorDisableOut,
  TwoFactorEnableOut,
  TwoFactorSetupOut,
  TwoFactorStatusOut,
  UserOut,
} from '@/types/api';

// 认证相关接口（docs/API.md §2）。
// 注意：login / refresh 不附带旧 token；refresh 在 client.ts 内单飞实现。
export const authApi = {
  /** 获取一次性图形验证码（不附带登录令牌） */
  captcha(signal?: AbortSignal): Promise<CaptchaOut> {
    return apiFetch<CaptchaOut>('/auth/captcha', { auth: false, retryOn401: false, signal });
  },
  /** 密码登录：成功返回 TokenResponse；已启用 2FA 时返回两步挑战 */
  login(body: LoginRequest): Promise<LoginResult> {
    return apiFetch<LoginResult>('/auth/login', {
      method: 'POST',
      body,
      auth: false,
      retryOn401: false,
    });
  },
  /** 二次身份验证：凭 two_factor_token + TOTP 6 位码或恢复码换取令牌（401 不重试/不触发会话刷新） */
  loginTwoFactor(body: LoginTwoFactorRequest): Promise<TokenResponse> {
    return apiFetch<TokenResponse>('/auth/login/2fa', {
      method: 'POST',
      body,
      auth: false,
      retryOn401: false,
    });
  },
  me(signal?: AbortSignal): Promise<UserOut> {
    return apiFetch<UserOut>('/auth/me', { signal, retryOn401: false });
  },
  logout(refreshToken?: string | null): Promise<void> {
    return apiFetch<void>('/auth/logout', {
      method: 'POST',
      body: refreshToken ? { refresh_token: refreshToken } : undefined,
      retryOn401: false,
    });
  },
  changePassword(body: ChangePasswordRequest): Promise<{ ok: boolean }> {
    return apiFetch<{ ok: boolean }>('/auth/change-password', { method: 'POST', body, retryOn401: false });
  },
  /** 当前账号 2FA 状态 */
  twoFactorStatus(signal?: AbortSignal): Promise<TwoFactorStatusOut> {
    return apiFetch<TwoFactorStatusOut>('/auth/2fa/status', { signal, retryOn401: false });
  },
  /** 生成待确认的 TOTP 密钥与 otpauth URI（不启用） */
  twoFactorSetup(): Promise<TwoFactorSetupOut> {
    return apiFetch<TwoFactorSetupOut>('/auth/2fa/setup', { method: 'POST', body: {}, retryOn401: false });
  },
  /** 校验 6 位动态码并启用，返回一次性恢复码 */
  twoFactorEnable(code: string): Promise<TwoFactorEnableOut> {
    return apiFetch<TwoFactorEnableOut>('/auth/2fa/enable', { method: 'POST', body: { code }, retryOn401: false });
  },
  twoFactorDisable(body: TwoFactorActionRequest): Promise<TwoFactorDisableOut> {
    return apiFetch<TwoFactorDisableOut>('/auth/2fa/disable', { method: 'POST', body, retryOn401: false });
  },
  regenerateRecoveryCodes(body: TwoFactorActionRequest): Promise<RecoveryCodesOut> {
    return apiFetch<RecoveryCodesOut>('/auth/2fa/recovery-codes/regenerate', { method: 'POST', body, retryOn401: false });
  },
};
