import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import {
  captchaImageSrc,
  describeLoginError,
  describeTwoFactorActionError,
  describeTwoFactorError,
  formatRemaining,
  isTwoFactorChallenge,
  normalizeRecoveryInput,
  normalizeSecondFactorCode,
  normalizeTotpInput,
  readCaptchaHint,
  recoveryCodesText,
  validateSecondFactorCode,
  validateTwoFactorInput,
} from './twoFactor';

function apiError(status: number, code: string, message: string, details?: unknown, retryAfter?: number): ApiError {
  return new ApiError({ status, code, message, details, retryAfter });
}

describe('isTwoFactorChallenge', () => {
  it('识别带 two_factor_token 的挑战响应', () => {
    expect(isTwoFactorChallenge({ two_factor_required: true, two_factor_token: 'tf_1', expires_in: 300, methods: ['totp'] } as never)).toBe(true);
  });
  it('普通令牌响应、空值与缺失令牌不被误判', () => {
    expect(isTwoFactorChallenge({ access_token: 'a', refresh_token: 'r', token_type: 'bearer', expires_in: 900, must_change_password: false, user: {} } as never)).toBe(false);
    expect(isTwoFactorChallenge(null)).toBe(false);
    expect(isTwoFactorChallenge({ two_factor_required: true } as never)).toBe(false);
  });
});

describe('readCaptchaHint', () => {
  it('从 400 CAPTCHA_REQUIRED 读取 captcha_required 与 reason', () => {
    const err = apiError(400, 'CAPTCHA_REQUIRED', '验证码错误或已过期，请刷新后重试', { captcha_required: true, reason: 'captcha_invalid' });
    expect(readCaptchaHint(err)).toEqual({ required: true, reason: 'captcha_invalid' });
  });
  it('仅 error.code=CAPTCHA_REQUIRED 时也视为需要验证码', () => {
    const err = apiError(400, 'CAPTCHA_REQUIRED', '请输入验证码');
    expect(readCaptchaHint(err)).toEqual({ required: true, reason: 'captcha_required' });
  });
  it('401 失败计数达到阈值时附带 captcha_required=true', () => {
    const err = apiError(401, 'UNAUTHENTICATED', '用户名或密码错误', { reason: 'invalid_credentials', captcha_required: true });
    expect(readCaptchaHint(err)).toEqual({ required: true, reason: 'invalid_credentials' });
  });
  it('普通 401 与未知错误不要求验证码', () => {
    expect(readCaptchaHint(apiError(401, 'UNAUTHENTICATED', '用户名或密码错误', { reason: 'invalid_credentials' }))).toEqual({ required: false, reason: 'invalid_credentials' });
    expect(readCaptchaHint(new Error('x'))).toEqual({ required: false });
  });
});

describe('captchaImageSrc', () => {
  it('编码为 data URL，避免原始 SVG 注入', () => {
    const src = captchaImageSrc('<svg xmlns="http://www.w3.org/2000/svg"><text>AB#2C</text></svg>');
    expect(src.startsWith('data:image/svg+xml;charset=utf-8,')).toBe(true);
    expect(src).not.toContain('<svg');
    expect(decodeURIComponent(src.split(',')[1])).toContain('AB#2C');
  });
});

describe('describeLoginError', () => {
  it('验证码错误提示并说明已自动刷新', () => {
    const v = describeLoginError(apiError(400, 'CAPTCHA_REQUIRED', '验证码错误或已过期，请刷新后重试', { captcha_required: true, reason: 'captcha_invalid' }));
    expect(v.title).toBe('验证码错误或已过期');
    expect(v.hint).toContain('已自动刷新');
  });
  it('缺少验证码时提示输入验证码', () => {
    const v = describeLoginError(apiError(400, 'CAPTCHA_REQUIRED', '请输入验证码', { captcha_required: true, reason: 'captcha_required' }));
    expect(v.title).toBe('请输入图形验证码');
  });
  it('凭据错误且达到阈值时提示输入验证码', () => {
    const v = describeLoginError(apiError(401, 'UNAUTHENTICATED', '用户名或密码错误', { reason: 'invalid_credentials', captcha_required: true }));
    expect(v.title).toBe('用户名或密码错误');
    expect(v.hint).toContain('图形验证码');
  });
  it('普通凭据错误不提示验证码', () => {
    const v = describeLoginError(apiError(401, 'UNAUTHENTICATED', '用户名或密码错误', { reason: 'invalid_credentials' }));
    expect(v.hint).not.toContain('图形验证码');
  });
  it('账号锁定包含时间提示', () => {
    const v = describeLoginError(apiError(401, 'UNAUTHENTICATED', '账号已锁定', { reason: 'locked', locked_until: '2026-12-15T10:30:00Z' }));
    expect(v.title).toBe('账号已被临时锁定');
    expect(v.hint).toContain('后重试');
  });
  it('429 使用 retryAfter 秒数', () => {
    const v = describeLoginError(apiError(429, 'RATE_LIMITED', '请求过于频繁', null, 42));
    expect(v.title).toBe('尝试过于频繁');
    expect(v.hint).toContain('42');
  });
  it('网络错误提示无法连接服务器', () => {
    const v = describeLoginError(apiError(0, 'NETWORK_ERROR', '无法连接服务器'));
    expect(v.title).toBe('无法连接服务器');
  });
});

describe('describeTwoFactorError', () => {
  it('401 invalid_two_factor 统一提示验证码不正确或已失效', () => {
    const v = describeTwoFactorError(apiError(401, 'UNAUTHENTICATED', '二次验证失败', { reason: 'invalid_two_factor' }));
    expect(v.title).toBe('验证码不正确或已失效');
    expect(v.hint).toContain('返回上一步');
  });
  it('429 提示频率限制', () => {
    const v = describeTwoFactorError(apiError(429, 'RATE_LIMITED', '过于频繁', null, 15));
    expect(v.title).toBe('尝试过于频繁');
    expect(v.hint).toContain('15');
  });
  it('网络错误不抛异常', () => {
    expect(describeTwoFactorError(apiError(0, 'NETWORK_ERROR', '无法连接服务器')).title).toBe('无法连接服务器');
  });
});

describe('输入规范化与校验', () => {
  it('TOTP 仅保留数字并截断到 6 位', () => {
    expect(normalizeTotpInput(' 12a3-4567 ')).toBe('123456');
    expect(normalizeTotpInput('abc')).toBe('');
  });
  it('恢复码去空白转大写', () => {
    expect(normalizeRecoveryInput(' abcd efgh ')).toBe('ABCDEFGH');
  });
  it('validateTwoFactorInput 校验 TOTP 与恢复码', () => {
    expect(validateTwoFactorInput('totp', '')).toBe('请输入 6 位动态码');
    expect(validateTwoFactorInput('totp', '12345')).toBe('动态码为 6 位数字');
    expect(validateTwoFactorInput('totp', '123456')).toBeNull();
    expect(validateTwoFactorInput('recovery', '')).toBe('请输入恢复码');
    expect(validateTwoFactorInput('recovery', 'AB12')).not.toBeNull();
    expect(validateTwoFactorInput('recovery', 'ABCDE-FGHIJ')).toBeNull();
  });
  it('normalizeSecondFactorCode 区分 TOTP 与恢复码', () => {
    expect(normalizeSecondFactorCode(' 1234567 ')).toBe('123456');
    expect(normalizeSecondFactorCode(' abcd-efgh ')).toBe('ABCD-EFGH');
  });
  it('validateSecondFactorCode 支持 6 位数字或恢复码', () => {
    expect(validateSecondFactorCode('123456')).toBeNull();
    expect(validateSecondFactorCode('12345')).toBe('动态码为 6 位数字');
    expect(validateSecondFactorCode('ABCDE-FGHIJ')).toBeNull();
    expect(validateSecondFactorCode('')).toBe('请输入动态码或恢复码');
    expect(validateSecondFactorCode('ab')).not.toBeNull();
  });
  it('formatRemaining 输出 mm:ss 且不为负', () => {
    expect(formatRemaining(0)).toBe('00:00');
    expect(formatRemaining(65)).toBe('01:05');
    expect(formatRemaining(-5)).toBe('00:00');
    expect(formatRemaining(299.9)).toBe('04:59');
  });
});

describe('recoveryCodesText', () => {
  it('包含发行方、账号、生成时间、说明与全部恢复码', () => {
    const text = recoveryCodesText(['AAAAA-BBBBB', 'CCCCC-DDDDD'], { account: 'alice', issuer: '溯澜 NDR', generatedAt: '2026-12-15T08:00:00Z' });
    expect(text).toContain('溯澜 NDR · 二次身份验证恢复码');
    expect(text).toContain('账号：alice');
    expect(text).toContain('生成时间：2026-12-15T08:00:00Z');
    expect(text).toContain('AAAAA-BBBBB');
    expect(text).toContain('CCCCC-DDDDD');
    expect(text).toContain('每个恢复码仅可使用一次');
    expect(text).not.toContain('\n\n\n');
  });
  it('缺省选项回落默认发行方且不含无关键', () => {
    const text = recoveryCodesText(['XXXXX-YYYYY']);
    expect(text).toContain('溯澜 NDR');
    expect(text).not.toContain('账号：');
    expect(text).not.toContain('生成时间：');
  });
});

describe('describeTwoFactorActionError', () => {
  it('400 区分密码错误与验证码错误', () => {
    expect(describeTwoFactorActionError(apiError(400, 'BAD_REQUEST', '密码或验证码不正确', { reason: 'invalid_credentials' }))).toBe('密码不正确，请重新输入。');
    expect(describeTwoFactorActionError(apiError(400, 'BAD_REQUEST', '密码或验证码不正确', { reason: 'invalid_code' }))).toBe('验证码不正确或已失效，请重新输入。');
  });
  it('409 按 reason 给出可操作提示', () => {
    expect(describeTwoFactorActionError(apiError(409, 'CONFLICT', '已启用', { reason: 'already_enabled' }))).toContain('已启用');
    expect(describeTwoFactorActionError(apiError(409, 'CONFLICT', '未启用', { reason: 'not_enabled' }))).toContain('未启用');
    expect(describeTwoFactorActionError(apiError(409, 'CONFLICT', '需绑定', { reason: 'setup_required' }))).toContain('二维码');
    expect(describeTwoFactorActionError(apiError(409, 'CONFLICT', '禁用', { reason: 'two_factor_disabled' }))).toContain('禁用');
  });
  it('401/403/429/网络错误映射', () => {
    expect(describeTwoFactorActionError(apiError(401, 'UNAUTHENTICATED', 'x'))).toContain('重新登录');
    expect(describeTwoFactorActionError(apiError(403, 'FORBIDDEN', '无权限'))).toContain('无权');
    expect(describeTwoFactorActionError(apiError(429, 'RATE_LIMITED', 'x', null, 30))).toContain('30');
    expect(describeTwoFactorActionError(apiError(0, 'NETWORK_ERROR', '无法连接服务器'))).toBe('无法连接服务器');
  });
});
