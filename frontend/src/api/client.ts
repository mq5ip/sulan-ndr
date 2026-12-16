// 统一 API 客户端（docs/API.md §1, §19；docs/DESIGN_SYSTEM.md §13）
// - 自动附带 Authorization: Bearer <access_token> 与 X-Request-ID
// - 401 时单飞刷新（single-flight）并重试原请求一次（仅一次）
// - 统一错误体 {error:{code,message,details,request_id}} → ApiError
// - 422 字段级错误 → ApiError.fieldErrors；428 二次确认原样抛出由 useConfirmedAction 处理
import { emitSessionEvent, tokenStore } from './session';
import type { ErrorEnvelope, TokenResponse } from '@/types/api';

export const API_BASE = '/api/v1';

export type QueryPrimitive = string | number | boolean | null | undefined;
export type QueryValue = QueryPrimitive | QueryPrimitive[];
export type QueryParams = Record<string, QueryValue>;

export interface ApiErrorInit {
  status: number;
  code: string;
  message: string;
  details?: unknown;
  requestId?: string | null;
  retryAfter?: number | null;
}

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details: unknown;
  readonly requestId: string | null;
  readonly retryAfter: number | null;

  constructor(init: ApiErrorInit) {
    super(init.message);
    this.name = 'ApiError';
    this.code = init.code;
    this.status = init.status;
    this.details = init.details ?? null;
    this.requestId = init.requestId ?? null;
    this.retryAfter = init.retryAfter ?? null;
  }

  /** error.details.reason（若存在） */
  get reason(): string | undefined {
    const d = this.details;
    if (d && typeof d === 'object' && !Array.isArray(d)) {
      const r = (d as Record<string, unknown>).reason;
      if (typeof r === 'string') return r;
    }
    return undefined;
  }

  /** 422 字段错误映射：{ [field]: message }（同字段取第一条） */
  get fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {};
    const d = this.details;
    if (Array.isArray(d)) {
      for (const item of d) {
        if (item && typeof item === 'object') {
          const field = (item as Record<string, unknown>).field;
          const message = (item as Record<string, unknown>).message;
          if (typeof field === 'string' && typeof message === 'string' && !(field in out)) {
            out[field] = message;
          }
        }
      }
    } else if (d && typeof d === 'object') {
      const field = (d as Record<string, unknown>).field;
      const message = (d as Record<string, unknown>).message;
      if (typeof field === 'string' && typeof message === 'string' && !(field in out)) {
        out[field] = message;
      }
    }
    return out;
  }

  get isConfirmationRequired(): boolean {
    return this.status === 428 || this.code === 'CONFIRMATION_REQUIRED';
  }
  get isPasswordChangeRequired(): boolean {
    return this.status === 403 && this.reason === 'PASSWORD_CHANGE_REQUIRED';
  }
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }
  get isForbidden(): boolean {
    return this.status === 403;
  }
  get isNotFound(): boolean {
    return this.status === 404;
  }
  get isNetworkError(): boolean {
    return this.status === 0;
  }
}

/** 生成请求 ID：req_web_<时间36进制>_<随机> */
export function createRequestId(): string {
  let rand = '';
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const buf = new Uint8Array(8);
      crypto.getRandomValues(buf);
      rand = Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
    }
  } catch {
    /* ignore */
  }
  if (!rand) rand = Math.random().toString(36).slice(2, 12);
  return `req_web_${Date.now().toString(36)}_${rand.slice(0, 12)}`;
}

/** 序列化查询参数：跳过 null/undefined/空串；数组以逗号连接（如 severity=high,critical） */
export function buildQuery(params?: QueryParams): string {
  if (!params) return '';
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) {
      const arr = value.filter((v) => v !== undefined && v !== null && v !== '');
      if (arr.length === 0) continue;
      sp.set(key, arr.map(String).join(','));
    } else {
      sp.set(key, String(value));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

const STATUS_DEFAULT_CODE: Record<number, string> = {
  400: 'BAD_REQUEST',
  401: 'UNAUTHENTICATED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  409: 'CONFLICT',
  413: 'PAYLOAD_TOO_LARGE',
  422: 'VALIDATION_ERROR',
  428: 'CONFIRMATION_REQUIRED',
  429: 'RATE_LIMITED',
  500: 'INTERNAL_ERROR',
  503: 'SERVICE_UNAVAILABLE',
};

async function parseErrorResponse(res: Response, fallbackRequestId: string): Promise<ApiError> {
  let code = STATUS_DEFAULT_CODE[res.status] ?? `HTTP_${res.status}`;
  let message = `请求失败（HTTP ${res.status}）`;
  let details: unknown = null;
  let requestId: string | null = res.headers.get('x-request-id') ?? fallbackRequestId;
  const retryHeader = res.headers.get('retry-after');
  const retryAfter = retryHeader != null && retryHeader !== '' && Number.isFinite(Number(retryHeader)) ? Number(retryHeader) : null;
  try {
    const data = (await res.json()) as Partial<ErrorEnvelope> & Record<string, unknown>;
    const e = data && typeof data === 'object' ? (data as { error?: unknown }).error : undefined;
    if (e && typeof e === 'object') {
      const env = e as Record<string, unknown>;
      if (typeof env.code === 'string' && env.code) code = env.code;
      if (typeof env.message === 'string' && env.message) message = env.message;
      if (env.details !== undefined) details = env.details;
      if (typeof env.request_id === 'string' && env.request_id) requestId = env.request_id;
    }
  } catch {
    /* 非 JSON 错误体：保留默认 code/message */
  }
  return new ApiError({ status: res.status, code, message, details, requestId, retryAfter });
}

export interface RequestOptions {
  method?: string;
  query?: QueryParams;
  body?: unknown;
  headers?: Record<string, string>;
  /** 是否附带 Authorization，默认 true */
  auth?: boolean;
  /** 401 时是否尝试刷新并重试一次，默认 true（auth 接口内部会关闭） */
  retryOn401?: boolean;
  signal?: AbortSignal;
  requestId?: string;
  /** 'api'（默认）= /api/v1 前缀；'root' = 根路径（/health、/version） */
  base?: 'api' | 'root';
}

type HelperOptions = Omit<RequestOptions, 'method' | 'body' | 'query'>;

// ---------------- 单飞刷新 ----------------
let refreshInFlight: Promise<boolean> | null = null;

async function doRefresh(): Promise<boolean> {
  const refreshToken = tokenStore.getRefreshToken();
  if (!refreshToken) {
    tokenStore.clear();
    emitSessionEvent({ type: 'expired' });
    return false;
  }
  const requestId = createRequestId();
  let res: Response;
  try {
    res = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Request-ID': requestId },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
  } catch {
    // 网络异常：不清除会话，由调用方展示网络错误；下次请求再尝试
    return false;
  }
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      tokenStore.clear();
      emitSessionEvent({ type: 'expired' });
    }
    return false;
  }
  try {
    const data = (await res.json()) as TokenResponse;
    tokenStore.setFromResponse(data);
    emitSessionEvent({ type: 'refreshed' });
    return true;
  } catch {
    return false;
  }
}

/** 单飞刷新：并发调用共享同一次 /auth/refresh 请求。失败（401/403）时清空会话并广播 expired。 */
export function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = doRefresh().finally(() => {
      refreshInFlight = null;
    });
  }
  return refreshInFlight;
}

/** 仅测试使用：重置单飞状态 */
export function _resetRefreshStateForTest(): void {
  refreshInFlight = null;
}

// ---------------- 核心请求 ----------------
export async function apiFetch<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const { method = 'GET', auth = true, retryOn401 = true, body, headers = {}, signal, base = 'api' } = opts;
  const prefix = base === 'root' ? '' : API_BASE;
  const url = path.startsWith('http') ? path : `${prefix}${path}${buildQuery(opts.query)}`;
  const requestId = opts.requestId ?? createRequestId();
  const finalHeaders: Record<string, string> = { 'X-Request-ID': requestId, ...headers };

  let payload: BodyInit | undefined;
  if (body !== undefined && body !== null) {
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      payload = body;
    } else if (typeof Blob !== 'undefined' && body instanceof Blob) {
      payload = body;
    } else {
      finalHeaders['Content-Type'] = finalHeaders['Content-Type'] ?? 'application/json';
      payload = JSON.stringify(body);
    }
  }
  if (auth) {
    const token = tokenStore.getAccessToken();
    if (token) finalHeaders.Authorization = `Bearer ${token}`;
  }

  let res: Response;
  try {
    res = await fetch(url, { method, headers: finalHeaders, body: payload, signal });
  } catch (err) {
    const name = (err as { name?: string } | null)?.name;
    if (name === 'AbortError') throw err;
    throw new ApiError({
      status: 0,
      code: 'NETWORK_ERROR',
      message: '无法连接服务器，请检查网络或后端服务是否已启动',
      details: null,
      requestId,
    });
  }

  if (!res.ok) {
    const error = await parseErrorResponse(res, requestId);

    // 401：刷新后重试一次（登录/刷新端点自身不参与）
    if (res.status === 401 && auth && retryOn401 && !path.startsWith('/auth/')) {
      const refreshed = await refreshSession();
      if (refreshed) {
        return apiFetch<T>(path, { ...opts, retryOn401: false, requestId: createRequestId() });
      }
      // 刷新失败：refreshSession 已清理会话并广播 expired（网络错误除外）
      throw error;
    }

    // 首次登录/改密后必须改密：后端 403 details.reason=PASSWORD_CHANGE_REQUIRED
    if (res.status === 403 && error.reason === 'PASSWORD_CHANGE_REQUIRED') {
      tokenStore.setMustChangePassword(true);
      emitSessionEvent({ type: 'password_required' });
    }
    throw error;
  }

  if (res.status === 204 || res.status === 205) {
    return undefined as T;
  }
  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    return (await res.json()) as T;
  }
  const text = await res.text();
  return (text ? text : undefined) as unknown as T;
}

// ---------------- 便捷方法 ----------------
export const api = {
  get<T>(path: string, query?: QueryParams, opts?: HelperOptions): Promise<T> {
    return apiFetch<T>(path, { ...opts, method: 'GET', query });
  },
  post<T>(path: string, body?: unknown, opts?: HelperOptions): Promise<T> {
    return apiFetch<T>(path, { ...opts, method: 'POST', body });
  },
  put<T>(path: string, body?: unknown, opts?: HelperOptions): Promise<T> {
    return apiFetch<T>(path, { ...opts, method: 'PUT', body });
  },
  patch<T>(path: string, body?: unknown, opts?: HelperOptions): Promise<T> {
    return apiFetch<T>(path, { ...opts, method: 'PATCH', body });
  },
  delete<T = void>(path: string, opts?: HelperOptions): Promise<T> {
    return apiFetch<T>(path, { ...opts, method: 'DELETE' });
  },
};

/** 把未知错误转为面向用户的中文消息 */
export function errorMessage(err: unknown, fallback = '操作失败，请稍后重试'): string {
  if (err instanceof ApiError) return err.message || fallback;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}
