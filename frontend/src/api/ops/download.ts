// 二进制附件下载（PCAP / 文件样本 / 导出 CSV/JSON / 特征包）
// 与 apiFetch 不同：不走 JSON 解析，使用 fetch + blob，自动附带 Bearer 令牌；
// 401 时单飞刷新并重试一次；错误体仍按 {error:{code,message,details,request_id}} 解析为 ApiError。
import { API_BASE, ApiError, buildQuery, refreshSession, type QueryParams } from '@/api/client';
import { tokenStore } from '@/api/session';

function parseFilename(disposition: string | null): string | null {
  if (!disposition) return null;
  // RFC 5987: filename*=UTF-8''xxx
  const star = /filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i.exec(disposition);
  if (star) {
    try {
      return decodeURIComponent(star[2].trim().replace(/^"|"$/g, ''));
    } catch {
      /* fallthrough */
    }
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/i.exec(disposition);
  if (plain) {
    const raw = plain[1].trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return null;
}

async function toApiError(res: Response): Promise<ApiError> {
  let payload: unknown = null;
  try {
    const text = await res.text();
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }
  const err = (payload as { error?: Record<string, unknown> } | null)?.error;
  return new ApiError({
    status: res.status,
    code: typeof err?.code === 'string' ? err.code : `HTTP_${res.status}`,
    message: typeof err?.message === 'string' ? err.message : `下载失败（HTTP ${res.status}）`,
    details: err?.details ?? null,
    requestId: (err?.request_id as string | null | undefined) ?? res.headers.get('x-request-id'),
  });
}

export interface FetchBlobResult {
  blob: Blob;
  filename: string | null;
  contentType: string;
}

/** 拉取二进制内容（不触发浏览器保存）。 */
export async function fetchBlob(
  path: string,
  query?: QueryParams,
  opts: { retryOn401?: boolean; signal?: AbortSignal } = {},
): Promise<FetchBlobResult> {
  const url = API_BASE + path + buildQuery(query);
  const doFetch = (): Promise<Response> =>
    fetch(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${tokenStore.getAccessToken() ?? ''}`,
      },
      signal: opts.signal,
    });
  let res: Response;
  try {
    res = await doFetch();
    if (res.status === 401 && opts.retryOn401 !== false) {
      const refreshed = await refreshSession();
      if (refreshed) res = await doFetch();
    }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ApiError({ status: 0, code: 'NETWORK_ERROR', message: '无法连接服务器，请检查网络或后端服务是否已启动' });
  }
  if (!res.ok) throw await toApiError(res);
  const blob = await res.blob();
  return {
    blob,
    filename: parseFilename(res.headers.get('content-disposition')),
    contentType: res.headers.get('content-type') ?? blob.type,
  };
}

/**
 * 清洗下载文件名：去除路径分隔符、控制字符与首尾点/空格，规避 Windows 保留名。
 * 服务端 Content-Disposition 只作为数据对待，绝不允许其指定目录或注入控制字符。
 */
export function sanitizeFilename(name: string, fallback = 'download'): string {
  if (!name) return fallback;
  let cleaned = name
    .replace(/[\u0000-\u001f\u007f"]/g, '')
    .replace(/[\\/]+/g, '_')
    .replace(/^[.\s]+/, '')
    .replace(/[.\s]+$/, '')
    .trim()
    .slice(0, 180);
  if (!cleaned || cleaned === '.' || cleaned === '..') return fallback;
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(cleaned)) cleaned = '_' + cleaned;
  return cleaned;
}

/** 触发浏览器保存 Blob。 */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = sanitizeFilename(filename);
  a.rel = 'noopener';
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** 下载并保存附件：文件名优先取响应头 Content-Disposition，其次 fallbackName。 */
export async function downloadFile(path: string, query?: QueryParams, fallbackName = 'download'): Promise<string> {
  const { blob, filename } = await fetchBlob(path, query);
  const finalName = sanitizeFilename(filename || fallbackName, fallbackName || 'download');
  saveBlob(blob, finalName);
  return finalName;
}

/** 以 JSON 响应头中的错误体解析（供 multipart 上传使用，与 apiFetch 行为对齐）。 */
export async function uploadMultipart<T>(path: string, form: FormData, opts: { retryOn401?: boolean; signal?: AbortSignal } = {}): Promise<T> {
  const url = API_BASE + path;
  const doFetch = (): Promise<Response> =>
    fetch(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenStore.getAccessToken() ?? ''}` },
      body: form,
      signal: opts.signal,
    });
  let res: Response;
  try {
    res = await doFetch();
    if (res.status === 401 && opts.retryOn401 !== false) {
      const refreshed = await refreshSession();
      if (refreshed) res = await doFetch();
    }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ApiError({ status: 0, code: 'NETWORK_ERROR', message: '无法连接服务器，请检查网络或后端服务是否已启动' });
  }
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  try {
    return (text ? JSON.parse(text) : undefined) as T;
  } catch {
    return text as unknown as T;
  }
}
