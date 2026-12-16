import { formatBytes } from '@/lib/format';
import { ApiError, errorMessage } from '@/api/client';
import type { OfflineUpgradeLimits, OfflineUpgradeStatus, OnlineUpgradeSignature } from '@/types/system';

// ---------------- SHA256 / 文件校验 ----------------

export const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
export const SHA256_FILE_MAX_BYTES = 256 * 1024;

export type ShaMatchedBy = 'single' | 'sums-file' | null;

export interface ParsedShaResult {
  digest: string | null;
  matchedBy: ShaMatchedBy;
  entries: number;
  error: string | null;
}

export function baseName(path: string): string {
  const parts = String(path ?? '').split(/[\\/]/);
  return parts[parts.length - 1] ?? '';
}

export function normalizeDigest(value: string | null | undefined): string | null {
  const v = String(value ?? '').trim();
  return SHA256_HEX_RE.test(v) ? v.toLowerCase() : null;
}

/**
 * 解析提交用的 SHA256 文本：单行 64 位十六进制，或 SHA256SUMS 多行文本（digest [*]filename）。
 * 与后端 resolve_sha_text 规则一致：忽略 BOM/空行/# 注释，按所选 ZIP 的文件名（basename）匹配。
 */
export function resolveShaText(input: string | null | undefined, filename: string): ParsedShaResult {
  const raw = String(input ?? '').replace(/^\uFEFF/, '').trim();
  const empty = (error: string): ParsedShaResult => ({ digest: null, matchedBy: null, entries: 0, error });
  if (!raw) return empty('未提供 SHA256 摘要');
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  if (lines.length === 0) return empty('未提供有效的 SHA256 摘要（仅包含空行或注释）');
  if (lines.length === 1 && SHA256_HEX_RE.test(lines[0])) {
    return { digest: lines[0].toLowerCase(), matchedBy: 'single', entries: 1, error: null };
  }
  const target = baseName(filename).toLowerCase();
  if (!target) {
    return empty('未选择升级包，无法按文件名解析 SHA256SUMS');
  }
  for (const line of lines) {
    const m = /^([0-9a-fA-F]{64})\s+[*]?(.+)$/.exec(line);
    if (!m) continue;
    const name = baseName(m[2].trim()).toLowerCase();
    if (name === target) {
      return { digest: m[1].toLowerCase(), matchedBy: 'sums-file', entries: lines.length, error: null };
    }
  }
  return empty('无法解析出与所选 ZIP 文件名匹配的 64 位十六进制 SHA256（支持单行摘要或 SHA256SUMS 行）');
}

/** 读取 SHA256 校验文本文件（大小上限 256 KiB），返回内容或错误。 */
export async function readShaFileText(file: File): Promise<{ text: string | null; error: string | null }> {
  if (file.size > SHA256_FILE_MAX_BYTES) {
    return { text: null, error: `校验文件过大（${formatBytes(file.size)}），最大允许 ${formatBytes(SHA256_FILE_MAX_BYTES)}` };
  }
  try {
    let text: string;
    if (typeof file.text === 'function') {
      text = await file.text();
    } else {
      text = await new Promise<string>((resolve, reject) => {
        const fr = new FileReader();
        fr.onload = () => resolve(String(fr.result ?? ''));
        fr.onerror = () => reject(fr.error ?? new Error('读取校验文件失败'));
        fr.readAsText(file);
      });
    }
    return { text, error: null };
  } catch (e) {
    return { text: null, error: e instanceof Error ? e.message : '读取校验文件失败' };
  }
}

export function digestsMatch(a: string | null | undefined, b: string | null | undefined): boolean {
  const na = normalizeDigest(a);
  const nb = normalizeDigest(b);
  return Boolean(na && nb && na === nb);
}

/** 升级包本地校验（扩展名/空文件/大小限制）；返回错误文案或 null。 */
export function validateZipFile(file: File | null | undefined, limits?: Partial<OfflineUpgradeLimits> | null): string | null {
  if (!file) return '请选择离线升级 ZIP 包';
  if (!/\.zip$/i.test(file.name ?? '')) return '仅支持 .zip 格式的正式发布升级包';
  if (!Number.isFinite(file.size) || file.size <= 0) return '升级包文件为空（0 字节）';
  const max = Number(limits?.max_zip_bytes);
  if (Number.isFinite(max) && max > 0 && file.size > max) {
    return `升级包超过大小限制：当前 ${formatBytes(file.size)}，最大允许 ${formatBytes(max)}`;
  }
  return null;
}

export function shortSha(sha: string | null | undefined, head = 10, tail = 6): string {
  const v = String(sha ?? '').trim();
  if (!v) return '—';
  if (v.length <= head + tail + 1) return v;
  return `${v.slice(0, head)}…${v.slice(-tail)}`;
}

export function shaByLength(sha: string | null | undefined): string {
  const v = String(sha ?? '').trim();
  return v || '—';
}

// ---------------- 状态与原因映射 ----------------

export type UpgradeTagTone = 'neutral' | 'cyan' | 'gold' | 'cinnabar' | 'ok' | 'warn' | 'blue' | 'purple' | 'orange' | 'outline';
export type UpgradeProgressTone = 'cyan' | 'ok' | 'warn' | 'danger' | 'gold' | 'simulated';

export interface UpgradeStatusMeta {
  label: string;
  tone: UpgradeTagTone;
  progressTone: UpgradeProgressTone;
}

const STATUS_META: Record<string, UpgradeStatusMeta> = {
  queued: { label: '排队等待', tone: 'neutral', progressTone: 'cyan' },
  validating: { label: '校验升级包', tone: 'cyan', progressTone: 'cyan' },
  upgrading: { label: '升级中', tone: 'cyan', progressTone: 'cyan' },
  restarting: { label: '服务重启中', tone: 'gold', progressTone: 'gold' },
  succeeded: { label: '升级成功', tone: 'ok', progressTone: 'ok' },
  failed: { label: '升级失败', tone: 'cinnabar', progressTone: 'danger' },
  rolled_back: { label: '已回滚', tone: 'warn', progressTone: 'warn' },
};

export function upgradeStatusMeta(status: string | null | undefined): UpgradeStatusMeta {
  const key = String(status ?? '').toLowerCase();
  return STATUS_META[key] ?? { label: key || '未知状态', tone: 'neutral', progressTone: 'cyan' };
}

export function isTerminalUpgradeStatus(status: string | null | undefined, terminal?: boolean | null): boolean {
  if (typeof terminal === 'boolean') return terminal;
  return ['succeeded', 'failed', 'rolled_back'].includes(String(status ?? '').toLowerCase());
}

export const UPGRADE_REASON_LABELS: Record<string, string> = {
  not_linux: '非 Linux 平台',
  not_installed: '未检测到原生安装',
  helper_not_installed: '未检测到离线升级助手',
  helper_inactive: '升级助手队列未运行',
  layout_invalid: '升级目录布局异常',
};

export function upgradeReasonLabel(reason: string | null | undefined): string {
  const key = String(reason ?? '');
  return UPGRADE_REASON_LABELS[key] ?? (key || '未知原因');
}

export interface CliGuidance {
  title: string;
  steps: string[];
  commands: string[];
}

/** 不支持系统内升级时的原因解释与 CLI/手工升级指引（按后端 reason 分类）。 */
export function buildCliGuidance(status: Pick<OfflineUpgradeStatus, 'reason' | 'guidance'> | null | undefined): CliGuidance {
  const reason = String(status?.reason ?? '');
  const bundle = 'sulan-ndr-<version>-linux-x86_64.zip';
  switch (reason) {
    case 'not_linux':
      return {
        title: '当前平台不支持系统内离线升级',
        steps: [
          '系统内离线整机升级仅支持 Linux 原生部署（或安装升级助手后的 Linux 环境）；Windows / 开发环境不会执行真实安装。',
          '请在目标 Linux 服务器上通过本页面执行，或在维护窗口使用安装包内置的 ndrctl / 安装脚本手工升级。',
        ],
        commands: [
          `sha256sum ${bundle}`,
          `sudo ndrctl upgrade --bundle ${bundle} --yes`,
        ],
      };
    case 'not_installed':
      return {
        title: '未检测到正式原生安装',
        steps: [
          '当前后端不是通过正式安装脚本安装的原生部署，无法定位安装目录与版本清单。',
          '请先在目标机器上使用同版本离线安装包完成原生安装（会同时安装 root 升级助手与队列服务），再重启 NDR 服务。',
        ],
        commands: [
          'sudo ./install.sh install',
          'sudo ndrctl status',
        ],
      };
    case 'helper_not_installed':
      return {
        title: '未检测到离线升级助手',
        steps: [
          '系统内升级由本机 root 升级助手与 systemd path 队列执行，当前未安装或未就绪。',
          '使用同版本安装包修复安装以恢复升级助手；若处于维护窗口，也可使用 CLI 手工升级后刷新版本。',
        ],
        commands: [
          'sudo ./install.sh install',
          'sudo systemctl enable --now sulan-ndr-offline-upgrade.path',
          `sudo ndrctl upgrade --bundle ${bundle} --yes`,
        ],
      };
    case 'helper_inactive':
      return {
        title: '离线升级助手队列未运行',
        steps: [
          '升级助手已安装，但队列监听（systemd path 单元）未运行，提交的作业不会被处理。',
          '在 root 权限下启用并启动队列监听，然后点击「刷新能力」重新检测。',
        ],
        commands: [
          'sudo systemctl enable --now sulan-ndr-offline-upgrade.path',
          'systemctl status sulan-ndr-offline-upgrade.path --no-pager',
        ],
      };
    default:
      return {
        title: '升级目录布局异常',
        steps: [
          '安装目录或升级队列目录布局不符合预期（例如被替换为符号链接、权限不符或目录缺失）。',
          '请检查安装目录与升级目录后使用安装脚本修复，然后刷新能力。',
        ],
        commands: [
          'ls -ld /opt/sulan-ndr /opt/sulan-ndr/upgrade',
          'sudo ./install.sh install',
        ],
      };
  }
}

// ---------------- 时间格式 ----------------

function toMs(input: string | number | null | undefined): number | null {
  if (input === null || input === undefined || input === '') return null;
  const v = typeof input === 'number' ? input : new Date(input).getTime();
  return Number.isFinite(v) ? v : null;
}

/** 已用时长（HH:MM:SS）；start 无效返回 '—'。 */
export function formatElapsed(start: string | number | null | undefined, end?: string | number | null, now: number = Date.now()): string {
  const startMs = toMs(start);
  if (startMs === null) return '—';
  const endMs = toMs(end) ?? now;
  const totalSec = Math.max(0, Math.floor((endMs - startMs) / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

/** 从错误 details 中安全提取字符串字段（后端 409/422 details 可能包含 active_job_id 等）。 */
export function errorDetailString(error: unknown, key: string): string | null {
  const details = (error as { details?: unknown } | null)?.details;
  if (!details || typeof details !== 'object' || Array.isArray(details)) return null;
  const v = (details as Record<string, unknown>)[key];
  return typeof v === 'string' && v ? v : null;
}

// ---------------- 在线自动升级（Gitee Releases，§17.10） ----------------

export const ONLINE_UPGRADE_REASON_LABELS: Record<string, string> = {
  public_key_unavailable: '未配置受信发布公钥（Ed25519），在线升级已按 fail-closed 禁用',
  invalid_url: '更新源地址不合法（必须为 HTTPS 公网地址）',
  ssrf_blocked: '更新源地址被出站安全策略拒绝（不允许回环、私网或元数据地址）',
  outbound_blocked: '更新源请求被出站安全策略拦截',
  not_linux: '当前平台不是 Linux',
  not_installed: '未检测到正式原生安装',
  helper_not_installed: '未检测到离线升级助手',
  helper_inactive: '离线升级助手队列未运行',
  layout_invalid: '升级目录布局异常',
  signature_missing: '发布清单缺少分离签名文件（update-manifest.json.sig）',
  signature_too_large: '发布清单签名文件超过大小限制',
  signature_format_invalid: '发布清单签名格式无效',
  invalid_signature: '发布清单 Ed25519 签名校验失败，升级清单不可信',
  manifest_too_large: '发布清单超过大小限制',
  manifest_invalid: '发布清单格式无效',
  manifest_assets_invalid: '发布清单资产列表无效',
  manifest_product_mismatch: '发布清单产品标识与当前产品不匹配',
  manifest_asset_missing: '发布清单缺少当前架构可用的升级包',
  manifest_mismatch: '升级包内容与发布清单不一致',
  edition_not_release: '发布清单版本类型不是正式版（release）',
  arch_unsupported: '当前服务器架构不在升级包支持范围内',
  arch_mismatch: '未找到匹配当前架构的升级包',
  update_source_unreachable: '无法连接更新源（Gitee Releases）',
  release_api_invalid: '更新源返回的 Release 数据无效',
  release_response_too_large: '更新源响应超过大小限制',
  release_asset_missing: 'Release 缺少必需资产（清单、签名或 ZIP）',
  too_many_redirects: '更新源重定向次数超过限制',
  redirect_invalid: '更新源重定向目标无效',
  redirect_insecure: '更新源重定向到了非 HTTPS 地址',
  download_timeout: '下载升级包超时',
  already_latest: '当前已是最新版本，无需升级',
  version_downgrade: '目标版本低于当前版本，不允许降级',
  build_downgrade: '目标构建号低于当前版本，不允许降级',
  sha256_mismatch: '升级包 SHA-256 与签名清单不一致',
  size_mismatch: '升级包大小与签名清单不一致',
  asset_too_large: '升级包超过大小限制（512 MiB）',
  upgrade_in_progress: '已有升级作业正在进行中',
  online_upgrade_in_progress: '已有在线升级请求正在处理中',
};

export function onlineUpgradeReasonLabel(reason: string | null | undefined): string {
  const key = String(reason ?? '');
  return ONLINE_UPGRADE_REASON_LABELS[key] ?? (key || '未知原因');
}

export interface OnlineSignatureMeta {
  label: string;
  tone: UpgradeTagTone;
  ok: boolean;
}

/** 签名校验状态 → 中文标签（仅 valid 表示已用受信公钥通过验签）。 */
export function onlineSignatureMeta(sig: Pick<OnlineUpgradeSignature, 'status'> | null | undefined): OnlineSignatureMeta {
  const status = String(sig?.status ?? 'unchecked');
  if (status === 'valid') return { label: 'Ed25519 签名校验通过', tone: 'ok', ok: true };
  if (status === 'invalid') return { label: 'Ed25519 签名校验失败', tone: 'cinnabar', ok: false };
  if (status === 'unavailable') return { label: '签名校验不可用（缺受信公钥）', tone: 'warn', ok: false };
  return { label: '尚未校验', tone: 'neutral', ok: false };
}

function reasonSuffix(reason: string | null | undefined, base: string): string {
  if (reason) return onlineUpgradeReasonLabel(reason);
  return base;
}

/** 在线检查/升级错误 → 中文文案（网络、签名、SHA256、版本、架构、进行中、429/5xx 等）。 */
export function describeOnlineUpgradeError(err: unknown, action: 'check' | 'upgrade' = 'upgrade'): string {
  const fallback = action === 'check' ? '检查更新失败，请稍后重试' : '提交在线升级失败，请稍后重试';
  if (!(err instanceof ApiError)) return errorMessage(err, fallback);
  const code = err.code;
  const status = err.status;
  const reason = err.reason ?? errorDetailString(err, 'reason') ?? undefined;
  const base = err.message || fallback;
  if (status === 0 || code === 'NETWORK_ERROR') {
    return '无法连接后端服务，请检查网络或服务状态后重试（' + fallback + '）。';
  }
  if (status === 429 || code === 'RATE_LIMITED') {
    return '请求过于频繁（HTTP 429），请稍候再试。';
  }
  if (status >= 500 || code === 'SERVICE_UNAVAILABLE') {
    return '升级服务暂时不可用（HTTP ' + status + '）：' + reasonSuffix(reason, base) + '。请稍后重试。';
  }
  if (code === 'CONFIRMATION_REQUIRED') return '确认令牌已失效，请重新获取后重试。';
  if (code === 'OFFLINE_UPGRADE_UNSUPPORTED') {
    const guidance = errorDetailString(err, 'guidance');
    return '当前部署不支持在线升级：' + reasonSuffix(reason, base) + (guidance ? '。' + guidance : '。');
  }
  if (code === 'UPGRADE_IN_PROGRESS') {
    const activeId = errorDetailString(err, 'active_job_id');
    if (reason === 'online_upgrade_in_progress') return '已有在线升级请求正在处理中，请稍后重试。';
    return '已有升级作业正在进行中' + (activeId ? '（' + activeId + '）' : '') + '，请等待其结束后再重试。';
  }
  if (code === 'CONFLICT') {
    if (reason === 'already_latest') return '当前已是最新版本，无需升级。';
    return reason ? onlineUpgradeReasonLabel(reason) + '。' : base;
  }
  if (code === 'SIGNATURE_INVALID') {
    return '发布清单签名校验失败：' + reasonSuffix(reason, 'Ed25519 签名无效') + '。升级包不可信，已拒绝升级。';
  }
  if (code === 'CHECKSUM_MISMATCH') {
    return '升级包校验失败：' + reasonSuffix(reason, 'SHA-256 或大小不符') + '。请重新检查更新后再试。';
  }
  if (code === 'PACKAGE_INVALID') {
    return '升级包无效：' + reasonSuffix(reason, base) + '。';
  }
  if (code === 'PRODUCT_MISMATCH') {
    return '升级包产品不匹配：' + reasonSuffix(reason, '清单产品标识不是「Sulan NDR」') + '。';
  }
  if (code === 'ARCH_MISMATCH') {
    return '架构不支持：' + reasonSuffix(reason, '当前服务器架构与升级包不匹配') + '。';
  }
  if (code === 'EDITION_INVALID') {
    return '版本类型不符合要求：' + reasonSuffix(reason, '仅支持正式版（release）升级包') + '。';
  }
  if (code === 'VERSION_TOO_OLD') {
    return '不允许降级：' + reasonSuffix(reason, '目标版本低于当前版本') + '。';
  }
  if (code === 'PAYLOAD_TOO_LARGE') {
    return '升级包超过大小限制：' + reasonSuffix(reason, '512 MiB') + '。';
  }
  if (code === 'VALIDATION_ERROR') {
    return '更新源不可用：' + reasonSuffix(reason, base) + '。请检查更新源地址与出站策略。';
  }
  return base;
}

/** 把在线升级错误包装为中文文案的 ApiError（保留 status/code/details/requestId/retryAfter；428 原样返回供确认流程识别）。 */
export function mapOnlineUpgradeError(err: unknown, action: 'check' | 'upgrade' = 'upgrade'): unknown {
  if (!(err instanceof ApiError) || err.isConfirmationRequired) return err;
  const message = describeOnlineUpgradeError(err, action);
  if (!message || message === err.message) return err;
  return new ApiError({
    status: err.status,
    code: err.code,
    message,
    details: err.details,
    requestId: err.requestId,
    retryAfter: err.retryAfter,
  });
}
