// 资产批量网段添加：前端 CIDR 预检与主机数预览。
// 计数口径与后端 app/domains/assets/schemas.py 的 subnet_host_count 保持一致；
// 单次上限与后端 MAX_SUBNET_HOSTS 同步（后端为最终裁决，前端仅用于即时提示）。

export const MAX_SUBNET_HOSTS = 1024;

export interface SubnetPreviewOk {
  ok: true;
  version: 4 | 6;
  prefix: number;
  /** 主机数；超限时为 null（IPv6 大网段的主机数可能超过 JS 安全整数） */
  hostCount: number | null;
  tooMany: boolean;
  message: string;
}

export interface SubnetPreviewError {
  ok: false;
  error: string;
}

export type SubnetPreview = SubnetPreviewOk | SubnetPreviewError;

const ERROR_FORMAT = 'IP 网段格式非法，请填写 CIDR，例如 192.168.10.0/24';
const ERROR_PREFIX = 'CIDR 前缀长度非法（IPv4 为 0-32，IPv6 为 0-128）';

function isValidIPv4(addr: string): boolean {
  const parts = addr.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    if (p.length > 1 && p.startsWith('0')) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function isValidIPv6(addr: string): boolean {
  if (!addr.includes(':') || addr.includes('%')) return false;
  // 借助 URL 标准库校验 IPv6 字面量（不接受 zone id、非法分组或越界地址）
  try {
    const url = new URL(`http://[${addr}]/`);
    return url.hostname.startsWith('[') && url.hostname.endsWith(']');
  } catch {
    return false;
  }
}

export function previewSubnet(input: string, maxHosts: number = MAX_SUBNET_HOSTS): SubnetPreview {
  const text = (input ?? '').trim();
  if (!text) return { ok: false, error: '请输入 IP 网段（CIDR），例如 192.168.10.0/24' };
  const slash = text.indexOf('/');
  if (slash < 0) return { ok: false, error: '请输入带前缀长度的 CIDR，例如 192.168.10.0/24' };
  const addr = text.slice(0, slash);
  const prefixText = text.slice(slash + 1);
  if (!addr || !prefixText || slash !== text.lastIndexOf('/')) return { ok: false, error: ERROR_FORMAT };
  if (!/^\d{1,3}$/.test(prefixText)) return { ok: false, error: ERROR_PREFIX };
  const prefix = Number(prefixText);
  const isV6 = addr.includes(':');
  const maxBits = isV6 ? 128 : 32;
  if (prefix > maxBits) return { ok: false, error: ERROR_PREFIX };
  if (isV6 ? !isValidIPv6(addr) : !isValidIPv4(addr)) return { ok: false, error: ERROR_FORMAT };

  let count: bigint;
  if (isV6) {
    const total = 1n << BigInt(128 - prefix);
    count = prefix >= 127 ? total : total - 1n;
  } else {
    const total = 1n << BigInt(32 - prefix);
    count = prefix >= 31 ? total : total - 2n;
  }
  if (count > BigInt(maxHosts)) {
    return {
      ok: true,
      version: isV6 ? 6 : 4,
      prefix,
      hostCount: null,
      tooMany: true,
      message: `该网段包含 ${count.toString()} 个主机地址，超过单次最大主机数 ${maxHosts}，请拆分为更小的网段`,
    };
  }
  const hostCount = Number(count);
  let message: string;
  if (isV6) {
    message =
      prefix >= 127
        ? `将创建 ${hostCount} 个主机地址（/127、/128 不排除任何地址）`
        : `将创建 ${hostCount} 个主机地址（已排除网络地址；IPv6 无广播地址）`;
  } else {
    message =
      prefix >= 31
        ? `将创建 ${hostCount} 个主机地址（/31、/32 不排除任何地址）`
        : `将创建 ${hostCount} 个主机地址（已排除网络地址和广播地址）`;
  }
  return { ok: true, version: isV6 ? 6 : 4, prefix, hostCount, tooMany: false, message };
}
