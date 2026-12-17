import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  AtSign,
  BadgeCheck,
  FileDigit,
  FileText,
  Fingerprint,
  Globe,
  Link2,
  MonitorSmartphone,
  Network,
  ShieldAlert,
  type LucideIcon,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import { truncateMiddle } from '@/lib/format';
import { asText } from '@/lib/arrays';
import { CopyButton } from '../ui/CopyButton';

function interactiveClass(clickable: boolean): string {
  return clickable
    ? 'transition-colors hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,var(--tj-bg-3))] focus-visible:outline-none'
    : '';
}

export interface AssetChipProps {
  name?: string | null;
  ip?: string | null;
  /** 跳转链接（如 /assets/12） */
  to?: string;
  onClick?: () => void;
  size?: 'sm' | 'md';
  className?: string;
  title?: string;
}

/** AssetChip：资产（主机名 + IP）小标签，可点击跳转资产页 */
export function AssetChip({ name, ip, to, onClick, size = 'sm', className, title }: AssetChipProps) {
  const label = name || ip || '未命名资产';
  const clickable = Boolean(to || onClick);
  const cls = cn(
    'inline-flex max-w-full items-center gap-1.5 rounded-sm border border-line-2 bg-bg-3 font-medium text-ink-1',
    size === 'sm' ? 'h-6 px-1.5 text-small' : 'h-7 px-2 text-body',
    interactiveClass(clickable),
    className,
  );
  const inner = (
    <>
      <MonitorSmartphone size={12} className="shrink-0 text-cyan-400" aria-hidden />
      <span className="truncate">{label}</span>
      {name && ip ? <span className="tj-nums shrink-0 font-mono text-caption font-normal text-ink-3">{ip}</span> : null}
    </>
  );
  const t = title ?? ([name, ip].filter(Boolean).join(' · ') || label);
  if (to) {
    return (
      <Link to={to} className={cls} title={t} onClick={(e) => e.stopPropagation()}>
        {inner}
      </Link>
    );
  }
  if (onClick) {
    return (
      <button
        type="button"
        className={cls}
        title={t}
        onClick={(e) => {
          e.stopPropagation();
          onClick();
        }}
      >
        {inner}
      </button>
    );
  }
  return (
    <span className={cls} title={t}>
      {inner}
    </span>
  );
}

const IOC_META: Record<string, { label: string; icon: LucideIcon; varName: string }> = {
  ip: { label: 'IP', icon: Network, varName: '--tj-cyan-400' },
  domain: { label: '域名', icon: Globe, varName: '--tj-cyan-400' },
  url: { label: 'URL', icon: Link2, varName: '--tj-cyan-400' },
  md5: { label: 'MD5', icon: FileDigit, varName: '--tj-gold-500' },
  sha1: { label: 'SHA1', icon: FileDigit, varName: '--tj-gold-500' },
  sha256: { label: 'SHA256', icon: Fingerprint, varName: '--tj-gold-500' },
  ja3: { label: 'JA3', icon: Fingerprint, varName: '--tj-simulated' },
  email: { label: '邮箱', icon: AtSign, varName: '--tj-cyan-400' },
  file: { label: '文件', icon: FileText, varName: '--tj-gold-500' },
  cve: { label: 'CVE', icon: ShieldAlert, varName: '--tj-cinnabar-500' },
  cert: { label: '证书', icon: BadgeCheck, varName: '--tj-simulated' },
  asn: { label: 'ASN', icon: Globe, varName: '--tj-cyan-400' },
  other: { label: '指标', icon: FileText, varName: '--tj-text-2' },
};

export function iocTypeLabel(type: unknown): string {
  const raw = typeof type === 'string' ? type : '';
  const t = raw.toLowerCase();
  return IOC_META[t]?.label ?? (raw || '指标');
}

export interface IocChipProps {
  /** IocType：ip / domain / url / md5 / sha1 / sha256 / ja3 / email（或扩展类型） */
  type?: string | null;
  value?: string | null;
  to?: string;
  onClick?: () => void;
  copyable?: boolean;
  size?: 'sm' | 'md';
  /** 节点最大字符数，超出中间截断（默认 28） */
  maxChars?: number;
  className?: string;
}

/** IocChip：类型图标 + 截断值 + 可复制（证据优先原则） */
export function IocChip({ type, value, to, onClick, copyable = true, size = 'sm', maxChars = 28, className }: IocChipProps) {
  const t = (asText(type) || 'other').toLowerCase();
  const meta = IOC_META[t] ?? IOC_META.other;
  const Icon = meta.icon;
  const text = asText(value).trim();
  const safeTo = text ? to : undefined;
  const display = !text ? '—' : text.length > maxChars ? truncateMiddle(text, maxChars) : text;
  const cls = cn(
    'inline-flex max-w-full items-center gap-1.5 rounded-sm border border-line-2 bg-bg-3 text-ink-1',
    size === 'sm' ? 'h-6 pl-1.5 text-small' : 'h-7 pl-2 text-body',
    copyable && text ? 'pr-0.5' : 'pr-1.5',
    className,
  );
  const valueNode: ReactNode =
    safeTo ? (
      <Link
        to={safeTo}
        title={text || undefined}
        onClick={(e) => e.stopPropagation()}
        className="max-w-[220px] truncate font-mono text-cyan-400 hover:text-cyan-500"
      >
        {display}
      </Link>
    ) : onClick ? (
      <button
        type="button"
        title={text || undefined}
        onClick={(e) => {
          e.stopPropagation();
          onClick();
        }}
        className="max-w-[220px] truncate font-mono text-cyan-400 hover:text-cyan-500"
      >
        {display}
      </button>
    ) : (
      <span title={text || undefined} className="max-w-[220px] truncate font-mono">
        {display}
      </span>
    );
  return (
    <span className={cls} data-ioc-type={t}>
      <Icon size={12} className="shrink-0" style={{ color: `var(${meta.varName})` }} aria-hidden />
      <span className="shrink-0 text-caption text-ink-3">{meta.label}</span>
      {valueNode}
      {copyable && text ? <CopyButton text={text} label={`复制${meta.label}`} className="h-5 w-5" /> : null}
    </span>
  );
}
