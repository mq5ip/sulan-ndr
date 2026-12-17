import { Crosshair } from 'lucide-react';
import { cn } from '@/lib/cn';
import { Tag } from '../ui/Tag';

/** MITRE ATT&CK 14 项企业战术（中文名） */
export const MITRE_TACTICS: Record<string, string> = {
  reconnaissance: '侦察',
  resource_development: '资源开发',
  initial_access: '初始访问',
  execution: '执行',
  persistence: '持久化',
  privilege_escalation: '权限提升',
  defense_evasion: '防御规避',
  credential_access: '凭据访问',
  discovery: '发现',
  lateral_movement: '横向移动',
  collection: '收集',
  command_and_control: '命令与控制',
  exfiltration: '数据渗出',
  impact: '影响',
};

const TACTIC_IDS: Record<string, string> = {
  TA0043: 'reconnaissance',
  TA0042: 'resource_development',
  TA0001: 'initial_access',
  TA0002: 'execution',
  TA0003: 'persistence',
  TA0004: 'privilege_escalation',
  TA0005: 'defense_evasion',
  TA0006: 'credential_access',
  TA0007: 'discovery',
  TA0008: 'lateral_movement',
  TA0009: 'collection',
  TA0011: 'command_and_control',
  TA0010: 'exfiltration',
  TA0040: 'impact',
};

export function tacticLabel(tactic: unknown): string {
  if (typeof tactic !== 'string' || !tactic) return '';
  const raw = tactic.trim();
  const upper = raw.toUpperCase();
  const key = TACTIC_IDS[upper] ?? raw.toLowerCase().replace(/[\s-]+/g, '_');
  return MITRE_TACTICS[key] ?? raw;
}

export interface MitreBadgeProps {
  /** 技术编号，如 T1046 / T1071.004 */
  technique?: string | null;
  /** 战术名（snake_case）或战术编号（TA0001） */
  tactic?: string | null;
  className?: string;
  /** 只显示编号（列表中节省空间） */
  compact?: boolean;
}

/** MitreBadge：T 编号 + 中文战术名 */
export function MitreBadge({ technique, tactic, className, compact = false }: MitreBadgeProps) {
  const tech = typeof technique === 'string' ? technique.trim() : '';
  const tacticText = tacticLabel(tactic);
  if (!tech && !tacticText) return null;
  const parts: string[] = [];
  if (tech) parts.push(tech.toUpperCase());
  if (!compact && tacticText) parts.push(tacticText);
  return (
    <Tag
      tone="outline"
      icon={<Crosshair size={11} aria-hidden />}
      title={[tech, tacticText].filter(Boolean).join(' · ')}
      className={cn('font-normal', className)}
    >
      <span className="font-mono text-caption">{parts.join(' · ')}</span>
    </Tag>
  );
}
