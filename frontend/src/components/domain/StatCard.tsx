import { Stat, type StatProps } from '../ui/Stat';

export type StatCardProps = StatProps;

/** StatCard：Stat 的领域别名（KPI 卡），供各页面统一引用 */
export function StatCard(props: StatCardProps) {
  return <Stat {...props} />;
}
