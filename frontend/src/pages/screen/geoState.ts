// GeoIP 态势空态/降级判定：区分「数据集缺失」与「数据集生效但当前窗口无流量/仅有内网流量」
import type { GeoResponse } from '@/types/screen';

export interface GeoStateFlags {
  geoipAvailable: boolean;
  geoipMissing: boolean;
  noTraffic: boolean;
  noPublicTraffic: boolean;
  partiallyUnmatched: boolean;
  /** computing=true 是后台重建占位响应，不能据此判定当前时间窗没有流量。 */
  computing: boolean;
}

export function resolveGeoState(data: GeoResponse | undefined, pointPublicCount: number): GeoStateFlags {
  const geoSource = data?.geo_source ?? 'none';
  const degraded = Boolean(data?.degraded);
  const computing = Boolean(data?.computing);
  const points = data?.points ?? [];
  // 旧后端没有 geoip/has_* 字段时回退到旧语义（geo_source !== 'none' 视为有数据）
  const geoipAvailable = data?.geoip ? Boolean(data.geoip.available) : geoSource !== 'none';
  const hasAnyTraffic = data?.has_traffic ?? points.length > 0;
  const hasPublicTraffic = data?.has_public_traffic ?? pointPublicCount > 0;
  const geoipMissing = geoSource === 'none' && !geoipAvailable;
  const noTraffic = !computing && geoSource === 'none' && geoipAvailable && !hasAnyTraffic;
  const noPublicTraffic = !computing && geoSource === 'none' && geoipAvailable && hasAnyTraffic && !hasPublicTraffic;
  const partiallyUnmatched =
    typeof data?.unmatched_public === 'number' ? data.unmatched_public > 0 : degraded && geoSource !== 'none';
  return { geoipAvailable, geoipMissing, noTraffic, noPublicTraffic, partiallyUnmatched, computing };
}
