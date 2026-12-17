import { api } from '@/api/client';
import type {
  AttackChainsResponse,
  GeoResponse,
  OverviewResponse,
  RealtimeStatusResponse,
  ScreenWindow,
  ThreatsResponse,
  TopologyResponse,
  TrafficResponse,
} from '@/types/screen';
import {
  normalizeAttackChains,
  normalizeGeo,
  normalizeOverview,
  normalizeRealtimeStatus,
  normalizeThreats,
  normalizeTopology,
  normalizeTraffic,
} from '@/api/normalize';

type Win = ScreenWindow | string;

/** 态势大屏聚合接口（viewer+，docs/API.md /dashboards/*）。queryKey 统一以 ['screen', ...] 开头以接入 15s 软刷新。 */
export const dashboardsApi = {
  overview(window: Win = 'realtime', signal?: AbortSignal): Promise<OverviewResponse> {
    return api.get<OverviewResponse>('/dashboards/overview', { window }, { signal }).then(normalizeOverview);
  },
  traffic(window: Win = 'realtime', signal?: AbortSignal): Promise<TrafficResponse> {
    return api.get<TrafficResponse>('/dashboards/traffic', { window }, { signal }).then(normalizeTraffic);
  },
  threats(window: Win = 'realtime', signal?: AbortSignal): Promise<ThreatsResponse> {
    return api.get<ThreatsResponse>('/dashboards/threats', { window }, { signal }).then(normalizeThreats);
  },
  topology(params: { window?: Win; limit?: number; include_probes?: boolean } = {}, signal?: AbortSignal): Promise<TopologyResponse> {
    return api.get<TopologyResponse>('/dashboards/topology', {
      window: params.window ?? 'realtime',
      limit: params.limit ?? 80,
      include_probes: params.include_probes ?? true,
    }, { signal }).then(normalizeTopology);
  },
  geo(window: Win = 'realtime', signal?: AbortSignal): Promise<GeoResponse> {
    return api.get<GeoResponse>('/dashboards/geo', { window }, { signal }).then(normalizeGeo);
  },
  attackChains(params: { window?: Win; limit?: number; incident_id?: number } = {}, signal?: AbortSignal): Promise<AttackChainsResponse> {
    return api.get<AttackChainsResponse>('/dashboards/attack-chains', {
      window: params.window ?? 'realtime',
      limit: params.limit ?? 20,
      incident_id: params.incident_id,
    }, { signal }).then(normalizeAttackChains);
  },
  /** T60：大屏实时状态快照（viewer+，永不 5xx；字段缺失由前端显示 '—'） */
  realtimeStatus(signal?: AbortSignal): Promise<RealtimeStatusResponse> {
    return api.get<RealtimeStatusResponse>('/dashboards/realtime-status', {}, { signal }).then(normalizeRealtimeStatus);
  },
};
