import { describe, expect, it } from 'vitest';
import { resolveGeoState } from './geoState';
import type { GeoResponse } from '@/types/screen';

const base = { points: [], arcs: [], countries: [] } as unknown as GeoResponse;

describe('resolveGeoState', () => {
  it('flags missing GeoIP only when dataset is unavailable', () => {
    const r = resolveGeoState({ ...base, geo_source: 'none', degraded: true, geoip: { available: false } }, 0);
    expect(r.geoipMissing).toBe(true);
    expect(r.noTraffic).toBe(false);
  });

  it('treats available dataset + empty window as no traffic, not missing GeoIP', () => {
    const data = { ...base, geo_source: 'none', degraded: true, geoip: { available: true, source: 'upgrade', record_count: 100 }, has_traffic: false, has_public_traffic: false, unmatched_public: 0 } as unknown as GeoResponse;
    const r = resolveGeoState(data, 0);
    expect(r.geoipMissing).toBe(false);
    expect(r.geoipAvailable).toBe(true);
    expect(r.noTraffic).toBe(true);
    expect(r.noPublicTraffic).toBe(false);
    expect(r.partiallyUnmatched).toBe(false);
  });

  it('treats internal-only traffic as no public traffic', () => {
    const data = { ...base, points: [{ ip: '10.0.0.1', flows: 1, bytes: 1, alerts: 0 }], geo_source: 'none', degraded: true, geoip: { available: true }, has_traffic: true, has_public_traffic: false, unmatched_public: 0 } as unknown as GeoResponse;
    const r = resolveGeoState(data, 0);
    expect(r.noPublicTraffic).toBe(true);
    expect(r.noTraffic).toBe(false);
    expect(r.geoipMissing).toBe(false);
  });

  it('supports legacy payloads without geoip/has_* fields', () => {
    const legacy = { ...base, geo_source: 'none', degraded: true } as unknown as GeoResponse;
    expect(resolveGeoState(legacy, 0).geoipMissing).toBe(true);
    const legacyWithData = { ...base, geo_source: 'db', degraded: false } as unknown as GeoResponse;
    expect(resolveGeoState(legacyWithData, 1).geoipMissing).toBe(false);
  });

  it('reports partial unmatched when unmatched_public > 0', () => {
    const data = { ...base, geo_source: 'db', degraded: true, geoip: { available: true }, has_public_traffic: true, unmatched_public: 2 } as unknown as GeoResponse;
    const r = resolveGeoState(data, 2);
    expect(r.partiallyUnmatched).toBe(true);
    expect(r.geoipMissing).toBe(false);
  });

  it('never reports noTraffic/noPublicTraffic for a computing placeholder snapshot', () => {
    const computing = { ...base, geo_source: 'none', degraded: true, computing: true, geoip: { available: true, source: 'builtin', record_count: 250 }, has_traffic: false, has_public_traffic: false, unmatched_public: 0 } as unknown as GeoResponse;
    const r = resolveGeoState(computing, 0);
    expect(r.computing).toBe(true);
    expect(r.geoipMissing).toBe(false);
    expect(r.noTraffic).toBe(false);
    expect(r.noPublicTraffic).toBe(false);
    // 同一形状去掉 computing 后才允许判定为真正空窗口，说明回归不是靠改数据形状掩盖。
    expect(resolveGeoState({ ...computing, computing: false } as GeoResponse, 0).noTraffic).toBe(true);
  });

  it('computing suppresses internal-only empty classification as well', () => {
    const computing = { ...base, geo_source: 'none', computing: true, geoip: { available: true }, has_traffic: true, has_public_traffic: false } as unknown as GeoResponse;
    const r = resolveGeoState(computing, 0);
    expect(r.computing).toBe(true);
    expect(r.noPublicTraffic).toBe(false);
    expect(r.noTraffic).toBe(false);
  });
});
