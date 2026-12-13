import { describe, expect, it } from 'vitest';
import {
  buildAccuracyCircleGeoJSON,
  clusterTracerouteHops,
} from '../components/GlobeCanvas';
import {
  cableRouteKey,
  resolveCableRouteWithFallback,
  satelliteRouteKey,
} from '../hooks/useCableRoutes';
import type { CableRouteInfo, ConnectionFlow, HomeLocation, TracerouteHop } from '../types/network';
import { formatBps, formatBytes, formatDistance } from '../utils/format';
import { buildGeodesicPoints, splitAntimeridian } from '../utils/geo';
import { computeReplayPrivacy } from '../utils/replayStats';

const HOME: HomeLocation = {
  city: 'Mianwali',
  country: 'Pakistan',
  country_code: 'PK',
  lat: 32.5839,
  lng: 71.537,
  public_ip: '',
  auto_detect: false,
};

describe('Core utilities, zero-blink route cache & globe clustering', () => {
  it('formats bytes, bps, and distances accurately', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBps(1024 * 1024)).toContain('MB/s');
    expect(formatDistance(1250)).toContain('km');
  });

  it('splits antimeridian crossings cleanly into two segments', () => {
    const pts = buildGeodesicPoints(170, 35, -170, 35, 24);
    const segs = splitAntimeridian(pts);
    expect(segs.length).toBeGreaterThanOrEqual(2);
    for (const seg of segs) {
      for (let i = 1; i < seg.length; i++) {
        expect(Math.abs(seg[i][0] - seg[i - 1][0])).toBeLessThanOrEqual(180);
      }
    }
  });

  it('keeps previous cable route per flow_id while updated route key is in flight (zero blink)', () => {
    const fallback = new Map<string, CableRouteInfo>();
    const routeV1: CableRouteInfo = {
      route_type: 'subsea',
      direct_km: 5200,
      fiber_km: 8900,
      min_fiber_rtt_ms: 89,
      cables: ['SEA-ME-WE 5'],
      landing_stations: ['Karachi, Pakistan', 'Marseille, France'],
      terrestrial_legs: [],
      subsea_coords: [[[67, 24.8], [5.3, 43.3]]],
      full_path: [[71.5, 32.5], [8.6, 50.1]],
      hop_anchored: false,
      route_fidelity: 'estimated_cable',
    };
    const key1 = cableRouteKey(HOME, { lat: 50.11, lng: 8.68, country: 'Germany' });
    const key2 = cableRouteKey(HOME, {
      lat: 50.11,
      lng: 8.68,
      country: 'Germany',
      route_hops: [{ lat: 24.86, lng: 67.0 }],
    });
    expect(key1).not.toBe(key2);
    expect(satelliteRouteKey(HOME, { lat: 50.11, lng: 8.68 })).toBe('32.58,71.54->50.11,8.68');

    const mapWithV1 = new Map<string, CableRouteInfo>([[key1, routeV1]]);
    expect(resolveCableRouteWithFallback(mapWithV1, fallback, 'flow-1', key1)).toBe(routeV1);

    // Now key2 is requested (not yet in mapWithV1): fallback returns routeV1 instead of null!
    expect(resolveCableRouteWithFallback(mapWithV1, fallback, 'flow-1', key2)).toBe(routeV1);
  });

  it('clusters co-located traceroute hop pins into range badges (e.g. 1-5 and 6-8)', () => {
    const mkHop = (ttl: number, ip: string, lat: number | null, lng: number | null): TracerouteHop => ({
      ttl,
      ip,
      hostname: '',
      rtt_ms: ttl * 5,
      asn: 0,
      org_name: '',
      city: lat ? 'City' : '',
      country: '',
      country_code: '',
      lat,
      lng,
      is_timeout: false,
      is_private: ttl <= 5,
      latency_delta_ms: 5,
      distance_km: 0,
    });
    const hops = [
      mkHop(1, '192.168.1.1', 32.58, 71.54),
      mkHop(3, '10.1.1.1', 32.58, 71.54),
      mkHop(5, '10.1.1.5', 32.58, 71.54),
      mkHop(6, '119.156.25.49', 24.86, 67.0),
      mkHop(8, '221.120.200.3', 24.86, 67.0),
      mkHop(10, '45.153.82.39', null, null), // unlocated skipped cleanly
      mkHop(18, '140.82.121.4', 50.11, 8.68),
    ];
    const pins = clusterTracerouteHops(hops, '140.82.121.4');
    expect(pins.map((p) => p.label)).toEqual(['1-5', '6-8', '18']);
    expect(pins[0].hops.length).toBe(3);
    expect(pins[2].isTarget).toBe(true);
  });

  it('builds a valid origin accuracy halo polygon only when accuracy_m > 0', () => {
    expect(buildAccuracyCircleGeoJSON(32.58, 71.54, null).features).toHaveLength(0);
    const fc = buildAccuracyCircleGeoJSON(32.58, 71.54, 45);
    expect(fc.features).toHaveLength(1);
    expect(fc.features[0].properties?.color).toBe('#10b981');
  });

  it('computes replay privacy stats isolated from live flows', () => {
    const f = {
      flow_id: 'Edge|TCP|1.1.1.1:443',
      app_name: 'Microsoft Edge',
      process_name: 'msedge.exe',
      exe_path: '',
      pid: 100,
      protocol: 'TCP',
      app_protocol: 'HTTPS',
      local_ip: '',
      local_port: 50000,
      remote_ip: '1.1.1.1',
      remote_port: 443,
      status: 'ESTABLISHED',
      domain: 'doubleclick.net',
      cname_chain: [],
      domain_source: 'dns',
      category: 'tracker',
      tracker_group: 'Advertising',
      tracker_owner: 'Google',
      country: 'United States',
      country_code: 'US',
      city: 'Mountain View',
      lat: 37.38,
      lng: -122.08,
      distance_km: 12000,
      asn: 15169,
      org_name: 'Google',
      bytes_sent: 100,
      bytes_recv: 200,
      bps_out: 10,
      bps_in: 20,
      packets_sent: 1,
      packets_recv: 2,
      first_seen: 1000,
      last_seen: 1001,
      is_active: true,
      is_encrypted: true,
    } as ConnectionFlow;
    const rep = computeReplayPrivacy([f]);
    expect(rep.tracker_flows).toBe(1);
    expect(rep.overall_score).toBeLessThan(100);
  });
});
