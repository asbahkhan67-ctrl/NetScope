import { useEffect, useRef, useState } from 'react';
import type {
  CableRouteInfo,
  ConnectionFlow,
  HomeLocation,
  SatelliteRouteInfo,
} from '../types/network';

export function cableRouteKey(
  home: HomeLocation,
  flow: {
    lat: number;
    lng: number;
    country?: string;
    route_hops?: { lat: number; lng: number }[];
    transit_asns?: number[];
  },
): string {
  const hc = (home.country || '').trim().toLowerCase();
  const fc = (flow.country || '').trim().toLowerCase();
  const wpSig =
    flow.route_hops && flow.route_hops.length > 0
      ? flow.route_hops.map((h) => `${h.lat.toFixed(1)},${h.lng.toFixed(1)}`).join(';')
      : '';
  const asnSig =
    flow.transit_asns && flow.transit_asns.length > 0
      ? [...flow.transit_asns].sort((a, b) => a - b).slice(0, 6).join(',')
      : '';
  return `${home.lat.toFixed(2)},${home.lng.toFixed(2)},${hc}->${flow.lat.toFixed(2)},${flow.lng.toFixed(2)},${fc}|${wpSig}|${asnSig}`;
}

export function satelliteRouteKey(
  home: { lat: number; lng: number },
  flow: { lat: number; lng: number },
): string {
  return `${home.lat.toFixed(2)},${home.lng.toFixed(2)}->${flow.lat.toFixed(2)},${flow.lng.toFixed(2)}`;
}

/**
 * Zero-blink route resolver: looks up the latest `cableRouteKey`, and while an updated key
 * (e.g. after auto-trace adds intermediate waypoints) is still fetching in flight, retains
 * the flow's previously rendered route so cables NEVER blink blank on the 3D globe!
 */
export function resolveCableRouteWithFallback(
  routes: Map<string, CableRouteInfo>,
  fallbackByFlowId: Map<string, CableRouteInfo>,
  flowId: string,
  routeKey: string,
): CableRouteInfo | null {
  const exact = routes.get(routeKey);
  if (exact) {
    fallbackByFlowId.set(flowId, exact);
    return exact;
  }
  return fallbackByFlowId.get(flowId) ?? null;
}

const MAX_CACHED_ROUTES = 1500;

/**
 * Fetches and caches real Dijkstra submarine-cable paths from /api/cable-routes
 * for every unique server city currently on the globe.
 * Never cancels in-flight batches when live flow ticks arrive — prevents permanent fallback to direct arcs!
 */
export function useCableRoutes(
  home: HomeLocation,
  flows: ConnectionFlow[],
): Map<string, CableRouteInfo> {
  const [routes, setRoutes] = useState<Map<string, CableRouteInfo>>(() => new Map());
  const requestedRef = useRef<Set<string>>(new Set());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (flows.length === 0) return;

    const missing: {
      key: string;
      lat: number;
      lng: number;
      country: string;
      waypoints: [number, number, string][];
      transit_asns: number[];
    }[] = [];
    const seenBatch = new Set<string>();

    for (const f of flows) {
      const key = cableRouteKey(home, f);
      if (requestedRef.current.has(key) || seenBatch.has(key)) continue;
      seenBatch.add(key);
      const waypoints: [number, number, string][] = (f.route_hops || [])
        .slice(0, 5)
        .map((h) => [h.lat, h.lng, h.country || '']);
      missing.push({
        key,
        lat: f.lat,
        lng: f.lng,
        country: f.country || '',
        waypoints,
        transit_asns: f.transit_asns || [],
      });
    }

    if (missing.length === 0) return;

    // Chunk to <= 100 targets per request (under backend's 120 cap) and release any unreturned keys
    for (let offset = 0; offset < missing.length; offset += 100) {
      const batch = missing.slice(offset, offset + 100);
      for (const m of batch) requestedRef.current.add(m.key);

      fetch('/api/cable-routes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          home_lat: home.lat,
          home_lng: home.lng,
          home_country: home.country || 'Pakistan',
          targets: batch,
        }),
      })
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!mountedRef.current) return;
          if (!data?.routes) {
            for (const m of batch) requestedRef.current.delete(m.key);
            return;
          }
          const returnedKeys = new Set(Object.keys(data.routes));
          for (const m of batch) {
            if (!returnedKeys.has(m.key)) requestedRef.current.delete(m.key);
          }
          setRoutes((prev) => {
            const next = new Map(prev);
            for (const [k, v] of Object.entries(data.routes)) {
              next.set(k, v as CableRouteInfo);
            }
            if (next.size > MAX_CACHED_ROUTES) {
              const overflow = next.size - MAX_CACHED_ROUTES;
              let removed = 0;
              for (const oldKey of next.keys()) {
                if (removed >= overflow) break;
                next.delete(oldKey);
                requestedRef.current.delete(oldKey);
                removed += 1;
              }
            }
            return next;
          });
        })
        .catch(() => {
          for (const m of batch) requestedRef.current.delete(m.key);
        });
    }
  }, [home.lat, home.lng, home.country, flows]);

  return routes;
}

/**
 * Fetches live LEO satellite relay paths (Home -> Overhead Starlink/OneWeb Sat -> ISL -> Target)
 * whenever satellite routing mode is active or a connection uses a real Satellite ISP.
 * Refreshes every 6 seconds to follow live orbital motion.
 */
export function useSatelliteRoutes(
  home: HomeLocation,
  flows: ConnectionFlow[],
  enabled: boolean,
): Map<string, SatelliteRouteInfo> {
  const [routes, setRoutes] = useState<Map<string, SatelliteRouteInfo>>(() => new Map());
  const mountedRef = useRef(true);
  const flowsRef = useRef(flows);
  flowsRef.current = flows;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const hasSatFlows = flows.some((f) => f.transport_medium === 'satellite');
  const active = enabled || hasSatFlows;

  // Compact signature of unique target coordinates so we fetch immediately when destinations change
  const targetSignature = flows
    .map((f) => `${f.lat.toFixed(2)},${f.lng.toFixed(2)}`)
    .sort()
    .filter((v, i, arr) => i === 0 || v !== arr[i - 1])
    .join('|');

  useEffect(() => {
    if (!active || flowsRef.current.length === 0) return;

    const fetchBatch = () => {
      const currentFlows = flowsRef.current;
      if (currentFlows.length === 0) return;
      const targets: { key: string; lat: number; lng: number; country: string }[] = [];
      const seen = new Set<string>();
      for (const f of currentFlows) {
        if (!enabled && f.transport_medium !== 'satellite') continue;
        const key = satelliteRouteKey(home, f);
        if (seen.has(key)) continue;
        seen.add(key);
        targets.push({ key, lat: f.lat, lng: f.lng, country: f.country || '' });
      }
      if (targets.length === 0) return;

      for (let offset = 0; offset < targets.length; offset += 100) {
        const batch = targets.slice(offset, offset + 100);
        fetch('/api/satellite-routes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            home_lat: home.lat,
            home_lng: home.lng,
            home_country: home.country || 'Pakistan',
            targets: batch,
          }),
        })
          .then((res) => (res.ok ? res.json() : null))
          .then((data) => {
            if (!mountedRef.current || !data?.routes) return;
            setRoutes((prev) => {
              const next = new Map(prev);
              for (const [k, v] of Object.entries(data.routes)) {
                next.set(k, v as SatelliteRouteInfo);
              }
              if (next.size > MAX_CACHED_ROUTES) {
                const overflow = next.size - MAX_CACHED_ROUTES;
                let removed = 0;
                for (const oldKey of next.keys()) {
                  if (removed >= overflow) break;
                  next.delete(oldKey);
                  removed += 1;
                }
              }
              return next;
            });
          })
          .catch(() => {
            // ignore transient errors
          });
      }
    };

    fetchBatch();
    const timer = window.setInterval(fetchBatch, 6000);
    return () => window.clearInterval(timer);
  }, [active, enabled, home.lat, home.lng, home.country, targetSignature]);

  return routes;
}
