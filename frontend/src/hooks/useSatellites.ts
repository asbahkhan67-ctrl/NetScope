import { useEffect, useRef, useState } from 'react';
import type { HomeLocation, SatellitesSnapshot } from '../types/network';

/**
 * Streams real-time orbital positions (Starlink, OneWeb, ISS/Tiangong, GEO Comms, GPS)
 * propagated from CelesTrak GP/TLE elements on the backend every 2.5 seconds.
 */
export function useSatellites(
  home: HomeLocation,
  enabled: boolean,
): SatellitesSnapshot | null {
  const [snapshot, setSnapshot] = useState<SatellitesSnapshot | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!enabled) return;

    const fetchSats = () => {
      const qs = new URLSearchParams({
        home_lat: home.lat.toFixed(4),
        home_lng: home.lng.toFixed(4),
        tracks: 'true',
      });
      fetch(`/api/satellites?${qs.toString()}`)
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (mountedRef.current && data && Array.isArray(data.satellites)) {
            setSnapshot(data as SatellitesSnapshot);
          }
        })
        .catch(() => {
          // ignore offline transient
        });
    };

    fetchSats();
    const timer = window.setInterval(fetchSats, 2500);
    return () => window.clearInterval(timer);
  }, [enabled, home.lat, home.lng]);

  return snapshot;
}
