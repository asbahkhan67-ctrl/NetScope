import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CablesPayload,
  ConnectionFlow,
  DeviceLocationResult,
  EngineStatus,
  GroundStation,
  HomeLocation,
  PhoneSyncStatus,
  PrivacyReport,
  ReplayFrame,
  SessionRecord,
  TracerouteResult,
  UdpRecentEvent,
} from '../types/network';
import { computeReplayBwHistory, computeReplayPrivacy } from '../utils/replayStats';

const DEFAULT_HOME: HomeLocation = {
  city: 'Mianwali',
  country: 'Pakistan',
  country_code: 'PK',
  lat: 32.5839,
  lng: 71.537,
  public_ip: '',
  auto_detect: true,
};

const DEFAULT_PRIVACY: PrivacyReport = {
  overall_score: 100,
  overall_grade: 'A+',
  total_flows: 0,
  normal_flows: 0,
  cdn_flows: 0,
  tracker_flows: 0,
  unencrypted_flows: 0,
  apps: [],
  sites: [],
};

export interface BandwidthPoint {
  ts: number;
  bpsIn: number;
  bpsOut: number;
}

export function useNetScope() {
  const [connected, setConnected] = useState(false);
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [home, setHome] = useState<HomeLocation>(DEFAULT_HOME);
  const [flowsMap, setFlowsMap] = useState<Map<string, ConnectionFlow>>(() => new Map());
  const [udpRecentEvents, setUdpRecentEvents] = useState<UdpRecentEvent[]>([]);
  const [privacy, setPrivacy] = useState<PrivacyReport>(DEFAULT_PRIVACY);
  const [bandwidth, setBandwidth] = useState<{ bps_in: number; bps_out: number }>({
    bps_in: 0,
    bps_out: 0,
  });
  const [bwHistory, setBwHistory] = useState<BandwidthPoint[]>([]);
  const [activeTrace, setActiveTrace] = useState<TracerouteResult | null>(null);
  const [cables, setCables] = useState<CablesPayload | null>(null);
  const [groundStations, setGroundStations] = useState<GroundStation[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);

  // Replay mode state
  const [replaySession, setReplaySession] = useState<SessionRecord | null>(null);
  const [replayFrames, setReplayFrames] = useState<ReplayFrame[]>([]);
  const [replayIndex, setReplayIndex] = useState(0);
  const [replayPlaying, setReplayPlaying] = useState(false);
  const [replaySpeed, setReplaySpeed] = useState<number>(1);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimer = useRef<number | null>(null);

  const fetchSessions = useCallback(async () => {
    try {
      const res = await fetch('/api/sessions');
      if (res.ok) {
        const data = await res.json();
        setSessions(data.sessions || []);
      }
    } catch {
      // ignore offline transient
    }
  }, []);

  const fetchCables = useCallback(async () => {
    try {
      const res = await fetch('/api/cables');
      if (res.ok) {
        const data = await res.json();
        setCables(data);
      }
    } catch {
      // ignore
    }
  }, []);

  const fetchGroundStations = useCallback(async () => {
    try {
      const res = await fetch('/api/ground-stations');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.stations)) {
          setGroundStations(data.stations);
        }
      }
    } catch {
      // ignore
    }
  }, []);

  // Connect WebSocket with automatic exponential backoff
  useEffect(() => {
    let disposed = false;
    let attempt = 0;

    const connect = () => {
      if (disposed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${proto}//${window.location.host}/ws/live`;
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        attempt = 0;
        setConnected(true);
      };

      ws.onmessage = (evt) => {
        if (evt.data === 'pong') return;
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'init_state') {
            if (msg.status) {
              setStatus(msg.status);
              if (msg.status.home) setHome(msg.status.home);
            }
            if (Array.isArray(msg.flows)) {
              const next = new Map<string, ConnectionFlow>();
              for (const f of msg.flows) next.set(f.flow_id, f);
              setFlowsMap(next);
            }
            if (Array.isArray(msg.udp_recent_events)) {
              setUdpRecentEvents(msg.udp_recent_events);
            }
            if (msg.privacy) setPrivacy(msg.privacy);
            if (msg.bandwidth) setBandwidth(msg.bandwidth);
          } else if (msg.type === 'flow_delta') {
            const hasChanges =
              (msg.added && msg.added.length > 0) ||
              (msg.updated && msg.updated.length > 0) ||
              (msg.expired && msg.expired.length > 0);
            if (hasChanges) {
              setFlowsMap((prev) => {
                const next = new Map(prev);
                if (Array.isArray(msg.added)) {
                  for (const f of msg.added) next.set(f.flow_id, f);
                }
                if (Array.isArray(msg.updated)) {
                  for (const f of msg.updated) next.set(f.flow_id, f);
                }
                if (Array.isArray(msg.expired)) {
                  for (const fid of msg.expired) next.delete(fid);
                }
                return next;
              });
            }
            if (msg.privacy) setPrivacy(msg.privacy);
            if (Array.isArray(msg.udp_recent_events)) {
              setUdpRecentEvents(msg.udp_recent_events);
            }
            if (msg.bandwidth) {
              setBandwidth(msg.bandwidth);
              setBwHistory((prev) => {
                const next = [
                  ...prev.slice(-39),
                  {
                    ts: msg.timestamp || Date.now() / 1000,
                    bpsIn: msg.bandwidth.bps_in || 0,
                    bpsOut: msg.bandwidth.bps_out || 0,
                  },
                ];
                return next;
              });
            }
            if (
              typeof msg.lan_skipped_count === 'number' ||
              typeof msg.udp_sockets_hidden === 'number'
            ) {
              setStatus((prev) =>
                prev
                  ? {
                      ...prev,
                      ...(typeof msg.lan_skipped_count === 'number'
                        ? { lan_skipped_count: msg.lan_skipped_count }
                        : {}),
                      ...(typeof msg.udp_sockets_hidden === 'number'
                        ? { udp_sockets_hidden: msg.udp_sockets_hidden }
                        : {}),
                    }
                  : prev,
              );
            }
          } else if (msg.type === 'traceroute_update' && msg.trace) {
            setActiveTrace(msg.trace);
          } else if (msg.type === 'home_updated' && msg.home) {
            setHome(msg.home);
            setStatus((prev) => (prev ? { ...prev, home: msg.home } : prev));
          } else if (msg.type === 'recording_updated') {
            setStatus((prev) =>
              prev
                ? {
                    ...prev,
                    recording_session_id: msg.recording_session_id ?? null,
                    recording_started_at: msg.recording_started_at ?? null,
                  }
                : prev,
            );
            fetchSessions();
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!disposed) {
          const delay = Math.min(5000, 600 * Math.pow(1.6, attempt));
          attempt += 1;
          reconnectTimer.current = window.setTimeout(connect, delay);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connect();
    fetchCables();
    fetchGroundStations();
    fetchSessions();

    const pingId = window.setInterval(() => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send('ping');
      }
    }, 20000);

    return () => {
      disposed = true;
      window.clearInterval(pingId);
      if (reconnectTimer.current) window.clearTimeout(reconnectTimer.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [fetchCables, fetchGroundStations, fetchSessions]);

  // Replay playback timer
  useEffect(() => {
    if (!replaySession || !replayPlaying || replayFrames.length === 0) return;
    const ms = Math.max(120, Math.round(1000 / replaySpeed));
    const timer = window.setInterval(() => {
      setReplayIndex((idx) => {
        if (idx >= replayFrames.length - 1) {
          setReplayPlaying(false);
          return idx;
        }
        return idx + 1;
      });
    }, ms);
    return () => window.clearInterval(timer);
  }, [replaySession, replayPlaying, replaySpeed, replayFrames.length]);

  const isReplayMode = replaySession !== null;

  const displayedHome = useMemo<HomeLocation>(() => {
    if (replaySession) {
      return {
        city: replaySession.home_city,
        country: replaySession.home_country || '',
        country_code: replaySession.home_country_code || 'XX',
        lat: replaySession.home_lat,
        lng: replaySession.home_lng,
        public_ip: '',
        auto_detect: false,
      };
    }
    return home;
  }, [replaySession, home]);

  const displayedFlows = useMemo<ConnectionFlow[]>(() => {
    if (replaySession) {
      const frame = replayFrames[replayIndex];
      return frame ? frame.flows : [];
    }
    return Array.from(flowsMap.values());
  }, [replaySession, replayFrames, replayIndex, flowsMap]);

  const displayedPrivacy = useMemo<PrivacyReport>(() => {
    if (replaySession) {
      return computeReplayPrivacy(displayedFlows);
    }
    return privacy;
  }, [replaySession, displayedFlows, privacy]);

  const replayBw = useMemo(() => {
    if (!replaySession) return null;
    return computeReplayBwHistory(replayFrames, replayIndex);
  }, [replaySession, replayFrames, replayIndex]);

  const displayedBandwidth = replayBw ? replayBw.current : bandwidth;
  const displayedBwHistory = replayBw ? replayBw.history : bwHistory;

  // Actions
  const triggerTraceroute = useCallback(async (flow: ConnectionFlow) => {
    setActiveTrace({
      id: 'pending',
      target_ip: flow.remote_ip,
      target_domain: flow.domain,
      app_name: flow.app_name,
      flow_id: flow.flow_id,
      started_at: Date.now() / 1000,
      completed_at: null,
      status: 'running',
      engine: 'starting',
      hops: [],
      error: '',
    });
    await fetch('/api/traceroute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target_ip: flow.remote_ip,
        target_domain: flow.domain,
        app_name: flow.app_name,
        flow_id: flow.flow_id,
      }),
    });
  }, []);

  const clearTrace = useCallback(() => {
    setActiveTrace(null);
  }, []);

  const toggleDemoMode = useCallback(async (enabled: boolean) => {
    setActiveTrace(null);
    const res = await fetch('/api/demo/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data.status) setStatus(data.status);
    }
  }, []);

  const startRecording = useCallback(
    async (name = '') => {
      const res = await fetch('/api/sessions/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      });
      if (res.ok) {
        await fetchSessions();
      }
    },
    [fetchSessions],
  );

  const stopRecording = useCallback(async () => {
    const res = await fetch('/api/sessions/stop', { method: 'POST' });
    if (res.ok) {
      await fetchSessions();
    }
  }, [fetchSessions]);

  const loadReplaySession = useCallback(async (sessionId: string) => {
    const res = await fetch(`/api/sessions/${sessionId}/timeline`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.session && Array.isArray(data.frames)) {
      setReplaySession(data.session);
      setReplayFrames(data.frames);
      setReplayIndex(0);
      setReplayPlaying(true);
      setActiveTrace(null);
    }
  }, []);

  const exitReplayMode = useCallback(() => {
    setReplayPlaying(false);
    setReplaySession(null);
    setReplayFrames([]);
    setReplayIndex(0);
  }, []);

  const deleteSession = useCallback(
    async (sessionId: string) => {
      if (replaySession?.id === sessionId) {
        exitReplayMode();
      }
      await fetch(`/api/sessions/${sessionId}`, { method: 'DELETE' });
      await fetchSessions();
    },
    [replaySession, exitReplayMode, fetchSessions],
  );

  const updateHomeLocation = useCallback(
    async (payload: {
      city: string;
      country: string;
      country_code: string;
      lat: number;
      lng: number;
      auto_detect: boolean;
      detected_method?: string;
      accuracy_m?: number | null;
      location_source?: string;
    }) => {
      const res = await fetch('/api/settings/home', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        const updated = await res.json();
        setHome(updated);
      }
    },
    [],
  );

  const autoDetectHome = useCallback(async (): Promise<HomeLocation | null> => {
    try {
      const res = await fetch('/api/settings/home/detect', { method: 'POST' });
      if (res.ok) {
        const updated: HomeLocation = await res.json();
        setHome(updated);
        return updated;
      }
    } catch {
      // ignore network failure
    }
    return null;
  }, []);

  const detectDeviceLocation = useCallback(async (): Promise<DeviceLocationResult | null> => {
    // 1. Try browser / WebView2 Geolocation API with a 10 s watchPosition accuracy-refinement loop!
    let browserErrNote = '';
    if (typeof navigator !== 'undefined' && navigator.geolocation) {
      const browserResult = await new Promise<{
        pos: GeolocationPosition | null;
        errMsg: string;
      }>((resolve) => {
        let bestPos: GeolocationPosition | null = null;
        let settled = false;
        let watchId: number | null = null;

        const finish = (errMsg = '') => {
          if (settled) return;
          settled = true;
          if (watchId !== null) {
            try {
              navigator.geolocation.clearWatch(watchId);
            } catch {
              // ignore
            }
          }
          resolve({ pos: bestPos, errMsg });
        };

        const timer = window.setTimeout(() => finish(''), 7000);
        try {
          watchId = navigator.geolocation.watchPosition(
            (pos) => {
              if (!bestPos || pos.coords.accuracy < bestPos.coords.accuracy) {
                bestPos = pos;
              }
              if (pos.coords.accuracy <= 65) {
                window.clearTimeout(timer);
                finish('');
              }
            },
            (err) => {
              window.clearTimeout(timer);
              const reason =
                err.code === 1
                  ? 'Browser location permission denied'
                  : err.code === 2
                    ? 'Device GPS/Wi-Fi sensor unavailable'
                    : 'Browser geolocation timed out';
              finish(reason);
            },
            { enableHighAccuracy: true, timeout: 6500, maximumAge: 0 },
          );
        } catch {
          window.clearTimeout(timer);
          finish('');
        }
      });

      browserErrNote = browserResult.errMsg;
      const browserPos = browserResult.pos;
      if (browserPos && browserPos.coords.accuracy <= 5000) {
        const { latitude, longitude, accuracy } = browserPos.coords;
        try {
          const revRes = await fetch(
            `/api/geocode/reverse?lat=${encodeURIComponent(latitude.toFixed(5))}&lng=${encodeURIComponent(longitude.toFixed(5))}`,
          );
          const geo = revRes.ok
            ? await revRes.json()
            : { city: 'Current Location', country: 'Unknown', country_code: 'XX' };
          const saveRes = await fetch('/api/settings/home', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              city: geo.city || 'Current Location',
              country: geo.country || 'Unknown',
              country_code: geo.country_code || 'XX',
              lat: Number(latitude.toFixed(5)),
              lng: Number(longitude.toFixed(5)),
              auto_detect: false,
              detected_method: accuracy <= 40 ? 'device_gps' : 'os_wifi',
              accuracy_m: Math.round(accuracy),
              location_source: accuracy <= 40 ? 'Device GPS' : 'Device Wi-Fi',
            }),
          });
          if (saveRes.ok) {
            const updated: HomeLocation = await saveRes.json();
            setHome(updated);
            return {
              precise: true,
              source: accuracy <= 40 ? 'Device GPS' : 'Device Wi-Fi',
              accuracy_m: Math.round(accuracy),
              os_status: 'ready',
              message: `Exact device location locked (±${Math.round(accuracy)} m via ${accuracy <= 40 ? 'GPS' : 'Wi-Fi'})`,
              home: updated,
            };
          }
        } catch {
          // fall through to OS + active Wi-Fi BSSID positioning
        }
      }
    }

    // 2. Backend OS Location (WinRT / Linux gpsd + GeoClue2) + Active Wi-Fi BSSID triangulation
    try {
      const res = await fetch('/api/settings/home/device-location', { method: 'POST' });
      if (res.ok) {
        const data: DeviceLocationResult = await res.json();
        if (data.home) setHome(data.home);
        if (!data.precise && browserErrNote && !data.message.includes(browserErrNote)) {
          data.message = `${browserErrNote}. ${data.message}`;
        }
        return data;
      }
    } catch {
      // ignore offline transient
    }
    return null;
  }, []);

  const saveGoogleGeoKey = useCallback(async (apiKey: string): Promise<boolean> => {
    try {
      const res = await fetch('/api/settings/home/google-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: apiKey }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.status) setStatus(data.status);
        return Boolean(data.configured);
      }
    } catch {
      // ignore
    }
    return false;
  }, []);

  const openOsLocationSettings = useCallback(async (): Promise<void> => {
    try {
      await fetch('/api/settings/home/open-os-location-settings', { method: 'POST' });
    } catch {
      // ignore
    }
  }, []);

  const startPhoneSync = useCallback(async (): Promise<PhoneSyncStatus | null> => {
    try {
      const res = await fetch('/api/settings/home/phone-sync/start', { method: 'POST' });
      if (res.ok) return await res.json();
    } catch {
      // ignore
    }
    return null;
  }, []);

  const pollPhoneSync = useCallback(async (): Promise<PhoneSyncStatus | null> => {
    try {
      const res = await fetch('/api/settings/home/phone-sync/status');
      if (res.ok) return await res.json();
    } catch {
      // ignore
    }
    return null;
  }, []);

  const stopPhoneSync = useCallback(async (): Promise<void> => {
    try {
      await fetch('/api/settings/home/phone-sync/stop', { method: 'POST' });
    } catch {
      // ignore
    }
  }, []);

  const setHomeByCoordinates = useCallback(
    async (lat: number, lng: number): Promise<HomeLocation | null> => {
      try {
        const revRes = await fetch(
          `/api/geocode/reverse?lat=${encodeURIComponent(lat.toFixed(4))}&lng=${encodeURIComponent(lng.toFixed(4))}`,
        );
        const geo = revRes.ok
          ? await revRes.json()
          : {
              city: `Custom (${lat.toFixed(2)}°, ${lng.toFixed(2)}°)`,
              country: 'Selected Point',
              country_code: 'XX',
            };
        const res = await fetch('/api/settings/home', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            city: geo.city || 'Selected Location',
            country: geo.country || 'Unknown',
            country_code: geo.country_code || 'XX',
            lat: Number(lat.toFixed(5)),
            lng: Number(lng.toFixed(5)),
            auto_detect: false,
            detected_method: 'map_pick',
            accuracy_m: null,
            location_source: 'Map Pin',
          }),
        });
        if (res.ok) {
          const updated: HomeLocation = await res.json();
          setHome(updated);
          return updated;
        }
      } catch {
        // ignore
      }
      return null;
    },
    [],
  );

  const retryFullCapture = useCallback(async (): Promise<{
    scapy_active: boolean;
    native_capture_active?: boolean;
    capture_mode: string;
    capture_engine?: string;
    udp_sockets_hidden: number;
    message: string;
  } | null> => {
    try {
      const res = await fetch('/api/capture/retry-pcap', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                scapy_active: Boolean(data.scapy_active),
                native_capture_active: Boolean(data.native_capture_active),
                capture_mode: data.capture_mode || prev.capture_mode,
                capture_engine: data.capture_engine || prev.capture_engine,
                udp_sockets_hidden:
                  typeof data.udp_sockets_hidden === 'number'
                    ? data.udp_sockets_hidden
                    : prev.udp_sockets_hidden,
              }
            : prev,
        );
        return data;
      }
    } catch {
      // ignore offline transient
    }
    return null;
  }, []);

  const elevateCapture = useCallback(async (): Promise<{
    elevated: boolean;
    restarting: boolean;
    message: string;
  } | null> => {
    try {
      const res = await fetch('/api/capture/elevate', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        if (data.status) setStatus(data.status);
        return data;
      }
    } catch {
      // ignore offline transient
    }
    return null;
  }, []);

  const togglePassiveMode = useCallback(async (enabled: boolean) => {
    try {
      const res = await fetch('/api/settings/passive', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.status) setStatus(data.status);
      }
    } catch {
      // ignore transient error
    }
  }, []);

  return {
    connected,
    status,
    home: displayedHome,
    flows: displayedFlows,
    udpRecentEvents,
    privacy: displayedPrivacy,
    bandwidth: displayedBandwidth,
    bwHistory: displayedBwHistory,
    activeTrace,
    cables,
    groundStations,
    sessions,
    isReplayMode,
    replaySession,
    replayFrames,
    replayIndex,
    replayPlaying,
    replaySpeed,
    setReplayIndex,
    setReplayPlaying,
    setReplaySpeed,
    triggerTraceroute,
    clearTrace,
    toggleDemoMode,
    togglePassiveMode,
    startRecording,
    stopRecording,
    loadReplaySession,
    exitReplayMode,
    deleteSession,
    updateHomeLocation,
    autoDetectHome,
    detectDeviceLocation,
    saveGoogleGeoKey,
    openOsLocationSettings,
    startPhoneSync,
    pollPhoneSync,
    stopPhoneSync,
    setHomeByCoordinates,
    retryFullCapture,
    elevateCapture,
    refreshSessions: fetchSessions,
  };
}
