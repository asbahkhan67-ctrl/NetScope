import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Crosshair,
  ExternalLink,
  Info,
  Loader2,
  LocateFixed,
  MapPin,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  DeviceLocationResult,
  EngineStatus,
  GeocodeResult,
  HomeLocation,
} from '../types/network';
import { countryFlag } from '../utils/format';

interface HomeSettingsModalProps {
  open: boolean;
  home: HomeLocation;
  status: EngineStatus | null;
  onClose: () => void;
  onSaveHome: (payload: {
    city: string;
    country: string;
    country_code: string;
    lat: number;
    lng: number;
    auto_detect: boolean;
    detected_method?: string;
  }) => Promise<void>;
  onAutoDetectHome: () => Promise<HomeLocation | null>;
  onDetectDeviceLocation: () => Promise<DeviceLocationResult | null>;
  onRetryFullCapture: () => Promise<{
    scapy_active: boolean;
    capture_mode: string;
    udp_sockets_hidden: number;
    message: string;
  } | null>;
  onStartPickOnGlobe: () => void;
}

const PRESETS = [
  { city: 'Mianwali', country: 'Pakistan', cc: 'PK', lat: 32.5839, lng: 71.537 },
  { city: 'Islamabad', country: 'Pakistan', cc: 'PK', lat: 33.6844, lng: 73.0479 },
  { city: 'Lahore', country: 'Pakistan', cc: 'PK', lat: 31.5204, lng: 74.3587 },
  { city: 'Karachi', country: 'Pakistan', cc: 'PK', lat: 24.8607, lng: 67.0011 },
  { city: 'Dubai', country: 'United Arab Emirates', cc: 'AE', lat: 25.2048, lng: 55.2708 },
  { city: 'London', country: 'United Kingdom', cc: 'GB', lat: 51.5074, lng: -0.1278 },
  { city: 'New York', country: 'United States', cc: 'US', lat: 40.7128, lng: -74.006 },
  { city: 'Tokyo', country: 'Japan', cc: 'JP', lat: 35.6762, lng: 139.6503 },
];

export function HomeSettingsModal({
  open,
  home,
  status,
  onClose,
  onSaveHome,
  onAutoDetectHome,
  onDetectDeviceLocation,
  onRetryFullCapture,
  onStartPickOnGlobe,
}: HomeSettingsModalProps) {
  const [city, setCity] = useState(home.city);
  const [country, setCountry] = useState(home.country);
  const [cc, setCc] = useState(home.country_code);
  const [lat, setLat] = useState(String(home.lat));
  const [lng, setLng] = useState(String(home.lng));
  const [autoDetect, setAutoDetect] = useState(home.auto_detect);
  const [saving, setSaving] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [detectingDevice, setDetectingDevice] = useState(false);
  const [detectBanner, setDetectBanner] = useState('');
  const [detectWarn, setDetectWarn] = useState(false);
  const [retryingPcap, setRetryingPcap] = useState(false);
  const [pcapBanner, setPcapBanner] = useState<{ ok: boolean; text: string } | null>(null);

  // Global city search state
  const [cityQuery, setCityQuery] = useState('');
  const [cityResults, setCityResults] = useState<GeocodeResult[]>([]);
  const [searching, setSearching] = useState(false);

  // Clear transient status banners ONLY when the modal opens (not when `home` updates after clicking Detect!)
  useEffect(() => {
    if (open) {
      setDetectBanner('');
      setDetectWarn(false);
      setPcapBanner(null);
      setCityQuery('');
      setCityResults([]);
    }
  }, [open]);

  // Keep form fields synced with persisted home coordinates
  useEffect(() => {
    if (open) {
      setCity(home.city);
      setCountry(home.country);
      setCc(home.country_code);
      setLat(String(home.lat));
      setLng(String(home.lng));
      setAutoDetect(home.auto_detect);
    }
  }, [open, home.city, home.country, home.country_code, home.lat, home.lng, home.auto_detect]);

  // Debounced live worldwide city search (/api/geocode/search)
  useEffect(() => {
    if (!open) return;
    const q = cityQuery.trim();
    if (q.length < 2) {
      setCityResults([]);
      return;
    }
    let active = true;
    const timer = window.setTimeout(async () => {
      setSearching(true);
      try {
        const res = await fetch(`/api/geocode/search?q=${encodeURIComponent(q)}&limit=7`);
        if (active && res.ok) {
          const data = await res.json();
          setCityResults(Array.isArray(data.results) ? data.results : []);
        }
      } catch {
        // ignore offline transient
      } finally {
        if (active) setSearching(false);
      }
    }, 240);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [cityQuery, open]);

  if (!open) return null;

  const handleDetectDevice = async () => {
    setDetectingDevice(true);
    setDetectBanner('');
    setDetectWarn(false);
    try {
      const res = await onDetectDeviceLocation();
      if (res?.precise && res.home) {
        setCity(res.home.city);
        setCountry(res.home.country);
        setCc(res.home.country_code);
        setLat(String(res.home.lat));
        setLng(String(res.home.lng));
        setAutoDetect(true);
        setDetectBanner(`${res.message} — ${res.home.city}, ${res.home.country}`);
      } else if (res) {
        setDetectWarn(true);
        setDetectBanner(res.message);
      } else {
        setDetectWarn(true);
        setDetectBanner('Could not reach device location service. Enable Windows Location + Wi-Fi or search your city below.');
      }
    } finally {
      setDetectingDevice(false);
    }
  };

  const handleAutoDetect = async () => {
    setDetecting(true);
    setDetectBanner('');
    setDetectWarn(false);
    try {
      const detected = await onAutoDetectHome();
      if (detected) {
        setCity(detected.city);
        setCountry(detected.country);
        setCc(detected.country_code);
        setLat(String(detected.lat));
        setLng(String(detected.lng));
        setAutoDetect(true);
        const ispPart = detected.isp ? ` via ${detected.isp}` : '';
        const cfPart = detected.cf_colo ? ` · Cloudflare Edge ${detected.cf_colo}` : '';
        setDetectBanner(
          `ISP IP location: ${detected.city}, ${detected.country}${ispPart}${cfPart}`,
        );
      } else {
        setDetectWarn(true);
        setDetectBanner('Could not reach IP geolocation service (offline). Search or pick on globe instead.');
      }
    } finally {
      setDetecting(false);
    }
  };

  const handleRetryPcap = async () => {
    setRetryingPcap(true);
    setPcapBanner(null);
    try {
      const res = await onRetryFullCapture();
      if (res) {
        setPcapBanner({ ok: res.scapy_active, text: res.message });
      } else {
        setPcapBanner({
          ok: false,
          text: 'Could not reach local NetScope backend to re-check Npcap.',
        });
      }
    } finally {
      setRetryingPcap(false);
    }
  };

  const handleSave = async () => {
    const parsedLat = Number(lat);
    const parsedLng = Number(lng);
    if (!Number.isFinite(parsedLat) || !Number.isFinite(parsedLng)) return;
    setSaving(true);
    try {
      await onSaveHome({
        city: city.trim() || 'Mianwali',
        country: country.trim() || 'Pakistan',
        country_code: cc.trim().toUpperCase() || 'PK',
        lat: Math.max(-90, Math.min(90, parsedLat)),
        lng: Math.max(-180, Math.min(180, parsedLng)),
        auto_detect: autoDetect,
        detected_method: autoDetect ? 'ip_auto' : 'manual',
      });
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div className="hud-glass rounded-2xl w-full max-w-xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
          <div className="font-display font-semibold text-white text-sm flex items-center gap-2">
            <MapPin className="w-4 h-4 text-sky-400" />
            Origin Location & Real-Time Engine Diagnostics
          </div>
          <button
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-4 max-h-[80vh] overflow-y-auto">
          {/* Primary Action Bar: Exact Device GPS/Wi-Fi OR ISP IP OR Pick Anywhere on 3D Globe */}
          <div className="space-y-2">
            <button
              onClick={handleDetectDevice}
              disabled={detectingDevice || detecting}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-3 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/50 text-emerald-200 text-xs font-semibold transition-colors cursor-pointer disabled:opacity-60"
            >
              {detectingDevice ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <LocateFixed className="w-4 h-4" />
              )}
              <span>
                {detectingDevice
                  ? 'Querying Device GPS / Wi-Fi Location...'
                  : 'Detect Exact Device Location (GPS / Wi-Fi — like Google Maps)'}
              </span>
            </button>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <button
                onClick={handleAutoDetect}
                disabled={detecting || detectingDevice}
                className="flex items-center justify-center gap-2 py-2 px-3 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer disabled:opacity-60"
              >
                {detecting ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <MapPin className="w-3.5 h-3.5 text-sky-400" />
                )}
                <span>{detecting ? 'Detecting ISP IP...' : 'Detect by Internet IP (ISP)'}</span>
              </button>

              <button
                onClick={() => {
                  onClose();
                  onStartPickOnGlobe();
                }}
                className="flex items-center justify-center gap-2 py-2 px-3 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/45 text-sky-200 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Crosshair className="w-3.5 h-3.5" />
                <span>Pick Anywhere on 3D Globe</span>
              </button>
            </div>
            <div className="text-[10px] text-slate-400 px-1 leading-snug">
              {home.detected_method === 'device_gps' ? (
                <span className="text-emerald-300">
                  Locked via Device GPS/Wi-Fi
                  {home.accuracy_m ? ` (±${home.accuracy_m} m)` : ''}.
                </span>
              ) : (
                <span>
                  Currently pinned to{' '}
                  <strong className="text-slate-200">
                    {home.city}, {home.country}
                  </strong>
                  . Desktop PCs on USB/Ethernet without GPS or fixed Wi-Fi routers stay locked to
                  your pinned city instead of falling back to an inaccurate ISP IP hub.
                </span>
              )}
            </div>
          </div>

          {detectBanner && (
            <div
              className={`rounded-xl px-3 py-2 text-[11px] leading-snug border ${
                detectWarn
                  ? 'bg-amber-500/15 border-amber-400/35 text-amber-200'
                  : 'bg-emerald-500/15 border-emerald-400/35 text-emerald-200'
              }`}
            >
              {detectBanner}
            </div>
          )}

          {/* Global City Search Anywhere on Earth */}
          <div className="space-y-1.5 relative">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Search Any City on Earth
            </div>
            <div className="relative flex items-center">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 pointer-events-none" />
              <input
                value={cityQuery}
                onChange={(e) => setCityQuery(e.target.value)}
                placeholder="Type any city worldwide (e.g. Mianwali, Dubai, Riyadh, Berlin, Tokyo)..."
                className="w-full rounded-xl bg-slate-900/85 border border-slate-700 focus:border-sky-400 pl-9 pr-8 py-2 text-xs text-white placeholder-slate-400 outline-none"
              />
              {searching && (
                <Loader2 className="w-3.5 h-3.5 text-sky-400 animate-spin absolute right-3" />
              )}
            </div>

            {cityResults.length > 0 && (
              <div className="rounded-xl bg-slate-950/95 border border-slate-700/80 overflow-hidden divide-y divide-slate-800/80 max-h-48 overflow-y-auto">
                {cityResults.map((r, i) => (
                  <button
                    key={`${r.city}-${r.lat}-${r.lng}-${i}`}
                    onClick={() => {
                      setCity(r.city);
                      setCountry(r.country);
                      setCc(r.country_code);
                      setLat(String(r.lat));
                      setLng(String(r.lng));
                      setAutoDetect(false);
                      setCityQuery('');
                      setCityResults([]);
                    }}
                    className="w-full text-left px-3 py-2 hover:bg-sky-500/20 flex items-center justify-between gap-2 text-xs cursor-pointer"
                  >
                    <span className="text-white font-medium truncate">
                      {countryFlag(r.country_code)} {r.city}
                      {r.region ? `, ${r.region}` : ''}, {r.country}
                    </span>
                    <span className="font-mono-tech text-[10px] text-slate-400 shrink-0">
                      {r.lat.toFixed(2)}°, {r.lng.toFixed(2)}°
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Quick Presets & Editable Fields */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Quick Hubs & Exact Coordinates
              </div>
              <span className="text-[10px] text-slate-400">Tip: Right-click globe anytime</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((p) => (
                <button
                  key={p.city}
                  onClick={() => {
                    setCity(p.city);
                    setCountry(p.country);
                    setCc(p.cc);
                    setLat(String(p.lat));
                    setLng(String(p.lng));
                    setAutoDetect(false);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-slate-900/80 hover:bg-sky-500/20 border border-slate-700/70 hover:border-sky-400/50 text-xs text-slate-200 cursor-pointer"
                >
                  {p.city}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-2 gap-2 pt-1">
              <label className="text-[11px] text-slate-400 space-y-1">
                <span>City</span>
                <input
                  value={city}
                  onChange={(e) => {
                    setCity(e.target.value);
                    setAutoDetect(false);
                  }}
                  className="w-full rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-1.5 text-xs text-white outline-none focus:border-sky-400"
                />
              </label>
              <label className="text-[11px] text-slate-400 space-y-1">
                <span>Country</span>
                <input
                  value={country}
                  onChange={(e) => {
                    setCountry(e.target.value);
                    setAutoDetect(false);
                  }}
                  className="w-full rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-1.5 text-xs text-white outline-none focus:border-sky-400"
                />
              </label>
              <label className="text-[11px] text-slate-400 space-y-1">
                <span>Latitude</span>
                <input
                  value={lat}
                  onChange={(e) => {
                    setLat(e.target.value);
                    setAutoDetect(false);
                  }}
                  className="w-full rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-1.5 text-xs font-mono-tech text-white outline-none focus:border-sky-400"
                />
              </label>
              <label className="text-[11px] text-slate-400 space-y-1">
                <span>Longitude</span>
                <input
                  value={lng}
                  onChange={(e) => {
                    setLng(e.target.value);
                    setAutoDetect(false);
                  }}
                  className="w-full rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-1.5 text-xs font-mono-tech text-white outline-none focus:border-sky-400"
                />
              </label>
            </div>

            <label className="flex items-center gap-2 pt-1 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={autoDetect}
                onChange={(e) => setAutoDetect(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-sky-500"
              />
              <span>Auto-update origin automatically if my Internet IP / VPN changes</span>
            </label>
          </div>

          {/* System Diagnostics */}
          <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-3 space-y-2 text-xs">
            <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold flex items-center gap-1.5">
              <Info className="w-3.5 h-3.5 text-sky-400" />
              Live Network & Engine Intelligence ({status?.platform || 'detecting'})
            </div>
            <div className="grid grid-cols-2 gap-y-1.5 text-[11px]">
              <span className="text-slate-400">Detected ISP / Network</span>
              <span className="text-sky-300 truncate">
                {home.isp || 'Unknown'} {home.asn ? `(AS${home.asn})` : ''}
              </span>

              <span className="text-slate-400">Live Cloudflare BGP Edge</span>
              <span className="text-emerald-300 font-mono-tech truncate">
                {status?.cf_edge_colo
                  ? `${status.cf_edge_colo}${status.cf_edge_city ? ` · ${status.cf_edge_city}` : ''}`
                  : 'Probing...'}
              </span>

              <span className="text-slate-400">Packet Sniffer (Npcap/libpcap)</span>
              <span className={status?.scapy_active ? 'text-emerald-300' : 'text-amber-300'}>
                {status?.scapy_active ? 'Active (IPv4+IPv6 UDP + TLS SNI)' : 'Standard Mode (TCP + OS Cache)'}
              </span>

              <span className="text-slate-400">Windows UDP Game/QUIC Sockets</span>
              <span
                className={
                  status?.scapy_active
                    ? 'text-emerald-300 font-mono-tech'
                    : (status?.udp_sockets_hidden ?? 0) > 0
                      ? 'text-amber-300 font-mono-tech'
                      : 'text-slate-300 font-mono-tech'
                }
              >
                {status?.scapy_active
                  ? 'Captured live via Npcap'
                  : `${status?.udp_sockets_hidden ?? 0} active (hidden by Windows)`}
              </span>

              <span className="text-slate-400">Offline GeoIP City + ASN</span>
              <span className="text-emerald-300 flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3" />
                {status?.geoip_city_loaded ? 'DB-IP Lite + Anycast Physics' : 'Missing'}
              </span>

              <span className="text-slate-400">TeleGeography Undersea Cables</span>
              <span className="text-cyan-300 font-mono-tech">
                {status?.cable_count || 0} cables (BU-welded)
              </span>

              <span className="text-slate-400">Live Orbital Satellites</span>
              <span className="text-violet-300 font-mono-tech">
                {status?.satellite_count || 0} tracked (CelesTrak)
              </span>

              <span className="text-slate-400">Disconnect.me Trackers</span>
              <span className="text-emerald-300 font-mono-tech">
                {status?.tracker_domain_count.toLocaleString() || 0} domains
              </span>

              <span className="text-slate-400">Local Wi-Fi / LAN Sockets</span>
              <span className="text-slate-300 font-mono-tech">{status?.lan_skipped_count || 0} local</span>
            </div>

            {!status?.scapy_active && (
              <div className="mt-2 pt-2.5 border-t border-slate-800 space-y-2 text-[11px] text-amber-200/90 leading-relaxed">
                <div>
                  <strong className="text-amber-300">Why UDP games &amp; YouTube QUIC need Npcap on Windows:</strong>{' '}
                  Windows&apos;s socket table intentionally hides remote IPs for unconnected UDP sockets
                  ({status?.udp_sockets_hidden ?? 0} open right now). Installing free{' '}
                  <a
                    href="https://npcap.com/#download"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-0.5 text-sky-300 hover:text-sky-200 underline font-semibold"
                  >
                    Npcap
                    <ExternalLink className="w-3 h-3" />
                  </a>{' '}
                  unlocks live IPv4 &amp; IPv6 UDP game servers (League of Legends, VALORANT, CS2,
                  Rise of Kingdoms), YouTube QUIC (UDP/443), and live TLS SNI domains.
                </div>
                <div className="text-[10px] text-slate-300/90 bg-slate-950/70 border border-slate-800 rounded-lg px-2.5 py-1.5">
                  During Npcap setup: check <strong>WinPcap API-compatible Mode</strong> (ON) and
                  leave <strong>Restrict driver to Administrators only</strong> (OFF).
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleRetryPcap}
                    disabled={retryingPcap}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/45 text-amber-200 text-[11px] font-semibold cursor-pointer disabled:opacity-60"
                  >
                    <RefreshCw className={`w-3 h-3 ${retryingPcap ? 'animate-spin' : ''}`} />
                    <span>{retryingPcap ? 'Checking Npcap...' : 'Re-check Npcap Now'}</span>
                  </button>
                </div>
                {pcapBanner && (
                  <div
                    className={`rounded-lg px-2.5 py-1.5 text-[10px] border ${
                      pcapBanner.ok
                        ? 'bg-emerald-500/15 border-emerald-400/35 text-emerald-200'
                        : 'bg-slate-950/80 border-slate-700 text-slate-300'
                    }`}
                  >
                    {pcapBanner.text}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Privacy Guarantee */}
          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/25 p-3 flex items-start gap-2.5 text-[11px] text-emerald-200/90">
            <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400 mt-0.5" />
            <div>
              <strong>Privacy-First Design:</strong> NetScope runs 100% locally and only inspects
              connection headers (IP, port, protocol, DNS/TLS SNI hostname). Private messages,
              passwords, and file contents are never read, decrypted, or uploaded.
            </div>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 px-4 py-3 border-t border-slate-800">
          <button
            onClick={onClose}
            className="px-3.5 py-1.5 rounded-xl bg-slate-800 text-slate-300 hover:text-white text-xs font-medium cursor-pointer"
          >
            Cancel
          </button>
          <button
            onClick={handleSave}
            disabled={saving}
            className="px-4 py-1.5 rounded-xl bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs cursor-pointer disabled:opacity-50"
          >
            {saving ? 'Saving...' : 'Save Origin'}
          </button>
        </div>
      </div>
    </div>
  );
}
