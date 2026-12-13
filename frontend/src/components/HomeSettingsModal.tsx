import { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Crosshair,
  ExternalLink,
  Info,
  KeyRound,
  Loader2,
  LocateFixed,
  MapPin,
  RefreshCw,
  Search,
  ShieldCheck,
  Smartphone,
  Terminal,
  X,
  Zap,
} from 'lucide-react';
import type {
  DeviceLocationResult,
  EngineStatus,
  GeocodeResult,
  HomeLocation,
  PhoneSyncStatus,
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
    accuracy_m?: number | null;
    location_source?: string;
  }) => Promise<void>;
  onAutoDetectHome: () => Promise<HomeLocation | null>;
  onDetectDeviceLocation: () => Promise<DeviceLocationResult | null>;
  onSaveGoogleGeoKey?: (apiKey: string) => Promise<boolean>;
  onOpenOsLocationSettings?: () => Promise<void>;
  onStartPhoneSync?: () => Promise<PhoneSyncStatus | null>;
  onPollPhoneSync?: () => Promise<PhoneSyncStatus | null>;
  onStopPhoneSync?: () => Promise<void>;
  onRetryFullCapture: () => Promise<{
    scapy_active: boolean;
    native_capture_active?: boolean;
    capture_mode: string;
    capture_engine?: string;
    udp_sockets_hidden: number;
    message: string;
  } | null>;
  onElevateCapture: () => Promise<{
    elevated: boolean;
    restarting: boolean;
    message: string;
  } | null>;
  onTogglePassiveMode: (enabled: boolean) => Promise<void>;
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
  onSaveGoogleGeoKey,
  onOpenOsLocationSettings,
  onStartPhoneSync,
  onPollPhoneSync,
  onStopPhoneSync,
  onRetryFullCapture,
  onElevateCapture,
  onTogglePassiveMode,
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
  const [detectOsStatus, setDetectOsStatus] = useState('');
  const [coordsEdited, setCoordsEdited] = useState(false);
  const [phoneSync, setPhoneSync] = useState<PhoneSyncStatus | null>(null);
  const [startingPhoneSync, setStartingPhoneSync] = useState(false);
  const [copiedPhoneUrl, setCopiedPhoneUrl] = useState(false);
  const [showGoogleKeyBox, setShowGoogleKeyBox] = useState(false);
  const [googleKeyInput, setGoogleKeyInput] = useState('');
  const [savingGoogleKey, setSavingGoogleKey] = useState(false);
  const [retryingPcap, setRetryingPcap] = useState(false);
  const [elevating, setElevating] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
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
      setDetectOsStatus('');
      setCoordsEdited(false);
      setPcapBanner(null);
      setCityQuery('');
      setCityResults([]);
      setPhoneSync(null);
    } else if (phoneSync?.active) {
      onStopPhoneSync?.();
    }
  }, [open]);

  // Poll live Phone GPS Sync session while waiting for the smartphone to submit its GNSS fix
  useEffect(() => {
    if (!open || !phoneSync?.active || !onPollPhoneSync) return;
    const timer = window.setInterval(async () => {
      const next = await onPollPhoneSync();
      if (next) {
        setPhoneSync(next);
        if (next.completed) {
          setDetectWarn(false);
          setDetectBanner(
            `Phone GPS locked (±${Math.round(next.accuracy_m || 10)} m)! Origin updated automatically.`,
          );
        }
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [open, phoneSync?.active, onPollPhoneSync]);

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
      setDetectOsStatus(res?.os_status || '');
      if (res?.precise && res.home) {
        setCity(res.home.city);
        setCountry(res.home.country);
        setCc(res.home.country_code);
        setLat(String(res.home.lat));
        setLng(String(res.home.lng));
        setAutoDetect(Boolean(res.home.auto_detect));
        setCoordsEdited(false);
        setDetectBanner(`${res.message} — ${res.home.city}, ${res.home.country}`);
      } else if (res) {
        setDetectWarn(true);
        setDetectBanner(res.message);
      } else {
        setDetectWarn(true);
        setDetectBanner('Could not reach device location service. Use Phone GPS Sync or paste a Google Maps link below.');
      }
    } finally {
      setDetectingDevice(false);
    }
  };

  const handleStartPhoneSync = async () => {
    if (!onStartPhoneSync) return;
    setStartingPhoneSync(true);
    try {
      const res = await onStartPhoneSync();
      if (res) setPhoneSync(res);
    } finally {
      setStartingPhoneSync(false);
    }
  };

  const handleSaveGoogleKey = async () => {
    if (!onSaveGoogleGeoKey) return;
    setSavingGoogleKey(true);
    try {
      const ok = await onSaveGoogleGeoKey(googleKeyInput);
      setGoogleKeyInput('');
      setShowGoogleKeyBox(false);
      setDetectWarn(false);
      setDetectBanner(
        ok
          ? 'Google Geolocation API key saved locally in data/settings.json. Click Detect Exact Device Location to use it.'
          : 'Google Geolocation API key cleared.',
      );
    } finally {
      setSavingGoogleKey(false);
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
        setPcapBanner({
          ok: Boolean(res.native_capture_active || res.scapy_active),
          text: res.message,
        });
      } else {
        setPcapBanner({
          ok: false,
          text: 'Could not reach local NetScope backend to re-check capture status.',
        });
      }
    } finally {
      setRetryingPcap(false);
    }
  };

  const handleElevate = async () => {
    setElevating(true);
    setPcapBanner(null);
    try {
      const res = await onElevateCapture();
      if (res) {
        setPcapBanner({ ok: res.elevated, text: res.message });
      } else {
        setPcapBanner({
          ok: false,
          text: 'Could not trigger OS elevation prompt.',
        });
      }
    } finally {
      setElevating(false);
    }
  };

  const fullCaptureActive = Boolean(status?.native_capture_active || status?.scapy_active);
  const captureEngineLabel = status?.native_capture_active
    ? status.capture_engine === 'windows_etw'
      ? 'Windows Kernel ETW (Zero Npcap)'
      : 'Linux AF_PACKET (Zero libpcap)'
    : status?.scapy_active
      ? 'Optional Npcap / libpcap'
      : 'Standard Safe Mode (Non-Admin)';

  const isPreciseMethod = (m?: string) =>
    m === 'device_gps' || m === 'os_wifi' || m === 'wifi_bssid' || m === 'phone_gps';

  const handleSave = async () => {
    const parsedLat = Number(lat);
    const parsedLng = Number(lng);
    if (!Number.isFinite(parsedLat) || !Number.isFinite(parsedLng)) return;
    setSaving(true);
    try {
      // Preserve verified GPS/Wi-Fi/Phone detection metadata unless the user manually edited coordinates
      const preserveMethod =
        !coordsEdited &&
        Math.abs(parsedLat - home.lat) < 0.0001 &&
        Math.abs(parsedLng - home.lng) < 0.0001 &&
        Boolean(home.detected_method);
      const nextMethod = preserveMethod
        ? home.detected_method
        : autoDetect
          ? 'ip_auto'
          : 'manual';
      await onSaveHome({
        city: city.trim() || 'Mianwali',
        country: country.trim() || 'Pakistan',
        country_code: cc.trim().toUpperCase() || 'PK',
        lat: Math.max(-90, Math.min(90, parsedLat)),
        lng: Math.max(-180, Math.min(180, parsedLng)),
        auto_detect: autoDetect,
        detected_method: nextMethod,
        accuracy_m: preserveMethod ? home.accuracy_m : null,
        location_source: preserveMethod ? home.location_source : '',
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
              {isPreciseMethod(home.detected_method) ? (
                <span className="text-emerald-300">
                  Locked via{' '}
                  {home.location_source ||
                    (home.detected_method === 'phone_gps'
                      ? 'Phone GNSS'
                      : home.detected_method === 'wifi_bssid'
                        ? 'Wi-Fi BSSID Triangulation'
                        : home.detected_method === 'os_wifi'
                          ? 'OS Wi-Fi Positioning'
                          : 'Device GPS')}
                  {home.accuracy_m ? ` (±${Math.round(home.accuracy_m)} m)` : ''}. Coordinates stay locked across IP changes.
                </span>
              ) : (
                <span>
                  Currently pinned to{' '}
                  <strong className="text-slate-200">
                    {home.city}, {home.country}
                  </strong>{' '}
                  ({home.lat.toFixed(4)}, {home.lng.toFixed(4)}). Desktop PCs on USB tethering or Ethernet without GPS can get exact ±5 m coordinates by pasting a Google Maps link or syncing from your phone below.
                </span>
              )}
            </div>
          </div>

          {detectBanner && (
            <div
              className={`rounded-xl px-3 py-2 text-[11px] leading-snug border space-y-2 ${
                detectWarn
                  ? 'bg-amber-500/15 border-amber-400/35 text-amber-200'
                  : 'bg-emerald-500/15 border-emerald-400/35 text-emerald-200'
              }`}
            >
              <div>{detectBanner}</div>
              {(detectOsStatus === 'denied' || detectOsStatus === 'disabled') &&
                status?.platform === 'windows' &&
                onOpenOsLocationSettings && (
                  <button
                    onClick={() => onOpenOsLocationSettings()}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500/25 hover:bg-amber-500/35 border border-amber-400/50 text-amber-100 text-[11px] font-semibold cursor-pointer"
                  >
                    <ExternalLink className="w-3 h-3" />
                    Open Windows Location Settings
                  </button>
                )}
            </div>
          )}

          {/* Sync Exact ±5m GPS from Phone (Solves USB-Tethered Desktops!) */}
          <div className="rounded-xl bg-slate-900/75 border border-slate-800 p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="text-[11px] font-semibold text-sky-200 flex items-center gap-1.5">
                <Smartphone className="w-3.5 h-3.5 text-sky-400" />
                <span>Exact ±5 m Location from Your Phone (Android & iPhone)</span>
              </div>
              {onStartPhoneSync && (
                <button
                  onClick={handleStartPhoneSync}
                  disabled={startingPhoneSync}
                  className="px-2.5 py-1 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/40 text-sky-200 text-[10px] font-semibold cursor-pointer disabled:opacity-60"
                >
                  {startingPhoneSync ? 'Starting...' : phoneSync?.active ? 'Restart Pair' : 'Live Phone Sync'}
                </button>
              )}
            </div>
            <div className="text-[10px] text-slate-400 leading-snug">
              Fastest (5 seconds): open <strong className="text-slate-200">Google Maps</strong> on your phone → long-press your blue dot →{' '}
              <strong className="text-slate-200">Share</strong> → copy link & paste it into the Search box below.
            </div>
            {phoneSync && (
              <div className="rounded-lg bg-slate-950/90 border border-slate-700/80 p-2.5 space-y-1.5 text-[11px]">
                <div className="text-slate-200 leading-snug">{phoneSync.message}</div>
                {phoneSync.url && (
                  <div className="flex items-center gap-1.5">
                    <code className="flex-1 truncate rounded bg-slate-900 px-2 py-1 text-[10px] font-mono-tech text-emerald-300 border border-slate-800">
                      {phoneSync.url}
                    </code>
                    <button
                      onClick={() => {
                        navigator.clipboard?.writeText(phoneSync.url).catch(() => {});
                        setCopiedPhoneUrl(true);
                        window.setTimeout(() => setCopiedPhoneUrl(false), 1800);
                      }}
                      className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] flex items-center gap-1 cursor-pointer shrink-0"
                    >
                      {copiedPhoneUrl ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      {copiedPhoneUrl ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                )}
                {phoneSync.active && (
                  <div className="flex items-center justify-between text-[10px] text-slate-400">
                    <span>Expires in {phoneSync.expires_in_sec}s · One-time token</span>
                    {onStopPhoneSync && (
                      <button
                        onClick={async () => {
                          await onStopPhoneSync();
                          setPhoneSync(null);
                        }}
                        className="text-rose-300 hover:text-rose-200 cursor-pointer"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Global Street / Google Maps Link / Coordinate / City Search */}
          <div className="space-y-1.5 relative">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Search Street, City, Coordinates, or Paste Google Maps Link
            </div>
            <div className="relative flex items-center">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 pointer-events-none" />
              <input
                value={cityQuery}
                onChange={(e) => setCityQuery(e.target.value)}
                placeholder="Paste maps.app.goo.gl link, 32.5839, 71.5370, street, or city..."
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
                      setCoordsEdited(true);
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
                      {r.lat.toFixed(4)}°, {r.lng.toFixed(4)}°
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
                    setCoordsEdited(true);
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
                    setCoordsEdited(true);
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
                    setCoordsEdited(true);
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

            {onSaveGoogleGeoKey && (
              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => setShowGoogleKeyBox((v) => !v)}
                  className="inline-flex items-center gap-1.5 text-[10px] text-slate-400 hover:text-sky-300 cursor-pointer"
                >
                  <KeyRound className="w-3 h-3" />
                  <span>
                    {status?.google_geolocation_configured
                      ? 'Google Wi-Fi Geolocation API key configured (click to update/clear)'
                      : 'Optional: Add local Google Geolocation API key for Wi-Fi positioning'}
                  </span>
                </button>
                {showGoogleKeyBox && (
                  <div className="mt-1.5 flex items-center gap-1.5">
                    <input
                      type="password"
                      value={googleKeyInput}
                      onChange={(e) => setGoogleKeyInput(e.target.value)}
                      placeholder="Paste Google Geolocation API key (leave blank to clear)..."
                      className="flex-1 rounded-lg bg-slate-900/80 border border-slate-700 px-2.5 py-1.5 text-[11px] text-white outline-none focus:border-sky-400"
                    />
                    <button
                      type="button"
                      onClick={handleSaveGoogleKey}
                      disabled={savingGoogleKey}
                      className="px-2.5 py-1.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/40 text-sky-200 text-[11px] font-semibold cursor-pointer"
                    >
                      {savingGoogleKey ? '...' : 'Save Key'}
                    </button>
                  </div>
                )}
              </div>
            )}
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

              <span className="text-slate-400">Live Capture Engine</span>
              <span className={fullCaptureActive ? 'text-emerald-300' : 'text-amber-300'}>
                {captureEngineLabel}
              </span>

              <span className="text-slate-400">UDP Game &amp; QUIC Tracking</span>
              <span
                className={
                  fullCaptureActive
                    ? 'text-emerald-300 font-mono-tech'
                    : (status?.udp_sockets_hidden ?? 0) > 0
                      ? 'text-amber-300 font-mono-tech'
                      : 'text-slate-300 font-mono-tech'
                }
              >
                {fullCaptureActive
                  ? 'Active (IPv4 + IPv6 + Exact Bytes)'
                  : `${status?.udp_sockets_hidden ?? 0} active (restricted in non-Admin mode)`}
              </span>

              <span className="text-slate-400">Offline GeoIP City + ASN</span>
              <span className="text-emerald-300 flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3 shrink-0" />
                {status?.geoip_city_loaded ? (
                  <span>
                    <a
                      href="https://db-ip.com"
                      target="_blank"
                      rel="noreferrer"
                      className="underline hover:text-emerald-200"
                    >
                      DB-IP Lite
                    </a>{' '}
                    + Anycast Physics
                  </span>
                ) : (
                  'Missing'
                )}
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

            {!fullCaptureActive && (
              <div className="mt-2 pt-2.5 border-t border-slate-800 space-y-2.5 text-[11px] text-amber-200/90 leading-relaxed">
                <div>
                  <strong className="text-sky-300">
                    Optional Live UDP Mode (Zero Npcap / Zero Drivers):
                  </strong>{' '}
                  NetScope starts safely as a normal non-Admin app. To also see live UDP game
                  servers (League of Legends, Rise of Kingdoms, VALORANT, CS2) and YouTube QUIC
                  (UDP/443), enable your OS&apos;s built-in{' '}
                  <strong>
                    {status?.platform === 'linux'
                      ? 'Linux Kernel AF_PACKET'
                      : 'Windows Kernel-Network ETW'}
                  </strong>{' '}
                  monitor — zero third-party drivers installed, stops automatically when NetScope
                  closes, and only reads metadata headers (PID, IP, port, bytes).
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {status?.can_elevate && (
                    <button
                      onClick={handleElevate}
                      disabled={elevating || retryingPcap}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/50 text-sky-200 text-[11px] font-semibold cursor-pointer disabled:opacity-60"
                    >
                      {elevating ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Zap className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {elevating
                          ? 'Waiting for OS approval...'
                          : status.platform === 'linux'
                            ? 'Unlock Live UDP (Authenticate via pkexec)'
                            : 'Unlock Live UDP (Restart as Admin — No Npcap Needed)'}
                      </span>
                    </button>
                  )}

                  <button
                    onClick={handleRetryPcap}
                    disabled={retryingPcap || elevating}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700/90 border border-slate-700 text-slate-200 text-[11px] font-medium cursor-pointer disabled:opacity-60"
                  >
                    <RefreshCw className={`w-3 h-3 ${retryingPcap ? 'animate-spin' : ''}`} />
                    <span>{retryingPcap ? 'Checking...' : 'Re-check Capture'}</span>
                  </button>
                </div>

                {status?.platform === 'linux' && status.linux_setcap_cmd && (
                  <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-2 space-y-1">
                    <div className="flex items-center justify-between text-[10px] text-slate-400">
                      <span className="inline-flex items-center gap-1 font-medium text-slate-300">
                        <Terminal className="w-3 h-3 text-emerald-400" />
                        Or grant permanent non-root CAP_NET_RAW (Linux best practice):
                      </span>
                      <button
                        onClick={() => {
                          navigator.clipboard?.writeText(status.linux_setcap_cmd || '');
                          setCopiedCmd(true);
                          window.setTimeout(() => setCopiedCmd(false), 1800);
                        }}
                        className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 cursor-pointer"
                      >
                        {copiedCmd ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <code className="block font-mono-tech text-[10px] text-emerald-300 break-all">
                      {status.linux_setcap_cmd}
                    </code>
                  </div>
                )}

                {status?.platform === 'windows' && (
                  <div className="text-[10px] text-slate-400 leading-snug">
                    Prefer never clicking Admin? Installing optional{' '}
                    <a
                      href="https://npcap.com/#download"
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-0.5 text-sky-300/90 hover:text-sky-200 underline"
                    >
                      Npcap
                      <ExternalLink className="w-2.5 h-2.5" />
                    </a>{' '}
                    (with <em>Admin-only OFF</em> &amp; <em>WinPcap-compatible ON</em>) also works automatically.
                  </div>
                )}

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

          {/* Privacy Guarantee + Optional Strict Passive Mode */}
          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/25 p-3 space-y-2 text-[11px] text-emerald-200/90">
            <div className="flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400 mt-0.5" />
              <div>
                <strong>Privacy-First Design:</strong> NetScope runs 100% locally and only inspects
                connection headers (IP, port, protocol, DNS/TLS SNI hostname). Private messages,
                passwords, and file contents are never read, decrypted, or uploaded.
              </div>
            </div>
            <label className="flex items-center gap-2 pt-1.5 border-t border-emerald-500/20 text-[11px] text-emerald-100/90 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={Boolean(status?.passive_mode)}
                onChange={(e) => onTogglePassiveMode(e.target.checked)}
                className="rounded border-emerald-500/50 bg-slate-900 text-emerald-500"
              />
              <span>
                <strong>Strict Passive Mode:</strong> disable optional outbound RTT, rDNS, TLS cert,
                edge PoP &amp; background auto-trace probes (uses strictly local/offline data only)
              </span>
            </label>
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
