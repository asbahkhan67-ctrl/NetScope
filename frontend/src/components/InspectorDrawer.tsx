import { useMemo, useState } from 'react';
import {
  ArrowDownLeft,
  ArrowUpRight,
  Cable,
  ChevronDown,
  ChevronRight,
  Code2,
  Compass,
  Cpu,
  Crosshair,
  Eye,
  EyeOff,
  Gamepad2,
  Globe,
  Layers,
  List,
  Lock,
  LockOpen,
  MessageSquare,
  Music,
  Navigation,
  Orbit,
  Package,
  Radar,
  RadioTower,
  Route,
  Server,
  Shield,
  ShieldAlert,
  Sparkles,
  Wifi,
  X,
} from 'lucide-react';
import type {
  AppCategoryType,
  CableRouteInfo,
  ConnectionFlow,
  EngineStatus,
  FocusMode,
  GroundStation,
  PrivacyReport,
  RouteMode,
  SatelliteRouteInfo,
  TracerouteHop,
  TracerouteResult,
} from '../types/network';
import {
  categoryBadgeStyle,
  countryFlag,
  formatBps,
  formatBytes,
  formatDistance,
  gradeColor,
} from '../utils/format';

export type DrawerTab = 'inspect' | 'flows' | 'privacy';

interface InspectorDrawerProps {
  open: boolean;
  activeTab: DrawerTab;
  flows: ConnectionFlow[];
  visibleFlowCount: number;
  focusMode: FocusMode;
  focusHiddenCount: number;
  status: EngineStatus | null;
  selectedFlow: ConnectionFlow | null;
  selectedCableRoute: CableRouteInfo | null;
  selectedSatRoute: SatelliteRouteInfo | null;
  groundStations: GroundStation[];
  routeMode: RouteMode;
  activeTrace: TracerouteResult | null;
  privacy: PrivacyReport;
  hiddenApps: Set<string>;
  hiddenCategories: Set<AppCategoryType>;
  appFilter: string;
  onClose: () => void;
  onTabChange: (tab: DrawerTab) => void;
  onSelectFlow: (flow: ConnectionFlow) => void;
  onSelectGroundStation: (station: GroundStation) => void;
  onRunTraceroute: (flow: ConnectionFlow) => void;
  onClearTrace: () => void;
  onFlyTo: (lng: number, lat: number, zoom?: number) => void;
  onFilterByApp: (appName: string) => void;
  onToggleHideApp: (appName: string) => void;
  onToggleHideCategory: (cat: AppCategoryType) => void;
  onShowAllHidden: () => void;
  onFocusModeChange: (mode: FocusMode) => void;
}

const DOMAIN_SOURCE_LABELS: Record<string, string> = {
  dns: 'Layer 7 DNS Reply',
  tls_sni: 'TLS ClientHello SNI',
  tls_cert: 'TLS Server Certificate',
  os_cache: 'OS DNS Cache',
  rdns: 'Reverse DNS (PTR)',
  asn: 'Offline ASN DB',
  unknown: 'Direct IP',
};

const APP_CATEGORY_ORDER: AppCategoryType[] = [
  'Games',
  'Browsers',
  'Communication',
  'Media',
  'Developer',
  'System',
  'Other',
];

const APP_CATEGORY_META: Record<
  AppCategoryType,
  { label: string; color: string; icon: typeof Globe }
> = {
  Games: { label: 'Games', color: 'text-violet-300', icon: Gamepad2 },
  Browsers: { label: 'Web Browsers', color: 'text-sky-300', icon: Globe },
  Communication: { label: 'Communication', color: 'text-emerald-300', icon: MessageSquare },
  Media: { label: 'Media & Streaming', color: 'text-pink-300', icon: Music },
  Developer: { label: 'Developer & Tools', color: 'text-amber-300', icon: Code2 },
  System: { label: 'System & Background', color: 'text-slate-400', icon: Server },
  Other: { label: 'Other Applications', color: 'text-slate-300', icon: Package },
};

const CONFIDENCE_LABELS: Record<string, { label: string; cls: string }> = {
  verified_edge: { label: 'Verified Edge PoP', cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-400/40' },
  verified_hop: { label: 'Verified Router Hop', cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-400/40' },
  verified_rdns: { label: 'Verified DNS Code', cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-400/40' },
  anycast_edge: { label: 'Anycast Edge', cls: 'bg-sky-500/20 text-sky-300 border-sky-400/40' },
  rtt_physics: { label: 'RTT Physics', cls: 'bg-amber-500/20 text-amber-300 border-amber-400/40' },
  geoip: { label: 'GeoIP DB', cls: 'bg-slate-700/60 text-slate-300 border-slate-600/50' },
};

export function InspectorDrawer({
  open,
  activeTab,
  flows,
  visibleFlowCount,
  focusMode,
  focusHiddenCount,
  status,
  selectedFlow,
  selectedCableRoute,
  selectedSatRoute,
  groundStations,
  routeMode,
  activeTrace,
  privacy,
  hiddenApps,
  hiddenCategories,
  appFilter,
  onClose,
  onTabChange,
  onSelectFlow,
  onSelectGroundStation,
  onRunTraceroute,
  onClearTrace,
  onFlyTo,
  onFilterByApp,
  onToggleHideApp,
  onToggleHideCategory,
  onShowAllHidden,
  onFocusModeChange,
}: InspectorDrawerProps) {
  const [groupMode, setGroupMode] = useState<'grouped' | 'flat'>('grouped');
  const [collapsedCategories, setCollapsedCategories] = useState<Set<string>>(() => new Set());
  const [expandedApps, setExpandedApps] = useState<Set<string>>(() => new Set());

  const sortedFlows = useMemo(() => {
    return [...flows].sort((a, b) => {
      if (a.category === 'tracker' && b.category !== 'tracker') return -1;
      if (b.category === 'tracker' && a.category !== 'tracker') return 1;
      if (a.is_active !== b.is_active) return a.is_active ? -1 : 1;
      return b.bps_in + b.bps_out - (a.bps_in + a.bps_out);
    });
  }, [flows]);

  // Group flows by App Category -> Application -> Individual Connections
  const groupedTree = useMemo(() => {
    const byCat = new Map<AppCategoryType, Map<string, ConnectionFlow[]>>();
    for (const f of sortedFlows) {
      const cat: AppCategoryType = f.app_category || 'Other';
      if (!byCat.has(cat)) byCat.set(cat, new Map());
      const appMap = byCat.get(cat)!;
      const list = appMap.get(f.app_name) || [];
      list.push(f);
      appMap.set(f.app_name, list);
    }

    return APP_CATEGORY_ORDER.filter((c) => byCat.has(c)).map((cat) => {
      const appMap = byCat.get(cat)!;
      const apps = Array.from(appMap.entries())
        .map(([appName, appFlows]) => ({
          appName,
          flows: appFlows,
          activeCount: appFlows.filter((x) => x.is_active).length,
          trackerCount: appFlows.filter((x) => x.category === 'tracker').length,
          bpsIn: appFlows.reduce((acc, x) => acc + (x.bps_in || 0), 0),
          bpsOut: appFlows.reduce((acc, x) => acc + (x.bps_out || 0), 0),
        }))
        .sort((a, b) => b.flows.length - a.flows.length || b.bpsIn - a.bpsIn);

      return {
        category: cat,
        apps,
        totalFlows: apps.reduce((s, a) => s + a.flows.length, 0),
        trackerCount: apps.reduce((s, a) => s + a.trackerCount, 0),
      };
    });
  }, [sortedFlows]);

  // Match physical ground stations along the selected flow's route
  const matchedStations = useMemo<GroundStation[]>(() => {
    if (!selectedFlow || groundStations.length === 0) return [];
    const results: GroundStation[] = [];
    const seen = new Set<string>();
    const add = (gs: GroundStation) => {
      if (!seen.has(gs.id)) {
        seen.add(gs.id);
        results.push(gs);
      }
    };

    if (selectedCableRoute?.landing_stations?.length) {
      for (const lsName of selectedCableRoute.landing_stations) {
        const low = lsName.toLowerCase();
        const hit = groundStations.find(
          (g) => low.includes(g.city.toLowerCase()) || g.name.toLowerCase().includes(low.split(',')[0]),
        );
        if (hit) add(hit);
      }
    }

    // Also include destination city IXP / Hub if one exists nearby
    const destCityLow = (selectedFlow.city || '').toLowerCase();
    for (const g of groundStations) {
      if (destCityLow.includes(g.city.toLowerCase())) {
        add(g);
      }
    }
    return results.slice(0, 5);
  }, [selectedFlow, selectedCableRoute, groundStations]);

  if (!open) return null;

  const hiddenCount = hiddenApps.size + hiddenCategories.size;
  const systemHidden = hiddenCategories.has('System');

  const toggleCategoryCollapse = (cat: string) => {
    setCollapsedCategories((prev) => {
      const next = new Set(prev);
      if (next.has(cat)) next.delete(cat);
      else next.add(cat);
      return next;
    });
  };

  const toggleAppExpand = (appName: string) => {
    setExpandedApps((prev) => {
      const next = new Set(prev);
      if (next.has(appName)) next.delete(appName);
      else next.add(appName);
      return next;
    });
  };

  const maxHopRtt = Math.max(
    10,
    ...(activeTrace?.hops.map((h) => h.rtt_ms ?? 0) ?? [10]),
  );

  return (
    <aside className="fixed top-[70px] right-3 bottom-[84px] w-[385px] max-w-[calc(100vw-24px)] z-30 hud-glass rounded-2xl flex flex-col overflow-hidden">
      {/* Header Tabs */}
      <div className="flex items-center justify-between px-3 py-2.5 border-b border-slate-800/90">
        <div className="flex items-center gap-1 bg-slate-900/70 p-1 rounded-xl border border-slate-800">
          {(
            [
              { id: 'inspect', label: 'Inspect', icon: Radar },
              {
                id: 'flows',
                label:
                  visibleFlowCount === flows.length
                    ? `Flows (${flows.length})`
                    : `Flows (${visibleFlowCount}/${flows.length})`,
                icon: Layers,
              },
              { id: 'privacy', label: 'Privacy', icon: Shield },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => onTabChange(t.id)}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                  activeTab === t.id
                    ? 'bg-sky-500/25 text-sky-200 border border-sky-400/30'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>
        <button
          onClick={onClose}
          className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/70 cursor-pointer"
          title="Collapse Inspector"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3.5">
        {/* TAB 1: INSPECT SELECTED FLOW + GROUND STATIONS + STREAMING TRACEROUTE */}
        {activeTab === 'inspect' && (
          <>
            {!selectedFlow && !activeTrace ? (
              <div className="py-12 px-4 text-center space-y-3">
                <div className="w-12 h-12 mx-auto rounded-2xl bg-sky-500/15 border border-sky-400/30 flex items-center justify-center">
                  <Compass className="w-6 h-6 text-sky-300" />
                </div>
                <div className="font-display font-semibold text-slate-200 text-sm">
                  Click any connection or ground station
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Select a flowing route, server beacon, or ground station on the 3D globe to
                  inspect OSI Layer 3–7 details, verify real-time RTT physics, see transit landing
                  stations, and run a hop-by-hop ICMP traceroute.
                </p>
                {sortedFlows.length > 0 && (
                  <button
                    onClick={() => onSelectFlow(sortedFlows[0])}
                    className="mt-2 px-3.5 py-1.5 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/40 text-xs font-medium text-sky-200 cursor-pointer"
                  >
                    Inspect Top Active Flow
                  </button>
                )}
              </div>
            ) : (
              <>
                {selectedFlow && (
                  <div className="space-y-3">
                    {/* Flow Title Card */}
                    <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-3 space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-[11px] text-sky-300 font-medium flex items-center gap-1.5 flex-wrap">
                            <Cpu className="w-3.5 h-3.5 shrink-0" />
                            <span className="truncate">{selectedFlow.app_name}</span>
                            {selectedFlow.app_category && (
                              <span className="px-1.5 py-0.2 rounded bg-slate-800 border border-slate-700 text-[9px] text-slate-300">
                                {selectedFlow.app_category}
                              </span>
                            )}
                            {selectedFlow.pid > 0 && (
                              <span className="font-mono-tech text-[10px] text-slate-500">
                                PID {selectedFlow.pid}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-1.5 flex-wrap mt-0.5">
                            {selectedFlow.service_name && (
                              <span className="px-1.5 py-0.5 rounded-md bg-emerald-500/20 border border-emerald-400/40 text-emerald-200 text-[10px] font-semibold">
                                {selectedFlow.service_name}
                              </span>
                            )}
                            <h3 className="font-display font-semibold text-white text-sm break-all">
                              {selectedFlow.domain || selectedFlow.org_name || selectedFlow.remote_ip}
                            </h3>
                          </div>
                          {selectedFlow.connection_role && (
                            <div className="text-[11px] text-slate-400 mt-0.5">
                              Role: <span className="text-slate-200">{selectedFlow.connection_role}</span>
                            </div>
                          )}
                        </div>
                        <span
                          className={`shrink-0 px-2 py-0.5 rounded-lg text-[10px] font-semibold border ${categoryBadgeStyle(selectedFlow.category).bg} ${categoryBadgeStyle(selectedFlow.category).text}`}
                        >
                          {categoryBadgeStyle(selectedFlow.category).label}
                        </span>
                      </div>

                      {selectedFlow.category === 'tracker' && (
                        <div className="rounded-lg bg-rose-500/15 border border-rose-500/35 px-2.5 py-1.5 text-[11px] text-rose-200 flex items-center gap-2">
                          <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400" />
                          <span>
                            Flagged as <strong>{selectedFlow.tracker_group || 'Tracker'}</strong>
                            {selectedFlow.tracker_owner ? ` by ${selectedFlow.tracker_owner}` : ''}
                          </span>
                        </div>
                      )}

                      {selectedFlow.app_category === 'Games' &&
                        !status?.native_capture_active &&
                        !status?.scapy_active &&
                        !status?.demo_mode && (
                        <div className="rounded-lg bg-violet-950/40 border border-violet-500/30 px-2.5 py-1.5 text-[10px] text-violet-200/90 leading-relaxed">
                          <strong>Game Capture Tip:</strong> Currently tracking TCP lobby/auth &amp;
                          connected game sockets in non-Admin Standard Mode. Open{' '}
                          <strong>Settings → Unlock Live UDP</strong> to enable built-in OS kernel
                          capture (Windows ETW / Linux AF_PACKET — zero drivers needed), or use
                          optional Npcap.
                        </div>
                      )}

                      {selectedFlow.cname_chain.length > 0 && (
                        <div className="text-[10px] text-slate-400 bg-slate-950/60 rounded-lg px-2 py-1 font-mono-tech break-all">
                          CNAME → {selectedFlow.cname_chain.join(' → ')}
                        </div>
                      )}

                      {/* Primary Action Buttons */}
                      <div className="grid grid-cols-2 gap-2 pt-1">
                        <button
                          onClick={() => onRunTraceroute(selectedFlow)}
                          disabled={activeTrace?.status === 'running'}
                          className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 disabled:opacity-50 border border-amber-400/45 text-amber-200 text-xs font-semibold transition-colors cursor-pointer"
                        >
                          <Route className="w-3.5 h-3.5" />
                          {activeTrace?.status === 'running' ? 'Tracing...' : 'Trace Route'}
                        </button>
                        <button
                          onClick={() => onFlyTo(selectedFlow.lng, selectedFlow.lat, 5.2)}
                          className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-sky-500/15 hover:bg-sky-500/25 border border-sky-400/35 text-sky-200 text-xs font-medium transition-colors cursor-pointer"
                        >
                          <Navigation className="w-3.5 h-3.5" />
                          Zoom to Server
                        </button>
                      </div>
                    </div>

                    {/* Live Data Flow Telemetry */}
                    <div className="grid grid-cols-2 gap-2">
                      <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-2.5">
                        <div className="text-[10px] text-slate-400 flex items-center gap-1">
                          <ArrowDownLeft className="w-3 h-3 text-emerald-400" />
                          Inbound (Download)
                        </div>
                        <div className="font-mono-tech text-sm font-semibold text-emerald-300 mt-0.5">
                          {formatBps(selectedFlow.bps_in)}
                        </div>
                        <div className="font-mono-tech text-[10px] text-slate-400">
                          Total: {formatBytes(selectedFlow.bytes_recv)}
                        </div>
                      </div>
                      <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-2.5">
                        <div className="text-[10px] text-slate-400 flex items-center gap-1">
                          <ArrowUpRight className="w-3 h-3 text-sky-400" />
                          Outbound (Upload)
                        </div>
                        <div className="font-mono-tech text-sm font-semibold text-sky-300 mt-0.5">
                          {formatBps(selectedFlow.bps_out)}
                        </div>
                        <div className="font-mono-tech text-[10px] text-slate-400">
                          Total: {formatBytes(selectedFlow.bytes_sent)}
                        </div>
                      </div>
                    </div>

                    {/* OSI Layers 3-4-7 Detail Grid */}
                    <div className="rounded-xl bg-slate-900/60 border border-slate-800/90 p-3 space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                          Connection Metadata (OSI L3 / L4 / L7)
                        </div>
                        {selectedFlow.geo_confidence && CONFIDENCE_LABELS[selectedFlow.geo_confidence] && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[9px] font-semibold border ${CONFIDENCE_LABELS[selectedFlow.geo_confidence].cls}`}
                          >
                            {CONFIDENCE_LABELS[selectedFlow.geo_confidence].label}
                          </span>
                        )}
                      </div>
                      <div className="grid grid-cols-[100px_1fr] gap-y-1.5 text-[11px]">
                        <span className="text-slate-400">Server IP</span>
                        <span className="font-mono-tech text-slate-100 break-all">
                          {selectedFlow.remote_ip}:{selectedFlow.remote_port}
                        </span>

                        <span className="text-slate-400">Protocol</span>
                        <span className="flex items-center gap-1.5 text-slate-100">
                          {selectedFlow.is_encrypted ? (
                            <Lock className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <LockOpen className="w-3 h-3 text-amber-400" />
                          )}
                          {selectedFlow.protocol} · {selectedFlow.app_protocol}
                        </span>

                        <span className="text-slate-400">Socket State</span>
                        <span className="font-mono-tech text-slate-200">
                          {selectedFlow.status} (:{selectedFlow.local_port})
                        </span>

                        <span className="text-slate-400">Location</span>
                        <span className="text-slate-100">
                          {countryFlag(selectedFlow.country_code)} {selectedFlow.city},{' '}
                          {selectedFlow.country}
                        </span>

                        <span className="text-slate-400">Distance</span>
                        <span className="font-mono-tech text-slate-200">
                          {formatDistance(selectedFlow.distance_km)} ({selectedFlow.lat.toFixed(2)}°,{' '}
                          {selectedFlow.lng.toFixed(2)}°)
                        </span>

                        <span className="text-slate-400">Network / ASN</span>
                        <span className="text-slate-200">
                          {selectedFlow.asn ? `AS${selectedFlow.asn} · ` : ''}
                          {selectedFlow.org_name || 'Unknown Network'}
                        </span>

                        <span className="text-slate-400">Name Source</span>
                        <span className="text-sky-300">
                          {DOMAIN_SOURCE_LABELS[selectedFlow.domain_source] || selectedFlow.domain_source}
                        </span>

                        {selectedFlow.rtt_ms !== null && selectedFlow.rtt_ms !== undefined && (
                          <>
                            <span className="text-slate-400">Measured RTT</span>
                            <span className="font-mono-tech text-emerald-300 font-semibold">
                              {selectedFlow.rtt_ms} ms
                            </span>
                          </>
                        )}

                        <span className="text-slate-400">Transport</span>
                        <div className="space-y-0.5">
                          <span className="text-slate-200 flex items-center gap-1 font-medium">
                            <Wifi className="w-3 h-3 text-sky-400 shrink-0" />
                            {selectedFlow.transport_medium === 'satellite'
                              ? 'Verified Satellite Link'
                              : selectedFlow.transport_medium === 'terrestrial_fiber'
                                ? 'Domestic Terrestrial Land Fiber'
                                : 'Land Fiber → Undersea Cable'}
                          </span>
                          {selectedFlow.transport_evidence && (
                            <div className="text-[10px] text-slate-400 leading-snug">
                              {selectedFlow.transport_evidence}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Automatic Live Measured Travel Path (Full Hop-by-Hop City Itinerary!) */}
                    {selectedFlow.trace_verified && (
                      <div className="rounded-xl bg-amber-950/20 border border-amber-500/30 p-3 space-y-2 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-amber-300">
                            <Route className="w-3.5 h-3.5" />
                            <span>Live Measured Travel Path</span>
                          </div>
                          <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/30 text-[9px] text-emerald-300 font-semibold">
                            Auto-Traced Live
                          </span>
                        </div>

                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2 px-2 py-1 rounded-lg bg-slate-900/60 border border-slate-800/80 text-[11px]">
                            <span className="text-sky-300 font-medium truncate">
                              1. {status?.home?.city || 'Origin'} (Your PC)
                            </span>
                            <span className="font-mono-tech text-[10px] text-slate-400">0 ms</span>
                          </div>
                          {(selectedFlow.route_hops || []).map((hop, idx) => (
                            <button
                              key={`${hop.ttl}-${hop.ip}`}
                              onClick={() => onFlyTo(hop.lng, hop.lat, 5.0)}
                              className="w-full text-left flex items-center justify-between gap-2 px-2 py-1 rounded-lg bg-slate-900/60 hover:bg-amber-500/15 border border-slate-800/80 text-[11px] cursor-pointer transition-colors"
                            >
                              <div className="min-w-0">
                                <div className="text-slate-100 truncate">
                                  {idx + 2}. {countryFlag(hop.country_code)} {hop.city}, {hop.country}
                                </div>
                                <div className="text-[10px] text-slate-400 truncate font-mono-tech">
                                  TTL {hop.ttl} · {hop.ip}
                                  {hop.org_name ? ` · ${hop.org_name}` : ''}
                                </div>
                              </div>
                              <span className="font-mono-tech text-[10px] text-amber-300 shrink-0">
                                {hop.rtt_ms !== null ? `${hop.rtt_ms} ms` : '—'}
                              </span>
                            </button>
                          ))}
                          <button
                            onClick={() => onFlyTo(selectedFlow.lng, selectedFlow.lat, 5.2)}
                            className="w-full text-left flex items-center justify-between gap-2 px-2 py-1 rounded-lg bg-emerald-950/35 hover:bg-emerald-900/40 border border-emerald-500/30 text-[11px] cursor-pointer transition-colors"
                          >
                            <span className="text-emerald-200 font-medium truncate">
                              {(selectedFlow.route_hops?.length || 0) + 2}.{' '}
                              {countryFlag(selectedFlow.country_code)} {selectedFlow.city},{' '}
                              {selectedFlow.country} (Destination)
                            </span>
                            <span className="font-mono-tech text-[10px] text-emerald-300 shrink-0">
                              {selectedFlow.rtt_ms !== null && selectedFlow.rtt_ms !== undefined
                                ? `${selectedFlow.rtt_ms} ms`
                                : '—'}
                            </span>
                          </button>
                        </div>

                        {selectedFlow.transit_orgs && selectedFlow.transit_orgs.length > 0 && (
                          <div className="text-[10px] text-slate-400 leading-snug">
                            <span className="text-slate-300 font-medium">Measured Carriers: </span>
                            {selectedFlow.transit_orgs.slice(0, 4).join(' → ')}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Real-Time Anycast & RTT Physics Correction Callout */}
                    {(selectedFlow.geo_corrected || selectedFlow.is_anycast) && (
                      <div className="rounded-xl bg-emerald-950/30 border border-emerald-500/35 p-3 space-y-1.5 text-xs">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-300">
                          <Sparkles className="w-3.5 h-3.5" />
                          <span>Real-Time Route & Physics Verification</span>
                        </div>
                        <div className="text-[11px] text-emerald-100/90 leading-snug">
                          {selectedFlow.geo_note ||
                            `Served by local edge in ${selectedFlow.city}, ${selectedFlow.country}.`}
                        </div>
                        {selectedFlow.raw_geo_location && selectedFlow.geo_corrected && (
                          <div className="text-[10px] text-slate-400">
                            Static DB-IP registry claimed:{' '}
                            <span className="line-through text-slate-300">
                              {selectedFlow.raw_geo_location}
                            </span>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Physical Ground Stations & Undersea Cable Path Card */}
                    {selectedCableRoute && selectedCableRoute.route_type === 'subsea' && routeMode !== 'satellite' && (
                      <div className="rounded-xl bg-cyan-950/25 border border-cyan-500/30 p-3 space-y-2 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-cyan-300">
                            <Cable className="w-3.5 h-3.5" />
                            <span>Physical Ground Stations & Subsea Path</span>
                          </div>
                          <span className="font-mono-tech text-[10px] text-cyan-200/80">
                            {formatDistance(selectedCableRoute.fiber_km)} · ~{selectedCableRoute.min_fiber_rtt_ms} ms
                          </span>
                        </div>

                        {matchedStations.length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[10px] text-slate-400 flex items-center gap-1">
                              <RadioTower className="w-3 h-3 text-amber-300" />
                              Ground Stations Along Route (click to inspect):
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {matchedStations.map((gs) => (
                                <button
                                  key={gs.id}
                                  onClick={() => {
                                    onSelectGroundStation(gs);
                                    onFlyTo(gs.lng, gs.lat, 5.2);
                                  }}
                                  className="px-2 py-0.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-400/35 text-[10px] text-amber-200 font-medium cursor-pointer transition-colors"
                                >
                                  {gs.short_name}
                                </button>
                              ))}
                            </div>
                          </div>
                        )}

                        {selectedCableRoute.landing_stations.length >= 2 && (
                          <div className="text-[11px] text-slate-200 leading-snug">
                            <span className="text-slate-400">Coastal Gateways: </span>
                            {selectedCableRoute.landing_stations[0]} →{' '}
                            {selectedCableRoute.landing_stations[selectedCableRoute.landing_stations.length - 1]}
                          </div>
                        )}

                        <div className="flex flex-wrap gap-1.5">
                          {selectedCableRoute.cables.map((cname) => (
                            <span
                              key={cname}
                              className="px-2 py-0.5 rounded-md bg-cyan-500/15 border border-cyan-400/30 text-[10px] text-cyan-200 font-medium"
                            >
                              {cname}
                            </span>
                          ))}
                        </div>

                        <div className="text-[10px] text-slate-400 leading-relaxed">
                          {selectedCableRoute.carrier_matched &&
                          selectedCableRoute.matched_carriers &&
                          selectedCableRoute.matched_carriers.length > 0 ? (
                            <span className="text-emerald-300">
                              Carrier-Matched Cable via {selectedCableRoute.matched_carriers.join(', ')}
                              {selectedCableRoute.hop_anchored ? ' · Anchored to live router hops' : ''}
                            </span>
                          ) : (
                            <>
                              {selectedCableRoute.hop_anchored
                                ? 'Anchored to live measured router hops over BU-welded TeleGeography subsea graph'
                                : 'Shortest optical path via BU-welded TeleGeography subsea graph'}{' '}
                              (fiber distance vs {formatDistance(selectedCableRoute.direct_km)} direct great-circle).
                            </>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Live LEO Satellite Relay Card */}
                    {selectedSatRoute && (routeMode === 'satellite' || selectedFlow.transport_medium === 'satellite') && (
                      <div className="rounded-xl bg-violet-950/30 border border-violet-500/35 p-3 space-y-2 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-violet-300">
                            <Orbit className="w-3.5 h-3.5" />
                            <span>Live LEO Satellite Optical Relay</span>
                          </div>
                          <span className="font-mono-tech text-[10px] text-violet-200/85">
                            {formatDistance(selectedSatRoute.slant_km)} · ~{selectedSatRoute.min_sat_rtt_ms} ms
                          </span>
                        </div>

                        <div className="flex flex-wrap gap-1.5">
                          {selectedSatRoute.satellites.map((sat) => (
                            <span
                              key={sat.norad_id}
                              className="px-2 py-0.5 rounded-md bg-violet-500/15 border border-violet-400/30 text-[10px] text-violet-200 font-medium font-mono-tech"
                            >
                              {sat.name} ({Math.round(sat.alt_km)} km)
                            </span>
                          ))}
                        </div>

                        <div className="text-[10px] text-slate-400 leading-relaxed">
                          Real-time CelesTrak orbital relay (vacuum speed of light ~300,000 km/s vs ~200,000 km/s in glass fiber).
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* LIVE HOP-BY-HOP TRACEROUTE SECTION */}
                {activeTrace && (
                  <div className="rounded-xl bg-amber-950/25 border border-amber-500/35 p-3 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                          <Route className="w-3.5 h-3.5" />
                          <span>Traceroute Path (OSI Layer 3)</span>
                        </div>
                        <div className="font-mono-tech text-[10px] text-amber-200/75 mt-0.5">
                          Target: {activeTrace.target_domain || activeTrace.target_ip} ·{' '}
                          {activeTrace.hops.length} hops ({activeTrace.status})
                        </div>
                      </div>
                      <button
                        onClick={onClearTrace}
                        className="px-2 py-1 rounded-lg text-[10px] bg-slate-900/80 text-slate-300 hover:text-white border border-slate-700 cursor-pointer"
                      >
                        Clear
                      </button>
                    </div>

                    {activeTrace.hops.length === 0 ? (
                      <div className="py-4 text-center text-xs text-amber-200/80 animate-pulse">
                        Probing routers hop-by-hop via ICMP...
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {activeTrace.hops.map((hop: TracerouteHop) => {
                          const canFly = !hop.is_timeout && hop.lat !== null && hop.lng !== null;
                          const rttPct =
                            hop.rtt_ms !== null
                              ? Math.min(100, Math.max(6, (hop.rtt_ms / maxHopRtt) * 100))
                              : 0;
                          return (
                            <button
                              key={hop.ttl}
                              disabled={!canFly}
                              onClick={() => {
                                if (canFly) onFlyTo(hop.lng as number, hop.lat as number, 4.8);
                              }}
                              className={`w-full text-left rounded-lg p-2 border transition-colors ${
                                hop.is_timeout
                                  ? 'bg-slate-950/40 border-slate-800/60 opacity-60 cursor-default'
                                  : 'bg-slate-900/75 hover:bg-slate-800/80 border-slate-700/60 cursor-pointer'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2 text-[11px]">
                                <div className="flex items-center gap-2 min-w-0">
                                  <span className="w-5 h-5 shrink-0 rounded-full bg-amber-500/25 border border-amber-400/50 text-amber-200 font-mono-tech text-[10px] font-bold flex items-center justify-center">
                                    {hop.ttl}
                                  </span>
                                  <span className="font-mono-tech text-slate-100 truncate">
                                    {hop.is_timeout ? '* * * (ICMP filtered)' : hop.ip}
                                  </span>
                                </div>
                                <div className="shrink-0 font-mono-tech text-[10px] flex items-center gap-1.5">
                                  {hop.latency_delta_ms !== null && hop.latency_delta_ms >= 20 && (
                                    <span className="text-amber-300">+{hop.latency_delta_ms}ms</span>
                                  )}
                                  <span className="text-emerald-300">
                                    {hop.rtt_ms !== null ? `${hop.rtt_ms} ms` : '—'}
                                  </span>
                                </div>
                              </div>
                              {!hop.is_timeout && (
                                <>
                                  <div className="mt-1 pl-7 text-[10px] text-slate-300 flex items-center justify-between gap-2">
                                    <span className="truncate">
                                      {countryFlag(hop.country_code)} {hop.city}
                                      {hop.country ? `, ${hop.country}` : ''}
                                    </span>
                                    <span className="text-slate-400 truncate max-w-[125px]">
                                      {hop.org_name || hop.hostname}
                                    </span>
                                  </div>
                                  <div className="mt-1.5 pl-7">
                                    <div className="h-1 w-full rounded-full bg-slate-800 overflow-hidden">
                                      <div
                                        className="h-full rounded-full bg-gradient-to-r from-amber-400 to-rose-400"
                                        style={{ width: `${rttPct}%` }}
                                      />
                                    </div>
                                  </div>
                                </>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </>
        )}

        {/* TAB 2: CATEGORIZED COLLAPSIBLE APPLICATIONS & FLOWS TREE WITH HIDE/SHOW FILTERS */}
        {activeTab === 'flows' && (
          <div className="space-y-2.5">
            {/* Focus Mode Quiet Filter Banner */}
            {focusMode !== 'all' && focusHiddenCount > 0 && (
              <div className="flex items-center justify-between gap-2 rounded-xl bg-sky-500/10 border border-sky-400/30 px-2.5 py-1.5 text-[11px] text-sky-200">
                <span className="truncate">
                  <strong>{focusMode === 'main' ? 'Main Focus' : 'Active Only'}</strong> ·{' '}
                  {focusHiddenCount} background/OS hidden
                </span>
                <button
                  onClick={() => onFocusModeChange('all')}
                  className="shrink-0 px-2 py-0.5 rounded-lg bg-sky-500/20 hover:bg-sky-500/35 border border-sky-400/40 text-[10px] font-semibold text-sky-100 cursor-pointer"
                >
                  Show All
                </button>
              </div>
            )}

            {/* Compact Flows Toolbar: Grouped/Flat + Quick Hide System + Restore Hidden */}
            <div className="flex flex-wrap items-center justify-between gap-1.5 bg-slate-900/75 border border-slate-800 rounded-xl p-1.5">
              <div className="flex items-center gap-1">
                <button
                  onClick={() => setGroupMode('grouped')}
                  className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer ${
                    groupMode === 'grouped'
                      ? 'bg-sky-500/25 text-sky-200 border border-sky-400/35'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Layers className="w-3 h-3" />
                  By App
                </button>
                <button
                  onClick={() => setGroupMode('flat')}
                  className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer ${
                    groupMode === 'flat'
                      ? 'bg-sky-500/25 text-sky-200 border border-sky-400/35'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <List className="w-3 h-3" />
                  Flat
                </button>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  onClick={() => onToggleHideCategory('System')}
                  className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[10px] font-medium border cursor-pointer transition-colors ${
                    systemHidden
                      ? 'bg-amber-500/20 text-amber-200 border-amber-400/40'
                      : 'bg-slate-800/80 text-slate-300 border-slate-700 hover:text-white'
                  }`}
                  title="Hide or show background Windows/OS services on the globe"
                >
                  {systemHidden ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                  {systemHidden ? 'System Hidden' : 'Hide System'}
                </button>

                {hiddenCount > 0 && (
                  <button
                    onClick={onShowAllHidden}
                    className="px-2 py-1 rounded-lg text-[10px] font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-400/40 cursor-pointer"
                    title="Unhide all hidden apps and categories"
                  >
                    Show All ({hiddenCount})
                  </button>
                )}
              </div>
            </div>

            {sortedFlows.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-400">
                No matching internet connections right now. Open a browser tab or click{' '}
                <strong className="text-violet-300">Demo</strong> in the top bar.
              </div>
            ) : groupMode === 'grouped' ? (
              /* GROUPED BY CATEGORY -> APPLICATION -> CHILD FLOWS */
              <div className="space-y-2.5">
                {groupedTree.map((catGroup) => {
                  const meta = APP_CATEGORY_META[catGroup.category];
                  const CatIcon = meta.icon;
                  const catCollapsed = collapsedCategories.has(catGroup.category);
                  const catHidden = hiddenCategories.has(catGroup.category);

                  return (
                    <div
                      key={catGroup.category}
                      className={`rounded-xl border overflow-hidden transition-opacity ${
                        catHidden
                          ? 'bg-slate-950/50 border-slate-800/60 opacity-55'
                          : 'bg-slate-900/55 border-slate-800/90'
                      }`}
                    >
                      {/* Category Header */}
                      <div className="flex items-center justify-between px-2.5 py-2 bg-slate-900/90 border-b border-slate-800/70">
                        <button
                          onClick={() => toggleCategoryCollapse(catGroup.category)}
                          className="flex items-center gap-1.5 min-w-0 flex-1 text-left cursor-pointer"
                        >
                          {catCollapsed ? (
                            <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          )}
                          <CatIcon className={`w-3.5 h-3.5 shrink-0 ${meta.color}`} />
                          <span className="text-[11px] font-semibold text-slate-100 truncate">
                            {meta.label}
                          </span>
                          <span className="font-mono-tech text-[10px] text-slate-400 shrink-0">
                            ({catGroup.totalFlows})
                          </span>
                          {catGroup.trackerCount > 0 && (
                            <span className="px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-300 text-[9px] font-semibold shrink-0">
                              {catGroup.trackerCount} trk
                            </span>
                          )}
                        </button>

                        <button
                          onClick={() => onToggleHideCategory(catGroup.category)}
                          className={`p-1 rounded-lg transition-colors cursor-pointer ${
                            catHidden
                              ? 'text-amber-300 bg-amber-500/15 hover:bg-amber-500/25'
                              : 'text-slate-400 hover:text-white hover:bg-slate-800'
                          }`}
                          title={
                            catHidden
                              ? `Show ${meta.label} on globe`
                              : `Hide all ${meta.label} flows from globe`
                          }
                        >
                          {catHidden ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>

                      {/* Parent Applications inside this Category */}
                      {!catCollapsed && (
                        <div className="divide-y divide-slate-800/60">
                          {catGroup.apps.map((app) => {
                            const appHidden = catHidden || hiddenApps.has(app.appName);
                            const appExpanded = expandedApps.has(app.appName);
                            const isSolo = appFilter === app.appName;

                            return (
                              <div key={app.appName} className={appHidden ? 'opacity-50' : ''}>
                                {/* Parent App Row */}
                                <div className="flex items-center justify-between gap-1.5 px-2.5 py-2 hover:bg-slate-800/45 transition-colors">
                                  <button
                                    onClick={() => toggleAppExpand(app.appName)}
                                    className="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
                                  >
                                    {appExpanded ? (
                                      <ChevronDown className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                                    )}
                                    <div className="min-w-0 flex-1">
                                      <div className="flex items-center gap-1.5">
                                        <span
                                          className={`text-xs font-semibold truncate ${
                                            appHidden ? 'line-through text-slate-400' : 'text-white'
                                          }`}
                                        >
                                          {app.appName}
                                        </span>
                                        <span className="px-1.5 py-0.2 rounded-md bg-slate-800 text-slate-300 font-mono-tech text-[10px] shrink-0">
                                          {app.flows.length}
                                        </span>
                                        {app.trackerCount > 0 && (
                                          <span className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0" title={`${app.trackerCount} tracker(s)`} />
                                        )}
                                      </div>
                                      <div className="text-[10px] text-slate-400 font-mono-tech flex items-center gap-2 mt-0.5">
                                        <span className="text-emerald-300/90">↓ {formatBps(app.bpsIn)}</span>
                                        <span className="text-sky-300/90">↑ {formatBps(app.bpsOut)}</span>
                                      </div>
                                    </div>
                                  </button>

                                  <div className="flex items-center gap-1 shrink-0">
                                    <button
                                      onClick={() => onFilterByApp(app.appName)}
                                      className={`p-1 rounded-lg transition-colors cursor-pointer ${
                                        isSolo
                                          ? 'bg-sky-500/25 text-sky-200 border border-sky-400/40'
                                          : 'text-slate-400 hover:text-sky-300 hover:bg-slate-800'
                                      }`}
                                      title={isSolo ? 'Clear app solo filter' : `Solo only ${app.appName} on globe`}
                                    >
                                      <Crosshair className="w-3.5 h-3.5" />
                                    </button>
                                    <button
                                      onClick={() => onToggleHideApp(app.appName)}
                                      disabled={catHidden}
                                      className={`p-1 rounded-lg transition-colors cursor-pointer disabled:opacity-40 ${
                                        hiddenApps.has(app.appName)
                                          ? 'text-amber-300 bg-amber-500/15 hover:bg-amber-500/25'
                                          : 'text-slate-400 hover:text-white hover:bg-slate-800'
                                      }`}
                                      title={
                                        hiddenApps.has(app.appName)
                                          ? `Show ${app.appName} connections on globe`
                                          : `Hide ${app.appName} connections from globe`
                                      }
                                    >
                                      {appHidden ? (
                                        <EyeOff className="w-3.5 h-3.5" />
                                      ) : (
                                        <Eye className="w-3.5 h-3.5" />
                                      )}
                                    </button>
                                  </div>
                                </div>

                                {/* Expanded Child Flows Under This Application */}
                                {appExpanded && (
                                  <div className="bg-slate-950/55 border-t border-slate-800/60 px-2 py-1.5 space-y-1">
                                    {app.flows.map((flow) => {
                                      const badge = categoryBadgeStyle(flow.category);
                                      const isSel = selectedFlow?.flow_id === flow.flow_id;
                                      return (
                                        <button
                                          key={flow.flow_id}
                                          onClick={() => {
                                            onSelectFlow(flow);
                                            onTabChange('inspect');
                                          }}
                                          className={`w-full text-left rounded-lg px-2.5 py-1.5 border transition-all cursor-pointer ${
                                            isSel
                                              ? 'bg-sky-500/20 border-sky-400/50'
                                              : 'bg-slate-900/65 hover:bg-slate-800/80 border-slate-800/80'
                                          } ${!flow.is_active ? 'opacity-60' : ''}`}
                                        >
                                          <div className="flex items-center justify-between gap-2">
                                            <div className="flex items-center gap-1.5 min-w-0">
                                              <span className={`w-2 h-2 rounded-full shrink-0 ${badge.dot}`} />
                                              {flow.service_name && (
                                                <span className="px-1.5 py-0.2 rounded bg-emerald-500/15 border border-emerald-400/35 text-emerald-200 text-[9px] font-semibold shrink-0">
                                                  {flow.service_name}
                                                </span>
                                              )}
                                              <span className="text-[11px] font-semibold text-slate-100 truncate">
                                                {flow.domain || flow.org_name || flow.remote_ip}
                                              </span>
                                            </div>
                                            <span className="font-mono-tech text-[10px] text-slate-400 shrink-0">
                                              {flow.protocol}/{flow.remote_port}
                                            </span>
                                          </div>
                                          <div className="mt-0.5 pl-3.5 flex items-center justify-between gap-2 text-[10px]">
                                            <span className="text-slate-400 truncate">
                                              {flow.connection_role || flow.app_protocol}
                                            </span>
                                            <div className="flex items-center gap-1.5 shrink-0">
                                              {flow.rtt_ms !== null && flow.rtt_ms !== undefined && (
                                                <span className="font-mono-tech text-emerald-300/90">
                                                  {flow.rtt_ms}ms
                                                </span>
                                              )}
                                              <span className="text-slate-300 truncate max-w-[105px]">
                                                {countryFlag(flow.country_code)} {flow.city}
                                              </span>
                                            </div>
                                          </div>
                                        </button>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              /* FLAT LIST VIEW */
              <div className="space-y-1.5">
                {sortedFlows.map((flow) => {
                  const badge = categoryBadgeStyle(flow.category);
                  const isSel = selectedFlow?.flow_id === flow.flow_id;
                  const isHidden =
                    hiddenApps.has(flow.app_name) ||
                    hiddenCategories.has(flow.app_category || 'Other');
                  return (
                    <button
                      key={flow.flow_id}
                      onClick={() => {
                        onSelectFlow(flow);
                        onTabChange('inspect');
                      }}
                      className={`w-full text-left rounded-xl p-2.5 border transition-all cursor-pointer ${
                        isSel
                          ? 'bg-sky-500/15 border-sky-400/50'
                          : 'bg-slate-900/60 hover:bg-slate-800/75 border-slate-800/80'
                      } ${!flow.is_active || isHidden ? 'opacity-50' : ''}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className={`w-2 h-2 rounded-full shrink-0 ${badge.dot}`} />
                          {flow.service_name && (
                            <span className="px-1.5 py-0.2 rounded bg-emerald-500/15 border border-emerald-400/35 text-emerald-200 text-[9px] font-semibold shrink-0">
                              {flow.service_name}
                            </span>
                          )}
                          <span className="text-xs font-semibold text-white truncate">
                            {flow.domain || flow.org_name || flow.remote_ip}
                          </span>
                        </div>
                        <span className="font-mono-tech text-[10px] text-slate-400 shrink-0">
                          {flow.rtt_ms ? `${flow.rtt_ms}ms · ` : ''}
                          {flow.protocol}/{flow.remote_port}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center justify-between gap-2 text-[11px] text-slate-400 pl-4">
                        <span className="text-sky-300/90 truncate">
                          {flow.app_name}
                          {flow.connection_role ? ` · ${flow.connection_role}` : ''}
                        </span>
                        <span className="truncate">
                          {countryFlag(flow.country_code)} {flow.city}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: PRIVACY SCORECARD */}
        {activeTab === 'privacy' && (
          <div className="space-y-3.5">
            <div className="rounded-xl bg-slate-900/75 border border-slate-800 p-3.5 flex items-center justify-between">
              <div>
                <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                  Session Privacy Score
                </div>
                <div className="text-xs text-slate-300 mt-1 space-y-0.5">
                  <div>
                    <span className="text-emerald-300 font-semibold">{privacy.normal_flows}</span>{' '}
                    Normal ·{' '}
                    <span className="text-sky-300 font-semibold">{privacy.cdn_flows}</span> CDN ·{' '}
                    <span className="text-rose-400 font-semibold">{privacy.tracker_flows}</span>{' '}
                    Trackers
                  </div>
                  <div className="text-[10px] text-slate-400">
                    Powered by Disconnect.me tracker database (100% local)
                  </div>
                </div>
              </div>
              <div
                className={`w-14 h-14 rounded-2xl border flex flex-col items-center justify-center ${gradeColor(privacy.overall_grade)}`}
              >
                <span className="font-display font-bold text-lg leading-none">
                  {privacy.overall_grade}
                </span>
                <span className="font-mono-tech text-[10px] opacity-85">
                  {privacy.overall_score}/100
                </span>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                Applications ({privacy.apps.length})
              </div>
              {privacy.apps.map((app) => (
                <div
                  key={app.app_name}
                  className="rounded-xl bg-slate-900/60 border border-slate-800/90 p-2.5 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <button
                      onClick={() => onFilterByApp(app.app_name)}
                      className="text-xs font-semibold text-white hover:text-sky-300 truncate cursor-pointer text-left"
                      title="Focus this app on the globe"
                    >
                      {app.app_name}
                    </button>
                    <span
                      className={`px-2 py-0.5 rounded-md text-[10px] font-bold border ${gradeColor(app.privacy_grade)}`}
                    >
                      {app.privacy_grade} · {app.privacy_score}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-[10px] text-slate-400">
                    <span>
                      {app.active_flows} active · {app.countries.length} countries
                    </span>
                    <span className={app.tracker_count > 0 ? 'text-rose-400 font-medium' : 'text-emerald-400'}>
                      {app.tracker_count} tracker{app.tracker_count === 1 ? '' : 's'}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            {privacy.sites.length > 0 && (
              <div className="space-y-2">
                <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold flex items-center gap-1.5">
                  <Globe className="w-3 h-3" />
                  Websites & Services ({privacy.sites.length})
                </div>
                {privacy.sites.slice(0, 15).map((site) => (
                  <div
                    key={site.site}
                    className="rounded-lg bg-slate-900/50 border border-slate-800/70 px-2.5 py-2 flex items-center justify-between gap-2 text-[11px]"
                  >
                    <div className="min-w-0">
                      <div className="text-slate-100 font-medium truncate">{site.site}</div>
                      <div className="text-[10px] text-slate-400 truncate">
                        {site.tracker_count > 0
                          ? `${site.tracker_count} associated trackers`
                          : 'No trackers detected'}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-bold border ${gradeColor(site.privacy_grade)}`}
                    >
                      {site.privacy_grade}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
