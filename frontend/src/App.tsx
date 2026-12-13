import { useCallback, useMemo, useRef, useState } from 'react';
import { GlobeCanvas, type GlobeCanvasHandle } from './components/GlobeCanvas';
import { HomeSettingsModal } from './components/HomeSettingsModal';
import { InspectorDrawer, type DrawerTab } from './components/InspectorDrawer';
import { MapControls } from './components/MapControls';
import { TimelineBar } from './components/TimelineBar';
import { TopHudBar } from './components/TopHudBar';
import { useNetScope } from './hooks/useNetScope';
import {
  cableRouteKey,
  satelliteRouteKey,
  useCableRoutes,
  useSatelliteRoutes,
} from './hooks/useCableRoutes';
import { useSatellites } from './hooks/useSatellites';
import type {
  AppCategoryType,
  BaseMapStyle,
  CategoryType,
  ConnectionFlow,
  FocusMode,
  GroundStation,
  ProjectionMode,
  ProtocolFilter,
  RouteMode,
  SelectedCable,
  TracerouteHop,
} from './types/network';

const MAIN_APP_CATEGORIES = new Set<AppCategoryType>([
  'Browsers',
  'Games',
  'Communication',
  'Media',
]);

export default function App() {
  const ns = useNetScope();
  const globeRef = useRef<GlobeCanvasHandle | null>(null);

  // Map & visual state — default to Live Solar Day/Night Earth + Live Auto Real Transport!
  const [baseStyle, setBaseStyle] = useState<BaseMapStyle>('live');
  const [projection, setProjection] = useState<ProjectionMode>('globe');
  const [routeMode, setRouteMode] = useState<RouteMode>('auto');
  const [focusMode, setFocusMode] = useState<FocusMode>('main');
  const [showCables, setShowCables] = useState(true);
  const [showGroundStations, setShowGroundStations] = useState(true);
  const [showSatellites, setShowSatellites] = useState(false);
  const [showPulses, setShowPulses] = useState(true);
  const [autoRotate, setAutoRotate] = useState(false);
  const [pickingHome, setPickingHome] = useState(false);

  const cableRoutes = useCableRoutes(ns.home, ns.flows);
  const hasRealSatFlows = ns.flows.some((f) => f.transport_medium === 'satellite');
  const satEnabled = showSatellites || routeMode === 'satellite' || hasRealSatFlows;
  const satellites = useSatellites(ns.home, satEnabled);
  const satelliteRoutes = useSatelliteRoutes(ns.home, ns.flows, routeMode === 'satellite');

  // Filters + per-app / per-category / protocol visibility controls
  const [searchQuery, setSearchQuery] = useState('');
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryType | 'all'>('all');
  const [appFilter, setAppFilter] = useState('');
  const [countryFilter, setCountryFilter] = useState('');
  const [hiddenApps, setHiddenApps] = useState<Set<string>>(() => new Set());
  const [hiddenCategories, setHiddenCategories] = useState<Set<AppCategoryType>>(() => new Set());

  // Inspector & modals
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('inspect');
  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);
  const [selectedCable, setSelectedCable] = useState<SelectedCable | null>(null);
  const [selectedGroundStation, setSelectedGroundStation] = useState<GroundStation | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const availableApps = useMemo(() => {
    return Array.from(new Set(ns.flows.map((f) => f.app_name))).sort();
  }, [ns.flows]);

  const availableCountries = useMemo(() => {
    return Array.from(
      new Set(ns.flows.map((f) => f.country).filter((c) => c && c !== 'Unknown')),
    ).sort();
  }, [ns.flows]);

  // Flows matching search/category/app/country filters (before protocol split so counts stay live)
  const baseFilteredFlows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return ns.flows.filter((f) => {
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (appFilter && f.app_name !== appFilter) return false;
      if (countryFilter && f.country !== countryFilter) return false;
      if (q) {
        const hay = `${f.app_name} ${f.service_name || ''} ${f.app_category || ''} ${f.connection_role || ''} ${f.domain} ${f.remote_ip} ${f.city} ${f.country} ${f.org_name} ${f.tracker_owner} ${f.app_protocol} ${f.protocol}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [ns.flows, searchQuery, categoryFilter, appFilter, countryFilter]);

  const tcpCount = useMemo(
    () => baseFilteredFlows.filter((f) => f.protocol === 'TCP').length,
    [baseFilteredFlows],
  );
  const udpCount = useMemo(
    () => baseFilteredFlows.filter((f) => f.protocol === 'UDP').length,
    [baseFilteredFlows],
  );

  // Apply protocol filter (All | TCP | UDP)
  const filteredFlows = useMemo(() => {
    if (protocolFilter === 'all') return baseFilteredFlows;
    return baseFilteredFlows.filter((f) => f.protocol === protocolFilter);
  }, [baseFilteredFlows, protocolFilter]);

  // Apply Focus Mode ("main" declutters Windows/background apps; "active" retains flows active within last 10s so bursty UDP never flashes!)
  const focusFilteredFlows = useMemo(() => {
    if (focusMode === 'all' || searchQuery.trim() || appFilter || protocolFilter === 'UDP') {
      return filteredFlows;
    }
    if (focusMode === 'active') {
      const nowSec = Date.now() / 1000;
      return filteredFlows.filter(
        (f) =>
          (f.bps_in || 0) + (f.bps_out || 0) > 40 ||
          (f.last_activity_at !== undefined && nowSec - f.last_activity_at <= 10.0) ||
          f.flow_id === selectedFlowId,
      );
    }
    // focusMode === 'main': show Browsers (ChatGPT, YouTube tabs), Games, Communication (ChatGPT/Discord/WhatsApp), Media
    return filteredFlows.filter(
      (f) =>
        MAIN_APP_CATEGORIES.has(f.app_category || 'Other') || f.flow_id === selectedFlowId,
    );
  }, [filteredFlows, focusMode, searchQuery, appFilter, protocolFilter, selectedFlowId]);

  const focusHiddenCount = Math.max(0, filteredFlows.length - focusFilteredFlows.length);

  // Visible flows actually drawn on the 3D globe (excludes apps/categories the user toggled hidden!)
  const visibleGlobeFlows = useMemo(() => {
    if (hiddenApps.size === 0 && hiddenCategories.size === 0) return focusFilteredFlows;
    return focusFilteredFlows.filter((f) => {
      if (hiddenApps.has(f.app_name)) return false;
      if (hiddenCategories.has(f.app_category || 'Other')) return false;
      return true;
    });
  }, [focusFilteredFlows, hiddenApps, hiddenCategories]);

  // Active flows transiting the currently selected Ground Station
  const flowsAtSelectedStation = useMemo<ConnectionFlow[]>(() => {
    if (!selectedGroundStation) return [];
    const cityLow = selectedGroundStation.city.toLowerCase();
    const stNameLow = selectedGroundStation.name.toLowerCase();
    return visibleGlobeFlows.filter((f) => {
      if ((f.city || '').toLowerCase().includes(cityLow)) return true;
      const route = cableRoutes.get(cableRouteKey(ns.home, f));
      if (!route?.landing_stations?.length) return false;
      return route.landing_stations.some((ls) => {
        const low = ls.toLowerCase();
        return low.includes(cityLow) || stNameLow.includes(low.split(',')[0].trim());
      });
    });
  }, [selectedGroundStation, visibleGlobeFlows, cableRoutes, ns.home]);

  const handleToggleHideApp = useCallback((appName: string) => {
    setHiddenApps((prev) => {
      const next = new Set(prev);
      if (next.has(appName)) next.delete(appName);
      else next.add(appName);
      return next;
    });
  }, []);

  const handleToggleHideCategory = useCallback((cat: AppCategoryType) => {
    setHiddenCategories((prev) => {
      const next = new Set(prev);
      if (next.has(cat)) next.delete(cat);
      else next.add(cat);
      return next;
    });
  }, []);

  const handleShowAllHidden = useCallback(() => {
    setHiddenApps(new Set());
    setHiddenCategories(new Set());
  }, []);

  const selectedFlow = useMemo<ConnectionFlow | null>(() => {
    if (!selectedFlowId) return null;
    return ns.flows.find((f) => f.flow_id === selectedFlowId) || null;
  }, [ns.flows, selectedFlowId]);

  const selectedCableRoute = useMemo(() => {
    if (!selectedFlow) return null;
    return cableRoutes.get(cableRouteKey(ns.home, selectedFlow)) ?? null;
  }, [selectedFlow, cableRoutes, ns.home]);

  const selectedSatRoute = useMemo(() => {
    if (!selectedFlow) return null;
    return satelliteRoutes.get(satelliteRouteKey(ns.home, selectedFlow)) ?? null;
  }, [selectedFlow, satelliteRoutes, ns.home]);

  const trackerCount = useMemo(
    () => ns.flows.filter((f) => f.category === 'tracker').length,
    [ns.flows],
  );

  const transportBreakdown = useMemo(() => {
    let terrestrial = 0;
    let subsea = 0;
    let satellite = 0;
    let traced = 0;
    for (const f of visibleGlobeFlows) {
      if (f.trace_verified) traced += 1;
      if (f.transport_medium === 'satellite') satellite += 1;
      else if (f.transport_medium === 'terrestrial_fiber') terrestrial += 1;
      else subsea += 1;
    }
    return { terrestrial, subsea, satellite, traced };
  }, [visibleGlobeFlows]);

  const handleSelectFlow = useCallback((flow: ConnectionFlow) => {
    setSelectedFlowId(flow.flow_id);
    setDrawerTab('inspect');
    setDrawerOpen(true);
  }, []);

  const handleSelectHop = useCallback((hop: TracerouteHop) => {
    if (hop.lat !== null && hop.lng !== null) {
      globeRef.current?.flyTo(hop.lng, hop.lat, 4.8);
    }
  }, []);

  const handleRunTraceroute = useCallback(
    (flow: ConnectionFlow) => {
      setSelectedFlowId(flow.flow_id);
      setDrawerTab('inspect');
      setDrawerOpen(true);
      ns.triggerTraceroute(flow);
    },
    [ns],
  );

  const handleRouteModeChange = useCallback((mode: RouteMode) => {
    setRouteMode(mode);
    if (mode === 'subsea' || mode === 'auto') {
      setShowCables(true);
    } else if (mode === 'satellite') {
      setShowSatellites(true);
    }
  }, []);

  const handleToggleCables = useCallback(() => {
    const next = !showCables;
    setShowCables(next);
    if (next && routeMode === 'arcs') {
      setRouteMode('auto');
    }
  }, [showCables, routeMode]);

  const handleToggleSatellites = useCallback(() => {
    const currentlyVisible = showSatellites || routeMode === 'satellite';
    if (currentlyVisible) {
      setShowSatellites(false);
      if (routeMode === 'satellite') {
        setRouteMode('auto');
      }
    } else {
      setShowSatellites(true);
    }
  }, [showSatellites, routeMode]);

  const handlePickHomeLocation = useCallback(
    async (lat: number, lng: number) => {
      setPickingHome(false);
      const updated = await ns.setHomeByCoordinates(lat, lng);
      if (updated) {
        globeRef.current?.flyTo(updated.lng, updated.lat, 3.2, 16);
      }
    },
    [ns],
  );

  const handleProtocolFilterChange = useCallback((next: ProtocolFilter) => {
    setProtocolFilter(next);
    if (next === 'UDP') {
      setDrawerTab('flows');
      setDrawerOpen(true);
    }
  }, []);

  const handleSaveHome = useCallback(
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
      await ns.updateHomeLocation(payload);
      globeRef.current?.flyTo(payload.lng, payload.lat, 2.8, 14);
    },
    [ns],
  );

  const handleAutoDetectHome = useCallback(async () => {
    const updated = await ns.autoDetectHome();
    if (updated) {
      globeRef.current?.flyTo(updated.lng, updated.lat, 2.8, 14);
    }
    return updated;
  }, [ns]);

  const handleDetectDeviceLocation = useCallback(async () => {
    const res = await ns.detectDeviceLocation();
    if (res?.precise && res.home) {
      globeRef.current?.flyTo(res.home.lng, res.home.lat, 4.2, 16);
    }
    return res;
  }, [ns]);

  return (
    <main className="relative w-screen h-screen overflow-hidden bg-[#020612]">
      {/* 100% Full-Bleed Zoom Earth-Style 3D Globe */}
      <GlobeCanvas
        ref={globeRef}
        home={ns.home}
        flows={visibleGlobeFlows}
        selectedFlowId={selectedFlowId}
        activeTrace={ns.activeTrace}
        cables={ns.cables}
        groundStations={ns.groundStations}
        cableRoutes={cableRoutes}
        satelliteRoutes={satelliteRoutes}
        satellites={satellites}
        routeMode={routeMode}
        selectedCableId={selectedCable?.id ?? null}
        selectedGroundStationId={selectedGroundStation?.id ?? null}
        baseStyle={baseStyle}
        projection={projection}
        showCables={showCables}
        showGroundStations={showGroundStations}
        showSatellites={showSatellites}
        showPulses={showPulses}
        autoRotate={autoRotate}
        pickingHome={pickingHome}
        onSelectFlow={handleSelectFlow}
        onSelectCable={(c) => {
          setSelectedCable(c);
          if (c) setSelectedGroundStation(null);
        }}
        onSelectGroundStation={(gs) => {
          setSelectedGroundStation(gs);
          if (gs) setSelectedCable(null);
        }}
        onSelectHop={handleSelectHop}
        onPickHomeLocation={handlePickHomeLocation}
        onCancelPickHome={() => setPickingHome(false)}
        onUserInteract={() => {
          if (autoRotate) setAutoRotate(false);
        }}
      />

      {/* Top Floating Glass HUD Bar */}
      <TopHudBar
        connected={ns.connected}
        home={ns.home}
        status={ns.status}
        privacy={ns.privacy}
        bandwidth={ns.bandwidth}
        bwHistory={ns.bwHistory}
        isReplayMode={ns.isReplayMode}
        totalFlows={ns.flows.length}
        visibleFlows={visibleGlobeFlows.length}
        focusMode={focusMode}
        focusHiddenCount={focusHiddenCount}
        trackerCount={trackerCount}
        appCount={availableApps.length}
        searchQuery={searchQuery}
        protocolFilter={protocolFilter}
        tcpCount={tcpCount}
        udpCount={udpCount}
        categoryFilter={categoryFilter}
        appFilter={appFilter}
        countryFilter={countryFilter}
        availableApps={availableApps}
        availableCountries={availableCountries}
        drawerOpen={drawerOpen}
        onFocusModeChange={setFocusMode}
        onSearchChange={setSearchQuery}
        onProtocolFilterChange={handleProtocolFilterChange}
        onCategoryChange={setCategoryFilter}
        onAppFilterChange={setAppFilter}
        onCountryFilterChange={setCountryFilter}
        onToggleDrawer={() => setDrawerOpen((v) => !v)}
        onOpenPrivacy={() => {
          setDrawerTab('privacy');
          setDrawerOpen(true);
        }}
        onToggleDemo={() => ns.toggleDemoMode(!ns.status?.demo_mode)}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      {/* Subtle hint pill when Focus Mode hides all current flows (e.g. only OS/dev apps running) */}
      {focusMode !== 'all' && visibleGlobeFlows.length === 0 && filteredFlows.length > 0 && (
        <div className="pointer-events-auto fixed top-[68px] left-1/2 -translate-x-1/2 z-20 hud-glass rounded-full px-3.5 py-1.5 flex items-center gap-2.5 text-xs text-slate-200 border border-sky-400/35 shadow-lg">
          <span>
            {focusMode === 'main'
              ? `No active Browser/Game/Chat transfers (${focusHiddenCount} background/OS flows hidden)`
              : `No high-rate live byte transfers right now (${focusHiddenCount} idle connections hidden)`}
          </span>
          <button
            onClick={() => setFocusMode('all')}
            className="px-2 py-0.5 rounded-full bg-sky-500/25 hover:bg-sky-500/40 border border-sky-400/45 text-sky-200 font-semibold text-[11px] cursor-pointer"
          >
            Show All ({filteredFlows.length})
          </button>
        </div>
      )}

      {/* Right Slide-Over Inspector, Categorized Flows, Traceroute & Privacy Drawer */}
      <InspectorDrawer
        open={drawerOpen}
        activeTab={drawerTab}
        flows={focusFilteredFlows}
        visibleFlowCount={visibleGlobeFlows.length}
        focusMode={focusMode}
        focusHiddenCount={focusHiddenCount}
        protocolFilter={protocolFilter}
        tcpCount={tcpCount}
        udpCount={udpCount}
        udpRecentEvents={ns.udpRecentEvents}
        status={ns.status}
        selectedFlow={selectedFlow}
        selectedCableRoute={selectedCableRoute}
        selectedSatRoute={selectedSatRoute}
        groundStations={ns.groundStations}
        routeMode={routeMode}
        activeTrace={ns.activeTrace}
        privacy={ns.privacy}
        hiddenApps={hiddenApps}
        hiddenCategories={hiddenCategories}
        appFilter={appFilter}
        onClose={() => setDrawerOpen(false)}
        onTabChange={setDrawerTab}
        onSelectFlow={handleSelectFlow}
        onSelectGroundStation={(gs) => {
          setSelectedGroundStation(gs);
          setSelectedCable(null);
        }}
        onRunTraceroute={handleRunTraceroute}
        onClearTrace={ns.clearTrace}
        onFlyTo={(lng, lat, zoom) => globeRef.current?.flyTo(lng, lat, zoom)}
        onFilterByApp={(appName) => {
          setAppFilter((prev) => (prev === appName ? '' : appName));
        }}
        onToggleHideApp={handleToggleHideApp}
        onToggleHideCategory={handleToggleHideCategory}
        onShowAllHidden={handleShowAllHidden}
        onFocusModeChange={setFocusMode}
        onProtocolFilterChange={handleProtocolFilterChange}
        onElevateCapture={() => {
          void ns.elevateCapture();
        }}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      {/* Bottom-Left Ground Station Card, Path Mode Switcher & Legend + Bottom-Right Zoom Earth Map Controls */}
      <MapControls
        baseStyle={baseStyle}
        projection={projection}
        routeMode={routeMode}
        showCables={showCables}
        showGroundStations={showGroundStations}
        showSatellites={showSatellites}
        showPulses={showPulses}
        autoRotate={autoRotate}
        drawerOpen={drawerOpen}
        cableCount={ns.cables?.cable_count ?? 0}
        groundStationCount={ns.groundStations.length}
        satelliteCount={satellites?.count ?? ns.status?.satellite_count ?? 0}
        overheadSatelliteCount={satellites?.overhead_count ?? 0}
        selectedCable={selectedCable}
        selectedGroundStation={selectedGroundStation}
        flowsAtGroundStation={flowsAtSelectedStation}
        transportBreakdown={transportBreakdown}
        onBaseStyleChange={setBaseStyle}
        onRouteModeChange={handleRouteModeChange}
        onProjectionToggle={() =>
          setProjection((p) => (p === 'globe' ? 'mercator' : 'globe'))
        }
        onToggleCables={handleToggleCables}
        onToggleGroundStations={() => setShowGroundStations((v) => !v)}
        onToggleSatellites={handleToggleSatellites}
        onTogglePulses={() => setShowPulses((v) => !v)}
        onToggleAutoRotate={() => setAutoRotate((v) => !v)}
        onZoomIn={() => globeRef.current?.zoomIn()}
        onZoomOut={() => globeRef.current?.zoomOut()}
        onResetHome={() => globeRef.current?.resetHome()}
        onClearCable={() => setSelectedCable(null)}
        onClearGroundStation={() => setSelectedGroundStation(null)}
        onSelectFlow={handleSelectFlow}
      />

      {/* Bottom-Center Zoom Earth Record & SQLite Replay Timeline Bar */}
      <TimelineBar
        isRecording={Boolean(ns.status?.recording_session_id)}
        recordingStartedAt={ns.status?.recording_started_at ?? null}
        isReplayMode={ns.isReplayMode}
        replaySession={ns.replaySession}
        replayFrames={ns.replayFrames}
        replayIndex={ns.replayIndex}
        replayPlaying={ns.replayPlaying}
        replaySpeed={ns.replaySpeed}
        sessions={ns.sessions}
        onStartRecording={() => ns.startRecording()}
        onStopRecording={() => ns.stopRecording()}
        onLoadSession={(id) => ns.loadReplaySession(id)}
        onDeleteSession={(id) => ns.deleteSession(id)}
        onExitReplay={() => ns.exitReplayMode()}
        onSetReplayIndex={ns.setReplayIndex}
        onSetReplayPlaying={ns.setReplayPlaying}
        onSetReplaySpeed={ns.setReplaySpeed}
      />

      {/* Home Origin & Diagnostics Modal */}
      <HomeSettingsModal
        open={settingsOpen}
        home={ns.home}
        status={ns.status}
        onClose={() => setSettingsOpen(false)}
        onSaveHome={handleSaveHome}
        onAutoDetectHome={handleAutoDetectHome}
        onDetectDeviceLocation={handleDetectDeviceLocation}
        onSaveGoogleGeoKey={ns.saveGoogleGeoKey}
        onOpenOsLocationSettings={ns.openOsLocationSettings}
        onStartPhoneSync={ns.startPhoneSync}
        onPollPhoneSync={ns.pollPhoneSync}
        onStopPhoneSync={ns.stopPhoneSync}
        onRetryFullCapture={ns.retryFullCapture}
        onElevateCapture={ns.elevateCapture}
        onTogglePassiveMode={ns.togglePassiveMode}
        onStartPickOnGlobe={() => setPickingHome(true)}
      />
    </main>
  );
}
