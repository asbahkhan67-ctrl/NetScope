import {
  Activity,
  AlertTriangle,
  Filter,
  Globe2,
  MapPin,
  PlayCircle,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type { BandwidthPoint } from '../hooks/useNetScope';
import type {
  CategoryType,
  EngineStatus,
  FocusMode,
  HomeLocation,
  PrivacyReport,
  ProtocolFilter,
} from '../types/network';
import { countryFlag, formatBps, gradeColor } from '../utils/format';

interface TopHudBarProps {
  connected: boolean;
  home: HomeLocation;
  status: EngineStatus | null;
  privacy: PrivacyReport;
  bandwidth: { bps_in: number; bps_out: number };
  bwHistory: BandwidthPoint[];
  isReplayMode: boolean;
  totalFlows: number;
  visibleFlows: number;
  focusMode: FocusMode;
  focusHiddenCount: number;
  trackerCount: number;
  appCount: number;
  searchQuery: string;
  protocolFilter: ProtocolFilter;
  tcpCount: number;
  udpCount: number;
  categoryFilter: CategoryType | 'all';
  appFilter: string;
  countryFilter: string;
  availableApps: string[];
  availableCountries: string[];
  drawerOpen: boolean;
  onFocusModeChange: (m: FocusMode) => void;
  onSearchChange: (q: string) => void;
  onProtocolFilterChange: (p: ProtocolFilter) => void;
  onCategoryChange: (c: CategoryType | 'all') => void;
  onAppFilterChange: (a: string) => void;
  onCountryFilterChange: (c: string) => void;
  onToggleDrawer: () => void;
  onOpenPrivacy: () => void;
  onToggleDemo: () => void;
  onOpenSettings: () => void;
}

function MiniSparkline({ points }: { points: BandwidthPoint[] }) {
  if (points.length < 2) {
    return <div className="w-14 h-5 rounded bg-slate-800/50" />;
  }
  const maxVal = Math.max(1024, ...points.map((p) => p.bpsIn + p.bpsOut));
  const coords = points
    .map((p, i) => {
      const x = (i / (points.length - 1)) * 56;
      const y = 20 - Math.min(18, ((p.bpsIn + p.bpsOut) / maxVal) * 18);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <svg width="56" height="20" className="overflow-visible">
      <polyline
        fill="none"
        stroke="#38bdf8"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={coords}
      />
    </svg>
  );
}

export function TopHudBar({
  connected,
  home,
  status,
  privacy,
  bandwidth,
  bwHistory,
  isReplayMode,
  totalFlows,
  visibleFlows,
  focusMode,
  focusHiddenCount,
  trackerCount,
  appCount,
  searchQuery,
  protocolFilter,
  tcpCount,
  udpCount,
  categoryFilter,
  appFilter,
  countryFilter,
  availableApps,
  availableCountries,
  drawerOpen,
  onFocusModeChange,
  onSearchChange,
  onProtocolFilterChange,
  onCategoryChange,
  onAppFilterChange,
  onCountryFilterChange,
  onToggleDrawer,
  onOpenPrivacy,
  onToggleDemo,
  onOpenSettings,
}: TopHudBarProps) {
  const fullCaptureActive = Boolean(status?.native_capture_active || status?.scapy_active);
  const modeLabel = isReplayMode
    ? 'REPLAY'
    : status?.demo_mode
      ? 'DEMO'
      : status?.native_capture_active
        ? 'KERNEL LIVE'
        : status?.scapy_active
          ? 'NPCAP LIVE'
          : 'LIVE';

  const modeBadgeClass = isReplayMode
    ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
    : status?.demo_mode
      ? 'bg-violet-500/20 text-violet-300 border-violet-500/40'
      : connected
        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
        : 'bg-rose-500/20 text-rose-300 border-rose-500/40';

  const hasFilters = Boolean(
    searchQuery ||
      protocolFilter !== 'all' ||
      categoryFilter !== 'all' ||
      appFilter ||
      countryFilter,
  );

  return (
    <header className="pointer-events-none fixed top-3 left-3 right-3 z-30 flex items-center justify-between gap-2">
      {/* Left Brand + Live Telemetry Pill */}
      <div className="pointer-events-auto hud-glass rounded-2xl px-3 py-1.5 flex items-center gap-3 shrink-0">
        <div className="flex items-center gap-2">
          <div className="w-7 h-7 rounded-xl bg-gradient-to-br from-sky-500/30 to-emerald-500/20 border border-sky-400/35 flex items-center justify-center shadow-inner">
            <Globe2 className="w-4 h-4 text-sky-300" />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-display font-bold tracking-tight text-[13px] text-white">
                NetScope
              </span>
              <span
                className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[9px] font-semibold border ${modeBadgeClass}`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    isReplayMode
                      ? 'bg-amber-400'
                      : status?.demo_mode
                        ? 'bg-violet-400 animate-live-dot'
                        : connected
                          ? 'bg-emerald-400 animate-live-dot'
                          : 'bg-rose-500'
                  }`}
                />
                {modeLabel}
              </span>
              {status?.vpn_active && !isReplayMode && !status?.demo_mode && (
                <span
                  className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded-md text-[9px] font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-400/35"
                  title={`Active VPN/tunnel detected: ${status.vpn_adapter || 'VPN'}`}
                >
                  {status.cf_warp_status?.toLowerCase() === 'on' ||
                  status.cf_warp_status?.toLowerCase() === 'plus'
                    ? 'WARP'
                    : 'VPN'}
                </span>
              )}
            </div>
            <div className="text-[10px] text-slate-400 flex items-center gap-1.5 whitespace-nowrap">
              <span>{appCount} apps</span>
              <span>·</span>
              <span>
                {visibleFlows === totalFlows ? `${totalFlows} arcs` : `${visibleFlows}/${totalFlows}`}
              </span>
              {trackerCount > 0 && (
                <>
                  <span>·</span>
                  <span className="text-rose-400 font-medium">{trackerCount} trk</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="hidden 2xl:flex items-center gap-2.5 pl-3 border-l border-slate-700/60">
          <MiniSparkline points={bwHistory} />
          <div className="font-mono-tech text-[11px] leading-tight">
            <div className="text-emerald-300">↓ {formatBps(bandwidth.bps_in)}</div>
            <div className="text-sky-300">↑ {formatBps(bandwidth.bps_out)}</div>
          </div>
        </div>
      </div>

      {/* Center Omnibox Search, Focus Mode & Quick Filter Bar */}
      <div className="pointer-events-auto hud-glass rounded-2xl px-2 py-1.5 flex items-center gap-1.5 min-w-0">
        {/* Clean Focus Switcher: Main Apps vs Active Data vs All Background */}
        <div
          className="flex items-center bg-slate-900/70 rounded-xl p-0.5 border border-slate-800 shrink-0"
          title="Main shows Browsers, Games, ChatGPT/Communication & Media without Windows/background clutter. Active shows live transferring flows only."
        >
          {(
            [
              {
                id: 'main',
                label: 'Main',
                active: 'bg-sky-500/25 text-sky-200 border-sky-400/35',
                tip: `Main user apps only${focusMode === 'main' && focusHiddenCount > 0 ? ` (${focusHiddenCount} background hidden)` : ''}`,
              },
              {
                id: 'active',
                label: 'Active',
                active: 'bg-emerald-500/25 text-emerald-200 border-emerald-400/35',
                tip: 'Only flows actively transferring bytes right now',
              },
              {
                id: 'all',
                label: 'All',
                active: 'bg-slate-700/90 text-white border-slate-500/40',
                tip: 'Show every application including Windows system & developer background connections',
              },
            ] as const
          ).map((mode) => (
            <button
              key={mode.id}
              onClick={() => onFocusModeChange(mode.id)}
              title={mode.tip}
              className={`px-2 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer border ${
                focusMode === mode.id
                  ? mode.active
                  : 'text-slate-400 hover:text-slate-200 border-transparent'
              }`}
            >
              {mode.label}
            </button>
          ))}
        </div>

        <div className="relative flex items-center shrink-0">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search..."
            className="w-24 md:w-28 xl:w-32 2xl:w-44 bg-slate-900/70 border border-slate-700/60 focus:border-sky-400/70 rounded-xl pl-8 pr-6 py-1.5 text-xs text-slate-100 placeholder-slate-400 outline-none transition-colors"
          />
          {searchQuery && (
            <button
              onClick={() => onSearchChange('')}
              className="absolute right-2 text-slate-400 hover:text-white cursor-pointer"
              title="Clear search"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        {/* Global Protocol Filter: All | TCP | UDP */}
        <div
          className="flex items-center bg-slate-900/70 rounded-xl p-0.5 border border-slate-800 shrink-0"
          role="group"
          aria-label="Protocol filter"
          title="Filter both the 3D globe and side panel by TCP streams or UDP packets/datagrams"
        >
          {(
            [
              {
                id: 'all',
                label: 'All',
                count: null,
                active: 'bg-slate-700/90 text-white border-slate-500/40',
              },
              {
                id: 'TCP',
                label: 'TCP',
                count: tcpCount,
                active: 'bg-sky-500/25 text-sky-200 border-sky-400/40',
              },
              {
                id: 'UDP',
                label: 'UDP',
                count: udpCount,
                active: 'bg-amber-500/25 text-amber-200 border-amber-400/40',
              },
            ] as const
          ).map((p) => (
            <button
              key={p.id}
              onClick={() => onProtocolFilterChange(p.id)}
              className={`px-1.5 lg:px-2 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer border flex items-center gap-1 ${
                protocolFilter === p.id
                  ? p.active
                  : 'text-slate-400 hover:text-slate-200 border-transparent'
              }`}
            >
              <span>{p.label}</span>
              {p.count !== null && (
                <span className="font-mono-tech text-[9px] opacity-80">{p.count}</span>
              )}
            </button>
          ))}
        </div>

        {/* Category Pills */}
        <div className="hidden xl:flex items-center bg-slate-900/60 rounded-xl p-0.5 border border-slate-800 shrink-0">
          {(
            [
              { id: 'all', label: 'All', active: 'bg-slate-700/90 text-white' },
              { id: 'normal', label: 'Normal', active: 'bg-emerald-500/25 text-emerald-300' },
              { id: 'cdn', label: 'CDN', active: 'bg-sky-500/25 text-sky-300' },
              { id: 'tracker', label: 'Trackers', active: 'bg-rose-500/25 text-rose-300' },
            ] as const
          ).map((pill) => (
            <button
              key={pill.id}
              onClick={() => onCategoryChange(pill.id)}
              className={`px-1.5 lg:px-2 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer ${
                categoryFilter === pill.id
                  ? pill.active
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {pill.label}
            </button>
          ))}
        </div>

        {/* App Selector */}
        <div className="hidden 2xl:flex items-center relative">
          <Filter className="w-3 h-3 text-slate-400 absolute left-2 pointer-events-none" />
          <select
            value={appFilter}
            onChange={(e) => onAppFilterChange(e.target.value)}
            className="bg-slate-900/70 border border-slate-700/60 rounded-xl pl-6 pr-2 py-1.5 text-[11px] text-slate-200 outline-none cursor-pointer max-w-[120px]"
            title="Filter by application"
          >
            <option value="">All Apps</option>
            {availableApps.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </div>

        {/* Country Selector */}
        <div className="hidden 2xl:flex items-center">
          <select
            value={countryFilter}
            onChange={(e) => onCountryFilterChange(e.target.value)}
            className="bg-slate-900/70 border border-slate-700/60 rounded-xl px-2 py-1.5 text-[11px] text-slate-200 outline-none cursor-pointer max-w-[120px]"
            title="Filter by server country"
          >
            <option value="">All Countries</option>
            {availableCountries.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>

        {hasFilters && (
          <button
            onClick={() => {
              onSearchChange('');
              onProtocolFilterChange('all');
              onCategoryChange('all');
              onAppFilterChange('');
              onCountryFilterChange('');
            }}
            className="px-2 py-1 text-[11px] text-amber-300 hover:text-amber-200 cursor-pointer shrink-0"
            title="Reset all filters"
          >
            Reset
          </button>
        )}
      </div>

      {/* Right Action Cluster: UDP Diagnostics Chip, Privacy Grade, Demo Mode, Inspector Toggle, Settings */}
      <div className="pointer-events-auto hud-glass rounded-2xl px-2 py-1.5 flex items-center gap-1.5 shrink-0">
        {!isReplayMode &&
          !status?.demo_mode &&
          !fullCaptureActive &&
          (status?.udp_sockets_hidden ?? 0) > 0 && (
            <button
              onClick={onOpenSettings}
              className="hidden md:flex items-center gap-1 px-2 py-1.5 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-400/40 text-amber-200 text-[11px] font-medium transition-colors cursor-pointer shrink-0"
              title={`${status?.udp_sockets_hidden} active UDP game/QUIC sockets are hidden in non-Admin mode. Click to unlock built-in OS kernel UDP capture (zero Npcap needed).`}
            >
              <AlertTriangle className="w-3 h-3 text-amber-300 shrink-0" />
              <span className="font-mono-tech">UDP·{status?.udp_sockets_hidden}</span>
            </button>
          )}

        <button
          onClick={onOpenPrivacy}
          className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl border text-xs font-semibold transition-all cursor-pointer hover:brightness-110 ${gradeColor(privacy.overall_grade)}`}
          title="Open Website & App Privacy Scorecard"
        >
          {privacy.tracker_flows > 0 ? (
            <ShieldAlert className="w-3.5 h-3.5" />
          ) : (
            <Shield className="w-3.5 h-3.5" />
          )}
          <span>{privacy.overall_grade}</span>
          <span className="font-mono-tech text-[11px] opacity-85">{privacy.overall_score}</span>
        </button>

        {!isReplayMode && (
          <button
            onClick={onToggleDemo}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${
              status?.demo_mode
                ? 'bg-violet-500/25 text-violet-200 border-violet-400/40'
                : 'bg-slate-900/60 text-slate-300 border-slate-700/60 hover:text-white hover:border-slate-500/70'
            }`}
            title="Switch between Live Computer Capture and Classroom Demo Traffic"
          >
            <PlayCircle className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">{status?.demo_mode ? 'Exit Demo' : 'Demo'}</span>
          </button>
        )}

        <button
          onClick={onToggleDrawer}
          className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${
            drawerOpen
              ? 'bg-sky-500/25 text-sky-200 border-sky-400/40'
              : 'bg-slate-900/60 text-slate-300 border-slate-700/60 hover:text-white'
          }`}
          title="Toggle Inspector & Connections Panel"
        >
          {drawerOpen ? <SlidersHorizontal className="w-3.5 h-3.5" /> : <Activity className="w-3.5 h-3.5" />}
          <span className="hidden sm:inline">Inspector</span>
        </button>

        <button
          onClick={onOpenSettings}
          className="hidden xl:flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-slate-900/60 text-slate-200 border border-slate-700/60 hover:text-white hover:border-sky-400/50 transition-colors cursor-pointer text-xs max-w-[140px]"
          title={`Origin: ${home.city}, ${home.country}${home.isp ? ` (${home.isp})` : ''} — Click to auto-detect or pick anywhere on Earth`}
        >
          <MapPin className="w-3.5 h-3.5 text-sky-400 shrink-0" />
          <span className="truncate">
            {countryFlag(home.country_code)} {home.city}
          </span>
          {home.auto_detect && (
            <span className="text-[9px] uppercase font-semibold px-1 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-400/35 shrink-0">
              Auto
            </span>
          )}
        </button>

        <button
          onClick={onOpenSettings}
          className="p-1.5 rounded-xl bg-slate-900/60 text-slate-300 border border-slate-700/60 hover:text-white hover:border-slate-500/70 transition-colors cursor-pointer"
          title="Origin Location & Engine Diagnostics"
        >
          <Settings2 className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
}
