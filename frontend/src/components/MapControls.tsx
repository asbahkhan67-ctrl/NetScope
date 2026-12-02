import { useState } from 'react';
import {
  Activity,
  Cable,
  Compass,
  GitBranch,
  Globe2,
  Layers,
  Map as MapIcon,
  Minus,
  Orbit,
  Plus,
  RadioTower,
  RotateCw,
  Sparkles,
  Waves,
  X,
} from 'lucide-react';
import type {
  BaseMapStyle,
  ConnectionFlow,
  GroundStation,
  ProjectionMode,
  RouteMode,
  SelectedCable,
} from '../types/network';
import { countryFlag } from '../utils/format';

interface MapControlsProps {
  baseStyle: BaseMapStyle;
  projection: ProjectionMode;
  routeMode: RouteMode;
  showCables: boolean;
  showGroundStations: boolean;
  showSatellites: boolean;
  showPulses: boolean;
  autoRotate: boolean;
  drawerOpen: boolean;
  cableCount: number;
  groundStationCount: number;
  satelliteCount: number;
  overheadSatelliteCount: number;
  selectedCable: SelectedCable | null;
  selectedGroundStation: GroundStation | null;
  flowsAtGroundStation: ConnectionFlow[];
  transportBreakdown: {
    terrestrial: number;
    subsea: number;
    satellite: number;
    traced: number;
  };
  onBaseStyleChange: (s: BaseMapStyle) => void;
  onRouteModeChange: (m: RouteMode) => void;
  onProjectionToggle: () => void;
  onToggleCables: () => void;
  onToggleGroundStations: () => void;
  onToggleSatellites: () => void;
  onTogglePulses: () => void;
  onToggleAutoRotate: () => void;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onResetHome: () => void;
  onClearCable: () => void;
  onClearGroundStation: () => void;
  onSelectFlow: (flow: ConnectionFlow) => void;
}

const MAP_STYLES: { id: BaseMapStyle; label: string; desc: string; swatch: string }[] = [
  {
    id: 'live',
    label: 'Live Day & Night',
    desc: 'Real-time Sun daylight + NASA night lights',
    swatch: 'from-sky-400 via-amber-400/75 to-[#020617]',
  },
  {
    id: 'satellite',
    label: 'Satellite Hybrid',
    desc: 'Real Earth imagery + labels',
    swatch: 'from-emerald-900 via-sky-900 to-slate-900',
  },
  {
    id: 'dark',
    label: 'Night Earth',
    desc: 'NASA Black Marble lights + dark atlas',
    swatch: 'from-[#020617] via-amber-500/40 to-indigo-950',
  },
  {
    id: 'terrain',
    label: 'Daylight Atlas',
    desc: 'Clean cartographic streets',
    swatch: 'from-amber-100 via-sky-200 to-emerald-100',
  },
];

export function MapControls({
  baseStyle,
  projection,
  routeMode,
  showCables,
  showGroundStations,
  showSatellites,
  showPulses,
  autoRotate,
  drawerOpen,
  cableCount,
  groundStationCount,
  satelliteCount,
  overheadSatelliteCount,
  selectedCable,
  selectedGroundStation,
  flowsAtGroundStation,
  transportBreakdown,
  onBaseStyleChange,
  onRouteModeChange,
  onProjectionToggle,
  onToggleCables,
  onToggleGroundStations,
  onToggleSatellites,
  onTogglePulses,
  onToggleAutoRotate,
  onZoomIn,
  onZoomOut,
  onResetHome,
  onClearCable,
  onClearGroundStation,
  onSelectFlow,
}: MapControlsProps) {
  const [styleMenuOpen, setStyleMenuOpen] = useState(false);

  return (
    <>
      {/* Bottom-Left: Ground Station Card + Path Mode Switcher + Semantic Legend */}
      <div className="fixed bottom-[74px] left-3 2xl:bottom-4 z-20 flex flex-col gap-2 items-start pointer-events-none">
        {selectedGroundStation && (
          <div className="pointer-events-auto hud-glass rounded-2xl p-3 w-[340px] max-w-[90vw] space-y-2 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider font-semibold text-amber-300">
                  <RadioTower className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    {selectedGroundStation.station_type === 'cls'
                      ? 'Submarine Cable Landing Station'
                      : selectedGroundStation.station_type === 'ixp'
                        ? 'Internet Exchange Hub (IXP)'
                        : 'Satellite Earth Teleport'}
                  </span>
                </div>
                <div className="font-display font-semibold text-white text-sm mt-0.5">
                  {selectedGroundStation.name}
                </div>
                <div className="text-[11px] text-slate-300">
                  {countryFlag(selectedGroundStation.country_code)} {selectedGroundStation.city},{' '}
                  {selectedGroundStation.country} · {selectedGroundStation.operator}
                </div>
              </div>
              <button
                onClick={onClearGroundStation}
                className="p-1 text-slate-400 hover:text-white cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <p className="text-[11px] text-slate-400 leading-relaxed">
              {selectedGroundStation.description}
            </p>

            {selectedGroundStation.cables.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {selectedGroundStation.cables.slice(0, 7).map((c) => (
                  <span
                    key={c}
                    className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-400/30 text-[10px] text-cyan-200"
                  >
                    {c}
                  </span>
                ))}
              </div>
            )}

            <div className="pt-1.5 border-t border-slate-800 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                Your Active Flows Through This Station ({flowsAtGroundStation.length})
              </div>
              {flowsAtGroundStation.length === 0 ? (
                <div className="text-[11px] text-slate-500">
                  No active connections transiting this station right now.
                </div>
              ) : (
                <div className="max-h-28 overflow-y-auto space-y-1 pr-0.5">
                  {flowsAtGroundStation.slice(0, 8).map((f) => (
                    <button
                      key={f.flow_id}
                      onClick={() => onSelectFlow(f)}
                      className="w-full text-left px-2 py-1 rounded-lg bg-slate-900/75 hover:bg-sky-500/20 border border-slate-800 flex items-center justify-between gap-2 text-[11px] cursor-pointer"
                    >
                      <span className="text-sky-300 font-medium truncate">{f.app_name}</span>
                      <span className="text-slate-300 truncate max-w-[155px]">
                        {f.domain || f.remote_ip}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {selectedCable && (
          <div className="pointer-events-auto hud-glass rounded-xl px-3 py-2 flex items-center gap-2.5 text-xs">
            <Cable className="w-4 h-4 text-cyan-300 shrink-0" />
            <div>
              <div className="text-[10px] uppercase tracking-wider text-cyan-400 font-semibold">
                Submarine Fiber Cable
              </div>
              <div className="font-semibold text-white">{selectedCable.name}</div>
            </div>
            <button
              onClick={onClearCable}
              className="p-1 text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Live Measured Transport Breakdown Pill */}
        {routeMode === 'auto' && (
          <div
            className="pointer-events-auto hud-glass-subtle rounded-xl px-2.5 py-1 flex items-center gap-2 text-[10px] text-slate-300"
            title="Real-time measured physical transport per active connection"
          >
            <span className="flex items-center gap-1 text-emerald-300 font-semibold">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Live Transport:
            </span>
            <span className="font-mono-tech text-amber-200">{transportBreakdown.terrestrial} Land</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono-tech text-cyan-200">{transportBreakdown.subsea} Subsea</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono-tech text-violet-300">{transportBreakdown.satellite} Sat</span>
            {transportBreakdown.traced > 0 && (
              <>
                <span className="text-slate-600">·</span>
                <span className="font-mono-tech text-emerald-300">
                  {transportBreakdown.traced} Hop-Traced
                </span>
              </>
            )}
          </div>
        )}

        {/* Prominent 4-Way Data Routing Mode Switcher (Live Auto Real / Subsea / LEO Sim / Direct Arcs) */}
        <div
          className="pointer-events-auto hud-glass rounded-xl p-1 flex items-center gap-0.5 text-[11px]"
          title="Live Auto detects each connection's real physical path (Land Fiber vs Subsea Cable + Measured Hops vs Satellite). Other tabs offer comparison views."
        >
          {(
            [
              {
                id: 'auto',
                label: 'Live Auto',
                icon: Activity,
                activeCls: 'bg-emerald-500/25 text-emerald-200 border-emerald-400/50',
              },
              {
                id: 'subsea',
                label: 'Subsea',
                icon: Waves,
                activeCls: 'bg-cyan-500/25 text-cyan-200 border-cyan-400/45',
              },
              {
                id: 'satellite',
                label: 'LEO Sat (Sim)',
                icon: Orbit,
                activeCls: 'bg-violet-500/25 text-violet-200 border-violet-400/45',
              },
              {
                id: 'arcs',
                label: 'Direct Arcs',
                icon: GitBranch,
                activeCls: 'bg-sky-500/25 text-sky-200 border-sky-400/45',
              },
            ] as const
          ).map((mode) => {
            const Icon = mode.icon;
            const active = routeMode === mode.id;
            return (
              <button
                key={mode.id}
                onClick={() => onRouteModeChange(mode.id)}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg font-medium transition-all cursor-pointer border ${
                  active
                    ? `${mode.activeCls} shadow-sm`
                    : 'text-slate-400 hover:text-slate-200 border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{mode.label}</span>
              </button>
            );
          })}
        </div>

        <div className="pointer-events-auto hud-glass-subtle rounded-xl px-2.5 py-1.5 hidden sm:flex items-center gap-2.5 text-[11px] text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_#10b981]" />
            Normal
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-sky-400 shadow-[0_0_8px_#38bdf8]" />
            CDN
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-rose-500 shadow-[0_0_8px_#f43f5e]" />
            Tracker
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-amber-400 shadow-[0_0_8px_#f59e0b]" />
            Trace
          </span>
          {showCables && (
            <span className="flex items-center gap-1.5 pl-2 border-l border-slate-700/70 text-cyan-300">
              <span className="w-2.5 h-0.5 bg-cyan-400 rounded-full" />
              Cables ({cableCount})
            </span>
          )}
          {showGroundStations && groundStationCount > 0 && (
            <span
              className="flex items-center gap-1.5 pl-2 border-l border-slate-700/70 text-amber-300"
              title="Cyan: Submarine Cable Landing Stations (CLS) · Green: Internet Exchanges (IXP) · Violet: Satellite Teleports · Amber ring: Active transit"
            >
              <RadioTower className="w-3 h-3" />
              Stations ({groundStationCount})
            </span>
          )}
          {(showSatellites || routeMode === 'satellite') && (
            <span
              className="flex items-center gap-1.5 pl-2 border-l border-slate-700/70 text-violet-300"
              title="Yellow: ISS/Tiangong · Violet: Starlink LEO · Sky: OneWeb · Orange: GEO Comms · Green: GPS"
            >
              <span className="w-2 h-2 rounded-full bg-violet-400 shadow-[0_0_8px_#a78bfa]" />
              Sats ({satelliteCount}{overheadSatelliteCount > 0 ? ` · ${overheadSatelliteCount} overhead` : ''})
              <span className="hidden xl:inline-flex items-center gap-1 text-[10px] text-slate-400 ml-0.5">
                <span className="w-1.5 h-1.5 rounded-full bg-yellow-400" />ISS
                <span className="w-1.5 h-1.5 rounded-full bg-violet-400 ml-0.5" />Starlink
                <span className="w-1.5 h-1.5 rounded-full bg-orange-400 ml-0.5" />GEO
              </span>
            </span>
          )}
        </div>
      </div>

      {/* Bottom-Right Zoom Earth-Style Floating Control Stack — glides left & clears bottom bar cleanly when Inspector Drawer opens */}
      <div
        className={`fixed z-30 flex flex-col items-end gap-2 transition-all duration-300 ${
          drawerOpen ? 'right-[408px] bottom-[74px] xl:bottom-4' : 'right-3 bottom-4'
        }`}
      >
        {styleMenuOpen && (
          <div className="hud-glass rounded-2xl p-2 w-56 space-y-1 mb-1">
            <div className="px-2 py-1 text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
              Map Imagery Layer
            </div>
            {MAP_STYLES.map((st) => (
              <button
                key={st.id}
                onClick={() => {
                  onBaseStyleChange(st.id);
                  setStyleMenuOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 p-2 rounded-xl text-left transition-colors cursor-pointer ${
                  baseStyle === st.id
                    ? 'bg-sky-500/25 border border-sky-400/45 text-white'
                    : 'hover:bg-slate-800/70 border border-transparent text-slate-300'
                }`}
              >
                <div
                  className={`w-8 h-8 rounded-lg bg-gradient-to-br ${st.swatch} border border-white/15 shrink-0`}
                />
                <div className="min-w-0">
                  <div className="text-xs font-semibold">{st.label}</div>
                  <div className="text-[10px] text-slate-400 truncate">{st.desc}</div>
                </div>
              </button>
            ))}
          </div>
        )}

        <div className="hud-glass rounded-2xl p-1.5 flex flex-col gap-1">
          <button
            onClick={() => setStyleMenuOpen((v) => !v)}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              styleMenuOpen
                ? 'bg-sky-500/30 text-sky-200'
                : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Switch Map Layer (Live Day & Night / Satellite / Night / Daylight)"
          >
            <Layers className="w-4 h-4" />
          </button>

          <button
            onClick={onToggleCables}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              showCables
                ? 'bg-cyan-500/25 text-cyan-300'
                : 'text-slate-400 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Toggle TeleGeography Undersea Internet Cables"
          >
            <Cable className="w-4 h-4" />
          </button>

          <button
            onClick={onToggleGroundStations}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              showGroundStations
                ? 'bg-amber-500/25 text-amber-300'
                : 'text-slate-400 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Toggle Physical Ground Stations (Submarine Landing Stations, IXPs & Satellite Teleports)"
          >
            <RadioTower className="w-4 h-4" />
          </button>

          <button
            onClick={onToggleSatellites}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              showSatellites || routeMode === 'satellite'
                ? 'bg-violet-500/25 text-violet-300'
                : 'text-slate-400 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Toggle Live Orbital Satellites (Starlink, OneWeb, ISS, GEO, GPS)"
          >
            <Orbit className="w-4 h-4" />
          </button>

          <button
            onClick={onTogglePulses}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              showPulses
                ? 'bg-emerald-500/25 text-emerald-300'
                : 'text-slate-400 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Toggle Animated Packet Flow Pulses"
          >
            <Sparkles className="w-4 h-4" />
          </button>

          <button
            onClick={onProjectionToggle}
            className="p-2 rounded-xl text-slate-300 hover:bg-slate-800/80 hover:text-white transition-colors cursor-pointer"
            title={projection === 'globe' ? 'Switch to 2D Flat Map' : 'Switch to 3D Globe'}
          >
            {projection === 'globe' ? (
              <MapIcon className="w-4 h-4" />
            ) : (
              <Globe2 className="w-4 h-4 text-sky-300" />
            )}
          </button>

          <button
            onClick={onToggleAutoRotate}
            className={`p-2 rounded-xl transition-colors cursor-pointer ${
              autoRotate
                ? 'bg-sky-500/25 text-sky-300'
                : 'text-slate-400 hover:bg-slate-800/80 hover:text-white'
            }`}
            title="Toggle Gentle Orbital Auto-Rotation"
          >
            <RotateCw className={`w-4 h-4 ${autoRotate ? 'animate-spin' : ''}`} style={{ animationDuration: '8s' }} />
          </button>

          <div className="my-0.5 border-t border-slate-700/70" />

          <button
            onClick={onResetHome}
            className="p-2 rounded-xl text-slate-300 hover:bg-slate-800/80 hover:text-white transition-colors cursor-pointer"
            title="Recenter Globe on Your Location"
          >
            <Compass className="w-4 h-4" />
          </button>

          <button
            onClick={onZoomIn}
            className="p-2 rounded-xl text-slate-300 hover:bg-slate-800/80 hover:text-white transition-colors cursor-pointer"
            title="Zoom In"
          >
            <Plus className="w-4 h-4" />
          </button>

          <button
            onClick={onZoomOut}
            className="p-2 rounded-xl text-slate-300 hover:bg-slate-800/80 hover:text-white transition-colors cursor-pointer"
            title="Zoom Out"
          >
            <Minus className="w-4 h-4" />
          </button>
        </div>
      </div>
    </>
  );
}
