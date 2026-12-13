import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';
import * as maplibregl from 'maplibre-gl';
import type {
  BaseMapStyle,
  CableRouteInfo,
  CablesPayload,
  ConnectionFlow,
  GroundStation,
  HomeLocation,
  LiveSatellite,
  ProjectionMode,
  RouteMode,
  SatelliteRouteInfo,
  SatellitesSnapshot,
  SelectedCable,
  TracerouteHop,
  TracerouteResult,
} from '../types/network';
import {
  buildGeodesicPoints,
  densifyPolyline,
  sampleArcComet2D,
  splitAntimeridian,
  spreadDuplicateCoord,
  type Coord2D,
} from '../utils/geo';
import {
  cableRouteKey,
  resolveCableRouteWithFallback,
  satelliteRouteKey,
} from '../hooks/useCableRoutes';
import { categoryBadgeStyle, countryFlag, formatBps, formatDistance } from '../utils/format';

export interface ClusteredHopPin {
  label: string;
  hops: TracerouteHop[];
  primaryHop: TracerouteHop;
  lat: number;
  lng: number;
  isTarget: boolean;
}

/**
 * Group co-located traceroute hops within ~0.15 deg (~15 km) so earlier TTLs (e.g. 1-5 in
 * origin city or 6-8 in Karachi) remain visible as a clean pill badge (`1-5`, `6-8`) instead
 * of being buried under the final pin at those coordinates.
 */
export function clusterTracerouteHops(
  hops: TracerouteHop[],
  targetIp?: string,
): ClusteredHopPin[] {
  const clusters: ClusteredHopPin[] = [];
  for (const hop of hops) {
    if (hop.is_timeout || hop.lat === null || hop.lng === null) continue;
    const isTarget = Boolean(targetIp && hop.ip === targetIp);
    const hit = clusters.find(
      (c) => Math.abs(c.lat - hop.lat!) < 0.15 && Math.abs(c.lng - hop.lng!) < 0.15,
    );
    if (hit) {
      hit.hops.push(hop);
      hit.primaryHop = hop;
      if (isTarget) hit.isTarget = true;
    } else {
      clusters.push({
        label: String(hop.ttl),
        hops: [hop],
        primaryHop: hop,
        lat: hop.lat,
        lng: hop.lng,
        isTarget,
      });
    }
  }
  for (const c of clusters) {
    if (c.hops.length === 1) {
      c.label = String(c.hops[0].ttl);
    } else {
      const first = c.hops[0].ttl;
      const last = c.hops[c.hops.length - 1].ttl;
      c.label = first === last ? String(first) : `${first}-${last}`;
    }
  }
  return clusters;
}

/** Build a geodesic polygon circle (in meters) around origin for the accuracy halo ring. */
export function buildAccuracyCircleGeoJSON(
  lat: number,
  lng: number,
  accuracyM: number | null | undefined,
): GeoJSON.FeatureCollection {
  if (!accuracyM || !Number.isFinite(accuracyM) || accuracyM <= 0) {
    return { type: 'FeatureCollection', features: [] };
  }
  const radiusKm = Math.max(0.08, Math.min(80, accuracyM / 1000));
  const steps = 48;
  const ring: [number, number][] = [];
  const latRad = (lat * Math.PI) / 180;
  const dLat = radiusKm / 111.32;
  const dLng = radiusKm / (111.32 * Math.max(0.15, Math.cos(latRad)));
  for (let i = 0; i <= steps; i++) {
    const theta = (i / steps) * 2 * Math.PI;
    ring.push([lng + dLng * Math.cos(theta), lat + dLat * Math.sin(theta)]);
  }
  const color = accuracyM <= 500 ? '#10b981' : accuracyM <= 5000 ? '#38bdf8' : '#f59e0b';
  return {
    type: 'FeatureCollection',
    features: [
      {
        type: 'Feature',
        properties: { color, accuracy_m: accuracyM },
        geometry: { type: 'Polygon', coordinates: [ring] },
      },
    ],
  };
}
import { buildSolarTerminatorGeoJSON, registerLiveSolarProtocol } from '../utils/solarEarth';
import maplibreWorkerUrl from 'maplibre-gl/dist/maplibre-gl-worker.mjs?url';

// Point MapLibre GL JS v6 at its Vite-bundled worker matching the exact installed maplibre-gl package
maplibregl.setWorkerUrl(maplibreWorkerUrl);
registerLiveSolarProtocol(maplibregl);

export interface GlobeCanvasHandle {
  flyTo: (lng: number, lat: number, zoom?: number, pitch?: number) => void;
  zoomIn: () => void;
  zoomOut: () => void;
  resetHome: () => void;
}

interface GlobeCanvasProps {
  home: HomeLocation;
  flows: ConnectionFlow[];
  selectedFlowId: string | null;
  activeTrace: TracerouteResult | null;
  cables: CablesPayload | null;
  groundStations: GroundStation[];
  cableRoutes: Map<string, CableRouteInfo>;
  satelliteRoutes: Map<string, SatelliteRouteInfo>;
  satellites: SatellitesSnapshot | null;
  routeMode: RouteMode;
  selectedCableId: string | null;
  selectedGroundStationId: string | null;
  baseStyle: BaseMapStyle;
  projection: ProjectionMode;
  showCables: boolean;
  showGroundStations: boolean;
  showSatellites: boolean;
  showPulses: boolean;
  autoRotate: boolean;
  pickingHome: boolean;
  onSelectFlow: (flow: ConnectionFlow) => void;
  onSelectCable: (cable: SelectedCable | null) => void;
  onSelectGroundStation: (station: GroundStation | null) => void;
  onSelectHop: (hop: TracerouteHop) => void;
  onPickHomeLocation: (lat: number, lng: number) => void;
  onCancelPickHome: () => void;
  onUserInteract?: () => void;
}

interface PrecomputedArc {
  flow: ConnectionFlow;
  arcPoints: Coord2D[];
  arcSegments: Coord2D[][];
  subseaSegments: Coord2D[][];
  terrestrialSegments: Coord2D[][];
  satSegments: Coord2D[][];
  pulsePath: Coord2D[];
  cableRoute: CableRouteInfo | null;
  satRoute: SatelliteRouteInfo | null;
  targetCoord: Coord2D;
  hex: string;
  speed: number;
  phase: number;
}

interface HoverCardState {
  x: number;
  y: number;
  kind: 'flow' | 'cable' | 'hop' | 'home' | 'satellite' | 'ground_station';
  flow?: ConnectionFlow;
  cableRoute?: CableRouteInfo | null;
  satRoute?: SatelliteRouteInfo | null;
  cableName?: string;
  hop?: TracerouteHop;
  satellite?: LiveSatellite;
  groundStation?: GroundStation;
  stationFlowCount?: number;
}

interface ContextMenuState {
  x: number;
  y: number;
  lat: number;
  lng: number;
}

const EMPTY_FC: GeoJSON.FeatureCollection = { type: 'FeatureCollection', features: [] };

function categoryHex(cat: ConnectionFlow['category']): string {
  if (cat === 'tracker') return '#f43f5e';
  if (cat === 'cdn') return '#38bdf8';
  return '#10b981';
}

function constellationHex(c: string): string {
  if (c === 'station') return '#facc15';
  if (c === 'starlink') return '#a78bfa';
  if (c === 'oneweb') return '#38bdf8';
  if (c === 'geo') return '#fb923c';
  if (c === 'gps') return '#34d399';
  return '#cbd5e1';
}

function stationTypeHex(t: GroundStation['station_type']): string {
  if (t === 'cls') return '#22d3ee';       // Submarine Cable Landing Station
  if (t === 'ixp') return '#34d399';       // Internet Exchange Hub
  return '#c084fc';                         // Satellite Earth Teleport
}

function stationTypeLabel(t: GroundStation['station_type']): string {
  if (t === 'cls') return 'Submarine Cable Landing Station';
  if (t === 'ixp') return 'Internet Exchange Hub (IXP)';
  return 'Satellite Earth Teleport';
}

function buildUnifiedGlobeStyle(): maplibregl.StyleSpecification {
  return {
    version: 8,
    name: 'NetScope Zoom Earth Unified',
    projection: { type: 'globe' },
    sky: {
      'sky-color': '#040a18',
      'horizon-color': '#2563eb',
      'sky-horizon-blend': 0.5,
      'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 1, 7, 0],
    },
    sources: {
      // Real-Time Astronomical Live Day/Night Composite (Esri Daylight + Golden Twilight + NASA Black Marble)
      'live-solar-earth': {
        type: 'raster',
        tiles: ['live-earth://{z}/{x}/{y}'],
        tileSize: 256,
        maxzoom: 17,
        attribution: 'Live Solar · Esri & NASA VIIRS',
      },
      'src-solar-terminator': {
        type: 'geojson',
        data: buildSolarTerminatorGeoJSON(),
      },
      'esri-satellite': {
        type: 'raster',
        tiles: [
          'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
        ],
        tileSize: 256,
        maxzoom: 18,
        attribution: 'Imagery © Esri, Maxar, Earthstar Geographics',
      },
      'esri-labels': {
        type: 'raster',
        tiles: [
          'https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}',
        ],
        tileSize: 256,
        maxzoom: 16,
      },
      // High-Craft Zero-API-Key Night Earth Composite:
      // Esri Dark Gray Base (z9-16 dark streets) + NASA GIBS VIIRS Black Marble 500m (z0-8 glowing cities)
      // + Esri crisp labels (zero watermarks, zero API keys!)
      'esri-dark-base': {
        type: 'raster',
        tiles: [
          'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}',
        ],
        tileSize: 256,
        maxzoom: 16,
        attribution: 'Night Earth © NASA VIIRS Black Marble, Esri Dark Canvas',
      },
      'nasa-black-marble': {
        type: 'raster',
        tiles: [
          'https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/VIIRS_Black_Marble/default/2016-01-01/GoogleMapsCompatible_Level8/{z}/{y}/{x}.png',
        ],
        tileSize: 256,
        maxzoom: 8,
      },
      'esri-dark-labels': {
        type: 'raster',
        tiles: [
          'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}',
        ],
        tileSize: 256,
        maxzoom: 16,
      },
      'esri-topo': {
        type: 'raster',
        tiles: [
          'https://server.arcgisonline.com/ArcGIS/rest/services/World_Topo_Map/MapServer/tile/{z}/{y}/{x}',
        ],
        tileSize: 256,
        maxzoom: 18,
        attribution: 'Map © Esri World Topographic',
      },
      // Native GeoJSON Sources for 100% GPU Globe-Projected Overlays
      'src-cables': { type: 'geojson', data: EMPTY_FC },
      'src-landing-points': { type: 'geojson', data: EMPTY_FC },
      'src-terrestrial': { type: 'geojson', data: EMPTY_FC },
      'src-subsea-active': { type: 'geojson', data: EMPTY_FC },
      'src-sat-routes': { type: 'geojson', data: EMPTY_FC },
      'src-arcs': { type: 'geojson', data: EMPTY_FC },
      'src-sat-tracks': { type: 'geojson', data: EMPTY_FC },
      'src-satellites': { type: 'geojson', data: EMPTY_FC },
      'src-ground-stations': { type: 'geojson', data: EMPTY_FC },
      'src-flow-hops': { type: 'geojson', data: EMPTY_FC },
      'src-nodes': { type: 'geojson', data: EMPTY_FC },
      'src-pulse-tails': { type: 'geojson', data: EMPTY_FC },
      'src-pulse-heads': { type: 'geojson', data: EMPTY_FC },
      'src-trace-arcs': { type: 'geojson', data: EMPTY_FC },
      'src-trace-pulse': { type: 'geojson', data: EMPTY_FC },
      'src-home-accuracy': { type: 'geojson', data: EMPTY_FC },
    },
    layers: [
      {
        id: 'background-space',
        type: 'background',
        paint: { 'background-color': '#020612' },
      },
      // Base maps
      {
        id: 'layer-live-base',
        type: 'raster',
        source: 'live-solar-earth',
        layout: { visibility: 'visible' },
        paint: {
          'raster-brightness-max': 0.96,
          'raster-contrast': 0.08,
          'raster-saturation': 0.08,
        },
      },
      {
        id: 'layer-live-labels',
        type: 'raster',
        source: 'esri-labels',
        layout: { visibility: 'visible' },
        paint: { 'raster-opacity': 0.78 },
      },
      {
        id: 'solar-terminator-line',
        type: 'line',
        source: 'src-solar-terminator',
        layout: { visibility: 'visible', 'line-cap': 'round' },
        paint: {
          'line-color': '#fbbf24',
          'line-width': 1.4,
          'line-blur': 2.0,
          'line-opacity': 0.42,
        },
      },
      {
        id: 'layer-satellite-base',
        type: 'raster',
        source: 'esri-satellite',
        layout: { visibility: 'none' },
        paint: {
          'raster-brightness-max': 0.92,
          'raster-contrast': 0.1,
          'raster-saturation': 0.05,
        },
      },
      {
        id: 'layer-satellite-labels',
        type: 'raster',
        source: 'esri-labels',
        layout: { visibility: 'none' },
        paint: { 'raster-opacity': 0.85 },
      },
      // Upgraded Night Earth Stack: Deep Midnight Esri Canvas + NASA VIIRS Black Marble 500m City Lights + Crisp Labels
      {
        id: 'layer-dark-base',
        type: 'raster',
        source: 'esri-dark-base',
        layout: { visibility: 'none' },
        paint: {
          'raster-brightness-min': 0.0,
          'raster-brightness-max': 0.62,
          'raster-contrast': 0.25,
          'raster-saturation': -0.15,
        },
      },
      {
        id: 'layer-dark-citylights',
        type: 'raster',
        source: 'nasa-black-marble',
        layout: { visibility: 'none' },
        paint: {
          // Crisp 500m NASA Black Marble globe & regional city lights smoothly dissolving
          // into clean dark nocturnal street/highway detail when zoomed close (z8+)
          'raster-opacity': ['interpolate', ['linear'], ['zoom'], 0, 1.0, 6.8, 0.96, 8.6, 0.45, 10.4, 0],
          'raster-contrast': 0.14,
          'raster-saturation': 0.22,
          'raster-brightness-min': 0.0,
          'raster-brightness-max': 1.0,
        },
      },
      {
        id: 'layer-dark-borders',
        type: 'raster',
        source: 'esri-labels',
        layout: { visibility: 'none' },
        paint: {
          // Crisp white-outlined borders, countries & major cities over NASA Black Marble
          'raster-opacity': ['interpolate', ['linear'], ['zoom'], 0, 0.72, 7.5, 0.76, 9.2, 0.25, 10.8, 0],
        },
      },
      {
        id: 'layer-dark-labels',
        type: 'raster',
        source: 'esri-dark-labels',
        layout: { visibility: 'none' },
        paint: {
          // High-zoom dark-canvas city, district & road labels taking over seamlessly above z8
          'raster-opacity': ['interpolate', ['linear'], ['zoom'], 7.8, 0, 9.6, 0.92],
        },
      },
      {
        id: 'layer-terrain-base',
        type: 'raster',
        source: 'esri-topo',
        layout: { visibility: 'none' },
      },

      // 1. Background TeleGeography Global Undersea Cable Grid
      {
        id: 'cables-line',
        type: 'line',
        source: 'src-cables',
        layout: { 'line-cap': 'round', 'line-join': 'round', visibility: 'visible' },
        paint: {
          'line-color': ['case', ['boolean', ['get', 'selected'], false], '#67e8f9', '#0891b2'],
          'line-width': ['case', ['boolean', ['get', 'selected'], false], 3.2, 1.0],
          'line-opacity': ['case', ['boolean', ['get', 'selected'], false], 0.95, 0.34],
        },
      },
      {
        id: 'cables-hit',
        type: 'line',
        source: 'src-cables',
        layout: { visibility: 'visible' },
        paint: {
          'line-color': '#06b6d4',
          'line-width': 10,
          'line-opacity': 0.0,
        },
      },
      {
        id: 'cables-landing-dots',
        type: 'circle',
        source: 'src-landing-points',
        layout: { visibility: 'visible' },
        paint: {
          'circle-radius': ['interpolate', ['linear'], ['zoom'], 1, 1.4, 5, 3.0],
          'circle-color': '#22d3ee',
          'circle-opacity': 0.45,
        },
      },

      // 2. Physical Terrestrial Backhaul Legs (Dashed Fiber: Home -> Coastal Landing Station -> Target)
      {
        id: 'terrestrial-line',
        type: 'line',
        source: 'src-terrestrial',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['get', 'coreWidth'],
          'line-dasharray': [2.2, 1.8],
          'line-opacity': ['get', 'coreOpacity'],
        },
      },
      {
        id: 'terrestrial-hit',
        type: 'line',
        source: 'src-terrestrial',
        paint: { 'line-color': '#ffffff', 'line-width': 12, 'line-opacity': 0.0 },
      },

      // 3. Active Physical Subsea Cable Routes (Illuminated Real Ocean-Floor Fiber Paths!)
      {
        id: 'subsea-active-bloom',
        type: 'line',
        source: 'src-subsea-active',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['case', ['boolean', ['get', 'selected'], false], 12, 8.5],
          'line-blur': 6.5,
          'line-opacity': ['get', 'bloomOpacity'],
        },
      },
      {
        id: 'subsea-active-core',
        type: 'line',
        source: 'src-subsea-active',
        filter: ['!', ['boolean', ['get', 'estimated'], false]],
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['get', 'coreWidth'],
          'line-opacity': ['get', 'coreOpacity'],
        },
      },
      {
        id: 'subsea-active-estimated',
        type: 'line',
        source: 'src-subsea-active',
        filter: ['==', ['boolean', ['get', 'estimated'], false], true],
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['*', ['get', 'coreWidth'], 0.88],
          'line-dasharray': [2.6, 1.6],
          'line-opacity': ['*', ['get', 'coreOpacity'], 0.78],
        },
      },
      {
        id: 'home-accuracy-fill',
        type: 'fill',
        source: 'src-home-accuracy',
        paint: {
          'fill-color': ['get', 'color'],
          'fill-opacity': 0.14,
        },
      },
      {
        id: 'home-accuracy-ring',
        type: 'line',
        source: 'src-home-accuracy',
        paint: {
          'line-color': ['get', 'color'],
          'line-width': 1.6,
          'line-dasharray': [2.0, 1.5],
          'line-opacity': 0.65,
        },
      },
      {
        id: 'subsea-active-hit',
        type: 'line',
        source: 'src-subsea-active',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': '#ffffff',
          'line-width': 14,
          'line-opacity': 0.0,
        },
      },

      // 3b. Active LEO Satellite Relay Routes (Uplink -> Optical ISL -> Downlink!)
      {
        id: 'sat-routes-bloom',
        type: 'line',
        source: 'src-sat-routes',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['case', ['boolean', ['get', 'selected'], false], 12, 8.5],
          'line-blur': 6.5,
          'line-opacity': ['get', 'bloomOpacity'],
        },
      },
      {
        id: 'sat-routes-core',
        type: 'line',
        source: 'src-sat-routes',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['get', 'coreWidth'],
          'line-dasharray': [1.4, 0.9],
          'line-opacity': ['get', 'coreOpacity'],
        },
      },
      {
        id: 'sat-routes-hit',
        type: 'line',
        source: 'src-sat-routes',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': '#ffffff',
          'line-width': 14,
          'line-opacity': 0.0,
        },
      },

      // 4. Direct Logical Great-Circle Arcs (Active in 'arcs' and subtle in 'hybrid')
      {
        id: 'arcs-bloom',
        type: 'line',
        source: 'src-arcs',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['case', ['boolean', ['get', 'selected'], false], 12, 8.5],
          'line-blur': 6.5,
          'line-opacity': ['get', 'bloomOpacity'],
        },
      },
      {
        id: 'arcs-core',
        type: 'line',
        source: 'src-arcs',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': ['get', 'coreWidth'],
          'line-opacity': ['get', 'coreOpacity'],
        },
      },
      {
        id: 'arcs-hit',
        type: 'line',
        source: 'src-arcs',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': '#ffffff',
          'line-width': 14,
          'line-opacity': 0.0,
        },
      },

      // 5. Live 60 FPS Animated Directional Data Pulses (Flows along Subsea Cables OR Direct Arcs!)
      {
        id: 'pulses-tail',
        type: 'line',
        source: 'src-pulse-tails',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': ['get', 'color'],
          'line-width': 4.4,
          'line-blur': 1.2,
          'line-opacity': 0.94,
        },
      },
      {
        id: 'pulses-head',
        type: 'circle',
        source: 'src-pulse-heads',
        paint: {
          'circle-radius': ['get', 'radius'],
          'circle-color': '#ffffff',
          'circle-stroke-width': 2,
          'circle-stroke-color': ['get', 'color'],
          'circle-blur': 0.15,
        },
      },

      // 6. Remote Server Endpoint Beacons
      {
        id: 'nodes-halo',
        type: 'circle',
        source: 'src-nodes',
        paint: {
          'circle-radius': ['case', ['boolean', ['get', 'selected'], false], 13, 9],
          'circle-color': ['get', 'color'],
          'circle-blur': 0.7,
          'circle-opacity': ['get', 'haloOpacity'],
        },
      },
      {
        id: 'nodes-core',
        type: 'circle',
        source: 'src-nodes',
        paint: {
          'circle-radius': ['case', ['boolean', ['get', 'selected'], false], 6, 4.2],
          'circle-color': ['get', 'color'],
          'circle-stroke-width': 1.5,
          'circle-stroke-color': '#ffffff',
          'circle-opacity': ['get', 'coreOpacity'],
        },
      },

      // 6b. Live Orbital Satellites (Starlink LEO, OneWeb, ISS/Tiangong, GEO Comms, GPS)
      {
        id: 'sat-tracks-line',
        type: 'line',
        source: 'src-sat-tracks',
        layout: { 'line-cap': 'round', 'line-join': 'round', visibility: 'none' },
        paint: {
          'line-color': '#facc15',
          'line-width': 1.2,
          'line-dasharray': [3, 3],
          'line-opacity': 0.48,
        },
      },
      {
        id: 'satellites-halo',
        type: 'circle',
        source: 'src-satellites',
        layout: { visibility: 'none' },
        paint: {
          'circle-radius': [
            'case',
            ['==', ['get', 'constellation'], 'station'],
            13,
            ['boolean', ['get', 'overhead'], false],
            10,
            6.5,
          ],
          'circle-color': ['get', 'color'],
          'circle-blur': 0.85,
          'circle-opacity': ['case', ['boolean', ['get', 'overhead'], false], 0.65, 0.32],
        },
      },
      {
        id: 'satellites-core',
        type: 'circle',
        source: 'src-satellites',
        layout: { visibility: 'none' },
        paint: {
          'circle-radius': [
            'case',
            ['==', ['get', 'constellation'], 'station'],
            4.8,
            ['boolean', ['get', 'overhead'], false],
            3.6,
            2.6,
          ],
          'circle-color': ['get', 'color'],
          'circle-stroke-width': 1.2,
          'circle-stroke-color': '#ffffff',
          'circle-opacity': 0.95,
        },
      },
      {
        id: 'satellites-hit',
        type: 'circle',
        source: 'src-satellites',
        layout: { visibility: 'none' },
        paint: {
          'circle-radius': 10,
          'circle-color': '#ffffff',
          'circle-opacity': 0.0,
        },
      },

      // 6c. Physical Ground Stations Layer (Submarine CLS, Internet Exchanges, Satellite Teleports)
      {
        id: 'ground-stations-halo',
        type: 'circle',
        source: 'src-ground-stations',
        layout: { visibility: 'visible' },
        paint: {
          'circle-radius': [
            'case',
            ['boolean', ['get', 'selected'], false],
            15,
            ['>', ['get', 'activeFlows'], 0],
            12,
            7,
          ],
          'circle-color': [
            'case',
            ['boolean', ['get', 'selected'], false],
            '#fde047',
            ['>', ['get', 'activeFlows'], 0],
            '#fbbf24',
            ['get', 'color'],
          ],
          'circle-blur': 0.75,
          'circle-opacity': ['case', ['>', ['get', 'activeFlows'], 0], 0.65, 0.3],
        },
      },
      {
        id: 'ground-stations-core',
        type: 'circle',
        source: 'src-ground-stations',
        layout: { visibility: 'visible' },
        paint: {
          'circle-radius': [
            'case',
            ['boolean', ['get', 'selected'], false],
            6.5,
            ['>', ['get', 'activeFlows'], 0],
            5.2,
            3.6,
          ],
          'circle-color': ['get', 'color'],
          'circle-stroke-width': ['case', ['>', ['get', 'activeFlows'], 0], 2.0, 1.3],
          'circle-stroke-color': [
            'case',
            ['boolean', ['get', 'selected'], false],
            '#fde047',
            ['>', ['get', 'activeFlows'], 0],
            '#fef08a',
            '#ffffff',
          ],
          'circle-opacity': 0.95,
        },
      },
      {
        id: 'ground-stations-hit',
        type: 'circle',
        source: 'src-ground-stations',
        layout: { visibility: 'visible' },
        paint: {
          'circle-radius': 12,
          'circle-color': '#ffffff',
          'circle-opacity': 0.0,
        },
      },

      // 6c. Measured Intermediate Router Waypoint Dots (Live Auto-Traced Cities Along Flow Paths)
      {
        id: 'flow-hops-dot',
        type: 'circle',
        source: 'src-flow-hops',
        paint: {
          'circle-radius': ['case', ['boolean', ['get', 'selected'], false], 4.8, 2.7],
          'circle-color': ['case', ['boolean', ['get', 'selected'], false], '#fbbf24', '#f59e0b'],
          'circle-stroke-width': ['case', ['boolean', ['get', 'selected'], false], 1.8, 0.9],
          'circle-stroke-color': '#ffffff',
          'circle-opacity': ['case', ['boolean', ['get', 'selected'], false], 0.98, 0.65],
        },
      },

      // 7. Golden Amber Click-to-Traceroute Hop-by-Hop Route
      {
        id: 'trace-bloom',
        type: 'line',
        source: 'src-trace-arcs',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': '#f59e0b',
          'line-width': 13,
          'line-blur': 7,
          'line-opacity': 0.6,
        },
      },
      {
        id: 'trace-core',
        type: 'line',
        source: 'src-trace-arcs',
        layout: { 'line-cap': 'round', 'line-join': 'round' },
        paint: {
          'line-color': '#fde047',
          'line-width': 3.4,
          'line-opacity': 1.0,
        },
      },
      {
        id: 'trace-pulse',
        type: 'circle',
        source: 'src-trace-pulse',
        paint: {
          'circle-radius': 6,
          'circle-color': '#ffffff',
          'circle-stroke-width': 2.5,
          'circle-stroke-color': '#f59e0b',
        },
      },
    ],
  };
}

export const GlobeCanvas = forwardRef<GlobeCanvasHandle, GlobeCanvasProps>(
  function GlobeCanvas(
    {
      home,
      flows,
      selectedFlowId,
      activeTrace,
      cables,
      groundStations,
      cableRoutes,
      satelliteRoutes,
      satellites,
      routeMode,
      selectedCableId,
      selectedGroundStationId,
      baseStyle,
      projection,
      showCables,
      showGroundStations,
      showSatellites,
      showPulses,
      autoRotate,
      pickingHome,
      onSelectFlow,
      onSelectCable,
      onSelectGroundStation,
      onSelectHop,
      onPickHomeLocation,
      onCancelPickHome,
      onUserInteract,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const mapRef = useRef<maplibregl.Map | null>(null);
    const mapReadyRef = useRef(false);
    const animFrameRef = useRef<number | null>(null);
    const homeMarkerRef = useRef<maplibregl.Marker | null>(null);
    const hopMarkersRef = useRef<maplibregl.Marker[]>([]);

    const [hoverCard, setHoverCard] = useState<HoverCardState | null>(null);
    const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
    const [mapLoaded, setMapLoaded] = useState(false);

    const flowByIdRef = useRef<Map<string, ConnectionFlow>>(new Map());
    const routeByFlowIdRef = useRef<Map<string, CableRouteInfo | null>>(new Map());
    const lastCableRouteByFlowIdRef = useRef<Map<string, CableRouteInfo>>(new Map());
    const lastHomeSigRef = useRef<string>('');
    const satRouteByFlowIdRef = useRef<Map<string, SatelliteRouteInfo | null>>(new Map());
    const satByIdRef = useRef<Map<number, LiveSatellite>>(new Map());
    const stationByIdRef = useRef<Map<string, GroundStation>>(new Map());
    const stationFlowCountRef = useRef<Map<string, number>>(new Map());

    // Precompute Direct Arcs, Physical Submarine Cable Paths, AND Live LEO Satellite Relay Paths
    const precomputedArcs = useMemo<PrecomputedArc[]>(() => {
      const homeSig = `${home.lat.toFixed(2)},${home.lng.toFixed(2)},${(home.country || '').toLowerCase()}`;
      if (lastHomeSigRef.current !== homeSig) {
        lastCableRouteByFlowIdRef.current.clear();
        lastHomeSigRef.current = homeSig;
      }

      const cityGroups = new Map<string, ConnectionFlow[]>();
      for (const f of flows) {
        const key = `${f.lat.toFixed(2)},${f.lng.toFixed(2)}`;
        const arr = cityGroups.get(key) || [];
        arr.push(f);
        cityGroups.set(key, arr);
      }

      const flowLookup = new Map<string, ConnectionFlow>();
      const routeLookup = new Map<string, CableRouteInfo | null>();
      const satRouteLookup = new Map<string, SatelliteRouteInfo | null>();
      const result: PrecomputedArc[] = [];

      for (const f of flows) {
        flowLookup.set(f.flow_id, f);
        const key = `${f.lat.toFixed(2)},${f.lng.toFixed(2)}`;
        const siblings = cityGroups.get(key) || [f];
        const idx = siblings.findIndex((s) => s.flow_id === f.flow_id);
        const [jLat, jLng] = spreadDuplicateCoord(
          f.lat,
          f.lng,
          f.flow_id,
          Math.max(0, idx),
          siblings.length,
        );

        const arcPoints = buildGeodesicPoints(home.lng, home.lat, jLng, jLat, 52);
        const arcSegments = splitAntimeridian(arcPoints);

        const rKey = cableRouteKey(home, f);
        const sKey = satelliteRouteKey(home, f);
        const cRoute = resolveCableRouteWithFallback(
          cableRoutes,
          lastCableRouteByFlowIdRef.current,
          f.flow_id,
          rKey,
        );
        const sRoute = satelliteRoutes.get(sKey) ?? null;
        routeLookup.set(f.flow_id, cRoute);
        satRouteLookup.set(f.flow_id, sRoute);

        // Split every subsea & terrestrial polyline safely across the antimeridian
        const subseaSegments: Coord2D[][] = [];
        const terrestrialSegments: Coord2D[][] = [];
        if (cRoute) {
          for (const poly of cRoute.subsea_coords) {
            subseaSegments.push(...splitAntimeridian(poly as Coord2D[]));
          }
          for (const leg of cRoute.terrestrial_legs) {
            if (leg.length >= 2) {
              const p0 = leg[0];
              let p1 = leg[leg.length - 1];
              // Snap egress leg cleanly to jittered target beacon so zero gap exists
              if (Math.abs(p1[0] - f.lng) < 0.08 && Math.abs(p1[1] - f.lat) < 0.08) {
                p1 = [jLng, jLat];
              }
              const dense = buildGeodesicPoints(p0[0], p0[1], p1[0], p1[1], 18);
              terrestrialSegments.push(...splitAntimeridian(dense));
            }
          }
        }

        // Densify live LEO satellite relay legs (Home -> Sat1 -> [ISL] -> SatN -> Target)
        const satSegments: Coord2D[][] = [];
        const satDenseFull: Coord2D[] = [];
        if (sRoute && sRoute.full_path && sRoute.full_path.length >= 2) {
          const pts = sRoute.full_path;
          for (let i = 0; i < pts.length - 1; i++) {
            const p0 = pts[i];
            const p1 = i === pts.length - 2 ? ([jLng, jLat] as [number, number]) : pts[i + 1];
            const dense = buildGeodesicPoints(p0[0], p0[1], p1[0], p1[1], 22);
            satSegments.push(...splitAntimeridian(dense));
            for (const dpt of dense) {
              if (satDenseFull.length === 0 || i === 0 || dpt !== dense[0]) {
                satDenseFull.push(dpt);
              }
            }
          }
        }

        // Packets animate physically along the active transport path!
        const isSatFlow = routeMode === 'satellite' || f.transport_medium === 'satellite';
        let pulsePath: Coord2D[] = [];
        if (isSatFlow && satDenseFull.length >= 2) {
          pulsePath = satDenseFull;
        } else if (
          (routeMode === 'auto' || routeMode === 'subsea' || routeMode === 'hybrid') &&
          cRoute &&
          cRoute.full_path &&
          cRoute.full_path.length >= 2
        ) {
          pulsePath = densifyPolyline(cRoute.full_path as Coord2D[], [jLng, jLat]);
        } else if (routeMode === 'arcs' || routeMode === 'hybrid' || routeMode === 'auto') {
          pulsePath = arcPoints;
        }

        let h = 0;
        for (let i = 0; i < f.flow_id.length; i++) h = (h * 33 + f.flow_id.charCodeAt(i)) | 0;
        const throughput = (f.bps_in || 0) + (f.bps_out || 0);
        const speed =
          throughput < 40
            ? 0.085
            : 0.14 + Math.min(0.28, Math.log10(throughput + 100) * 0.048);

        result.push({
          flow: f,
          arcPoints,
          arcSegments,
          subseaSegments,
          terrestrialSegments,
          satSegments,
          pulsePath,
          cableRoute: cRoute,
          satRoute: sRoute,
          targetCoord: [jLng, jLat],
          hex: categoryHex(f.category),
          speed,
          phase: Math.abs(h % 1000) / 1000,
        });
      }

      flowByIdRef.current = flowLookup;
      routeByFlowIdRef.current = routeLookup;
      satRouteByFlowIdRef.current = satRouteLookup;
      return result;
    }, [flows, home, cableRoutes, satelliteRoutes, routeMode]);

    // Precompute Traceroute hop-by-hop segments
    const traceGeometry = useMemo(() => {
      if (!activeTrace || activeTrace.hops.length === 0) {
        return {
          paths: [] as Coord2D[][],
          geoHops: [] as TracerouteHop[],
        };
      }
      const geoHops = activeTrace.hops.filter(
        (h) => !h.is_timeout && h.lat !== null && h.lng !== null,
      );
      const paths: Coord2D[][] = [];
      let prevLng = home.lng;
      let prevLat = home.lat;
      for (const hop of geoHops) {
        const hLng = hop.lng as number;
        const hLat = hop.lat as number;
        if ((hLng - prevLng) ** 2 + (hLat - prevLat) ** 2 > 0.0004) {
          paths.push(buildGeodesicPoints(prevLng, prevLat, hLng, hLat, 36));
        }
        prevLng = hLng;
        prevLat = hLat;
      }
      return { paths, geoHops };
    }, [activeTrace, home.lat, home.lng]);

    const latestRef = useRef({
      precomputedArcs,
      selectedFlowId,
      activeTrace,
      traceGeometry,
      showPulses,
      autoRotate,
      pickingHome,
      onSelectFlow,
      onSelectCable,
      onSelectGroundStation,
      onSelectHop,
      onPickHomeLocation,
      onCancelPickHome,
      onUserInteract,
    });
    latestRef.current = {
      precomputedArcs,
      selectedFlowId,
      activeTrace,
      traceGeometry,
      showPulses,
      autoRotate,
      pickingHome,
      onSelectFlow,
      onSelectCable,
      onSelectGroundStation,
      onSelectHop,
      onPickHomeLocation,
      onCancelPickHome,
      onUserInteract,
    };

    useImperativeHandle(ref, () => ({
      flyTo: (lng: number, lat: number, zoom = 4.2, pitch = 24) => {
        mapRef.current?.flyTo({
          center: [lng, lat],
          zoom,
          pitch,
          duration: 1300,
          essential: true,
        });
      },
      zoomIn: () => mapRef.current?.zoomIn({ duration: 320 }),
      zoomOut: () => mapRef.current?.zoomOut({ duration: 320 }),
      resetHome: () => {
        mapRef.current?.flyTo({
          center: [
            Math.max(-180, Math.min(180, home.lng - 14)),
            Math.max(-55, Math.min(60, home.lat + 4)),
          ],
          zoom: 2.05,
          pitch: 12,
          bearing: 0,
          duration: 1350,
          essential: true,
        });
      },
    }));

    // 1. Initialize MapLibre GL JS v6 Globe once
    useEffect(() => {
      if (!containerRef.current || mapRef.current) return;

      const map = new maplibregl.Map({
        container: containerRef.current,
        style: buildUnifiedGlobeStyle(),
        center: [home.lng - 14, home.lat + 4],
        zoom: 2.05,
        minZoom: 0.9,
        maxZoom: 17.5,
        pitch: 12,
        bearing: 0,
        canvasContextAttributes: { antialias: true },
        attributionControl: {
          compact: true,
          customAttribution:
            '<a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>',
        },
      });
      mapRef.current = map;

      const handleGesture = () => {
        setContextMenu(null);
        latestRef.current.onUserInteract?.();
      };
      map.on('dragstart', handleGesture);
      map.on('wheel', handleGesture);
      map.on('touchstart', handleGesture);

      // Right-click anywhere on Earth to set Origin Location
      map.on('contextmenu', (e) => {
        e.preventDefault();
        setContextMenu({
          x: e.originalEvent.clientX,
          y: e.originalEvent.clientY,
          lat: e.lngLat.lat,
          lng: e.lngLat.lng,
        });
      });

      // General globe click: handle Pick-on-Globe mode or dismiss context menu
      map.on('click', (e) => {
        setContextMenu(null);
        if (latestRef.current.pickingHome) {
          latestRef.current.onPickHomeLocation(e.lngLat.lat, e.lngLat.lng);
        }
      });

      // Wire layers immediately on style.load (fires in ~50ms, no 5-second wait for remote raster tiles!)
      let handlersBound = false;
      const initStyleReady = () => {
        if (handlersBound) return;
        handlersBound = true;
        map.setProjection({ type: projection });
        mapReadyRef.current = true;
        setMapLoaded(true);

        const hoverFlowLayers = [
          'arcs-hit',
          'subsea-active-hit',
          'terrestrial-hit',
          'sat-routes-hit',
          'nodes-core',
        ];
        for (const lid of hoverFlowLayers) {
          map.on('mousemove', lid, (e) => {
            if (latestRef.current.pickingHome) return;
            const feat = e.features?.[0];
            const fid = feat?.properties?.flow_id;
            const flow = fid ? flowByIdRef.current.get(String(fid)) : undefined;
            if (flow) {
              map.getCanvas().style.cursor = 'pointer';
              setHoverCard({
                x: e.originalEvent.clientX,
                y: e.originalEvent.clientY,
                kind: 'flow',
                flow,
                cableRoute: routeByFlowIdRef.current.get(flow.flow_id) ?? null,
                satRoute: satRouteByFlowIdRef.current.get(flow.flow_id) ?? null,
              });
            }
          });
          map.on('mouseleave', lid, () => {
            if (!latestRef.current.pickingHome) map.getCanvas().style.cursor = '';
            setHoverCard((prev) => (prev?.kind === 'flow' ? null : prev));
          });
          map.on('click', lid, (e) => {
            if (latestRef.current.pickingHome) return;
            const feat = e.features?.[0];
            const fid = feat?.properties?.flow_id;
            const flow = fid ? flowByIdRef.current.get(String(fid)) : undefined;
            if (flow) {
              latestRef.current.onSelectFlow(flow);
            }
          });
        }

        // Live Orbital Satellite hover tooltip
        map.on('mousemove', 'satellites-hit', (e) => {
          if (latestRef.current.pickingHome) return;
          const nid = Number(e.features?.[0]?.properties?.norad_id || 0);
          const sat = satByIdRef.current.get(nid);
          if (sat) {
            map.getCanvas().style.cursor = 'pointer';
            setHoverCard({
              x: e.originalEvent.clientX,
              y: e.originalEvent.clientY,
              kind: 'satellite',
              satellite: sat,
            });
          }
        });
        map.on('mouseleave', 'satellites-hit', () => {
          if (!latestRef.current.pickingHome) map.getCanvas().style.cursor = '';
          setHoverCard((prev) => (prev?.kind === 'satellite' ? null : prev));
        });

        // Physical Ground Station hover & click
        map.on('mousemove', 'ground-stations-hit', (e) => {
          if (latestRef.current.pickingHome) return;
          const gid = String(e.features?.[0]?.properties?.id || '');
          const st = stationByIdRef.current.get(gid);
          if (st) {
            map.getCanvas().style.cursor = 'pointer';
            setHoverCard({
              x: e.originalEvent.clientX,
              y: e.originalEvent.clientY,
              kind: 'ground_station',
              groundStation: st,
              stationFlowCount: stationFlowCountRef.current.get(gid) || 0,
            });
          }
        });
        map.on('mouseleave', 'ground-stations-hit', () => {
          if (!latestRef.current.pickingHome) map.getCanvas().style.cursor = '';
          setHoverCard((prev) => (prev?.kind === 'ground_station' ? null : prev));
        });
        map.on('click', 'ground-stations-hit', (e) => {
          if (latestRef.current.pickingHome) return;
          const gid = String(e.features?.[0]?.properties?.id || '');
          const st = stationByIdRef.current.get(gid);
          if (st) {
            latestRef.current.onSelectGroundStation(st);
          }
        });

        // Background TeleGeography submarine cable hover & click
        map.on('mousemove', 'cables-hit', (e) => {
          if (latestRef.current.pickingHome) return;
          const flowHits = map.queryRenderedFeatures(e.point, {
            layers: [
              'ground-stations-hit',
              'subsea-active-hit',
              'sat-routes-hit',
              'arcs-hit',
              'nodes-core',
              'satellites-hit',
            ],
          });
          if (flowHits.length > 0) return;
          const props = e.features?.[0]?.properties;
          if (props) {
            map.getCanvas().style.cursor = 'pointer';
            setHoverCard({
              x: e.originalEvent.clientX,
              y: e.originalEvent.clientY,
              kind: 'cable',
              cableName: String(props.name || props.id || 'Submarine Cable'),
            });
          }
        });
        map.on('mouseleave', 'cables-hit', () => {
          if (!latestRef.current.pickingHome) map.getCanvas().style.cursor = '';
          setHoverCard((prev) => (prev?.kind === 'cable' ? null : prev));
        });
        map.on('click', 'cables-hit', (e) => {
          if (latestRef.current.pickingHome) return;
          const flowHits = map.queryRenderedFeatures(e.point, {
            layers: [
              'ground-stations-hit',
              'subsea-active-hit',
              'sat-routes-hit',
              'arcs-hit',
              'terrestrial-hit',
              'nodes-core',
            ],
          });
          if (flowHits.length > 0) return;
          const props = e.features?.[0]?.properties;
          if (props) {
            latestRef.current.onSelectCable({
              id: String(props.id || ''),
              name: String(props.name || props.id || 'Submarine Cable'),
            });
          }
        });
      };
      map.on('style.load', initStyleReady);
      map.on('load', initStyleReady);

      // Smooth GPU animation loop for moving bidirectional data comets (~30 FPS GeoJSON updates)
      let lastTs = performance.now();
      let accumPulse = 0;
      let elapsedSec = 0;

      const animate = (now: number) => {
        const dt = Math.min(0.1, (now - lastTs) / 1000);
        lastTs = now;
        elapsedSec += dt;
        accumPulse += dt;

        const st = latestRef.current;

        if (st.autoRotate && mapReadyRef.current && map.getZoom() < 3.6) {
          const c = map.getCenter();
          map.setCenter([c.lng + dt * 2.4, c.lat]);
        }

        if (mapReadyRef.current && accumPulse >= 0.038) {
          accumPulse = 0;
          const hasTrace = Boolean(st.activeTrace && st.activeTrace.hops.length > 0);

          const tailSrc = map.getSource('src-pulse-tails') as maplibregl.GeoJSONSource | undefined;
          const headSrc = map.getSource('src-pulse-heads') as maplibregl.GeoJSONSource | undefined;
          const tracePulseSrc = map.getSource('src-trace-pulse') as
            | maplibregl.GeoJSONSource
            | undefined;

          if (tailSrc && headSrc) {
            if (!st.showPulses || hasTrace || st.precomputedArcs.length === 0) {
              tailSrc.setData(EMPTY_FC);
              headSrc.setData(EMPTY_FC);
            } else {
              const tailFeats: GeoJSON.Feature[] = [];
              const headFeats: GeoJSON.Feature[] = [];

              for (const arc of st.precomputedArcs) {
                if (!arc.flow.is_active || arc.pulsePath.length < 2) continue;
                const isSel = arc.flow.flow_id === st.selectedFlowId;
                const col = isSel ? '#fde047' : arc.hex;

                // Outbound upload packet comet (Home -> Landing Station -> Subsea Cable -> Server)
                const tOut = (elapsedSec * arc.speed + arc.phase) % 1;
                const outComet = sampleArcComet2D(arc.pulsePath, tOut, 0.075, false);
                if (outComet.tailSegments.length > 0) {
                  tailFeats.push({
                    type: 'Feature',
                    properties: { color: col },
                    geometry: { type: 'MultiLineString', coordinates: outComet.tailSegments },
                  });
                }
                headFeats.push({
                  type: 'Feature',
                  properties: { color: col, radius: isSel ? 5.2 : 3.5 },
                  geometry: { type: 'Point', coordinates: outComet.head },
                });

                // Inbound download packet comet when live inbound data is flowing (or flow is selected)
                if (arc.flow.bps_in > 40 || isSel) {
                  const tIn = (elapsedSec * (arc.speed * 1.15) + arc.phase + 0.5) % 1;
                  const inComet = sampleArcComet2D(arc.pulsePath, tIn, 0.07, true);
                  if (inComet.tailSegments.length > 0) {
                    tailFeats.push({
                      type: 'Feature',
                      properties: { color: col },
                      geometry: { type: 'MultiLineString', coordinates: inComet.tailSegments },
                    });
                  }
                  headFeats.push({
                    type: 'Feature',
                    properties: { color: col, radius: isSel ? 4.5 : 2.9 },
                    geometry: { type: 'Point', coordinates: inComet.head },
                  });
                }
              }

              tailSrc.setData({ type: 'FeatureCollection', features: tailFeats });
              headSrc.setData({ type: 'FeatureCollection', features: headFeats });
            }
          }

          if (tracePulseSrc) {
            const segs = st.traceGeometry.paths;
            if (hasTrace && segs.length > 0) {
              const totalT = (elapsedSec * 0.75) % segs.length;
              const idx = Math.min(segs.length - 1, Math.floor(totalT));
              const localT = totalT - idx;
              const comet = sampleArcComet2D(segs[idx], localT, 0.15, false);
              tracePulseSrc.setData({
                type: 'FeatureCollection',
                features: [
                  {
                    type: 'Feature',
                    properties: {},
                    geometry: { type: 'Point', coordinates: comet.head },
                  },
                ],
              });
            } else {
              tracePulseSrc.setData(EMPTY_FC);
            }
          }
        }

        animFrameRef.current = requestAnimationFrame(animate);
      };
      animFrameRef.current = requestAnimationFrame(animate);

      return () => {
        if (animFrameRef.current) cancelAnimationFrame(animFrameRef.current);
        homeMarkerRef.current?.remove();
        for (const m of hopMarkersRef.current) m.remove();
        hopMarkersRef.current = [];
        mapReadyRef.current = false;
        map.remove();
        mapRef.current = null;
      };
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    // 2. Sync TeleGeography Submarine Cables GeoJSON source
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded || !cables) return;

      const cablesSrc = map.getSource('src-cables') as maplibregl.GeoJSONSource | undefined;
      const lpSrc = map.getSource('src-landing-points') as maplibregl.GeoJSONSource | undefined;

      if (cablesSrc && cables.cables?.features) {
        const enriched: GeoJSON.FeatureCollection = {
          type: 'FeatureCollection',
          features: cables.cables.features.map((f) => ({
            ...f,
            properties: {
              ...(f.properties || {}),
              selected: String(f.properties?.id || '') === selectedCableId,
            },
          })),
        };
        cablesSrc.setData(enriched);
      }
      if (lpSrc && cables.landing_points) {
        lpSrc.setData(cables.landing_points);
      }
    }, [mapLoaded, cables, selectedCableId]);

    // 3. Toggle Submarine Cable Layer Visibility
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;
      const vis = showCables ? 'visible' : 'none';
      for (const lid of ['cables-line', 'cables-hit', 'cables-landing-dots']) {
        if (map.getLayer(lid)) map.setLayoutProperty(lid, 'visibility', vis);
      }
    }, [mapLoaded, showCables]);

    // 3b. Sync Live Orbital Satellites & Space Station Ground Tracks
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const satsVisible = showSatellites || routeMode === 'satellite';
      const vis = satsVisible ? 'visible' : 'none';
      for (const lid of ['sat-tracks-line', 'satellites-halo', 'satellites-core', 'satellites-hit']) {
        if (map.getLayer(lid)) map.setLayoutProperty(lid, 'visibility', vis);
      }

      const satSrc = map.getSource('src-satellites') as maplibregl.GeoJSONSource | undefined;
      const trackSrc = map.getSource('src-sat-tracks') as maplibregl.GeoJSONSource | undefined;

      if (!satsVisible || !satellites) {
        satSrc?.setData(EMPTY_FC);
        trackSrc?.setData(EMPTY_FC);
        return;
      }

      const satMap = new Map<number, LiveSatellite>();
      const satFeats: GeoJSON.Feature[] = [];
      for (const s of satellites.satellites) {
        satMap.set(s.norad_id, s);
        satFeats.push({
          type: 'Feature',
          properties: {
            norad_id: s.norad_id,
            name: s.name,
            constellation: s.constellation,
            color: constellationHex(s.constellation),
            overhead: s.overhead_home,
          },
          geometry: {
            type: 'Point',
            coordinates: [s.lng, s.lat],
          },
        });
      }
      satByIdRef.current = satMap;
      satSrc?.setData({ type: 'FeatureCollection', features: satFeats });

      const trackFeats: GeoJSON.Feature[] = [];
      for (const tr of satellites.tracks || []) {
        const segs = splitAntimeridian(tr.coords as Coord2D[]);
        if (segs.length > 0) {
          trackFeats.push({
            type: 'Feature',
            properties: { norad_id: tr.norad_id, name: tr.name },
            geometry: { type: 'MultiLineString', coordinates: segs },
          });
        }
      }
      trackSrc?.setData({ type: 'FeatureCollection', features: trackFeats });
    }, [mapLoaded, satellites, showSatellites, routeMode]);

    // 3c. Sync Physical Ground Stations Layer (CLS, IXPs, Satellite Teleports) & Live Active Transit Counts
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const vis = showGroundStations ? 'visible' : 'none';
      for (const lid of ['ground-stations-halo', 'ground-stations-core', 'ground-stations-hit']) {
        if (map.getLayer(lid)) map.setLayoutProperty(lid, 'visibility', vis);
      }

      const gsSrc = map.getSource('src-ground-stations') as maplibregl.GeoJSONSource | undefined;
      if (!gsSrc || !showGroundStations || groundStations.length === 0) {
        gsSrc?.setData(EMPTY_FC);
        return;
      }

      // Count how many active flows currently transit each ground station
      const counts = new Map<string, number>();
      const stMap = new Map<string, GroundStation>();
      for (const gs of groundStations) {
        stMap.set(gs.id, gs);
        counts.set(gs.id, 0);
      }

      for (const arc of precomputedArcs) {
        const matchedIds = new Set<string>();
        const lsNames = arc.cableRoute?.landing_stations || [];
        for (const ls of lsNames) {
          const low = ls.toLowerCase();
          const cityPart = low.split(',')[0].trim();
          for (const gs of groundStations) {
            if (low.includes(gs.city.toLowerCase()) || gs.name.toLowerCase().includes(cityPart)) {
              matchedIds.add(gs.id);
            }
          }
        }
        const destCity = (arc.flow.city || '').toLowerCase();
        for (const gs of groundStations) {
          if (destCity.includes(gs.city.toLowerCase())) {
            matchedIds.add(gs.id);
          }
        }
        for (const gid of matchedIds) {
          counts.set(gid, (counts.get(gid) || 0) + 1);
        }
      }

      stationByIdRef.current = stMap;
      stationFlowCountRef.current = counts;

      const features: GeoJSON.Feature[] = groundStations.map((gs) => ({
        type: 'Feature',
        properties: {
          id: gs.id,
          name: gs.name,
          short_name: gs.short_name,
          station_type: gs.station_type,
          color: stationTypeHex(gs.station_type),
          activeFlows: counts.get(gs.id) || 0,
          selected: gs.id === selectedGroundStationId,
        },
        geometry: {
          type: 'Point',
          coordinates: [gs.lng, gs.lat],
        },
      }));
      gsSrc.setData({ type: 'FeatureCollection', features });
    }, [mapLoaded, groundStations, showGroundStations, precomputedArcs, selectedGroundStationId]);

    // 4. Sync Active Pathways (Subsea Cables, Terrestrial Backhaul, LEO Satellites, Direct Arcs) & Server Nodes
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const hasTrace = Boolean(activeTrace && activeTrace.hops.length > 0);
      const showDirectArcs = routeMode === 'arcs' || routeMode === 'hybrid';
      const showPhysicalRoutes = routeMode === 'auto' || routeMode === 'subsea' || routeMode === 'hybrid';
      const showSatSim = routeMode === 'satellite';

      const arcFeatures: GeoJSON.Feature[] = [];
      const subseaFeatures: GeoJSON.Feature[] = [];
      const terrestrialFeatures: GeoJSON.Feature[] = [];
      const satRouteFeatures: GeoJSON.Feature[] = [];
      const hopWaypointFeatures: GeoJSON.Feature[] = [];
      const seenWaypoints = new Set<string>();
      const nodeFeatures: GeoJSON.Feature[] = [];

      for (const arc of precomputedArcs) {
        const isSel = arc.flow.flow_id === selectedFlowId;
        const col = isSel ? '#fde047' : arc.hex;
        const throughput = (arc.flow.bps_in || 0) + (arc.flow.bps_out || 0);
        const coreWidth = isSel
          ? 3.8
          : throughput > 150_000
            ? 2.8
            : arc.flow.category === 'tracker'
              ? 2.4
              : 1.9;

        const baseCoreOpacity = isSel ? 1.0 : !arc.flow.is_active ? 0.35 : hasTrace ? 0.2 : 0.92;
        const baseBloomOpacity = isSel ? 0.72 : !arc.flow.is_active ? 0.14 : hasTrace ? 0.07 : 0.44;
        const isNativeSatFlow = arc.flow.transport_medium === 'satellite';

        // Direct Great-Circle Arcs ONLY in 'arcs' or faint in 'hybrid' (NEVER in strict 'subsea' mode!)
        if (showDirectArcs) {
          const arcScale = routeMode === 'hybrid' && !isSel ? 0.28 : 1.0;
          arcFeatures.push({
            type: 'Feature',
            properties: {
              flow_id: arc.flow.flow_id,
              color: col,
              selected: isSel,
              coreWidth: routeMode === 'hybrid' && !isSel ? 1.25 : coreWidth,
              coreOpacity: baseCoreOpacity * arcScale,
              bloomOpacity: baseBloomOpacity * arcScale,
            },
            geometry: {
              type: 'MultiLineString',
              coordinates: arc.arcSegments,
            },
          });
        }

        // LEO Satellite Relay Paths ('satellite' simulation mode OR verified real Satellite flows in Live Auto!)
        if ((showSatSim || isNativeSatFlow) && arc.satSegments.length > 0) {
          satRouteFeatures.push({
            type: 'Feature',
            properties: {
              flow_id: arc.flow.flow_id,
              color: isSel ? '#fde047' : isNativeSatFlow ? '#c084fc' : col,
              selected: isSel,
              coreWidth: isSel ? 3.8 : coreWidth + 0.25,
              coreOpacity: baseCoreOpacity,
              bloomOpacity: baseBloomOpacity,
            },
            geometry: {
              type: 'MultiLineString',
              coordinates: arc.satSegments,
            },
          });
        }

        // Physical Submarine Cable & Hop-Anchored Terrestrial Fiber Paths ('auto', 'subsea', 'hybrid')
        if (showPhysicalRoutes && !(isNativeSatFlow && arc.satSegments.length > 0) && arc.cableRoute) {
          const isDomesticLand =
            routeMode === 'auto' && arc.flow.transport_medium === 'terrestrial_fiber';

          if (!isDomesticLand && arc.subseaSegments.length > 0) {
            const isEstimatedCorridor = !Boolean(arc.cableRoute.hop_anchored);
            subseaFeatures.push({
              type: 'Feature',
              properties: {
                flow_id: arc.flow.flow_id,
                color: col,
                selected: isSel,
                estimated: isEstimatedCorridor,
                coreWidth: isSel ? 4.0 : coreWidth + 0.35,
                coreOpacity: baseCoreOpacity,
                bloomOpacity: isEstimatedCorridor ? baseBloomOpacity * 0.65 : baseBloomOpacity,
              },
              geometry: {
                type: 'MultiLineString',
                coordinates: arc.subseaSegments,
              },
            });
          }

          if (arc.terrestrialSegments.length > 0) {
            terrestrialFeatures.push({
              type: 'Feature',
              properties: {
                flow_id: arc.flow.flow_id,
                color: isSel ? '#fde047' : isDomesticLand ? '#34d399' : col,
                coreWidth: isSel ? 2.8 : isDomesticLand ? 2.2 : 1.65,
                coreOpacity: isSel ? 0.98 : hasTrace ? 0.18 : isDomesticLand ? 0.9 : 0.76,
              },
              geometry: {
                type: 'MultiLineString',
                coordinates: arc.terrestrialSegments,
              },
            });
          }
        }

        // Real Measured Intermediate Router City Waypoints along this flow's live travel path
        if (!hasTrace && showPhysicalRoutes && arc.flow.route_hops && arc.flow.route_hops.length > 0) {
          for (const hop of arc.flow.route_hops) {
            const wKey = `${isSel ? 'S' : 'N'}:${hop.lat.toFixed(1)},${hop.lng.toFixed(1)}`;
            if (!isSel && seenWaypoints.has(wKey)) continue;
            seenWaypoints.add(wKey);
            hopWaypointFeatures.push({
              type: 'Feature',
              properties: {
                flow_id: arc.flow.flow_id,
                city: hop.city,
                selected: isSel,
              },
              geometry: {
                type: 'Point',
                coordinates: [hop.lng, hop.lat],
              },
            });
          }
        }

        nodeFeatures.push({
          type: 'Feature',
          properties: {
            flow_id: arc.flow.flow_id,
            color: col,
            selected: isSel,
            coreOpacity: isSel ? 1.0 : hasTrace ? 0.3 : 0.95,
            haloOpacity: isSel ? 0.65 : hasTrace ? 0.12 : 0.45,
          },
          geometry: {
            type: 'Point',
            coordinates: arc.targetCoord,
          },
        });
      }

      (map.getSource('src-arcs') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: arcFeatures,
      });
      (map.getSource('src-subsea-active') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: subseaFeatures,
      });
      (map.getSource('src-terrestrial') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: terrestrialFeatures,
      });
      (map.getSource('src-sat-routes') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: satRouteFeatures,
      });
      (map.getSource('src-flow-hops') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: hopWaypointFeatures,
      });
      (map.getSource('src-nodes') as maplibregl.GeoJSONSource | undefined)?.setData({
        type: 'FeatureCollection',
        features: nodeFeatures,
      });
    }, [mapLoaded, precomputedArcs, selectedFlowId, activeTrace, routeMode]);

    // 5. Sync Golden Traceroute Segments & Numbered Router Pin Markers
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const traceSrc = map.getSource('src-trace-arcs') as maplibregl.GeoJSONSource | undefined;
      if (traceSrc) {
        const feats: GeoJSON.Feature[] = traceGeometry.paths.map((pts) => ({
          type: 'Feature',
          properties: {},
          geometry: {
            type: 'MultiLineString',
            coordinates: splitAntimeridian(pts),
          },
        }));
        traceSrc.setData({ type: 'FeatureCollection', features: feats });
      }

      for (const m of hopMarkersRef.current) m.remove();
      hopMarkersRef.current = [];

      const clusteredPins = clusterTracerouteHops(traceGeometry.geoHops, activeTrace?.target_ip);
      for (const pin of clusteredPins) {
        const hop = pin.primaryHop;
        const isMulti = pin.hops.length > 1;
        const el = document.createElement('div');
        el.className = 'netscope-hop-pin';
        el.style.cssText = `
          min-width: ${isMulti ? '28px' : '22px'};
          height: 22px;
          padding: ${isMulti ? '0 5px' : '0'};
          border-radius: 9999px;
          background: ${pin.isTarget ? '#f43f5e' : '#f59e0b'};
          border: 2px solid #ffffff;
          color: #090d16;
          font-family: 'JetBrains Mono', monospace;
          font-size: 10px;
          font-weight: 800;
          display: flex;
          align-items: center;
          justify-content: center;
          cursor: pointer;
          box-shadow: 0 0 14px ${pin.isTarget ? 'rgba(244,63,94,0.85)' : 'rgba(245,158,11,0.85)'};
        `;
        el.textContent = pin.label;
        el.title = pin.hops
          .map((h) => `TTL ${h.ttl}: ${h.ip}${h.city ? ` (${h.city})` : ''}${h.rtt_ms !== null ? ` · ${h.rtt_ms}ms` : ''}`)
          .join('\n');
        el.addEventListener('mouseenter', (ev) => {
          setHoverCard({ x: ev.clientX, y: ev.clientY, kind: 'hop', hop });
        });
        el.addEventListener('mouseleave', () => {
          setHoverCard((prev) => (prev?.kind === 'hop' ? null : prev));
        });
        el.addEventListener('click', (ev) => {
          ev.stopPropagation();
          latestRef.current.onSelectHop(hop);
        });

        const marker = new maplibregl.Marker({ element: el, anchor: 'center' })
          .setLngLat([pin.lng, pin.lat])
          .addTo(map);
        hopMarkersRef.current.push(marker);
      }
    }, [mapLoaded, traceGeometry, activeTrace?.target_ip]);

    // 6. Sync Home Origin Animated Sonar Beacon Marker & Real Accuracy Halo
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const accSrc = map.getSource('src-home-accuracy') as maplibregl.GeoJSONSource | undefined;
      if (accSrc) {
        accSrc.setData(buildAccuracyCircleGeoJSON(home.lat, home.lng, home.accuracy_m));
      }

      homeMarkerRef.current?.remove();
      const wrap = document.createElement('div');
      wrap.style.cssText =
        'position:relative;width:28px;height:28px;display:flex;align-items:center;justify-content:center;cursor:pointer;';
      wrap.innerHTML = `
        <span style="position:absolute;inset:0;border-radius:9999px;border:2px solid #38bdf8;animation:ping 2s cubic-bezier(0,0,0.2,1) infinite;opacity:0.85;"></span>
        <span style="position:relative;width:11px;height:11px;border-radius:9999px;background:#ffffff;border:2.5px solid #38bdf8;box-shadow:0 0 14px rgba(56,189,248,0.95);"></span>
      `;
      wrap.addEventListener('mouseenter', (ev) => {
        setHoverCard({ x: ev.clientX, y: ev.clientY, kind: 'home' });
      });
      wrap.addEventListener('mouseleave', () => {
        setHoverCard((prev) => (prev?.kind === 'home' ? null : prev));
      });

      homeMarkerRef.current = new maplibregl.Marker({ element: wrap, anchor: 'center' })
        .setLngLat([home.lng, home.lat])
        .addTo(map);
    }, [mapLoaded, home.lat, home.lng, home.accuracy_m]);

    // 7. Instant Zero-Flicker Base Map Layer Switcher + Dynamic Atmospheric Sky Glow
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;

      const toggle = (layerId: string, visible: boolean) => {
        if (map.getLayer(layerId)) {
          map.setLayoutProperty(layerId, 'visibility', visible ? 'visible' : 'none');
        }
      };

      toggle('layer-live-base', baseStyle === 'live');
      toggle('layer-live-labels', baseStyle === 'live');
      toggle('solar-terminator-line', baseStyle === 'live');
      toggle('layer-satellite-base', baseStyle === 'satellite');
      toggle('layer-satellite-labels', baseStyle === 'satellite');
      toggle('layer-dark-base', baseStyle === 'dark');
      toggle('layer-dark-citylights', baseStyle === 'dark');
      toggle('layer-dark-borders', baseStyle === 'dark');
      toggle('layer-dark-labels', baseStyle === 'dark');
      toggle('layer-terrain-base', baseStyle === 'terrain');

      try {
        if (baseStyle === 'dark') {
          map.setSky({
            'sky-color': '#01030b',
            'horizon-color': '#1e3a8a',
            'sky-horizon-blend': 0.45,
            'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 0.9, 7, 0],
          });
        } else if (baseStyle === 'terrain') {
          map.setSky({
            'sky-color': '#081b36',
            'horizon-color': '#38bdf8',
            'sky-horizon-blend': 0.55,
            'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 1, 7, 0],
          });
        } else if (baseStyle === 'live') {
          map.setSky({
            'sky-color': '#020612',
            'horizon-color': '#3b82f6',
            'sky-horizon-blend': 0.48,
            'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 0.95, 7, 0],
          });
        } else {
          map.setSky({
            'sky-color': '#040a18',
            'horizon-color': '#2563eb',
            'sky-horizon-blend': 0.5,
            'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 1, 7, 0],
          });
        }
      } catch {
        // ignore if projection doesn't support sky
      }
    }, [mapLoaded, baseStyle]);

    // 7a. Keep Live Day/Night Solar Terminator & Earth Lighting Updated Every Minute
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded || baseStyle !== 'live') return;

      const refreshSolar = () => {
        const termSrc = map.getSource('src-solar-terminator') as maplibregl.GeoJSONSource | undefined;
        termSrc?.setData(buildSolarTerminatorGeoJSON(new Date()));
      };
      refreshSolar();
      const termTimer = window.setInterval(refreshSolar, 60_000);
      const tileTimer = window.setInterval(() => {
        const liveSrc = map.getSource('live-solar-earth') as maplibregl.RasterTileSource | undefined;
        if (liveSrc && typeof liveSrc.setTiles === 'function') {
          liveSrc.setTiles([`live-earth://{z}/{x}/{y}?t=${Math.floor(Date.now() / 300_000)}`]);
        }
      }, 300_000);

      return () => {
        window.clearInterval(termTimer);
        window.clearInterval(tileTimer);
      };
    }, [mapLoaded, baseStyle]);

    // 7b. Crosshair cursor & Escape key when Pick-on-Globe Origin mode is active
    useEffect(() => {
      const map = mapRef.current;
      if (map && mapLoaded) {
        map.getCanvas().style.cursor = pickingHome ? 'crosshair' : '';
      }
      if (!pickingHome) return;
      const onKey = (e: KeyboardEvent) => {
        if (e.key === 'Escape') onCancelPickHome();
      };
      window.addEventListener('keydown', onKey);
      return () => {
        window.removeEventListener('keydown', onKey);
        if (map && mapReadyRef.current) map.getCanvas().style.cursor = '';
      };
    }, [pickingHome, mapLoaded, onCancelPickHome]);

    // 7c. Dismiss right-click context menu on outside click or Escape
    useEffect(() => {
      if (!contextMenu) return;
      const onPointerDown = (e: PointerEvent) => {
        const target = e.target as HTMLElement | null;
        if (target?.closest('[data-context-menu="origin"]')) return;
        setContextMenu(null);
      };
      const onKey = (e: KeyboardEvent) => {
        if (e.key === 'Escape') setContextMenu(null);
      };
      window.addEventListener('pointerdown', onPointerDown, true);
      window.addEventListener('keydown', onKey);
      return () => {
        window.removeEventListener('pointerdown', onPointerDown, true);
        window.removeEventListener('keydown', onKey);
      };
    }, [contextMenu]);

    // 8. Smooth 3D Globe <-> 2D Mercator Projection Toggle
    useEffect(() => {
      const map = mapRef.current;
      if (!map || !mapLoaded) return;
      map.setProjection({ type: projection });
    }, [mapLoaded, projection]);

    return (
      <div className="relative w-full h-full space-backdrop">
        <div ref={containerRef} className="w-full h-full" />

        {/* Interactive Pick-on-Globe Banner */}
        {pickingHome && (
          <div className="fixed top-[72px] left-1/2 -translate-x-1/2 z-40 hud-glass rounded-2xl px-4 py-2.5 flex items-center gap-3 border border-sky-400/50 shadow-xl">
            <span className="w-2.5 h-2.5 rounded-full bg-sky-400 animate-ping" />
            <span className="text-xs font-medium text-white">
              Click anywhere on Earth to set your Origin Location
            </span>
            <button
              onClick={onCancelPickHome}
              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-[11px] text-slate-200 cursor-pointer"
            >
              Cancel (Esc)
            </button>
          </div>
        )}

        {/* Right-Click Context Menu: Set My Origin Anywhere on Earth */}
        {contextMenu && (
          <div
            data-context-menu="origin"
            className="fixed z-50 hud-glass rounded-xl p-1.5 min-w-[205px] border border-sky-400/35 shadow-2xl"
            style={{
              left: Math.min(window.innerWidth - 220, contextMenu.x),
              top: Math.min(window.innerHeight - 90, contextMenu.y),
            }}
          >
            <button
              onClick={() => {
                const { lat, lng } = contextMenu;
                setContextMenu(null);
                onPickHomeLocation(lat, lng);
              }}
              className="w-full text-left px-3 py-2 rounded-lg hover:bg-sky-500/20 text-xs text-white font-medium flex flex-col gap-0.5 cursor-pointer"
            >
              <span>Set My Origin Location Here</span>
              <span className="font-mono-tech text-[10px] text-sky-300/90">
                {contextMenu.lat.toFixed(4)}°, {contextMenu.lng.toFixed(4)}°
              </span>
            </button>
          </div>
        )}

        {/* Sleek Floating Cursor Hover Tooltip */}
        {hoverCard && (
          <div
            className="pointer-events-none fixed z-40 hud-glass rounded-xl px-3.5 py-2.5 text-xs max-w-xs"
            style={{
              left: Math.min(window.innerWidth - 310, hoverCard.x + 16),
              top: Math.max(16, Math.min(window.innerHeight - 195, hoverCard.y + 16)),
            }}
          >
            {hoverCard.kind === 'flow' && hoverCard.flow && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-1.5 min-w-0">
                    {hoverCard.flow.service_name && (
                      <span className="shrink-0 px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/20 text-emerald-200 border border-emerald-400/40">
                        {hoverCard.flow.service_name}
                      </span>
                    )}
                    <span className="font-semibold text-white truncate">
                      {hoverCard.flow.domain || hoverCard.flow.org_name || hoverCard.flow.remote_ip}
                    </span>
                  </div>
                  <span
                    className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-semibold border ${categoryBadgeStyle(hoverCard.flow.category).bg} ${categoryBadgeStyle(hoverCard.flow.category).text}`}
                  >
                    {categoryBadgeStyle(hoverCard.flow.category).label}
                  </span>
                </div>
                <div className="text-slate-300 flex items-center gap-1.5">
                  <span className="text-sky-300 font-medium">{hoverCard.flow.app_name}</span>
                  <span className="text-slate-500">•</span>
                  <span className="font-mono-tech text-[11px] text-slate-300">
                    {hoverCard.flow.protocol}/{hoverCard.flow.remote_port} ({hoverCard.flow.app_protocol})
                  </span>
                </div>
                <div className="text-slate-400 flex items-center justify-between gap-2 text-[11px]">
                  <span className="truncate">
                    {countryFlag(hoverCard.flow.country_code)} {hoverCard.flow.city}, {hoverCard.flow.country}
                  </span>
                  <span className="font-mono-tech shrink-0">
                    {routeMode === 'satellite' && hoverCard.satRoute
                      ? `${formatDistance(hoverCard.satRoute.slant_km)} LEO`
                      : hoverCard.cableRoute?.route_type === 'subsea' && routeMode !== 'arcs'
                        ? `${formatDistance(hoverCard.cableRoute.fiber_km)} fiber`
                        : formatDistance(hoverCard.flow.distance_km)}
                  </span>
                </div>
                {hoverCard.flow.route_hops && hoverCard.flow.route_hops.length > 0 && (
                  <div className="text-[10px] text-amber-200/95 bg-amber-950/35 border border-amber-500/25 rounded-md px-2 py-0.5 leading-snug">
                    Path: {home.city} → {hoverCard.flow.route_hops.map((h) => h.city).join(' → ')} →{' '}
                    {hoverCard.flow.city.split(' (')[0]}
                  </div>
                )}
                {hoverCard.flow.geo_corrected && hoverCard.flow.geo_note && (
                  <div className="text-[10px] text-emerald-300/95 bg-emerald-950/45 border border-emerald-500/30 rounded-md px-2 py-0.5 leading-snug">
                    {hoverCard.flow.geo_note}
                  </div>
                )}
                {(routeMode === 'satellite' || hoverCard.flow.transport_medium === 'satellite') &&
                hoverCard.satRoute &&
                hoverCard.satRoute.satellites.length > 0 ? (
                  <div className="text-[10px] text-violet-300/95 truncate bg-violet-950/45 border border-violet-500/30 rounded-md px-2 py-0.5">
                    {hoverCard.flow.transport_medium === 'satellite' ? 'Satellite' : 'Sim LEO'}:{' '}
                    {hoverCard.satRoute.satellites.map((s) => s.name).join(' → ')} (~{hoverCard.satRoute.min_sat_rtt_ms}ms)
                  </div>
                ) : (
                  hoverCard.cableRoute &&
                  hoverCard.cableRoute.cables.length > 0 &&
                  routeMode !== 'arcs' && (
                    <div className="text-[10px] text-cyan-300/95 truncate bg-cyan-950/40 border border-cyan-500/25 rounded-md px-2 py-0.5">
                      {hoverCard.cableRoute.carrier_matched ? 'Carrier Cable: ' : 'Via '}
                      {hoverCard.cableRoute.cables.slice(0, 2).join(' → ')}
                    </div>
                  )
                )}
                <div className="flex items-center justify-between pt-1 border-t border-slate-700/60 text-[10px] text-slate-400">
                  <span className="font-mono-tech text-emerald-300">↓ {formatBps(hoverCard.flow.bps_in)}</span>
                  <span className="font-mono-tech text-sky-300">↑ {formatBps(hoverCard.flow.bps_out)}</span>
                  {hoverCard.flow.rtt_ms ? (
                    <span className="font-mono-tech text-amber-300">{hoverCard.flow.rtt_ms}ms RTT</span>
                  ) : (
                    <span className="text-amber-300/90">Click to inspect</span>
                  )}
                </div>
              </div>
            )}

            {hoverCard.kind === 'satellite' && hoverCard.satellite && (
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] uppercase tracking-wider text-violet-300 font-semibold">
                    Live {hoverCard.satellite.constellation.toUpperCase()} Satellite
                  </span>
                  {hoverCard.satellite.overhead_home && (
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-400/40">
                      Overhead
                    </span>
                  )}
                </div>
                <div className="font-semibold text-white text-sm">{hoverCard.satellite.name}</div>
                <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] text-slate-300 font-mono-tech">
                  <span>Alt: {hoverCard.satellite.alt_km.toLocaleString()} km</span>
                  <span>Speed: {hoverCard.satellite.velocity_kms} km/s</span>
                  <span>NORAD: #{hoverCard.satellite.norad_id}</span>
                  <span>Elev: {hoverCard.satellite.elevation_deg}°</span>
                </div>
              </div>
            )}

            {hoverCard.kind === 'ground_station' && hoverCard.groundStation && (
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] uppercase tracking-wider text-amber-300 font-semibold">
                    {stationTypeLabel(hoverCard.groundStation.station_type)}
                  </span>
                  {(hoverCard.stationFlowCount || 0) > 0 && (
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-400/40">
                      {hoverCard.stationFlowCount} active
                    </span>
                  )}
                </div>
                <div className="font-semibold text-white text-sm">{hoverCard.groundStation.name}</div>
                <div className="text-[11px] text-slate-300">
                  {countryFlag(hoverCard.groundStation.country_code)} {hoverCard.groundStation.city},{' '}
                  {hoverCard.groundStation.country}
                </div>
                <div className="text-[10px] text-slate-400 truncate">
                  {hoverCard.groundStation.operator}
                </div>
                <div className="text-[10px] text-amber-300/90 pt-0.5">
                  Click to inspect connected cables & active flows
                </div>
              </div>
            )}

            {hoverCard.kind === 'cable' && (
              <div className="space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-cyan-400 font-semibold">
                  TeleGeography Undersea Cable
                </div>
                <div className="font-semibold text-white text-sm">{hoverCard.cableName}</div>
                <div className="text-slate-400 text-[11px]">Click to highlight submarine route</div>
              </div>
            )}

            {hoverCard.kind === 'hop' && hoverCard.hop && (
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-amber-300 font-bold">Hop #{hoverCard.hop.ttl}</span>
                  <span className="font-mono-tech text-emerald-300">
                    {hoverCard.hop.rtt_ms !== null ? `${hoverCard.hop.rtt_ms} ms` : 'Timeout'}
                  </span>
                </div>
                <div className="font-mono-tech text-white">{hoverCard.hop.ip || '* * *'}</div>
                <div className="text-slate-300">
                  {hoverCard.hop.city}
                  {hoverCard.hop.country ? `, ${hoverCard.hop.country}` : ''}
                </div>
                {hoverCard.hop.org_name && (
                  <div className="text-slate-400 text-[11px] truncate">{hoverCard.hop.org_name}</div>
                )}
              </div>
            )}

            {hoverCard.kind === 'home' && (
              <div className="space-y-0.5">
                <div className="text-[10px] uppercase tracking-wider text-sky-400 font-semibold">
                  Your Origin Location {home.auto_detect ? '(Auto-Detected)' : '(Custom)'}
                </div>
                <div className="font-semibold text-white">
                  {countryFlag(home.country_code)} {home.city}, {home.country}
                </div>
                {home.isp && (
                  <div className="text-[10px] text-slate-300 truncate">
                    ISP: {home.isp}
                    {home.cf_colo ? ` · CF Edge ${home.cf_colo}` : ''}
                  </div>
                )}
                <div className="font-mono-tech text-[10px] text-slate-400">
                  {home.lat.toFixed(3)}°, {home.lng.toFixed(3)}° · Right-click map to move
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    );
  },
);
