export type CategoryType = 'normal' | 'cdn' | 'tracker';
export type DomainSourceType =
  | 'dns'
  | 'tls_sni'
  | 'tls_cert'
  | 'os_cache'
  | 'rdns'
  | 'asn'
  | 'unknown';
export type AppCategoryType =
  | 'Games'
  | 'Browsers'
  | 'Communication'
  | 'Media'
  | 'Developer'
  | 'System'
  | 'Other';
export type GeoConfidenceType =
  | 'verified_edge'
  | 'verified_hop'
  | 'verified_rdns'
  | 'anycast_edge'
  | 'rtt_physics'
  | 'rtt_mismatch'
  | 'geoip';
export type TraceStatusType = 'full' | 'partial' | 'blocked' | 'pending';
export type RouteFidelityType =
  | 'measured_hops'
  | 'hop_anchored_cable'
  | 'estimated_cable'
  | 'direct_geoip';
export type ProtocolFilter = 'all' | 'TCP' | 'UDP';
export type BaseMapStyle = 'live' | 'satellite' | 'dark' | 'terrain';
export type ProjectionMode = 'globe' | 'mercator';
export type RouteMode = 'auto' | 'subsea' | 'satellite' | 'arcs' | 'hybrid';
export type FocusMode = 'main' | 'active' | 'all';

export interface GroundStation {
  id: string;
  name: string;
  short_name: string;
  station_type: 'cls' | 'ixp' | 'teleport';
  city: string;
  country: string;
  country_code: string;
  lat: number;
  lng: number;
  operator: string;
  description: string;
  cables: string[];
}

export interface CableRouteInfo {
  route_type: 'subsea' | 'terrestrial';
  direct_km: number;
  fiber_km: number;
  min_fiber_rtt_ms: number;
  cables: string[];
  landing_stations: string[];
  terrestrial_legs: [number, number][][];
  subsea_coords: [number, number][][];
  full_path: [number, number][];
  carrier_matched?: boolean;
  matched_carriers?: string[];
  hop_anchored?: boolean;
  route_fidelity?: RouteFidelityType;
}

export interface SatelliteHop {
  name: string;
  norad_id: number;
  constellation: string;
  alt_km: number;
  lat: number;
  lng: number;
}

export interface SatelliteRouteInfo {
  route_type: 'satellite';
  direct_km: number;
  slant_km: number;
  min_sat_rtt_ms: number;
  satellites: SatelliteHop[];
  uplink_leg: [number, number][];
  isl_legs: [number, number][][];
  downlink_leg: [number, number][];
  full_path: [number, number][];
}

export interface LiveSatellite {
  norad_id: number;
  name: string;
  constellation: 'starlink' | 'oneweb' | 'geo' | 'station' | 'gps' | string;
  lat: number;
  lng: number;
  alt_km: number;
  velocity_kms: number;
  inclination_deg: number;
  footprint_km: number;
  elevation_deg: number;
  slant_km: number;
  overhead_home: boolean;
}

export interface SatelliteTrack {
  norad_id: number;
  name: string;
  constellation: string;
  coords: [number, number][];
}

export interface SatellitesSnapshot {
  timestamp: number;
  source: string;
  updated_at: number;
  count: number;
  overhead_count: number;
  satellites: LiveSatellite[];
  tracks: SatelliteTrack[];
}

export interface GeocodeResult {
  city: string;
  region: string;
  country: string;
  country_code: string;
  lat: number;
  lng: number;
}

export interface HomeLocation {
  city: string;
  country: string;
  country_code: string;
  lat: number;
  lng: number;
  public_ip: string;
  auto_detect: boolean;
  isp?: string;
  asn?: number;
  cf_colo?: string;
  is_satellite_isp?: boolean;
  detected_method?: string;
  accuracy_m?: number | null;
  location_source?: string;
}

export interface DeviceLocationResult {
  precise: boolean;
  source: string;
  accuracy_m: number | null;
  os_status?: string;
  wifi_aps_found?: number;
  wifi_fixed_aps?: number;
  message: string;
  home: HomeLocation;
  ip_suggested_home?: HomeLocation;
}

export interface PhoneSyncStatus {
  active: boolean;
  mode: string;
  url: string;
  completed: boolean;
  expired?: boolean;
  expires_in_sec: number;
  lat?: number | null;
  lng?: number | null;
  accuracy_m?: number | null;
  message: string;
}

export interface UdpRecentEvent {
  id: string;
  flow_id: string;
  app_name: string;
  app_category: AppCategoryType;
  service_name?: string;
  pid: number;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  app_protocol: string;
  domain: string;
  category: CategoryType;
  city: string;
  country: string;
  country_code: string;
  lat: number;
  lng: number;
  packets_sent: number;
  packets_recv: number;
  bytes_sent: number;
  bytes_recv: number;
  first_seen: number;
  last_seen: number;
  is_active: boolean;
}

export interface FlowHopSummary {
  ttl: number;
  ip: string;
  hostname: string;
  rtt_ms: number | null;
  asn: number;
  org_name: string;
  city: string;
  country: string;
  country_code: string;
  lat: number;
  lng: number;
  is_private: boolean;
  is_satellite: boolean;
  verified_by: string;
}

export interface ConnectionFlow {
  flow_id: string;
  app_name: string;
  app_category?: AppCategoryType;
  connection_role?: string;
  service_name?: string;
  process_name: string;
  exe_path: string;
  pid: number;
  protocol: string;
  app_protocol: string;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  status: string;
  domain: string;
  cname_chain: string[];
  domain_source: DomainSourceType;
  category: CategoryType;
  tracker_group: string;
  tracker_owner: string;
  country: string;
  country_code: string;
  city: string;
  lat: number;
  lng: number;
  distance_km: number;
  asn: number;
  org_name: string;
  bytes_sent: number;
  bytes_recv: number;
  bps_out: number;
  bps_in: number;
  packets_sent: number;
  packets_recv: number;
  first_seen: number;
  last_seen: number;
  last_activity_at?: number;
  is_active: boolean;
  is_encrypted: boolean;
  rate_estimated?: boolean;
  rtt_ms?: number | null;
  is_anycast?: boolean;
  geo_corrected?: boolean;
  geo_note?: string;
  geo_confidence?: GeoConfidenceType;
  raw_geo_location?: string;
  transport_medium?: string;
  transport_evidence?: string;
  trace_verified?: boolean;
  trace_status?: TraceStatusType;
  route_fidelity?: RouteFidelityType;
  transit_asns?: number[];
  transit_orgs?: string[];
  route_hops?: FlowHopSummary[];
}

export interface TracerouteHop {
  ttl: number;
  ip: string;
  hostname: string;
  rtt_ms: number | null;
  asn: number;
  org_name: string;
  city: string;
  country: string;
  country_code: string;
  lat: number | null;
  lng: number | null;
  is_timeout: boolean;
  is_private: boolean;
  verified_by?: string;
  latency_delta_ms: number | null;
  distance_km: number | null;
}

export interface TracerouteResult {
  id: string;
  target_ip: string;
  target_domain: string;
  app_name: string;
  flow_id: string;
  started_at: number;
  completed_at: number | null;
  status: 'running' | 'completed' | 'error';
  engine: string;
  hops: TracerouteHop[];
  error: string;
}

export interface AppPrivacySummary {
  app_name: string;
  process_name: string;
  exe_path: string;
  active_flows: number;
  total_flows: number;
  unique_domains: string[];
  countries: string[];
  normal_count: number;
  cdn_count: number;
  tracker_count: number;
  tracker_categories: Record<string, number>;
  unencrypted_count: number;
  bytes_sent: number;
  bytes_recv: number;
  privacy_score: number;
  privacy_grade: string;
}

export interface SitePrivacySummary {
  site: string;
  category: CategoryType;
  tracker_count: number;
  tracker_domains: string[];
  apps: string[];
  countries: string[];
  encrypted_ratio: number;
  privacy_score: number;
  privacy_grade: string;
}

export interface PrivacyReport {
  overall_score: number;
  overall_grade: string;
  total_flows: number;
  normal_flows: number;
  cdn_flows: number;
  tracker_flows: number;
  unencrypted_flows: number;
  apps: AppPrivacySummary[];
  sites: SitePrivacySummary[];
}

export interface SessionRecord {
  id: string;
  name: string;
  started_at: number;
  ended_at: number | null;
  duration_sec: number;
  home_city: string;
  home_country?: string;
  home_country_code?: string;
  home_lat: number;
  home_lng: number;
  total_flows: number;
  tracker_hits: number;
  event_count: number;
  is_demo: boolean;
}

export interface ReplayFrame {
  id: number;
  timestamp: number;
  flow_count: number;
  tracker_count: number;
  flows: ConnectionFlow[];
}

export interface EngineStatus {
  platform: string;
  capture_mode: string;
  capture_engine?: string;
  pcap_driver_present: boolean;
  scapy_active: boolean;
  native_capture_active?: boolean;
  is_admin: boolean;
  can_elevate?: boolean;
  linux_setcap_cmd?: string;
  geoip_city_loaded: boolean;
  geoip_asn_loaded: boolean;
  trackers_loaded: boolean;
  tracker_domain_count: number;
  cables_loaded: boolean;
  cable_count: number;
  satellites_loaded?: boolean;
  satellite_count?: number;
  cf_edge_colo?: string;
  cf_edge_city?: string;
  cf_warp_status?: string;
  vpn_active?: boolean;
  vpn_adapter?: string;
  access_baseline_ms?: number;
  google_geolocation_configured?: boolean;
  home: HomeLocation;
  recording_session_id: string | null;
  recording_started_at: number | null;
  demo_mode: boolean;
  passive_mode?: boolean;
  lan_skipped_count: number;
  udp_sockets_hidden?: number;
}

export interface CablesPayload {
  cables: GeoJSON.FeatureCollection;
  landing_points: GeoJSON.FeatureCollection;
  cable_count: number;
}

export interface SelectedCable {
  id: string;
  name: string;
  color?: string;
}
