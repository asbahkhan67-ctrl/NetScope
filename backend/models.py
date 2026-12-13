"""Pydantic data models for NetScope telemetry, traceroutes, privacy, and replay."""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field

CategoryType = Literal["normal", "cdn", "tracker"]
DomainSourceType = Literal["dns", "tls_sni", "tls_cert", "os_cache", "rdns", "asn", "unknown"]
AppCategoryType = Literal[
    "Games",
    "Browsers",
    "Communication",
    "Media",
    "Developer",
    "System",
    "Other",
]
GeoConfidenceType = Literal[
    "verified_edge",
    "verified_hop",
    "verified_rdns",
    "anycast_edge",
    "rtt_physics",
    "rtt_mismatch",
    "geoip",
]
TraceStatusType = Literal["full", "partial", "blocked", "pending"]
RouteFidelityType = Literal[
    "measured_hops",
    "hop_anchored_cable",
    "estimated_cable",
    "direct_geoip",
]


class HomeLocation(BaseModel):
    city: str = "Mianwali"
    country: str = "Pakistan"
    country_code: str = "PK"
    lat: float = 32.5839
    lng: float = 71.5370
    public_ip: str = ""
    auto_detect: bool = True
    isp: str = ""
    asn: int = 0
    cf_colo: str = ""
    is_satellite_isp: bool = False
    detected_method: str = "ip_auto"  # device_gps | os_wifi | ip_auto | map_pick | manual
    accuracy_m: Optional[float] = None
    location_source: str = ""


class FlowHopSummary(BaseModel):
    ttl: int
    ip: str = ""
    hostname: str = ""
    rtt_ms: Optional[float] = None
    asn: int = 0
    org_name: str = ""
    city: str = ""
    country: str = ""
    country_code: str = ""
    lat: float = 0.0
    lng: float = 0.0
    is_private: bool = False
    is_satellite: bool = False
    verified_by: str = "geoip"  # rdns | ixp | geoip | home | carrier_core | target | unlocated


class ConnectionFlow(BaseModel):
    flow_id: str
    app_name: str
    app_category: AppCategoryType = "Other"
    connection_role: str = "Web / API"
    service_name: str = ""
    process_name: str
    exe_path: str = ""
    pid: int = 0
    protocol: str = "TCP"          # TCP / UDP
    app_protocol: str = "HTTPS"    # HTTPS / HTTP / QUIC / DNS / SSH / TLS / UDP
    local_ip: str = ""
    local_port: int = 0
    remote_ip: str
    remote_port: int = 0
    status: str = "ESTABLISHED"
    domain: str = ""
    cname_chain: list[str] = Field(default_factory=list)
    domain_source: DomainSourceType = "unknown"
    category: CategoryType = "normal"
    tracker_group: str = ""        # Advertising, Analytics, Fingerprinting, Social, Content
    tracker_owner: str = ""
    country: str = "Unknown"
    country_code: str = "XX"
    city: str = "Unknown"
    lat: float = 0.0
    lng: float = 0.0
    distance_km: float = 0.0
    asn: int = 0
    org_name: str = ""
    bytes_sent: int = 0
    bytes_recv: int = 0
    bps_out: float = 0.0
    bps_in: float = 0.0
    packets_sent: int = 0
    packets_recv: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    last_activity_at: float = 0.0
    is_active: bool = True
    is_encrypted: bool = True
    rate_estimated: bool = False
    rtt_ms: Optional[float] = None
    is_anycast: bool = False
    geo_corrected: bool = False
    geo_note: str = ""
    geo_confidence: GeoConfidenceType = "geoip"
    raw_geo_location: str = ""
    transport_medium: str = "subsea_fiber"  # subsea_fiber | terrestrial_fiber | satellite | anycast_edge
    transport_evidence: str = ""
    trace_verified: bool = False
    trace_status: TraceStatusType = "pending"
    route_fidelity: RouteFidelityType = "direct_geoip"
    transit_asns: list[int] = Field(default_factory=list)
    transit_orgs: list[str] = Field(default_factory=list)
    route_hops: list[FlowHopSummary] = Field(default_factory=list)


class UdpRecentEvent(BaseModel):
    id: str
    flow_id: str
    app_name: str
    app_category: AppCategoryType = "Other"
    service_name: str = ""
    pid: int = 0
    local_port: int = 0
    remote_ip: str
    remote_port: int = 0
    app_protocol: str = "UDP"
    domain: str = ""
    category: CategoryType = "normal"
    city: str = "Unknown"
    country: str = "Unknown"
    country_code: str = "XX"
    lat: float = 0.0
    lng: float = 0.0
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    is_active: bool = True


class TracerouteHop(BaseModel):
    ttl: int
    ip: str = ""
    hostname: str = ""
    rtt_ms: Optional[float] = None
    asn: int = 0
    org_name: str = ""
    city: str = ""
    country: str = ""
    country_code: str = ""
    lat: Optional[float] = None
    lng: Optional[float] = None
    is_timeout: bool = False
    is_private: bool = False
    verified_by: str = "geoip"
    latency_delta_ms: Optional[float] = None
    distance_km: Optional[float] = None


class TracerouteResult(BaseModel):
    id: str
    target_ip: str
    target_domain: str = ""
    app_name: str = ""
    flow_id: str = ""
    started_at: float
    completed_at: Optional[float] = None
    status: Literal["running", "completed", "error"] = "running"
    engine: str = "tracert"
    hops: list[TracerouteHop] = Field(default_factory=list)
    error: str = ""


class AppPrivacySummary(BaseModel):
    app_name: str
    process_name: str
    exe_path: str = ""
    active_flows: int = 0
    total_flows: int = 0
    unique_domains: list[str] = Field(default_factory=list)
    countries: list[str] = Field(default_factory=list)
    normal_count: int = 0
    cdn_count: int = 0
    tracker_count: int = 0
    tracker_categories: dict[str, int] = Field(default_factory=dict)
    unencrypted_count: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    privacy_score: int = 100
    privacy_grade: str = "A+"


class SitePrivacySummary(BaseModel):
    site: str
    category: CategoryType = "normal"
    tracker_count: int = 0
    tracker_domains: list[str] = Field(default_factory=list)
    apps: list[str] = Field(default_factory=list)
    countries: list[str] = Field(default_factory=list)
    encrypted_ratio: float = 1.0
    privacy_score: int = 100
    privacy_grade: str = "A+"


class PrivacyReport(BaseModel):
    overall_score: int = 100
    overall_grade: str = "A+"
    total_flows: int = 0
    normal_flows: int = 0
    cdn_flows: int = 0
    tracker_flows: int = 0
    unencrypted_flows: int = 0
    apps: list[AppPrivacySummary] = Field(default_factory=list)
    sites: list[SitePrivacySummary] = Field(default_factory=list)


class SessionRecord(BaseModel):
    id: str
    name: str
    started_at: float
    ended_at: Optional[float] = None
    duration_sec: float = 0.0
    home_city: str = "Mianwali"
    home_country: str = ""
    home_country_code: str = "XX"
    home_lat: float = 32.5839
    home_lng: float = 71.5370
    total_flows: int = 0
    tracker_hits: int = 0
    event_count: int = 0
    is_demo: bool = False


class EngineStatus(BaseModel):
    platform: str
    capture_mode: str            # "full_kernel" | "full_pcap" | "standard" | "demo"
    capture_engine: str = "standard"  # "windows_etw" | "linux_af_packet" | "scapy_pcap" | "standard" | "demo"
    pcap_driver_present: bool
    scapy_active: bool
    native_capture_active: bool = False
    is_admin: bool
    can_elevate: bool = False
    linux_setcap_cmd: str = ""
    geoip_city_loaded: bool
    geoip_asn_loaded: bool
    trackers_loaded: bool
    tracker_domain_count: int
    cables_loaded: bool
    cable_count: int
    satellites_loaded: bool = False
    satellite_count: int = 0
    cf_edge_colo: str = ""
    cf_edge_city: str = ""
    cf_warp_status: str = ""
    vpn_active: bool = False
    vpn_adapter: str = ""
    access_baseline_ms: float = 22.0
    google_geolocation_configured: bool = False
    home: HomeLocation
    recording_session_id: Optional[str] = None
    recording_started_at: Optional[float] = None
    demo_mode: bool = False
    passive_mode: bool = False
    lan_skipped_count: int = 0
    udp_sockets_hidden: int = 0
