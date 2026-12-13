"""
NetScope Capture & Flow Orchestrator.
Unifies psutil socket polling, Scapy DNS/TLS-SNI sniffing, OS DNS cache fallback,
offline GeoIP/ASN lookup, Disconnect.me classification, and live delta streaming.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import statistics
import threading
import time
from collections import deque
from typing import Any, Awaitable, Callable, Optional

from backend.capture.dns_fallback import DnsFallbackResolver
from backend.capture.fast_tracer import (
    MIN_WIN32_ICMP_TIMEOUT_MS,
    EnrichedTraceSummary,
    run_fast_parallel_trace,
    win32_icmp_min_rtt,
    win32_parallel_icmp_ready,
)
from backend.capture.psutil_poller import (
    PsutilPoller,
    RawSocketSample,
    classify_app_category,
    detect_vpn_interface,
    get_self_pid_tree,
    infer_app_protocol,
    infer_connection_role,
    infer_service_name,
)
from backend.capture.native_capture import (
    NativeKernelCapture,
    can_request_elevation,
    get_linux_setcap_command,
)
from backend.capture.scapy_sniffer import ScapySniffer
from backend.capture.traceroute import TracerouteRunner
from backend.config import (
    CABLES_DIR,
    get_platform_name,
    is_admin_user,
    is_pcap_driver_present,
    load_settings,
    save_settings,
)
from backend.enrichment.anycast import (
    detect_anycast_provider,
    is_cloud_backbone_asn,
    pop_info,
    probe_cloudflare_edge,
    probe_edge_pop_header,
    resolve_intelligent_location,
)
from backend.enrichment.cable_router import SubmarineCableRouter
from backend.enrichment.classifier import TrafficClassifier
from backend.enrichment.ground_stations import GroundStationRegistry
from backend.enrichment.geoip import (
    GeoIPEnricher,
    detect_device_home_location,
    detect_home_location,
    haversine_km,
    is_local_ipv6_lan,
    is_local_or_private,
)
from backend.enrichment.privacy_score import compute_privacy_report
from backend.enrichment.satellites import SatelliteTracker
from backend.models import (
    ConnectionFlow,
    EngineStatus,
    FlowHopSummary,
    HomeLocation,
    PrivacyReport,
    RouteFidelityType,
    TraceStatusType,
    TracerouteHop,
    TracerouteResult,
    UdpRecentEvent,
)
from backend.storage.demo_data import DemoTrafficSimulator

DeltaCallback = Callable[[dict[str, Any]], Awaitable[None]]

# Methods that represent a verified or user-chosen precise origin — ISP IP auto-refresh
# must NEVER overwrite their coordinates (only refresh ISP/ASN/cf_colo/WARP metadata)!
_PROTECTED_ORIGIN_METHODS: set[str] = {
    "device_gps",
    "os_wifi",
    "wifi_bssid",
    "phone_gps",
    "map_pick",
    "manual",
}

_CONFIDENCE_RANK: dict[str, int] = {
    "verified_edge": 6,
    "verified_rdns": 5,
    "verified_hop": 4,
    "anycast_edge": 3,
    "rtt_physics": 2,
    "rtt_mismatch": 2,
    "geoip": 1,
}


class CaptureManager:
    """Central live telemetry manager feeding WebSockets and SQLite recording."""

    def __init__(self, lazy: bool = False) -> None:
        self.settings = load_settings()
        self.home = HomeLocation(**self.settings["home"])
        self._init_lock = threading.Lock()
        self._initialized: bool = False
        self._geoip: Optional[GeoIPEnricher] = None
        self._classifier: Optional[TrafficClassifier] = None
        self._cable_router: Optional[SubmarineCableRouter] = None
        self._ground_stations: Optional[GroundStationRegistry] = None
        self._satellite_tracker: Optional[SatelliteTracker] = None
        self.poller = PsutilPoller()
        self.native_capture = NativeKernelCapture()
        self.sniffer = ScapySniffer()
        self.dns_fallback = DnsFallbackResolver()
        self.traceroute_runner: Optional[TracerouteRunner] = None
        self.demo_simulator = DemoTrafficSimulator()

        self.flows: dict[str, ConnectionFlow] = {}
        self.active_traces: dict[str, TracerouteResult] = {}
        self.lan_skipped_count: int = 0
        self.udp_sockets_hidden: int = 0
        self.demo_mode: bool = False
        self.passive_mode: bool = bool(self.settings.get("passive_mode", False))

        # Live RTT cache: ip -> (rtt_ms or None, timestamp)
        self._rtt_cache: dict[str, tuple[Optional[float], float]] = {}
        self._rtt_pending: set[str] = set()
        # Live CDN Edge Header PoP cache: ip -> ((pop_code, source_desc) or None, timestamp)
        self._edge_pop_cache: dict[str, tuple[Optional[tuple[str, str]], float]] = {}
        self._edge_pop_pending: set[str] = set()
        # Universal penultimate-hop geo verification cache: subnet_key -> (geo_dict or None, timestamp)
        self._hop_geo_cache: dict[str, tuple[Optional[dict[str, Any]], float]] = {}
        self._hop_geo_pending: set[str] = set()
        # Universal sub-second parallel auto-tracer cache: subnet_key -> (EnrichedTraceSummary or None, timestamp)
        self._auto_trace_cache: dict[str, tuple[Optional[EnrichedTraceSummary], float]] = {}
        self._auto_trace_pending: set[str] = set()
        self._auto_trace_retries: dict[str, int] = {}
        self._access_rtt_samples: deque[float] = deque(maxlen=24)
        self._access_baseline_ms: float = 22.0
        self._cf_warp_status: str = ""
        self._vpn_active: bool = False
        self._vpn_adapter: str = ""
        self._platform = get_platform_name()
        self._last_net_check_ts: float = 0.0
        self._last_live_tick_ts: float = 0.0
        # Real physical machine coordinates (so RTT physics stays accurate if user pins a nearby city
        # like Mianwali, while never warping servers if user simulates a distant origin like New York!)
        self._physical_coords: Optional[tuple[float, float]] = (
            (self.home.lat, self.home.lng)
            if (
                self.home.auto_detect
                or self.home.detected_method in ("device_gps", "os_wifi", "wifi_bssid", "phone_gps")
            )
            else None
        )
        if self._physical_coords is None and self.home.cf_colo:
            cf_p = pop_info(self.home.cf_colo)
            if cf_p:
                self._physical_coords = (cf_p[3], cf_p[4])

        # Previous byte stats per flow for delta bps calculation
        self._prev_bytes: dict[str, tuple[int, int, float]] = {}
        # Sticky UDP local_port -> (pid, pname, app_name, exe_path, last_seen_ts) (60s TTL)
        self._sticky_udp_port_proc: dict[int, tuple[int, str, str, str, float]] = {}
        # Bounded ring buffer of recent UDP bursts/sessions (last 150 distinct flows)
        self._udp_recent_events: dict[str, UdpRecentEvent] = {}
        self._udp_log_dirty: bool = False

        # Recording state (managed together with SQLiteDatabase)
        self.recording_session_id: Optional[str] = None
        self.recording_started_at: Optional[float] = None
        self._on_record_snapshot: Optional[Callable[[str, list[ConnectionFlow]], Awaitable[None]]] = None

        # Cached TeleGeography cables
        self._cables_geojson: Optional[dict[str, Any]] = None
        self._landing_points_geojson: Optional[dict[str, Any]] = None
        self.cable_count: int = 0

        # Subscribers (WebSocket broadcast hooks)
        self._subscribers: set[DeltaCallback] = set()
        self._poll_task: Optional[asyncio.Task] = None
        self._running = False

        if not lazy:
            self.ensure_initialized()

    def ensure_initialized(self) -> None:
        """Thread-safely load heavy offline datasets (GeoIP MMDB, trackers, cables, satellites) once."""
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            self._geoip = GeoIPEnricher()
            self._classifier = TrafficClassifier()
            self._cable_router = SubmarineCableRouter()
            self._ground_stations = GroundStationRegistry()
            self._satellite_tracker = SatelliteTracker()
            self._load_cables()
            self._initialized = True

    @property
    def geoip(self) -> GeoIPEnricher:
        if not self._initialized:
            self.ensure_initialized()
        assert self._geoip is not None
        return self._geoip

    @property
    def classifier(self) -> TrafficClassifier:
        if not self._initialized:
            self.ensure_initialized()
        assert self._classifier is not None
        return self._classifier

    @property
    def cable_router(self) -> SubmarineCableRouter:
        if not self._initialized:
            self.ensure_initialized()
        assert self._cable_router is not None
        return self._cable_router

    @property
    def ground_stations(self) -> GroundStationRegistry:
        if not self._initialized:
            self.ensure_initialized()
        assert self._ground_stations is not None
        return self._ground_stations

    @property
    def satellite_tracker(self) -> SatelliteTracker:
        if not self._initialized:
            self.ensure_initialized()
        assert self._satellite_tracker is not None
        return self._satellite_tracker

    def _load_cables(self) -> None:
        cables_path = CABLES_DIR / "cables.geojson"
        lp_path = CABLES_DIR / "landing_points.geojson"
        meta_path = CABLES_DIR / "cables_meta.json"

        meta_by_id: dict[str, dict[str, Any]] = {}
        if meta_path.exists():
            try:
                raw_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(raw_meta, list):
                    for item in raw_meta:
                        if isinstance(item, dict) and item.get("id"):
                            meta_by_id[str(item["id"])] = item
            except Exception:
                pass

        if cables_path.exists():
            try:
                geo = json.loads(cables_path.read_text(encoding="utf-8"))
                features = geo.get("features", [])
                for feat in features:
                    props = feat.setdefault("properties", {})
                    cid = str(props.get("id") or "")
                    if cid in meta_by_id:
                        props.setdefault("name", meta_by_id[cid].get("name", cid))
                self._cables_geojson = geo
                self.cable_count = len(features)
            except Exception:
                self._cables_geojson = None

        if lp_path.exists():
            try:
                self._landing_points_geojson = json.loads(lp_path.read_text(encoding="utf-8"))
            except Exception:
                self._landing_points_geojson = None

    def get_cables_payload(self) -> dict[str, Any]:
        self.ensure_initialized()
        return {
            "cables": self._cables_geojson or {"type": "FeatureCollection", "features": []},
            "landing_points": self._landing_points_geojson or {"type": "FeatureCollection", "features": []},
            "cable_count": self.cable_count,
        }

    def subscribe(self, cb: DeltaCallback) -> None:
        self._subscribers.add(cb)

    def unsubscribe(self, cb: DeltaCallback) -> None:
        self._subscribers.discard(cb)

    def set_recorder_hook(
        self, hook: Optional[Callable[[str, list[ConnectionFlow]], Awaitable[None]]]
    ) -> None:
        self._on_record_snapshot = hook

    async def broadcast(self, message: dict[str, Any]) -> None:
        if not self._subscribers:
            return
        coros = [cb(message) for cb in list(self._subscribers)]
        await asyncio.gather(*coros, return_exceptions=True)

    @property
    def full_capture_active(self) -> bool:
        """True whenever zero-driver OS kernel capture (Windows ETW / Linux AF_PACKET) OR Scapy/Npcap is active."""
        return self.native_capture.active or self.sniffer.active

    async def start(self) -> None:
        if self._running:
            return
        self.ensure_initialized()
        self._running = True

        # Tier 1 (Zero-Driver Native Kernel Capture): Windows ETW (when Admin) or Linux AF_PACKET (when root/CAP_NET_RAW)
        self.native_capture.start()
        # Tier 2 (Optional fallback): Scapy/Npcap if already installed with non-admin access
        if not self.native_capture.active and is_pcap_driver_present():
            self.sniffer.start()
        self.traceroute_runner = TracerouteRunner(
            geoip=self.geoip, scapy_active=self.sniffer.active
        )

        # Auto-detect home city & live Cloudflare BGP PoP in background (privacy-safe)
        asyncio.create_task(self._refresh_home_location(force=False))
        # Refresh live CelesTrak orbital satellite catalog if stale (> 6h)
        asyncio.create_task(self.satellite_tracker.refresh_from_celestrak(force=False))

        # Start 500ms capture loop
        self._poll_task = asyncio.create_task(self._poll_loop())

    async def _refresh_home_location(self, force: bool = False) -> HomeLocation:
        """
        Refresh ISP / ASN / Cloudflare PoP / WARP telemetry.
        When `force=False`, NEVER overwrite coordinates of a precise or user-pinned origin
        (`device_gps`, `os_wifi`, `wifi_bssid`, `phone_gps`, `map_pick`, `manual`)!
        """
        vpn_on, vpn_name = detect_vpn_interface()
        self._vpn_active = vpn_on
        self._vpn_adapter = vpn_name

        coords_protected = (
            not force
            and (
                not self.home.auto_detect
                or self.home.detected_method in _PROTECTED_ORIGIN_METHODS
            )
        )

        if not coords_protected:
            detected = await detect_home_location(self.home, self.geoip, force=force)
            self._physical_coords = (detected.lat, detected.lng)
            cf_trace = await probe_cloudflare_edge()
            self._cf_warp_status = str(cf_trace.get("warp") or "")
            changed = (
                detected.lat != self.home.lat
                or detected.lng != self.home.lng
                or detected.city != self.home.city
                or detected.cf_colo != self.home.cf_colo
                or detected.isp != self.home.isp
                or detected.auto_detect != self.home.auto_detect
            )
            if changed:
                self.home = detected
                self.settings["home"] = self.home.model_dump()
                save_settings(self.settings)
                self._recompute_flow_locations()
                await self.broadcast({"type": "home_updated", "home": self.home.model_dump()})
                await self.broadcast(self.get_initial_snapshot())
            return self.home

        # Origin coordinates are locked (device GPS / Wi-Fi / phone GPS / manual pin):
        # refresh ONLY live Cloudflare PoP, WARP status, and public IP metadata!
        cf = await probe_cloudflare_edge()
        self._cf_warp_status = str(cf.get("warp") or "")
        new_colo = cf.get("colo", "").upper()
        new_ip = cf.get("ip", "")
        updates: dict[str, Any] = {}
        if new_colo and new_colo != self.home.cf_colo:
            updates["cf_colo"] = new_colo
        if new_ip and new_ip != self.home.public_ip:
            updates["public_ip"] = new_ip
            local_meta = self.geoip.lookup(new_ip)
            if local_meta.get("org"):
                updates["isp"] = str(local_meta["org"])
            if local_meta.get("asn"):
                updates["asn"] = int(local_meta["asn"])
        if self._physical_coords is None and (new_colo or self.home.cf_colo):
            cf_p = pop_info(new_colo or self.home.cf_colo)
            if cf_p:
                self._physical_coords = (cf_p[3], cf_p[4])
        if updates:
            self.home = self.home.model_copy(update=updates)
            self.settings["home"] = self.home.model_dump()
            save_settings(self.settings)
            self._recompute_flow_locations()
            await self.broadcast({"type": "home_updated", "home": self.home.model_dump()})
        return self.home

    async def auto_detect_home(self) -> HomeLocation:
        """User-triggered real-time internet location auto-detection."""
        return await self._refresh_home_location(force=True)

    async def auto_detect_device_home(self) -> dict[str, Any]:
        """Google-Maps-style device location detection (OS GPS/Wi-Fi + active BSSID scan + live ISP/CF telemetry)."""
        google_key = str(self.settings.get("google_geolocation_api_key") or "").strip()
        res = await detect_device_home_location(self.home, self.geoip, google_api_key=google_key)
        detected_home: HomeLocation = res["home"]
        if res.get("precise"):
            self._physical_coords = (detected_home.lat, detected_home.lng)
            self.home = detected_home
            self.settings["home"] = self.home.model_dump()
            save_settings(self.settings)
            self._recompute_flow_locations()
            await self.broadcast({"type": "home_updated", "home": self.home.model_dump()})
            await self.broadcast(self.get_initial_snapshot())
        else:
            # Refresh live ISP / ASN / Cloudflare PoP metadata without overwriting user's exact pinned town
            self.home = self.home.model_copy(
                update={
                    "public_ip": detected_home.public_ip or self.home.public_ip,
                    "isp": detected_home.isp or self.home.isp,
                    "asn": detected_home.asn or self.home.asn,
                    "cf_colo": detected_home.cf_colo or self.home.cf_colo,
                    "is_satellite_isp": detected_home.is_satellite_isp,
                }
            )
            self.settings["home"] = self.home.model_dump()
            save_settings(self.settings)
            await self.broadcast({"type": "home_updated", "home": self.home.model_dump()})
        return {
            "precise": bool(res.get("precise")),
            "source": str(res.get("source") or "IPAddress"),
            "accuracy_m": res.get("accuracy_m"),
            "os_status": str(res.get("os_status") or "unavailable"),
            "wifi_aps_found": int(res.get("wifi_aps_found") or 0),
            "wifi_fixed_aps": int(res.get("wifi_fixed_aps") or 0),
            "message": str(res.get("message") or ""),
            "home": self.home.model_dump(),
            "ip_suggested_home": detected_home.model_dump(),
        }

    def set_google_geolocation_api_key(self, api_key: str) -> bool:
        """Store or clear optional local-only Google Geolocation API key in data/settings.json."""
        clean = (api_key or "").strip()
        self.settings["google_geolocation_api_key"] = clean
        save_settings(self.settings)
        return bool(clean)

    def _recompute_flow_locations(self) -> None:
        """Re-apply intelligent Anycast/rDNS/RTT geolocation and distances after an origin change."""
        for flow in self.flows.values():
            if not self.demo_mode:
                raw_geo = self.geoip.lookup(flow.remote_ip)
                fb_rec = self.dns_fallback.lookup(flow.remote_ip)
                rdns_host = (
                    fb_rec.raw_ptr
                    if (fb_rec and fb_rec.raw_ptr)
                    else (
                        flow.cname_chain[0]
                        if (flow.cname_chain and flow.domain_source != "tls_cert")
                        else (flow.domain if flow.domain_source == "rdns" else "")
                    )
                )
                dom_for_geo = flow.domain if flow.domain_source in ("dns", "tls_sni", "os_cache") else ""
                rtt_entry = self._rtt_cache.get(flow.remote_ip)
                rtt_val = rtt_entry[0] if rtt_entry else flow.rtt_ms
                claimed_fiber_rtt = self._claimed_fiber_rtt(raw_geo)
                hop_entry = self._hop_geo_cache.get(self._trace_cache_key(flow.remote_ip, raw_geo))
                verified_hop = hop_entry[0] if hop_entry else None
                edge_entry = self._edge_pop_cache.get(flow.remote_ip)
                verified_edge = edge_entry[0] if edge_entry else None
                geo = resolve_intelligent_location(
                    ip_str=flow.remote_ip,
                    raw_geo=raw_geo,
                    home=self.home,
                    domain=dom_for_geo,
                    rdns_host=rdns_host,
                    rtt_ms=rtt_val,
                    live_cf_colo=self.home.cf_colo,
                    physical_coords=self._physical_coords,
                    claimed_fiber_rtt_ms=claimed_fiber_rtt,
                    verified_hop_geo=verified_hop,
                    verified_edge_pop=verified_edge,
                    fiber_km_fn=self._fiber_km_from_home,
                    access_baseline_ms=self._access_baseline_ms,
                )
                if geo.get("lat") is not None and geo.get("lng") is not None:
                    flow.lat = float(geo["lat"])
                    flow.lng = float(geo["lng"])
                    flow.city = str(geo.get("city") or flow.city)
                    flow.country = str(geo.get("country") or flow.country)
                    flow.country_code = str(geo.get("country_code") or flow.country_code)
                    flow.rtt_ms = rtt_val
                    flow.is_anycast = bool(geo.get("is_anycast", False))
                    flow.geo_corrected = bool(geo.get("geo_corrected", False))
                    flow.geo_note = str(geo.get("geo_note") or "")
                    flow.geo_confidence = str(geo.get("geo_confidence") or "geoip")  # type: ignore[assignment]
                    flow.raw_geo_location = str(geo.get("raw_geo_location") or "")
                    tr_entry = self._auto_trace_cache.get(self._trace_cache_key(flow.remote_ip, raw_geo))
                    tr_sum = tr_entry[0] if tr_entry else None
                    dist_tmp = haversine_km(self.home.lat, self.home.lng, flow.lat, flow.lng)
                    tm, te = self._classify_real_transport(
                        base_medium=str(geo.get("transport_medium") or "subsea_fiber"),
                        dist_km=dist_tmp,
                        dest_country=flow.country,
                        dest_cc=flow.country_code,
                        org_name=flow.org_name,
                        geo_note=flow.geo_note,
                        trace_summary=tr_sum,
                    )
                    flow.transport_medium = tm
                    flow.transport_evidence = te
                    flow.route_fidelity = self._compute_route_fidelity(
                        tm, bool(flow.route_hops), bool(tr_sum and tr_sum.public_hop_count > 0)
                    )
            flow.distance_km = haversine_km(self.home.lat, self.home.lng, flow.lat, flow.lng)

    async def stop(self) -> None:
        self._running = False
        if self._poll_task:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except asyncio.CancelledError:
                pass
        self.native_capture.stop()
        self.sniffer.stop()
        if self._geoip is not None:
            self._geoip.close()

    def update_home_location(self, new_home: HomeLocation) -> HomeLocation:
        # Preserve live Cloudflare edge / public IP metadata if not overwritten
        merged = new_home.model_copy(
            update={
                "lat": round(float(new_home.lat), 5),
                "lng": round(float(new_home.lng), 5),
                "cf_colo": new_home.cf_colo or self.home.cf_colo,
                "public_ip": new_home.public_ip or self.home.public_ip,
                "isp": new_home.isp or self.home.isp,
                "asn": new_home.asn or self.home.asn,
                "is_satellite_isp": new_home.is_satellite_isp or self.home.is_satellite_isp,
            }
        )
        # Keep physical coordinates in sync when updated via real device/Wi-Fi/phone GNSS positioning
        if merged.detected_method in ("device_gps", "os_wifi", "wifi_bssid", "phone_gps"):
            self._physical_coords = (merged.lat, merged.lng)
        elif merged.auto_detect and merged.detected_method == "ip_auto":
            self._physical_coords = (merged.lat, merged.lng)
        self.home = merged
        self.settings["home"] = merged.model_dump()
        save_settings(self.settings)
        self._recompute_flow_locations()
        return self.home

    def set_demo_mode(self, enabled: bool) -> bool:
        self.demo_mode = enabled
        self.flows.clear()
        self._prev_bytes.clear()
        self._udp_recent_events.clear()
        self._udp_log_dirty = True
        if enabled:
            self.demo_simulator.reset()
        return self.demo_mode

    def set_passive_mode(self, enabled: bool) -> bool:
        self.passive_mode = bool(enabled)
        self.settings["passive_mode"] = self.passive_mode
        save_settings(self.settings)
        return self.passive_mode

    def get_status(self) -> EngineStatus:
        self.ensure_initialized()
        plat = get_platform_name()
        if self.demo_mode:
            mode = "demo"
            engine = "demo"
        elif self.native_capture.active:
            mode = "full_kernel"
            engine = self.native_capture.engine_name or "native_kernel"
        elif self.sniffer.active:
            mode = "full_pcap"
            engine = "scapy_pcap"
        else:
            mode = "standard"
            engine = "standard"

        cf_city = ""
        if self.home.cf_colo:
            info = pop_info(self.home.cf_colo)
            if info:
                cf_city = f"{info[0]}, {info[1]}"
        return EngineStatus(
            platform=plat,
            capture_mode=mode,
            capture_engine=engine,
            pcap_driver_present=is_pcap_driver_present(),
            scapy_active=self.sniffer.active,
            native_capture_active=self.native_capture.active,
            is_admin=is_admin_user(),
            can_elevate=can_request_elevation(),
            linux_setcap_cmd=get_linux_setcap_command() if plat == "linux" else "",
            geoip_city_loaded=self.geoip.city_loaded,
            geoip_asn_loaded=self.geoip.asn_loaded,
            trackers_loaded=self.classifier.loaded_from_file,
            tracker_domain_count=self.classifier.domain_count,
            cables_loaded=self._cables_geojson is not None,
            cable_count=self.cable_count,
            satellites_loaded=self.satellite_tracker.ready,
            satellite_count=len(self.satellite_tracker.elements),
            cf_edge_colo=self.home.cf_colo,
            cf_edge_city=cf_city,
            cf_warp_status=self._cf_warp_status,
            vpn_active=self._vpn_active or self._cf_warp_status.lower() in ("on", "plus"),
            vpn_adapter=self._vpn_adapter or ("Cloudflare WARP" if self._cf_warp_status.lower() in ("on", "plus") else ""),
            access_baseline_ms=round(self._access_baseline_ms, 1),
            google_geolocation_configured=bool((self.settings.get("google_geolocation_api_key") or "").strip()),
            home=self.home,
            recording_session_id=self.recording_session_id,
            recording_started_at=self.recording_started_at,
            demo_mode=self.demo_mode,
            passive_mode=self.passive_mode,
            lan_skipped_count=self.lan_skipped_count,
            udp_sockets_hidden=0 if (self.full_capture_active or self.demo_mode) else self.udp_sockets_hidden,
        )

    async def retry_full_capture(self) -> EngineStatus:
        """Re-check zero-driver kernel capture (Windows ETW / Linux AF_PACKET) and optional Npcap/libpcap live."""
        if not self.native_capture.active:
            self.native_capture.start()
        if not self.full_capture_active and is_pcap_driver_present():
            self.sniffer.start()
        if self.traceroute_runner is not None:
            self.traceroute_runner.scapy_active = self.sniffer.active
        await self.broadcast(self.get_initial_snapshot())
        return self.get_status()

    def get_privacy_report(self) -> PrivacyReport:
        return compute_privacy_report(self.flows.values())

    def get_udp_recent_events(self, limit: int = 150) -> list[dict[str, Any]]:
        """Return the most recent distinct UDP bursts/sessions ordered newest-first."""
        ordered = sorted(
            self._udp_recent_events.values(),
            key=lambda e: (e.last_seen, e.bytes_sent + e.bytes_recv),
            reverse=True,
        )
        return [ev.model_dump() for ev in ordered[: max(1, min(300, limit))]]

    def _upsert_udp_recent_event(self, flow: ConnectionFlow, is_active: bool) -> None:
        if flow.protocol != "UDP":
            return
        prev = self._udp_recent_events.get(flow.flow_id)
        ev = UdpRecentEvent(
            id=flow.flow_id,
            flow_id=flow.flow_id,
            app_name=flow.app_name,
            app_category=flow.app_category,
            service_name=flow.service_name,
            pid=flow.pid,
            local_port=flow.local_port,
            remote_ip=flow.remote_ip,
            remote_port=flow.remote_port,
            app_protocol=flow.app_protocol,
            domain=flow.domain,
            category=flow.category,
            city=flow.city,
            country=flow.country,
            country_code=flow.country_code,
            lat=flow.lat,
            lng=flow.lng,
            packets_sent=max(flow.packets_sent, prev.packets_sent if prev else 0),
            packets_recv=max(flow.packets_recv, prev.packets_recv if prev else 0),
            bytes_sent=max(flow.bytes_sent, prev.bytes_sent if prev else 0),
            bytes_recv=max(flow.bytes_recv, prev.bytes_recv if prev else 0),
            first_seen=min(flow.first_seen, prev.first_seen) if (prev and prev.first_seen > 0) else flow.first_seen,
            last_seen=max(flow.last_seen, prev.last_seen if prev else 0.0),
            is_active=is_active,
        )
        self._udp_recent_events[flow.flow_id] = ev
        self._udp_log_dirty = True
        if len(self._udp_recent_events) > 150:
            oldest = sorted(self._udp_recent_events.items(), key=lambda kv: kv[1].last_seen)
            for k, _ in oldest[: len(self._udp_recent_events) - 150]:
                self._udp_recent_events.pop(k, None)

    def get_initial_snapshot(self) -> dict[str, Any]:
        return {
            "type": "init_state",
            "status": self.get_status().model_dump(),
            "flows": [f.model_dump() for f in self.flows.values()],
            "udp_recent_events": self.get_udp_recent_events(150),
            "privacy": self.get_privacy_report().model_dump(),
            "bandwidth": {
                "bps_in": round(self.poller.last_system_bps_in, 1),
                "bps_out": round(self.poller.last_system_bps_out, 1),
            },
        }

    async def start_traceroute(
        self, target_ip: str, target_domain: str = "", app_name: str = "", flow_id: str = ""
    ) -> TracerouteResult:
        if self.demo_mode:
            result = await self.demo_simulator.run_demo_traceroute(
                target_ip=target_ip,
                target_domain=target_domain,
                app_name=app_name,
                flow_id=flow_id,
                home=self.home,
                on_update=self._on_traceroute_update,
            )
            self.active_traces[result.id] = result
            return result

        assert self.traceroute_runner is not None
        edge_entry = self._edge_pop_cache.get(target_ip)
        verified_edge = edge_entry[0] if edge_entry else None
        result = await self.traceroute_runner.run(
            target_ip=target_ip,
            home=self.home,
            on_update=self._on_traceroute_update,
            target_domain=target_domain,
            app_name=app_name,
            flow_id=flow_id,
            physical_coords=self._physical_coords,
            fiber_km_fn=self._fiber_km_from_home,
            verified_edge_pop=verified_edge,
            access_baseline_ms=self._access_baseline_ms,
        )
        self.active_traces[result.id] = result
        return result

    async def _on_traceroute_update(
        self, result: TracerouteResult, hop: Optional[TracerouteHop]
    ) -> None:
        self.active_traces[result.id] = result
        # Feed measured final-hop RTT back into our live RTT cache (preferring minimum true propagation RTT!)
        if hop and hop.ip == result.target_ip and hop.rtt_ms is not None and hop.rtt_ms > 0:
            prev_rtt = self._rtt_cache.get(hop.ip)
            best_rtt = min(prev_rtt[0], hop.rtt_ms) if (prev_rtt and prev_rtt[0]) else hop.rtt_ms
            self._rtt_cache[hop.ip] = (best_rtt, time.time())
        await self.broadcast(
            {
                "type": "traceroute_update",
                "trace": result.model_dump(),
                "latest_hop": hop.model_dump() if hop else None,
            }
        )

    @staticmethod
    def _subnet_key(ip: str) -> str:
        try:
            obj = ipaddress.ip_address(ip.split("%")[0].strip())
            if obj.version == 4:
                return str(ipaddress.ip_network(f"{obj}/24", strict=False))
            return str(ipaddress.ip_network(f"{obj}/48", strict=False))
        except ValueError:
            return ip

    def _trace_cache_key(self, ip: str, raw_geo: Optional[dict[str, Any]] = None) -> str:
        """
        Key trace/hop caches by exact IP for Anycast & cloud-backbone prefixes so distinct VIPs
        in the same /24 or /48 never bleed hops across each other; use /24 or /48 for unicast.
        """
        clean = (ip or "").split("%")[0].strip()
        asn = int((raw_geo or {}).get("asn") or 0)
        org = str((raw_geo or {}).get("org") or "")
        if is_cloud_backbone_asn(asn) or detect_anycast_provider(clean, asn=asn, org_name=org):
            return clean
        return self._subnet_key(clean)

    def _record_access_rtts(self, samples: list[float]) -> None:
        """Continuously calibrate real ISP access RTT baseline from domestic TTL 3-5 hops."""
        for val in samples:
            if 2.0 <= val <= 120.0:
                self._access_rtt_samples.append(float(val))
        if len(self._access_rtt_samples) >= 3:
            med = float(statistics.median(self._access_rtt_samples))
            self._access_baseline_ms = round(max(8.0, min(80.0, med)), 1)

    @staticmethod
    def _compute_route_fidelity(
        transport_medium: str,
        has_route_hops: bool,
        trace_verified: bool,
    ) -> RouteFidelityType:
        if transport_medium == "terrestrial_fiber":
            return "measured_hops" if has_route_hops else "direct_geoip"
        if has_route_hops and trace_verified:
            return "hop_anchored_cable"
        if transport_medium in ("subsea_fiber", "anycast_edge"):
            return "estimated_cable"
        return "direct_geoip"

    def _fiber_km_from_home(self, tlat: float, tlng: float, tcountry: str) -> Optional[float]:
        """Return real Dijkstra subsea+terrestrial optical fiber distance (km) from home to target."""
        try:
            route = self.cable_router.compute_route(
                round(self.home.lat, 2),
                round(self.home.lng, 2),
                self.home.country or "",
                round(float(tlat), 2),
                round(float(tlng), 2),
                tcountry or "",
            )
            return float(route.get("fiber_km") or 0.0) or None
        except Exception:
            return None

    def _claimed_fiber_rtt(self, raw_geo: dict[str, Any]) -> Optional[float]:
        """Compute the real subsea optical fiber RTT floor to DB-IP's claimed destination."""
        lat = raw_geo.get("lat")
        lng = raw_geo.get("lng")
        if lat is None or lng is None:
            return None
        try:
            route = self.cable_router.compute_route(
                round(self.home.lat, 2),
                round(self.home.lng, 2),
                self.home.country or "",
                round(float(lat), 2),
                round(float(lng), 2),
                str(raw_geo.get("country") or ""),
            )
            return float(route.get("min_fiber_rtt_ms") or 0.0) or None
        except Exception:
            return None

    async def _icmp_ping_rtt(self, ip: str, count: int = 2) -> Optional[float]:
        """Non-blocking multi-sample OS ICMP ping probe returning minimum propagation RTT (locale-independent on Windows)."""
        try:
            n = max(1, min(3, count))
            if self._platform == "windows" and win32_parallel_icmp_ready():
                loop = asyncio.get_running_loop()
                win_rtt = await asyncio.wait_for(
                    loop.run_in_executor(None, win32_icmp_min_rtt, ip, n, MIN_WIN32_ICMP_TIMEOUT_MS),
                    timeout=4.5,
                )
                if win_rtt is not None:
                    return win_rtt
                return None

            if self._platform == "windows":
                cmd = ["ping", "-n", str(n), "-w", str(MIN_WIN32_ICMP_TIMEOUT_MS), ip]
                kwargs: dict[str, Any] = {
                    "creationflags": getattr(asyncio.subprocess, "CREATE_NO_WINDOW", 0x08000000)
                }
            else:
                is_v6 = ":" in ip
                cmd = ["ping6" if is_v6 else "ping", "-c", str(n), "-i", "0.2", "-W", "1", "--", ip]
                kwargs = {}

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                **kwargs,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=3.2)
            text = stdout.decode("utf-8", errors="ignore")
            samples = [
                float(m.group(1))
                for m in re.finditer(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", text, re.IGNORECASE)
            ]
            if re.search(r"time<1ms", text, re.IGNORECASE):
                samples.append(0.8)
            if samples:
                return round(min(samples), 1)
        except Exception:
            pass
        return None

    async def _single_tcp_rtt(self, ip: str, tcp_port: int) -> Optional[float]:
        try:
            t0 = time.perf_counter()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, tcp_port), timeout=1.25
            )
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return ms
        except Exception:
            return None

    def _schedule_rtt_probe(
        self, ip: str, port: int, proto: str, loop: asyncio.AbstractEventLoop
    ) -> None:
        """
        Universal Minimum-RTT Dual-Probe Engine for EVERY application:
          - Measures fast TCP handshake RTT + 2-packet ICMP minimum RTT so single-packet wireless
            wake-up spikes never hide speed-of-light GeoIP violations!
        """
        if self.passive_mode or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        now = time.time()
        cached = self._rtt_cache.get(ip)
        if cached and (now - cached[1]) < 600.0:
            return
        if ip in self._rtt_pending or len(self._rtt_pending) >= 12:
            return
        self._rtt_pending.add(ip)

        tcp_port = port if proto == "TCP" else (443 if (proto == "UDP" and port == 443) else 0)

        async def _probe() -> None:
            samples: list[float] = []
            try:
                if tcp_port > 0:
                    s1 = await self._single_tcp_rtt(ip, tcp_port)
                    if s1 is not None:
                        samples.append(s1)

                # Always run 2-sample ICMP min when TCP was unavailable OR > 50ms (eliminates cold-socket jitter!)
                if not samples or min(samples) > 50.0:
                    icmp_min = await self._icmp_ping_rtt(ip, count=2)
                    if icmp_min is not None:
                        samples.append(icmp_min)
                    elif tcp_port > 0 and len(samples) == 1:
                        # Server blocks ICMP: take a 2nd warm TCP sample to filter wireless jitter
                        s2 = await self._single_tcp_rtt(ip, tcp_port)
                        if s2 is not None:
                            samples.append(s2)

                measured = round(min(samples), 1) if samples else None
                self._rtt_cache[ip] = (measured, time.time())
            except Exception:
                self._rtt_cache[ip] = (None, time.time())
            finally:
                self._rtt_pending.discard(ip)

        loop.create_task(_probe())

    def _schedule_edge_pop_probe(
        self,
        ip: str,
        port: int,
        domain: str,
        provider: Optional[str],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        """
        Verify exact serving CDN/Anycast Edge IATA PoP via HTTP/HTTPS response headers
        (`CF-RAY`, `/cdn-cgi/trace`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`).
        """
        if self.passive_mode or port not in (80, 443, 8080, 8443) or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        now = time.time()
        cached = self._edge_pop_cache.get(ip)
        if cached and (now - cached[1]) < 1800.0:
            return
        if ip in self._edge_pop_pending or len(self._edge_pop_pending) >= 6:
            return
        self._edge_pop_pending.add(ip)

        async def _run_edge() -> None:
            hit: Optional[tuple[str, str]] = None
            try:
                hit = await probe_edge_pop_header(ip, port=port, domain=domain, provider=provider)
            except Exception:
                hit = None
            finally:
                self._edge_pop_cache[ip] = (hit, time.time())
                self._edge_pop_pending.discard(ip)

        loop.create_task(_run_edge())

    def _schedule_auto_trace(
        self,
        ip: str,
        port: int,
        loop: asyncio.AbstractEventLoop,
        raw_geo: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Parallel Background Auto-Tracer for active destinations:
          - Uses native unprivileged Win32 `IcmpSendEcho` / `Icmp6SendEcho2` with >= 1500 ms floor
          - Captures real intermediate travel cities, IXP peering LANs, transit carrier ASNs,
            minimum final-hop RTT, dynamic ISP access baseline, and sustained satellite signatures!
          - Failed/blocked traces expire after 60 s (up to 2 automatic retries) instead of 30 minutes.
        """
        if self.passive_mode or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        cache_key = self._trace_cache_key(ip, raw_geo)
        now = time.time()
        cached = self._auto_trace_cache.get(cache_key)
        if cached:
            prev_summary, cached_ts = cached
            age = now - cached_ts
            if prev_summary is not None and prev_summary.trace_status == "full":
                if age < 1800.0:
                    return
            else:
                retries_done = self._auto_trace_retries.get(cache_key, 0)
                if age < 60.0 or retries_done >= 2:
                    return
                self._auto_trace_retries[cache_key] = retries_done + 1
        if cache_key in self._auto_trace_pending or len(self._auto_trace_pending) >= 3:
            return
        self._auto_trace_pending.add(cache_key)

        edge_entry = self._edge_pop_cache.get(ip)
        verified_edge = edge_entry[0] if edge_entry else None

        async def _run_auto() -> None:
            summary: Optional[EnrichedTraceSummary] = None
            try:
                summary = await asyncio.wait_for(
                    loop.run_in_executor(
                        None,
                        lambda: run_fast_parallel_trace(
                            target_ip=ip,
                            geoip=self.geoip,
                            home=self.home,
                            max_hops=24,
                            timeout_ms=MIN_WIN32_ICMP_TIMEOUT_MS,
                            remote_port=port,
                            scapy_active=self.sniffer.active,
                            physical_coords=self._physical_coords,
                            fiber_km_fn=self._fiber_km_from_home,
                            verified_edge_pop=verified_edge,
                            access_baseline_ms=self._access_baseline_ms,
                        ),
                    ),
                    timeout=7.5,
                )
                if summary:
                    if summary.isp_access_rtts:
                        self._record_access_rtts(summary.isp_access_rtts)
                    if summary.final_hop_rtt_ms is not None and summary.final_hop_rtt_ms > 0:
                        prev_rtt = self._rtt_cache.get(ip)
                        best_rtt = (
                            min(prev_rtt[0], summary.final_hop_rtt_ms)
                            if (prev_rtt and prev_rtt[0])
                            else summary.final_hop_rtt_ms
                        )
                        self._rtt_cache[ip] = (best_rtt, time.time())
                    if summary.penultimate_verified_geo:
                        self._hop_geo_cache[cache_key] = (summary.penultimate_verified_geo, time.time())
            except Exception:
                summary = None
            finally:
                self._auto_trace_cache[cache_key] = (summary, time.time())
                self._auto_trace_pending.discard(cache_key)

        loop.create_task(_run_auto())

    def _classify_real_transport(
        self,
        base_medium: str,
        dist_km: float,
        dest_country: str,
        dest_cc: str,
        org_name: str,
        geo_note: str,
        trace_summary: Optional[EnrichedTraceSummary],
    ) -> tuple[str, str]:
        """
        Determine the TRUE physical transport medium + plain-English measurement proof for every flow:
          - `satellite`: ONLY when home ISP, destination ASN, Starlink gateway, or sustained satellite hop proves satellite!
          - `terrestrial_fiber`: Domestic / short overland route with no ocean crossing!
          - `subsea_fiber`: International sea/ocean-crossing route (with honest measured vs estimated wording)!
        """
        if base_medium == "satellite" or (trace_summary and trace_summary.satellite_detected):
            reason = (
                trace_summary.satellite_reason
                if (trace_summary and trace_summary.satellite_reason)
                else (f"Satellite ISP ({self.home.isp})" if self.home.is_satellite_isp else f"Satellite network ({org_name})")
            )
            return ("satellite", f"Verified Satellite · {reason}")

        same_country = bool(
            self.home.country_code
            and dest_cc
            and self.home.country_code.upper() == dest_cc.upper()
            and dest_cc.upper() != "XX"
        )
        is_domestic = (same_country and dist_km < 1400.0) or dist_km < 200.0 or bool(
            trace_summary and trace_summary.domestic_only and same_country
        )

        pub_hops = trace_summary.public_hop_count if trace_summary else 0
        carriers = ", ".join(trace_summary.transit_orgs[:2]) if (trace_summary and trace_summary.transit_orgs) else ""

        if is_domestic:
            if pub_hops > 0:
                via = f" via {carriers}" if carriers else ""
                return ("terrestrial_fiber", f"Measured {pub_hops} public hop(s) inside {dest_country}{via}")
            return ("terrestrial_fiber", f"Estimated domestic fiber ({dist_km:.0f} km inside {dest_country})")

        if pub_hops > 0:
            via = f" via {carriers}" if carriers else ""
            status_lbl = "Full" if (trace_summary and trace_summary.trace_status == "full") else "Partial"
            return ("subsea_fiber", f"{status_lbl} {pub_hops}-hop trace{via} · Estimated Subsea Corridor")
        if geo_note:
            return ("subsea_fiber", f"Estimated Subsea Corridor · {geo_note}")
        return ("subsea_fiber", f"Estimated Subsea Corridor ({dist_km:.0f} km to {dest_country})")

    async def _check_network_change(self) -> None:
        """Detect VPN/WARP/Wi-Fi/ISP switches and refresh metadata (never overwriting pinned/GPS coords)."""
        vpn_on, vpn_name = detect_vpn_interface()
        self._vpn_active = vpn_on
        self._vpn_adapter = vpn_name
        cf = await probe_cloudflare_edge()
        self._cf_warp_status = str(cf.get("warp") or "")
        new_ip = cf.get("ip", "")
        new_colo = cf.get("colo", "").upper()
        if (new_ip and self.home.public_ip and new_ip != self.home.public_ip) or (
            new_colo and self.home.cf_colo and new_colo != self.home.cf_colo
        ):
            # Pass force=False so protected coordinates (GPS/Wi-Fi/Phone/Manual) are NEVER overwritten!
            await self._refresh_home_location(force=False)

    def _prune_caches(self, now: float) -> None:
        """Periodically prune all in-memory RTT, edge-PoP, traceroute, DNS, and sniffer caches."""
        ttl = 1800.0
        max_entries = 2048
        cutoff = now - ttl
        for cache in (self._rtt_cache, self._edge_pop_cache, self._hop_geo_cache, self._auto_trace_cache):
            for k in [k for k, v in cache.items() if v[1] < cutoff]:
                cache.pop(k, None)
            if len(cache) > max_entries:
                ordered = sorted(cache.items(), key=lambda kv: kv[1][1])
                for k, _ in ordered[: len(cache) - max_entries]:
                    cache.pop(k, None)

        # Keep at most the 32 most recent manual traceroutes in memory
        if len(self.active_traces) > 32:
            ordered_tr = sorted(self.active_traces.items(), key=lambda kv: kv[1].started_at)
            for k, _ in ordered_tr[: len(self.active_traces) - 32]:
                self.active_traces.pop(k, None)

        # Prune stale _prev_bytes keys no longer in active flows
        if len(self._prev_bytes) > max_entries:
            for fid in [fid for fid in self._prev_bytes if fid not in self.flows]:
                self._prev_bytes.pop(fid, None)

        # Prune stale sticky UDP port->process entries (> 60s)
        sticky_cutoff = now - 60.0
        for lp in [lp for lp, v in self._sticky_udp_port_proc.items() if v[4] < sticky_cutoff]:
            self._sticky_udp_port_proc.pop(lp, None)

        self.native_capture.prune(now)
        self.sniffer.prune(now)
        self.dns_fallback.prune(now)

    async def _poll_loop(self) -> None:
        loop = asyncio.get_running_loop()
        interval_sec = max(0.35, float(self.settings.get("poll_interval_ms", 500)) / 1000.0)
        expiry_sec = float(self.settings.get("flow_expiry_seconds", 45))
        tick_counter = 0

        while self._running:
            t_start = time.perf_counter()
            try:
                now = time.time()
                # Check for public IP / VPN / WARP / Wi-Fi changes every ~60s
                if (now - self._last_net_check_ts) >= 60.0:
                    self._last_net_check_ts = now
                    asyncio.create_task(self._check_network_change())

                if self.demo_mode:
                    added, updated, expired, bps_in, bps_out = self._tick_demo(now)
                else:
                    added, updated, expired, bps_in, bps_out = await self._tick_live(
                        now, expiry_sec, loop, tick_counter
                    )

                tick_counter += 1
                if tick_counter % 60 == 0:
                    self._prune_caches(now)

                # Record active flows to SQLite every 2 ticks (~1s) when recording
                if (
                    self.recording_session_id
                    and self._on_record_snapshot
                    and tick_counter % 2 == 0
                    and self.flows
                ):
                    await self._on_record_snapshot(
                        self.recording_session_id, list(self.flows.values())
                    )

                # Push delta + periodic privacy refresh (every 4 ticks / ~2s)
                payload: dict[str, Any] = {
                    "type": "flow_delta",
                    "timestamp": now,
                    "added": [f.model_dump() for f in added],
                    "updated": [f.model_dump() for f in updated],
                    "expired": expired,
                    "bandwidth": {
                        "bps_in": round(bps_in, 1),
                        "bps_out": round(bps_out, 1),
                    },
                    "lan_skipped_count": self.lan_skipped_count,
                    "udp_sockets_hidden": 0 if (self.full_capture_active or self.demo_mode) else self.udp_sockets_hidden,
                }
                if tick_counter % 4 == 0 or added or expired:
                    payload["privacy"] = self.get_privacy_report().model_dump()
                if self._udp_log_dirty and (tick_counter % 2 == 0 or added or expired):
                    payload["udp_recent_events"] = self.get_udp_recent_events(150)
                    self._udp_log_dirty = False

                await self.broadcast(payload)
            except asyncio.CancelledError:
                break
            except Exception:
                pass

            elapsed = time.perf_counter() - t_start
            await asyncio.sleep(max(0.05, interval_sec - elapsed))

    def _tick_demo(
        self, now: float
    ) -> tuple[list[ConnectionFlow], list[ConnectionFlow], list[str], float, float]:
        demo_flows, bps_in, bps_out = self.demo_simulator.step(now, self.home)
        added: list[ConnectionFlow] = []
        updated: list[ConnectionFlow] = []
        seen: set[str] = set()

        for df in demo_flows:
            df.last_activity_at = now if (df.bps_in + df.bps_out) > 40 else (df.last_activity_at or now)
            seen.add(df.flow_id)
            if df.flow_id not in self.flows:
                self.flows[df.flow_id] = df
                added.append(df)
            else:
                self.flows[df.flow_id] = df
                updated.append(df)
            if df.protocol == "UDP":
                self._upsert_udp_recent_event(df, is_active=True)

        expired = [fid for fid in list(self.flows.keys()) if fid not in seen]
        for fid in expired:
            old = self.flows.pop(fid, None)
            if old and old.protocol == "UDP":
                self._upsert_udp_recent_event(old, is_active=False)

        self.lan_skipped_count = 7
        return added, updated, expired, bps_in, bps_out

    async def _tick_live(
        self,
        now: float,
        expiry_sec: float,
        loop: asyncio.AbstractEventLoop,
        tick_counter: int,
    ) -> tuple[list[ConnectionFlow], list[ConnectionFlow], list[str], float, float]:
        # Harvest Windows DNS client cache periodically (off the event loop)
        if tick_counter % 8 == 0:
            await loop.run_in_executor(None, self.dns_fallback.harvest_windows_dns_cache)
            if not self.full_capture_active:
                self.udp_sockets_hidden = await loop.run_in_executor(
                    None, self.poller.poll_udp_hidden_count
                )
            else:
                self.udp_sockets_hidden = 0

        raw_samples = await loop.run_in_executor(None, self.poller.poll)
        migrated_expired: list[str] = []
        # When native OS kernel capture (Windows ETW / Linux AF_PACKET) OR Scapy/Npcap is active,
        # surface live unconnected UDP flows (LoL, Valorant, CS2, Rise of Kingdoms, YouTube QUIC!)
        if self.full_capture_active:
            udp_peers_with_pid: list[tuple[int, str, int, int]] = []
            if self.native_capture.active:
                udp_peers_with_pid.extend(self.native_capture.get_active_udp_peers(max_age_sec=30.0))
            if self.sniffer.active:
                for lport, rip, rport in self.sniffer.get_active_udp_peers(max_age_sec=30.0):
                    udp_peers_with_pid.append((lport, rip, rport, 0))

            if udp_peers_with_pid:
                udp_port_map = await loop.run_in_executor(None, self.poller.poll_udp_port_map)
                # Refresh sticky 60s UDP local_port -> process cache from live OS socket table
                for lp, (p_pid, p_name, a_name, p_exe) in udp_port_map.items():
                    self._sticky_udp_port_proc[lp] = (p_pid, p_name, a_name, p_exe, now)

                self_pids = get_self_pid_tree()
                sample_by_fid: dict[str, RawSocketSample] = {s.flow_id: s for s in raw_samples}
                udp_pids_acc: dict[str, set[int]] = {
                    s.flow_id: set(s.pids) | ({s.pid} if s.pid > 0 else set()) for s in raw_samples
                }
                udp_lports_acc: dict[str, set[int]] = {
                    s.flow_id: set(s.local_ports) | ({s.local_port} if s.local_port > 0 else set()) for s in raw_samples
                }

                for lport, rip, rport, kernel_pid in udp_peers_with_pid:
                    if is_local_or_private(rip) or is_local_ipv6_lan(rip):
                        continue
                    if kernel_pid > 0 and kernel_pid in self_pids:
                        continue
                    if kernel_pid > 0:
                        pname, app_name, exe_path = self.poller.resolve_pid(kernel_pid)
                        pid = kernel_pid
                        if lport > 0:
                            self._sticky_udp_port_proc[lport] = (pid, pname, app_name, exe_path, now)
                    else:
                        proc_info = udp_port_map.get(lport)
                        if not proc_info and lport > 0:
                            cached_proc = self._sticky_udp_port_proc.get(lport)
                            if cached_proc and (now - cached_proc[4]) <= 60.0:
                                proc_info = cached_proc[:4]
                        if not proc_info and lport > 0 and self.native_capture.active:
                            cached_kpid = self.native_capture.lookup_port_pid(lport, "UDP", max_age_sec=60.0)
                            if cached_kpid > 0 and cached_kpid not in self_pids:
                                pn, an, ex = self.poller.resolve_pid(cached_kpid)
                                proc_info = (cached_kpid, pn, an, ex)
                                self._sticky_udp_port_proc[lport] = (cached_kpid, pn, an, ex, now)
                        if proc_info:
                            pid, pname, app_name, exe_path = proc_info
                            if pid in self_pids:
                                continue
                        else:
                            pid, pname, app_name, exe_path = 0, "udp-flow", "UDP Game / Media", ""

                    fid = f"{app_name}|UDP|{rip}:{rport}"
                    # Atomic in-place upgrade when a previously anonymous UDP flow resolves its real app!
                    if app_name != "UDP Game / Media":
                        anon_fid = f"UDP Game / Media|UDP|{rip}:{rport}"
                        if anon_fid in self.flows and fid not in self.flows:
                            anon_flow = self.flows.pop(anon_fid)
                            self._prev_bytes.pop(anon_fid, None)
                            self._udp_recent_events.pop(anon_fid, None)
                            migrated_expired.append(anon_fid)
                            anon_flow.flow_id = fid
                            anon_flow.app_name = app_name
                            anon_flow.process_name = pname
                            anon_flow.exe_path = exe_path
                            anon_flow.pid = pid
                            self.flows[fid] = anon_flow

                    if fid in sample_by_fid:
                        if pid > 0:
                            udp_pids_acc.setdefault(fid, set()).add(pid)
                        if lport > 0:
                            udp_lports_acc.setdefault(fid, set()).add(lport)
                        continue

                    app_cat = classify_app_category(app_name, pname, exe_path)
                    app_proto, is_enc = infer_app_protocol(rport, "UDP")
                    sample = RawSocketSample(
                        flow_id=fid,
                        pid=pid,
                        process_name=pname,
                        app_name=app_name,
                        app_category=app_cat,
                        exe_path=exe_path,
                        protocol="UDP",
                        app_protocol=app_proto,
                        is_encrypted=is_enc,
                        local_ip="",
                        local_port=lport,
                        remote_ip=rip,
                        remote_port=rport,
                        status="ACTIVE",
                    )
                    sample_by_fid[fid] = sample
                    udp_pids_acc[fid] = {pid} if pid > 0 else set()
                    udp_lports_acc[fid] = {lport} if lport > 0 else set()
                    raw_samples.append(sample)

                for s in raw_samples:
                    if s.protocol == "UDP":
                        s.pids = tuple(sorted(udp_pids_acc.get(s.flow_id, ())))
                        s.local_ports = tuple(sorted(udp_lports_acc.get(s.flow_id, ())))

        sys_bps_in, sys_bps_out = self.poller.sample_system_bandwidth()
        dt_live = (
            max(0.05, min(2.5, now - self._last_live_tick_ts))
            if self._last_live_tick_ts > 0.0
            else 0.5
        )
        self._last_live_tick_ts = now

        added: list[ConnectionFlow] = []
        updated: list[ConnectionFlow] = []
        active_ids: set[str] = set()
        lan_count = 0

        public_samples = []
        for s in raw_samples:
            if is_local_or_private(s.remote_ip) or is_local_ipv6_lan(s.remote_ip):
                lan_count += 1
                continue
            public_samples.append(s)

        self.lan_skipped_count = lan_count

        # In Standard Mode (without kernel/pcap per-socket counters), sample per-PID OS I/O deltas
        # across ALL PIDs of each flow, and handle AccessDenied protected apps fairly so System/svchost
        # never steals 100% of host bandwidth while Riot/Defender/WARP stay at 0 B/s!
        pid_io_deltas: dict[int, int] = {}
        inaccessible_pids: set[int] = set()
        flow_raw_weights: dict[str, float] = {}
        eligible_flows_n = 0
        if not self.full_capture_active and public_samples:
            eligible_pids: set[int] = set()
            eligible_samples: list[RawSocketSample] = []
            for s in public_samples:
                if s.status in ("ESTABLISHED", "ACTIVE", "CONNECTED"):
                    eligible_flows_n += 1
                    eligible_samples.append(s)
                    for p in (s.pids or ((s.pid,) if s.pid > 0 else ())):
                        if p > 0:
                            eligible_pids.add(p)
            if eligible_pids:
                pid_io_deltas = await loop.run_in_executor(
                    None, self.poller.sample_pid_io_deltas, eligible_pids
                )
                inaccessible_pids = set(self.poller.last_io_inaccessible_pids)

            positive_ios = [v for v in pid_io_deltas.values() if v > 0]
            fallback_protected_io = float(statistics.median(positive_ios)) * 0.25 if positive_ios else 0.0
            app_flow_counts: dict[str, int] = {}
            for s in eligible_samples:
                app_flow_counts[s.app_name] = app_flow_counts.get(s.app_name, 0) + 1
            for s in eligible_samples:
                s_pids = s.pids or ((s.pid,) if s.pid > 0 else ())
                p_io = float(sum(pid_io_deltas.get(p, 0) for p in s_pids))
                if p_io <= 0.0 and s_pids and all(p in inaccessible_pids for p in s_pids) and fallback_protected_io > 0.0:
                    p_io = fallback_protected_io
                if p_io > 0.0:
                    flow_raw_weights[s.flow_id] = p_io / max(1, app_flow_counts.get(s.app_name, 1))
        total_flow_weight = sum(flow_raw_weights.values())

        for s in public_samples:
            raw_geo = self.geoip.lookup(s.remote_ip)

            # Layer 7 Domain resolution priority:
            # Kernel/Scapy live DNS/SNI -> OS DNS cache -> TLS Peer Cert SAN/CN -> Async PTR -> ASN org
            domain = ""
            cnames: list[str] = []
            domain_source = "unknown"
            raw_ptr_host = ""

            scapy_rec = self.native_capture.lookup_domain(s.remote_ip) or self.sniffer.lookup_domain(s.remote_ip)
            fb_rec = self.dns_fallback.lookup(s.remote_ip)
            if fb_rec and fb_rec.raw_ptr:
                raw_ptr_host = fb_rec.raw_ptr

            if scapy_rec:
                domain = scapy_rec.domain
                cnames = scapy_rec.cname_chain
                domain_source = scapy_rec.source  # "dns" or "tls_sni"
            elif fb_rec:
                domain = fb_rec.domain
                cnames = fb_rec.cname_chain
                domain_source = fb_rec.source  # "os_cache", "tls_cert", or "rdns"

            # Schedule background PTR / TLS Cert / RTT / Auto-Trace probes unless Strict Passive Mode is enabled
            if not self.passive_mode:
                self.dns_fallback.schedule_rdns(s.remote_ip, loop)
                if not scapy_rec and s.protocol == "TCP":
                    self.dns_fallback.schedule_tls_cert(s.remote_ip, s.remote_port, loop)

            # Universal Minimum-RTT measurement for EVERY app (TCP + UDP)
            rtt_entry = self._rtt_cache.get(s.remote_ip)
            rtt_ms = rtt_entry[0] if rtt_entry else None
            if rtt_entry is None and not self.passive_mode:
                self._schedule_rtt_probe(s.remote_ip, s.remote_port, s.protocol, loop)

            claimed_fiber_rtt = self._claimed_fiber_rtt(raw_geo)
            trace_key = self._trace_cache_key(s.remote_ip, raw_geo)
            trace_entry = self._auto_trace_cache.get(trace_key)
            trace_summary = trace_entry[0] if trace_entry else None
            if not self.passive_mode:
                self._schedule_auto_trace(s.remote_ip, s.remote_port, loop, raw_geo=raw_geo)

            hop_entry = self._hop_geo_cache.get(trace_key)
            verified_hop = hop_entry[0] if hop_entry else (
                trace_summary.penultimate_verified_geo if trace_summary else None
            )
            edge_entry = self._edge_pop_cache.get(s.remote_ip)
            verified_edge = edge_entry[0] if edge_entry else None

            rdns_host = (
                raw_ptr_host
                if raw_ptr_host
                else (cnames[0] if (cnames and domain_source != "tls_cert") else (domain if domain_source == "rdns" else ""))
            )
            dom_for_geo = domain if domain_source in ("dns", "tls_sni", "os_cache") else ""

            geo = resolve_intelligent_location(
                ip_str=s.remote_ip,
                raw_geo=raw_geo,
                home=self.home,
                domain=dom_for_geo,
                rdns_host=rdns_host,
                rtt_ms=rtt_ms,
                live_cf_colo=self.home.cf_colo,
                physical_coords=self._physical_coords,
                claimed_fiber_rtt_ms=claimed_fiber_rtt,
                verified_hop_geo=verified_hop,
                verified_edge_pop=verified_edge,
                fiber_km_fn=self._fiber_km_from_home,
                access_baseline_ms=self._access_baseline_ms,
            )

            # Verify exact serving PoP via HTTPS/HTTP edge headers (`CF-RAY`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`)
            if not self.passive_mode and edge_entry is None and s.remote_port in (80, 443, 8080, 8443):
                prov = detect_anycast_provider(
                    s.remote_ip,
                    asn=int(raw_geo.get("asn") or 0),
                    org_name=str(raw_geo.get("org") or ""),
                    domain=domain,
                )
                if prov or geo.get("geo_confidence") in ("rtt_physics", "rtt_mismatch"):
                    self._schedule_edge_pop_probe(s.remote_ip, s.remote_port, domain, prov, loop)

            # Check coordinates AFTER Anycast/rDNS/Edge resolution so valid Anycast/rDNS IPs
            # whose raw DB-IP row lacked coordinates are NOT silently dropped!
            lat = geo.get("lat")
            lng = geo.get("lng")
            if lat is None or lng is None:
                continue

            active_ids.add(s.flow_id)

            asn = int(geo.get("asn") or 0)
            org_name = str(geo.get("org") or "")

            cls = self.classifier.classify(
                domain=domain,
                cname_chain=cnames if domain_source != "tls_cert" else None,
                asn=asn,
                org_name=org_name,
            )

            # Byte / throughput telemetry (per-PID / per-local-port attributed to prevent double-counting!)
            existing = self.flows.get(s.flow_id)
            flow_pids = s.pids if s.pids else ((s.pid,) if s.pid > 0 else ())
            flow_lports = s.local_ports if s.local_ports else ((s.local_port,) if s.local_port > 0 else ())
            scapy_stats = (
                self.native_capture.get_byte_stats(
                    s.remote_ip, s.remote_port, s.protocol, pids=flow_pids, local_ports=flow_lports
                )
                or self.sniffer.get_byte_stats(
                    s.remote_ip, s.remote_port, s.protocol, local_ports=flow_lports
                )
            )
            if scapy_stats is not None:
                rate_estimated = False
                b_sent = scapy_stats.bytes_sent
                b_recv = scapy_stats.bytes_recv
                p_sent = scapy_stats.packets_sent
                p_recv = scapy_stats.packets_recv
                prev = self._prev_bytes.get(s.flow_id)
                if prev and (now - prev[2]) > 0.05:
                    dt = now - prev[2]
                    raw_bps_out = max(0.0, (b_sent - prev[0]) / dt)
                    raw_bps_in = max(0.0, (b_recv - prev[1]) / dt)
                else:
                    raw_bps_out, raw_bps_in = 0.0, 0.0
                self._prev_bytes[s.flow_id] = (b_sent, b_recv, now)
            else:
                # Standard Mode: weight live host interface throughput across all flow PIDs
                rate_estimated = True
                is_transfer_state = s.status in ("ESTABLISHED", "ACTIVE", "CONNECTED")
                if not is_transfer_state or (sys_bps_in + sys_bps_out) < 1.0:
                    share_weight = 0.0
                elif total_flow_weight > 0.0:
                    share_weight = flow_raw_weights.get(s.flow_id, 0.0) / total_flow_weight
                else:
                    share_weight = 1.0 / max(1, eligible_flows_n)

                raw_bps_in = sys_bps_in * share_weight
                raw_bps_out = sys_bps_out * share_weight
                b_sent = (existing.bytes_sent if existing else 0) + int(raw_bps_out * dt_live)
                b_recv = (existing.bytes_recv if existing else 0) + int(raw_bps_in * dt_live)
                p_sent = (existing.packets_sent if existing else 0) + (1 if raw_bps_out > 80 else 0)
                p_recv = (existing.packets_recv if existing else 0) + (1 if raw_bps_in > 80 else 0)

            # EMA rate smoothing (alpha = 0.35) eliminates jagged 0.5s strobe flicker on bursty UDP/TCP!
            ema_alpha = 0.35
            if existing is not None:
                bps_in = ema_alpha * raw_bps_in + (1.0 - ema_alpha) * existing.bps_in
                bps_out = ema_alpha * raw_bps_out + (1.0 - ema_alpha) * existing.bps_out
                if bps_in < 5.0 and raw_bps_in < 5.0:
                    bps_in = 0.0
                if bps_out < 5.0 and raw_bps_out < 5.0:
                    bps_out = 0.0
            else:
                bps_in = raw_bps_in
                bps_out = raw_bps_out
            bps_in = round(bps_in, 1)
            bps_out = round(bps_out, 1)

            had_activity = bool(
                existing is None
                or raw_bps_in > 40.0
                or raw_bps_out > 40.0
                or b_sent > existing.bytes_sent
                or b_recv > existing.bytes_recv
                or p_sent > existing.packets_sent
                or p_recv > existing.packets_recv
            )
            last_activity_at = now if had_activity else (existing.last_activity_at if existing else now)

            dist_km = haversine_km(self.home.lat, self.home.lng, float(lat), float(lng))
            new_city = str(geo.get("city") or "Unknown")
            new_country = str(geo.get("country") or "Unknown")
            new_cc = str(geo.get("country_code") or "XX")
            is_anycast = bool(geo.get("is_anycast", False))
            geo_corrected = bool(geo.get("geo_corrected", False))
            geo_note = str(geo.get("geo_note") or "")
            geo_confidence = str(geo.get("geo_confidence") or "geoip")
            raw_geo_loc = str(geo.get("raw_geo_location") or "")

            # Confidence stabilization: never downgrade a verified flow (edge/rDNS/hop) on transient cache misses
            if existing is not None:
                old_rank = _CONFIDENCE_RANK.get(existing.geo_confidence, 1)
                new_rank = _CONFIDENCE_RANK.get(geo_confidence, 1)
                if old_rank >= 4 and new_rank < old_rank:
                    lat = existing.lat
                    lng = existing.lng
                    dist_km = existing.distance_km
                    new_city = existing.city
                    new_country = existing.country
                    new_cc = existing.country_code
                    is_anycast = existing.is_anycast
                    geo_corrected = existing.geo_corrected
                    geo_note = existing.geo_note
                    geo_confidence = existing.geo_confidence
                    raw_geo_loc = existing.raw_geo_location

            raw_medium = str(geo.get("transport_medium") or "subsea_fiber")
            transport_medium, transport_evidence = self._classify_real_transport(
                base_medium=raw_medium,
                dist_km=dist_km,
                dest_country=new_country,
                dest_cc=new_cc,
                org_name=org_name,
                geo_note=geo_note,
                trace_summary=trace_summary,
            )
            trace_verified = bool(trace_summary and trace_summary.public_hop_count > 0)
            trace_status: TraceStatusType = (
                trace_summary.trace_status
                if trace_summary is not None
                else ("pending" if not self.passive_mode else "blocked")
            )
            transit_asns = list(trace_summary.transit_asns) if trace_summary else []
            transit_orgs = list(trace_summary.transit_orgs) if trace_summary else []
            route_hops: list[FlowHopSummary] = []
            if trace_summary and trace_summary.city_hops:
                # Keep only physically coherent intermediate transit cities along the corridor to destination
                max_corridor = max(dist_km * 1.45 + 1200.0, 2200.0)
                for ch in trace_summary.city_hops:
                    if haversine_km(ch.lat, ch.lng, float(lat), float(lng)) < 55.0:
                        continue
                    if ch.verified_by not in ("rdns", "ixp"):
                        via_km = (
                            haversine_km(self.home.lat, self.home.lng, ch.lat, ch.lng)
                            + haversine_km(ch.lat, ch.lng, float(lat), float(lng))
                        )
                        if via_km > max_corridor:
                            continue
                    route_hops.append(ch)
            route_fidelity = self._compute_route_fidelity(
                transport_medium, bool(route_hops), trace_verified
            )
            conn_role = infer_connection_role(
                app_category=s.app_category,
                traffic_category=cls.category,
                protocol=s.protocol,
                remote_port=s.remote_port,
                app_protocol=s.app_protocol,
                domain=domain,
                app_name=s.app_name,
            )
            svc_name = infer_service_name(
                domain=domain,
                cname_chain=cnames,
                org_name=org_name,
                app_name=s.app_name,
            )

            if existing is None:
                flow = ConnectionFlow(
                    flow_id=s.flow_id,
                    app_name=s.app_name,
                    app_category=s.app_category,  # type: ignore[arg-type]
                    connection_role=conn_role,
                    service_name=svc_name,
                    process_name=s.process_name,
                    exe_path=s.exe_path,
                    pid=s.pid,
                    protocol=s.protocol,
                    app_protocol=s.app_protocol,
                    local_ip=s.local_ip,
                    local_port=s.local_port,
                    remote_ip=s.remote_ip,
                    remote_port=s.remote_port,
                    status=s.status,
                    domain=domain,
                    cname_chain=cnames,
                    domain_source=domain_source,  # type: ignore[arg-type]
                    category=cls.category,
                    tracker_group=cls.tracker_group,
                    tracker_owner=cls.tracker_owner,
                    country=new_country,
                    country_code=new_cc,
                    city=new_city,
                    lat=float(lat),
                    lng=float(lng),
                    distance_km=dist_km,
                    asn=asn,
                    org_name=org_name,
                    bytes_sent=b_sent,
                    bytes_recv=b_recv,
                    bps_out=round(bps_out, 1),
                    bps_in=round(bps_in, 1),
                    packets_sent=p_sent,
                    packets_recv=p_recv,
                    first_seen=now,
                    last_seen=now,
                    last_activity_at=last_activity_at,
                    is_active=True,
                    is_encrypted=s.is_encrypted,
                    rate_estimated=rate_estimated,
                    rtt_ms=rtt_ms,
                    is_anycast=is_anycast,
                    geo_corrected=geo_corrected,
                    geo_note=geo_note,
                    geo_confidence=geo_confidence,  # type: ignore[arg-type]
                    raw_geo_location=raw_geo_loc,
                    transport_medium=transport_medium,
                    transport_evidence=transport_evidence,
                    trace_verified=trace_verified,
                    trace_status=trace_status,
                    route_fidelity=route_fidelity,
                    transit_asns=transit_asns,
                    transit_orgs=transit_orgs,
                    route_hops=route_hops,
                )
                self.flows[s.flow_id] = flow
                added.append(flow)
                if flow.protocol == "UDP":
                    self._upsert_udp_recent_event(flow, is_active=True)
            else:
                geo_moved = (
                    abs(existing.lat - float(lat)) > 0.05
                    or abs(existing.lng - float(lng)) > 0.05
                    or existing.city != new_city
                    or existing.rtt_ms != rtt_ms
                    or existing.geo_corrected != geo_corrected
                    or existing.geo_confidence != geo_confidence
                    or existing.trace_verified != trace_verified
                    or existing.trace_status != trace_status
                    or existing.route_fidelity != route_fidelity
                    or existing.transport_medium != transport_medium
                    or existing.transport_evidence != transport_evidence
                    or len(existing.route_hops) != len(route_hops)
                )
                changed = (
                    existing.status != s.status
                    or not existing.is_active
                    or geo_moved
                    or (domain and existing.domain != domain)
                    or existing.category != cls.category
                    or abs(existing.bps_in - bps_in) > 250
                    or abs(existing.bps_out - bps_out) > 250
                    or (now - existing.last_seen) >= 2.0
                )
                existing.pid = s.pid
                existing.app_category = s.app_category  # type: ignore[assignment]
                existing.connection_role = conn_role
                existing.service_name = svc_name
                existing.status = s.status
                if domain:
                    existing.domain = domain
                    existing.cname_chain = cnames
                    existing.domain_source = domain_source  # type: ignore[arg-type]
                existing.category = cls.category
                existing.tracker_group = cls.tracker_group
                existing.tracker_owner = cls.tracker_owner
                existing.country = new_country
                existing.country_code = new_cc
                existing.city = new_city
                existing.lat = float(lat)
                existing.lng = float(lng)
                existing.distance_km = dist_km
                existing.asn = asn or existing.asn
                existing.org_name = org_name or existing.org_name
                existing.rtt_ms = rtt_ms
                existing.is_anycast = is_anycast
                existing.geo_corrected = geo_corrected
                existing.geo_note = geo_note
                existing.geo_confidence = geo_confidence  # type: ignore[assignment]
                existing.raw_geo_location = raw_geo_loc
                existing.transport_medium = transport_medium
                existing.transport_evidence = transport_evidence
                existing.trace_verified = trace_verified
                existing.trace_status = trace_status
                existing.route_fidelity = route_fidelity
                existing.transit_asns = transit_asns
                existing.transit_orgs = transit_orgs
                existing.route_hops = route_hops
                existing.bytes_sent = b_sent
                existing.bytes_recv = b_recv
                existing.bps_out = round(bps_out, 1)
                existing.bps_in = round(bps_in, 1)
                existing.packets_sent = p_sent
                existing.packets_recv = p_recv
                existing.rate_estimated = rate_estimated
                existing.last_seen = now
                existing.last_activity_at = last_activity_at
                existing.is_active = True
                if existing.protocol == "UDP":
                    self._upsert_udp_recent_event(existing, is_active=True)
                if changed:
                    updated.append(existing)

        # Transition closed flows to fading (is_active=False) and expire after calm hold window
        # (UDP gets a longer 60 s hold window so quick game/QUIC/DNS bursts remain readable!)
        expired: list[str] = list(migrated_expired)
        udp_expiry_sec = max(expiry_sec, 60.0)
        for fid, flow in list(self.flows.items()):
            if fid not in active_ids:
                flow_exp = udp_expiry_sec if flow.protocol == "UDP" else expiry_sec
                if flow.is_active:
                    flow.is_active = False
                    flow.status = "CLOSED"
                    flow.bps_in = 0.0
                    flow.bps_out = 0.0
                    if flow.protocol == "UDP":
                        self._upsert_udp_recent_event(flow, is_active=False)
                    updated.append(flow)
                elif (now - flow.last_seen) > flow_exp:
                    self.flows.pop(fid, None)
                    self._prev_bytes.pop(fid, None)
                    if flow.protocol == "UDP":
                        self._upsert_udp_recent_event(flow, is_active=False)
                    expired.append(fid)

        return added, updated, expired, sys_bps_in, sys_bps_out
