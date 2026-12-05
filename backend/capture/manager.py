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
import threading
import time
from typing import Any, Awaitable, Callable, Optional

from backend.capture.dns_fallback import DnsFallbackResolver
from backend.capture.fast_tracer import (
    EnrichedTraceSummary,
    run_fast_parallel_trace,
    win32_icmp_min_rtt,
    win32_parallel_icmp_ready,
)
from backend.capture.psutil_poller import (
    PsutilPoller,
    RawSocketSample,
    classify_app_category,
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
from backend.capture.traceroute import TracerouteRunner, _extract_ip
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
    parse_hostname_location,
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
    TracerouteHop,
    TracerouteResult,
)
from backend.storage.demo_data import DemoTrafficSimulator

DeltaCallback = Callable[[dict[str, Any]], Awaitable[None]]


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
        self._platform = get_platform_name()
        self._last_net_check_ts: float = 0.0
        self._last_live_tick_ts: float = 0.0
        # Real physical machine coordinates (so RTT physics stays accurate if user pins a nearby city
        # like Mianwali, while never warping servers if user simulates a distant origin like New York!)
        self._physical_coords: Optional[tuple[float, float]] = (
            (self.home.lat, self.home.lng) if self.home.auto_detect else None
        )
        if self._physical_coords is None and self.home.cf_colo:
            cf_p = pop_info(self.home.cf_colo)
            if cf_p:
                self._physical_coords = (cf_p[3], cf_p[4])

        # Previous byte stats per flow for delta bps calculation
        self._prev_bytes: dict[str, tuple[int, int, float]] = {}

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
        if self.home.auto_detect or force:
            detected = await detect_home_location(self.home, self.geoip, force=force)
            self._physical_coords = (detected.lat, detected.lng)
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

        # Even when user picked a custom location, discover live Cloudflare PoP once for accurate Anycast telemetry
        if not self.home.cf_colo:
            cf = await probe_cloudflare_edge()
            if cf.get("colo"):
                cf_p = pop_info(cf["colo"])
                if cf_p and self._physical_coords is None:
                    self._physical_coords = (cf_p[3], cf_p[4])
                self.home = self.home.model_copy(
                    update={
                        "cf_colo": cf["colo"].upper(),
                        "public_ip": self.home.public_ip or cf.get("ip", ""),
                    }
                )
                self.settings["home"] = self.home.model_dump()
                save_settings(self.settings)
                self._recompute_flow_locations()
                await self.broadcast({"type": "home_updated", "home": self.home.model_dump()})
        return self.home

    async def auto_detect_home(self) -> HomeLocation:
        """User-triggered real-time internet location auto-detection."""
        return await self._refresh_home_location(force=True)

    async def auto_detect_device_home(self) -> dict[str, Any]:
        """Google-Maps-style device location detection (OS Wi-Fi/GPS + live ISP/CF telemetry)."""
        res = await detect_device_home_location(self.home, self.geoip)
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
            "message": str(res.get("message") or ""),
            "home": self.home.model_dump(),
            "ip_suggested_home": detected_home.model_dump(),
        }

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
                hop_entry = self._hop_geo_cache.get(self._subnet_key(flow.remote_ip))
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
                    tr_entry = self._auto_trace_cache.get(self._subnet_key(flow.remote_ip))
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
                "cf_colo": new_home.cf_colo or self.home.cf_colo,
                "public_ip": new_home.public_ip or self.home.public_ip,
                "isp": new_home.isp or self.home.isp,
                "asn": new_home.asn or self.home.asn,
                "is_satellite_isp": new_home.is_satellite_isp or self.home.is_satellite_isp,
            }
        )
        self.home = merged
        self.settings["home"] = merged.model_dump()
        save_settings(self.settings)
        self._recompute_flow_locations()
        return self.home

    def set_demo_mode(self, enabled: bool) -> bool:
        self.demo_mode = enabled
        self.flows.clear()
        self._prev_bytes.clear()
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

    def get_initial_snapshot(self) -> dict[str, Any]:
        return {
            "type": "init_state",
            "status": self.get_status().model_dump(),
            "flows": [f.model_dump() for f in self.flows.values()],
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
        result = await self.traceroute_runner.run(
            target_ip=target_ip,
            home=self.home,
            on_update=self._on_traceroute_update,
            target_domain=target_domain,
            app_name=app_name,
            flow_id=flow_id,
            physical_coords=self._physical_coords,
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
                    loop.run_in_executor(None, win32_icmp_min_rtt, ip, n, 900),
                    timeout=3.0,
                )
                if win_rtt is not None:
                    return win_rtt
                return None

            if self._platform == "windows":
                cmd = ["ping", "-n", str(n), "-w", "950", ip]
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
    ) -> None:
        """
        Sub-Second Parallel Background Auto-Tracer for EVERY active destination subnet (/24 or /48):
          - Uses native unprivileged Win32 `IcmpSendEcho` / `Icmp6SendEcho2` (~230-450ms total!)
          - Captures real intermediate travel cities, transit carrier ASNs (for real cable ownership matching),
            minimum final-hop RTT, and live satellite hop signatures!
        """
        if self.passive_mode or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        sub = self._subnet_key(ip)
        now = time.time()
        cached = self._auto_trace_cache.get(sub)
        if cached and (now - cached[1]) < 1800.0:
            return
        if sub in self._auto_trace_pending or len(self._auto_trace_pending) >= 3:
            return
        self._auto_trace_pending.add(sub)

        async def _run_auto() -> None:
            summary: Optional[EnrichedTraceSummary] = None
            try:
                summary = await asyncio.wait_for(
                    loop.run_in_executor(
                        None,
                        run_fast_parallel_trace,
                        ip,
                        self.geoip,
                        self.home,
                        18,
                        850,
                        port,
                        self.sniffer.active,
                        self._physical_coords,
                    ),
                    timeout=5.5,
                )
                if summary:
                    if summary.final_hop_rtt_ms is not None and summary.final_hop_rtt_ms > 0:
                        prev_rtt = self._rtt_cache.get(ip)
                        best_rtt = (
                            min(prev_rtt[0], summary.final_hop_rtt_ms)
                            if (prev_rtt and prev_rtt[0])
                            else summary.final_hop_rtt_ms
                        )
                        self._rtt_cache[ip] = (best_rtt, time.time())
                    if summary.penultimate_verified_geo:
                        self._hop_geo_cache[sub] = (summary.penultimate_verified_geo, time.time())
            except Exception:
                summary = None
            finally:
                self._auto_trace_cache[sub] = (summary, time.time())
                self._auto_trace_pending.discard(sub)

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
          - `satellite`: ONLY when home ISP, destination ASN, Starlink gateway, or live traceroute hop proves satellite!
          - `terrestrial_fiber`: Domestic / short overland route with no ocean crossing!
          - `subsea_fiber`: International sea/ocean-crossing route (with carrier-ASN & hop-count proof)!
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

        hop_count = len([h for h in trace_summary.full_hops if not h.is_timeout]) if trace_summary else 0
        carriers = ", ".join(trace_summary.transit_orgs[:2]) if (trace_summary and trace_summary.transit_orgs) else ""

        if is_domestic:
            if hop_count > 0:
                via = f" via {carriers}" if carriers else ""
                return ("terrestrial_fiber", f"Live {hop_count}-hop domestic land fiber inside {dest_country}{via}")
            return ("terrestrial_fiber", f"Domestic terrestrial fiber ({dist_km:.0f} km inside {dest_country})")

        if hop_count > 0:
            via = f" via {carriers}" if carriers else ""
            return ("subsea_fiber", f"Live {hop_count}-hop international subsea route{via}")
        if geo_note:
            return ("subsea_fiber", f"International subsea fiber · {geo_note}")
        return ("subsea_fiber", f"International subsea fiber ({dist_km:.0f} km to {dest_country})")

    def _schedule_hop_geo_probe(
        self,
        ip: str,
        target_rtt_ms: float,
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        """
        Universal Real-Time Penultimate-Hop Localization:
        When ANY app's server has a measured RTT violating the real subsea fiber floor of DB-IP's
        claimed location, run one lightweight background mini-traceroute (cached per /24 or /48 subnet)
        to discover the real transit router city right before that server!
        """
        if self.passive_mode or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        sub = self._subnet_key(ip)
        now = time.time()
        cached = self._hop_geo_cache.get(sub)
        if cached and (now - cached[1]) < 1800.0:
            return
        if sub in self._hop_geo_pending or len(self._hop_geo_pending) >= 2:
            return
        self._hop_geo_pending.add(sub)

        async def _mini_trace() -> None:
            discovered: Optional[dict[str, Any]] = None
            try:
                if self._platform == "windows":
                    cmd = ["tracert", "-d", "-w", "450", "-h", "14", ip]
                    kwargs: dict[str, Any] = {
                        "creationflags": getattr(asyncio.subprocess, "CREATE_NO_WINDOW", 0x08000000)
                    }
                else:
                    cmd = ["traceroute", "-n", "-w", "1", "-q", "1", "-m", "14", "--", ip]
                    kwargs = {}

                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    **kwargs,
                )
                try:
                    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8.0)
                except asyncio.TimeoutError:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    stdout = b""

                hop_ips: list[str] = []
                for line in stdout.decode("utf-8", errors="ignore").splitlines():
                    m = re.match(r"^\s*\d{1,2}\s+(.*)$", line)
                    if not m:
                        continue
                    hip = _extract_ip(m.group(1))
                    if hip and not is_local_or_private(hip) and not is_local_ipv6_lan(hip):
                        hop_ips.append(hip)

                # Walk backward from penultimate router hop toward home looking for ground-truth city!
                max_phys_km = max(650.0, target_rtt_ms * 78.0)
                for hip in reversed(hop_ips):
                    if hip == ip:
                        continue
                    # 1. Check rDNS IATA / cloud-region code on this transit router
                    try:
                        ptr = await asyncio.wait_for(
                            loop.run_in_executor(None, lambda h=hip: socket.gethostbyaddr(h)[0]),
                            timeout=1.2,
                        )
                    except Exception:
                        ptr = ""

                    if ptr:
                        parsed = parse_hostname_location(ptr)
                        if parsed:
                            code, city, country, cc, lat, lng = parsed
                            if haversine_km(self.home.lat, self.home.lng, lat, lng) <= max_phys_km:
                                discovered = {
                                    "city": city,
                                    "country": country,
                                    "country_code": cc,
                                    "lat": lat,
                                    "lng": lng,
                                    "source": f"transit router {code} ({hip})",
                                }
                                break

                    # 2. Check non-Anycast DB-IP city of this transit router if physically consistent with RTT
                    hgeo = self.geoip.lookup(hip)
                    hlat, hlng = hgeo.get("lat"), hgeo.get("lng")
                    if hlat is not None and hlng is not None:
                        prov = detect_anycast_provider(
                            hip, asn=int(hgeo.get("asn") or 0), org_name=str(hgeo.get("org") or "")
                        )
                        hdist = haversine_km(self.home.lat, self.home.lng, float(hlat), float(hlng))
                        # Skip home country local ISP hops if RTT indicates international traffic (> 38ms)
                        if (
                            not prov
                            and hdist <= max_phys_km
                            and (target_rtt_ms < 38.0 or hgeo.get("country_code") != self.home.country_code)
                        ):
                            discovered = {
                                "city": hgeo.get("city") or "Regional Hub",
                                "country": hgeo.get("country") or "Unknown",
                                "country_code": hgeo.get("country_code") or "XX",
                                "lat": float(hlat),
                                "lng": float(hlng),
                                "source": f"transit router {hip}",
                            }
                            break
            except Exception:
                discovered = None
            finally:
                self._hop_geo_cache[sub] = (discovered, time.time())
                self._hop_geo_pending.discard(sub)

        loop.create_task(_mini_trace())

    async def _check_network_change(self) -> None:
        """If auto-detect is enabled, detect VPN/Wi-Fi/ISP switches and refresh home + Cloudflare PoP."""
        if not self.home.auto_detect:
            return
        cf = await probe_cloudflare_edge()
        new_ip = cf.get("ip", "")
        new_colo = cf.get("colo", "").upper()
        if (new_ip and self.home.public_ip and new_ip != self.home.public_ip) or (
            new_colo and self.home.cf_colo and new_colo != self.home.cf_colo
        ):
            await self._refresh_home_location(force=True)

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
                # Check for public IP / VPN / Wi-Fi changes every ~60s when auto-detect is active
                if self.home.auto_detect and (now - self._last_net_check_ts) >= 60.0:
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
            seen.add(df.flow_id)
            if df.flow_id not in self.flows:
                self.flows[df.flow_id] = df
                added.append(df)
            else:
                self.flows[df.flow_id] = df
                updated.append(df)

        expired = [fid for fid in list(self.flows.keys()) if fid not in seen]
        for fid in expired:
            self.flows.pop(fid, None)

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
        # When native OS kernel capture (Windows ETW / Linux AF_PACKET) OR Scapy/Npcap is active,
        # surface live unconnected UDP flows (LoL, Valorant, CS2, Rise of Kingdoms, YouTube QUIC!)
        if self.full_capture_active:
            udp_peers_with_pid: list[tuple[int, str, int, int]] = []
            if self.native_capture.active:
                udp_peers_with_pid.extend(self.native_capture.get_active_udp_peers(max_age_sec=15.0))
            if self.sniffer.active:
                for lport, rip, rport in self.sniffer.get_active_udp_peers(max_age_sec=15.0):
                    udp_peers_with_pid.append((lport, rip, rport, 0))

            if udp_peers_with_pid:
                udp_port_map = await loop.run_in_executor(None, self.poller.poll_udp_port_map)
                existing_keys = {s.flow_id for s in raw_samples}
                for lport, rip, rport, kernel_pid in udp_peers_with_pid:
                    if is_local_or_private(rip) or is_local_ipv6_lan(rip):
                        continue
                    if kernel_pid > 0:
                        pname, app_name, exe_path = self.poller.resolve_pid(kernel_pid)
                        pid = kernel_pid
                    else:
                        proc_info = udp_port_map.get(lport)
                        if proc_info:
                            pid, pname, app_name, exe_path = proc_info
                        else:
                            pid, pname, app_name, exe_path = 0, "udp-flow", "UDP Game / Media", ""
                    fid = f"{app_name}|UDP|{rip}:{rport}"
                    if fid in existing_keys:
                        continue
                    existing_keys.add(fid)
                    app_cat = classify_app_category(app_name, pname, exe_path)
                    app_proto, is_enc = infer_app_protocol(rport, "UDP")
                    raw_samples.append(
                        RawSocketSample(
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
                    )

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

        # In Standard Mode (without Scapy per-socket packet counters), sample per-PID OS I/O deltas
        # so bandwidth is attributed ONLY to processes actively doing I/O instead of idle sockets!
        pid_io_deltas: dict[int, int] = {}
        pid_flow_counts: dict[int, int] = {}
        eligible_flows_n = 0
        if not self.full_capture_active and public_samples:
            eligible_pids: set[int] = set()
            for s in public_samples:
                if s.status in ("ESTABLISHED", "ACTIVE", "CONNECTED"):
                    eligible_flows_n += 1
                    if s.pid > 0:
                        eligible_pids.add(s.pid)
                        pid_flow_counts[s.pid] = pid_flow_counts.get(s.pid, 0) + 1
            if eligible_pids:
                pid_io_deltas = await loop.run_in_executor(
                    None, self.poller.sample_pid_io_deltas, eligible_pids
                )
        total_pid_io = sum(pid_io_deltas.values())

        for s in public_samples:
            raw_geo = self.geoip.lookup(s.remote_ip)
            if raw_geo.get("lat") is None or raw_geo.get("lng") is None:
                continue  # Cannot render on globe without coordinates

            active_ids.add(s.flow_id)

            # Layer 7 Domain resolution priority:
            # Scapy live DNS/SNI -> OS DNS cache -> TLS Peer Cert SAN/CN -> Async PTR -> ASN org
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
            sub_key = self._subnet_key(s.remote_ip)
            trace_entry = self._auto_trace_cache.get(sub_key)
            trace_summary = trace_entry[0] if trace_entry else None
            if trace_entry is None and not self.passive_mode:
                self._schedule_auto_trace(s.remote_ip, s.remote_port, loop)

            hop_entry = self._hop_geo_cache.get(sub_key)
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
            )

            # Verify exact serving PoP via HTTPS/HTTP edge headers (`CF-RAY`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`)
            if not self.passive_mode and edge_entry is None and s.remote_port in (80, 443, 8080, 8443):
                prov = detect_anycast_provider(
                    s.remote_ip,
                    asn=int(raw_geo.get("asn") or 0),
                    org_name=str(raw_geo.get("org") or ""),
                    domain=domain,
                )
                if prov or geo.get("geo_confidence") == "rtt_physics":
                    self._schedule_edge_pop_probe(s.remote_ip, s.remote_port, domain, prov, loop)

            # Parallel auto-trace (_schedule_auto_trace above) runs in ~300ms for every active subnet
            # and populates penultimate_verified_geo, route_hops, transit_asns & satellite signatures!
            lat = geo.get("lat")
            lng = geo.get("lng")
            if lat is None or lng is None:
                continue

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
                b_sent = scapy_stats.bytes_sent
                b_recv = scapy_stats.bytes_recv
                p_sent = scapy_stats.packets_sent
                p_recv = scapy_stats.packets_recv
                prev = self._prev_bytes.get(s.flow_id)
                if prev and (now - prev[2]) > 0.05:
                    dt = now - prev[2]
                    bps_out = max(0.0, (b_sent - prev[0]) / dt)
                    bps_in = max(0.0, (b_recv - prev[1]) / dt)
                else:
                    bps_out, bps_in = 0.0, 0.0
                self._prev_bytes[s.flow_id] = (b_sent, b_recv, now)
            else:
                # Standard Mode: weight live host interface throughput by per-PID OS I/O activity
                is_transfer_state = s.status in ("ESTABLISHED", "ACTIVE", "CONNECTED")
                if not is_transfer_state or (sys_bps_in + sys_bps_out) < 1.0:
                    share_weight = 0.0
                elif total_pid_io > 0:
                    p_io = pid_io_deltas.get(s.pid, 0)
                    p_cnt = max(1, pid_flow_counts.get(s.pid, 1))
                    share_weight = (p_io / total_pid_io) / p_cnt if p_io > 0 else 0.0
                else:
                    share_weight = 1.0 / max(1, eligible_flows_n)

                share_in = sys_bps_in * share_weight
                share_out = sys_bps_out * share_weight
                b_sent = (existing.bytes_sent if existing else 0) + int(share_out * dt_live)
                b_recv = (existing.bytes_recv if existing else 0) + int(share_in * dt_live)
                p_sent = (existing.packets_sent if existing else 0) + (1 if share_out > 80 else 0)
                p_recv = (existing.packets_recv if existing else 0) + (1 if share_in > 80 else 0)
                bps_out = round(share_out, 1)
                bps_in = round(share_in, 1)

            dist_km = haversine_km(self.home.lat, self.home.lng, float(lat), float(lng))
            new_city = str(geo.get("city") or "Unknown")
            new_country = str(geo.get("country") or "Unknown")
            new_cc = str(geo.get("country_code") or "XX")
            is_anycast = bool(geo.get("is_anycast", False))
            geo_corrected = bool(geo.get("geo_corrected", False))
            geo_note = str(geo.get("geo_note") or "")
            geo_confidence = str(geo.get("geo_confidence") or "geoip")
            raw_geo_loc = str(geo.get("raw_geo_location") or "")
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
            trace_verified = bool(trace_summary and len(trace_summary.full_hops) > 0)
            transit_asns = list(trace_summary.transit_asns) if trace_summary else []
            transit_orgs = list(trace_summary.transit_orgs) if trace_summary else []
            route_hops: list[FlowHopSummary] = []
            if trace_summary and trace_summary.city_hops:
                # Keep only physically coherent intermediate transit cities along the corridor to destination
                max_corridor = max(dist_km * 1.45 + 1200.0, 2200.0)
                for ch in trace_summary.city_hops:
                    if haversine_km(ch.lat, ch.lng, float(lat), float(lng)) < 55.0:
                        continue
                    if ch.verified_by != "rdns":
                        via_km = (
                            haversine_km(self.home.lat, self.home.lng, ch.lat, ch.lng)
                            + haversine_km(ch.lat, ch.lng, float(lat), float(lng))
                        )
                        if via_km > max_corridor:
                            continue
                    route_hops.append(ch)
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
                    is_active=True,
                    is_encrypted=s.is_encrypted,
                    rtt_ms=rtt_ms,
                    is_anycast=is_anycast,
                    geo_corrected=geo_corrected,
                    geo_note=geo_note,
                    geo_confidence=geo_confidence,  # type: ignore[arg-type]
                    raw_geo_location=raw_geo_loc,
                    transport_medium=transport_medium,
                    transport_evidence=transport_evidence,
                    trace_verified=trace_verified,
                    transit_asns=transit_asns,
                    transit_orgs=transit_orgs,
                    route_hops=route_hops,
                )
                self.flows[s.flow_id] = flow
                added.append(flow)
            else:
                geo_moved = (
                    abs(existing.lat - float(lat)) > 0.05
                    or abs(existing.lng - float(lng)) > 0.05
                    or existing.city != new_city
                    or existing.rtt_ms != rtt_ms
                    or existing.geo_corrected != geo_corrected
                    or existing.geo_confidence != geo_confidence
                    or existing.trace_verified != trace_verified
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
                existing.transit_asns = transit_asns
                existing.transit_orgs = transit_orgs
                existing.route_hops = route_hops
                existing.bytes_sent = b_sent
                existing.bytes_recv = b_recv
                existing.bps_out = round(bps_out, 1)
                existing.bps_in = round(bps_in, 1)
                existing.packets_sent = p_sent
                existing.packets_recv = p_recv
                existing.last_seen = now
                existing.is_active = True
                if changed:
                    updated.append(existing)

        # Transition closed flows to fading (is_active=False) and expire after grace window
        expired: list[str] = []
        for fid, flow in list(self.flows.items()):
            if fid not in active_ids:
                if flow.is_active:
                    flow.is_active = False
                    flow.status = "CLOSED"
                    flow.bps_in = 0.0
                    flow.bps_out = 0.0
                    updated.append(flow)
                elif (now - flow.last_seen) > expiry_sec:
                    self.flows.pop(fid, None)
                    self._prev_bytes.pop(fid, None)
                    expired.append(fid)

        return added, updated, expired, sys_bps_in, sys_bps_out
