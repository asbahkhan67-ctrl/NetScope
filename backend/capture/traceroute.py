"""
Streaming Dual-Mode Click-to-Traceroute Engine (OSI Layer 3).
  - Primary: Fast parallel Scapy ICMP probes when Npcap/libpcap + privileges are active
  - Fallback: Streaming native OS `tracert` (Windows) / `traceroute` (Linux) — works out of the box!
Streams every responding hop live with GeoIP coordinates, ASN/ISP, rDNS, and RTT delta.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
import uuid
from typing import Awaitable, Callable, Optional

from backend.capture.fast_tracer import (
    MIN_WIN32_ICMP_TIMEOUT_MS,
    run_fast_parallel_trace,
    win32_parallel_icmp_ready,
)
from backend.config import get_platform_name
from backend.enrichment.anycast import (
    FiberKmFn,
    detect_anycast_provider,
    is_cloud_backbone_asn,
    lookup_ixp_location,
    parse_hostname_location,
    resolve_intelligent_location,
)
from backend.enrichment.geoip import (
    GeoIPEnricher,
    haversine_km,
    is_local_ipv6_lan,
    is_local_or_private,
)
from backend.models import HomeLocation, TracerouteHop, TracerouteResult

HopCallback = Callable[[TracerouteResult, Optional[TracerouteHop]], Awaitable[None]]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms|(<1)\s*ms", re.IGNORECASE)


def _extract_ip(text: str) -> str:
    m4 = IPV4_RE.search(text)
    if m4:
        return m4.group(0)
    for m6 in IPV6_RE.finditer(text):
        cand = m6.group(0)
        if ":" in cand:
            try:
                ipaddress.ip_address(cand)
                return cand
            except ValueError:
                continue
    return ""


def _quick_rdns(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host.strip().lower().rstrip(".")
    except Exception:
        return ""


class TracerouteRunner:
    """Executes streaming traceroutes and enriches each hop with intelligent GeoIP + rDNS IATA + Anycast physics."""

    def __init__(self, geoip: GeoIPEnricher, scapy_active: bool = False) -> None:
        self.geoip = geoip
        self.scapy_active = scapy_active
        self._platform = get_platform_name()

    def _enrich_hop(
        self,
        ttl: int,
        ip: str,
        rtt_ms: Optional[float],
        is_timeout: bool,
        home: HomeLocation,
        prev_lat: Optional[float],
        prev_lng: Optional[float],
        prev_rtt: Optional[float],
        hostname: str = "",
        has_left_home: bool = False,
        prev_city: str = "",
        prev_country: str = "",
        prev_cc: str = "",
        physical_coords: Optional[tuple[float, float]] = None,
        fiber_km_fn: Optional[FiberKmFn] = None,
        verified_edge_pop: Optional[tuple[str, str]] = None,
        access_baseline_ms: float = 22.0,
        is_target: Optional[bool] = None,
    ) -> TracerouteHop:
        if is_timeout or not ip:
            return TracerouteHop(ttl=ttl, is_timeout=True, verified_by="timeout")

        if is_local_or_private(ip) or (ttl <= 2 and is_local_ipv6_lan(ip)):
            delta = round(rtt_ms - prev_rtt, 1) if (rtt_ms is not None and prev_rtt is not None) else rtt_ms
            if has_left_home and prev_lat is not None and prev_lng is not None:
                # Private MPLS/carrier core router mid-route (e.g., 10.253.x.x or fc00::) —
                # DO NOT snap backward to home city! Anchor at the current carrier segment.
                return TracerouteHop(
                    ttl=ttl,
                    ip=ip,
                    hostname="Carrier Transit Core (Private)",
                    rtt_ms=round(rtt_ms, 1) if rtt_ms is not None else None,
                    org_name="Carrier Backbone (Private MPLS)",
                    city=prev_city or home.city,
                    country=prev_country or home.country,
                    country_code=prev_cc or home.country_code,
                    lat=prev_lat,
                    lng=prev_lng,
                    is_timeout=False,
                    is_private=True,
                    verified_by="carrier_core",
                    latency_delta_ms=max(0.0, delta) if delta is not None else None,
                    distance_km=0.0,
                )
            label = "Local Wi-Fi / LAN Gateway" if ttl == 1 else "ISP Private Access Router"
            return TracerouteHop(
                ttl=ttl,
                ip=ip,
                hostname=label,
                rtt_ms=round(rtt_ms, 1) if rtt_ms is not None else None,
                org_name="Local / ISP Private Network",
                city=home.city,
                country=home.country,
                country_code=home.country_code,
                lat=home.lat,
                lng=home.lng,
                is_timeout=False,
                is_private=True,
                verified_by="home",
                latency_delta_ms=max(0.0, delta) if delta is not None else None,
                distance_km=0.0,
            )

        raw_info = self.geoip.lookup(ip)
        asn = int(raw_info.get("asn") or 0)
        org = str(raw_info.get("org") or "")

        if is_target is False:
            ixp_hit = lookup_ixp_location(ip)
            parsed = parse_hostname_location(hostname)
            if ixp_hit:
                ixp_name, c, co, cc, lat, lng = ixp_hit
                info: dict = {"city": c, "country": co, "country_code": cc, "lat": round(lat, 4), "lng": round(lng, 4), "asn": asn, "org": org or ixp_name, "geo_confidence": "ixp"}
            elif parsed:
                _code, c, co, cc, lat, lng = parsed
                info = {"city": c, "country": co, "country_code": cc, "lat": round(lat, 4), "lng": round(lng, 4), "asn": asn, "org": org, "geo_confidence": "rdns"}
            elif is_cloud_backbone_asn(asn) or detect_anycast_provider(ip, asn=asn, org_name=org, domain=hostname):
                info = {"city": "", "country": "", "country_code": "", "lat": None, "lng": None, "asn": asn, "org": org, "geo_confidence": "unlocated"}
            else:
                info = resolve_intelligent_location(
                    ip_str=ip,
                    raw_geo=raw_info,
                    home=home,
                    rdns_host=hostname,
                    rtt_ms=rtt_ms,
                    live_cf_colo=home.cf_colo,
                    physical_coords=physical_coords,
                    fiber_km_fn=fiber_km_fn,
                    access_baseline_ms=access_baseline_ms,
                )
        else:
            claimed_fiber_rtt: Optional[float] = None
            if fiber_km_fn is not None and raw_info.get("lat") is not None and raw_info.get("lng") is not None:
                fkm = fiber_km_fn(float(raw_info["lat"]), float(raw_info["lng"]), str(raw_info.get("country") or ""))
                if fkm is not None and fkm > 0:
                    claimed_fiber_rtt = round(float(fkm) / 100.0, 1)
            info = resolve_intelligent_location(
                ip_str=ip,
                raw_geo=raw_info,
                home=home,
                rdns_host=hostname,
                rtt_ms=rtt_ms,
                live_cf_colo=home.cf_colo,
                physical_coords=physical_coords,
                claimed_fiber_rtt_ms=claimed_fiber_rtt,
                verified_edge_pop=verified_edge_pop,
                fiber_km_fn=fiber_km_fn,
                access_baseline_ms=access_baseline_ms,
            )

        lat = info.get("lat")
        lng = info.get("lng")
        dist = None
        if lat is not None and lng is not None and prev_lat is not None and prev_lng is not None:
            dist = haversine_km(prev_lat, prev_lng, lat, lng)
        delta = None
        if rtt_ms is not None and prev_rtt is not None:
            delta = round(max(0.0, rtt_ms - prev_rtt), 1)
        elif rtt_ms is not None:
            delta = round(rtt_ms, 1)

        return TracerouteHop(
            ttl=ttl,
            ip=ip,
            hostname=hostname,
            rtt_ms=round(rtt_ms, 1) if rtt_ms is not None else None,
            asn=int(info.get("asn") or 0),
            org_name=str(info.get("org") or ""),
            city=str(info.get("city") or ""),
            country=str(info.get("country") or ""),
            country_code=str(info.get("country_code") or ""),
            lat=lat,
            lng=lng,
            is_timeout=False,
            is_private=False,
            verified_by=str(info.get("geo_confidence") or "geoip"),
            latency_delta_ms=delta,
            distance_km=dist,
        )

    async def run(
        self,
        target_ip: str,
        home: HomeLocation,
        on_update: HopCallback,
        target_domain: str = "",
        app_name: str = "",
        flow_id: str = "",
        max_hops: int = 26,
        physical_coords: Optional[tuple[float, float]] = None,
        fiber_km_fn: Optional[FiberKmFn] = None,
        verified_edge_pop: Optional[tuple[str, str]] = None,
        access_baseline_ms: float = 22.0,
    ) -> TracerouteResult:
        trace_id = f"tr-{uuid.uuid4().hex[:10]}"
        # Defense-in-depth IP validation against CLI flag injection or CIDR/hostname probing
        clean_ip = (target_ip or "").split("%")[0].strip()
        try:
            parsed_ip = ipaddress.ip_address(clean_ip)
            if parsed_ip.is_unspecified or parsed_ip.is_multicast or parsed_ip.is_loopback:
                raise ValueError("Target IP cannot be loopback, multicast, or unspecified")
            target_ip = parsed_ip.compressed
        except ValueError as exc:
            err_res = TracerouteResult(
                id=trace_id,
                target_ip=clean_ip,
                target_domain=target_domain,
                app_name=app_name,
                flow_id=flow_id,
                started_at=time.time(),
                completed_at=time.time(),
                status="error",
                engine="rejected",
                hops=[],
                error=str(exc),
            )
            await on_update(err_res, None)
            return err_res

        use_fast_win32 = win32_parallel_icmp_ready()
        engine_name = (
            "win32_parallel_icmp"
            if use_fast_win32
            else ("scapy_icmp" if self.scapy_active else ("tracert" if self._platform == "windows" else "traceroute"))
        )
        result = TracerouteResult(
            id=trace_id,
            target_ip=target_ip,
            target_domain=target_domain,
            app_name=app_name,
            flow_id=flow_id,
            started_at=time.time(),
            status="running",
            engine=engine_name,
            hops=[],
        )
        await on_update(result, None)

        try:
            if use_fast_win32:
                loop = asyncio.get_running_loop()
                summary = await loop.run_in_executor(
                    None,
                    lambda: run_fast_parallel_trace(
                        target_ip=target_ip,
                        geoip=self.geoip,
                        home=home,
                        max_hops=max_hops,
                        timeout_ms=max(1800, MIN_WIN32_ICMP_TIMEOUT_MS),
                        remote_port=443,
                        scapy_active=self.scapy_active,
                        physical_coords=physical_coords,
                        fiber_km_fn=fiber_km_fn,
                        verified_edge_pop=verified_edge_pop,
                        access_baseline_ms=access_baseline_ms,
                    ),
                )
                result.engine = summary.engine
                if summary.full_hops and summary.public_hop_count > 0:
                    for hop in summary.full_hops:
                        result.hops.append(hop)
                        await on_update(result, hop)
                elif summary.full_hops:
                    for hop in summary.full_hops:
                        result.hops.append(hop)
                        await on_update(result, hop)
                else:
                    result.engine = "tracert"
                    await self._run_native(
                        result,
                        home,
                        on_update,
                        max_hops,
                        physical_coords,
                        fiber_km_fn=fiber_km_fn,
                        verified_edge_pop=verified_edge_pop,
                        access_baseline_ms=access_baseline_ms,
                    )
            elif self.scapy_active:
                ok = await self._run_scapy(
                    result,
                    home,
                    on_update,
                    max_hops,
                    physical_coords,
                    fiber_km_fn=fiber_km_fn,
                    verified_edge_pop=verified_edge_pop,
                    access_baseline_ms=access_baseline_ms,
                )
                if not ok:
                    result.engine = "tracert" if self._platform == "windows" else "traceroute"
                    await self._run_native(
                        result,
                        home,
                        on_update,
                        max_hops,
                        physical_coords,
                        fiber_km_fn=fiber_km_fn,
                        verified_edge_pop=verified_edge_pop,
                        access_baseline_ms=access_baseline_ms,
                    )
            else:
                await self._run_native(
                    result,
                    home,
                    on_update,
                    max_hops,
                    physical_coords,
                    fiber_km_fn=fiber_km_fn,
                    verified_edge_pop=verified_edge_pop,
                    access_baseline_ms=access_baseline_ms,
                )

            result.status = "completed"
            result.completed_at = time.time()
        except Exception as exc:
            result.status = "error"
            result.error = str(exc)
            result.completed_at = time.time()

        await on_update(result, None)
        return result

    async def _run_scapy(
        self,
        result: TracerouteResult,
        home: HomeLocation,
        on_update: HopCallback,
        max_hops: int,
        physical_coords: Optional[tuple[float, float]] = None,
        fiber_km_fn: Optional[FiberKmFn] = None,
        verified_edge_pop: Optional[tuple[str, str]] = None,
        access_baseline_ms: float = 22.0,
    ) -> bool:
        """Fast Scapy ICMP TTL probe loop."""
        loop = asyncio.get_running_loop()
        try:
            from scapy.all import IP, ICMP, sr1
        except Exception:
            return False

        prev_lat: Optional[float] = home.lat
        prev_lng: Optional[float] = home.lng
        prev_city: str = home.city
        prev_country: str = home.country
        prev_cc: str = home.country_code
        prev_rtt: Optional[float] = 0.0
        has_left_home = False
        consecutive_timeouts = 0

        for ttl in range(1, max_hops + 1):
            def _probe(cur_ttl: int) -> tuple[str, Optional[float]]:
                t0 = time.perf_counter()
                pkt = IP(dst=result.target_ip, ttl=cur_ttl) / ICMP()
                reply = sr1(pkt, timeout=1.1, verbose=0)
                if reply is None:
                    return ("", None)
                rtt = (time.perf_counter() - t0) * 1000.0
                return (str(reply.src), round(rtt, 1))

            try:
                hop_ip, rtt_ms = await loop.run_in_executor(None, _probe, ttl)
            except Exception:
                return False

            is_to = not bool(hop_ip)
            hostname = ""
            if hop_ip and not is_local_or_private(hop_ip):
                try:
                    hostname = await asyncio.wait_for(
                        loop.run_in_executor(None, _quick_rdns, hop_ip),
                        timeout=0.9,
                    )
                except Exception:
                    hostname = ""

            hop = self._enrich_hop(
                ttl, hop_ip, rtt_ms, is_to, home, prev_lat, prev_lng, prev_rtt,
                hostname=hostname,
                has_left_home=has_left_home,
                prev_city=prev_city,
                prev_country=prev_country,
                prev_cc=prev_cc,
                physical_coords=physical_coords,
                fiber_km_fn=fiber_km_fn,
                verified_edge_pop=verified_edge_pop,
                access_baseline_ms=access_baseline_ms,
                is_target=(hop_ip == result.target_ip),
            )

            result.hops.append(hop)
            if not is_to:
                consecutive_timeouts = 0
                if not hop.is_private:
                    has_left_home = True
                if hop.lat is not None and hop.lng is not None:
                    prev_lat, prev_lng = hop.lat, hop.lng
                    prev_city, prev_country, prev_cc = hop.city, hop.country, hop.country_code
                if hop.rtt_ms is not None:
                    prev_rtt = hop.rtt_ms
            else:
                consecutive_timeouts += 1

            await on_update(result, hop)

            if hop_ip == result.target_ip:
                break
            if consecutive_timeouts >= 4 and ttl >= 8:
                break

        return True

    async def _run_native(
        self,
        result: TracerouteResult,
        home: HomeLocation,
        on_update: HopCallback,
        max_hops: int,
        physical_coords: Optional[tuple[float, float]] = None,
        fiber_km_fn: Optional[FiberKmFn] = None,
        verified_edge_pop: Optional[tuple[str, str]] = None,
        access_baseline_ms: float = 22.0,
    ) -> None:
        """Cross-platform streaming wrapper for OS tracert / traceroute."""
        loop = asyncio.get_running_loop()
        if self._platform == "windows":
            cmd = ["tracert", "-d", "-w", "1500", "-h", str(max_hops), result.target_ip]
            kwargs = {"creationflags": getattr(asyncio.subprocess, "CREATE_NO_WINDOW", 0x08000000)}
        else:
            cmd = ["traceroute", "-n", "-w", "2", "-q", "2", "-m", str(max_hops), "--", result.target_ip]
            kwargs = {}

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            **kwargs,
        )

        prev_lat: Optional[float] = home.lat
        prev_lng: Optional[float] = home.lng
        prev_city: str = home.city
        prev_country: str = home.country
        prev_cc: str = home.country_code
        prev_rtt: Optional[float] = 0.0
        has_left_home = False
        consecutive_timeouts = 0

        assert proc.stdout is not None
        while True:
            raw_line = await proc.stdout.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="ignore").strip()
            if not line:
                continue

            # Match lines starting with a hop number (1..30)
            m_hop = re.match(r"^(\d{1,2})\s+(.*)$", line)
            if not m_hop:
                continue

            ttl = int(m_hop.group(1))
            rest = m_hop.group(2)

            hop_ip = _extract_ip(rest)
            is_timeout = not bool(hop_ip)

            rtts: list[float] = []
            for rm in RTT_RE.finditer(rest):
                if rm.group(2):
                    rtts.append(0.5)
                elif rm.group(1):
                    try:
                        rtts.append(float(rm.group(1)))
                    except ValueError:
                        pass
            avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else None

            hostname = ""
            if hop_ip and not is_local_or_private(hop_ip):
                try:
                    hostname = await asyncio.wait_for(
                        loop.run_in_executor(None, _quick_rdns, hop_ip),
                        timeout=0.9,
                    )
                except Exception:
                    hostname = ""

            hop = self._enrich_hop(
                ttl, hop_ip, avg_rtt, is_timeout, home, prev_lat, prev_lng, prev_rtt,
                hostname=hostname,
                has_left_home=has_left_home,
                prev_city=prev_city,
                prev_country=prev_country,
                prev_cc=prev_cc,
                physical_coords=physical_coords,
                fiber_km_fn=fiber_km_fn,
                verified_edge_pop=verified_edge_pop,
                access_baseline_ms=access_baseline_ms,
                is_target=(hop_ip == result.target_ip),
            )

            result.hops.append(hop)
            if not is_timeout:
                consecutive_timeouts = 0
                if not hop.is_private:
                    has_left_home = True
                if hop.lat is not None and hop.lng is not None:
                    prev_lat, prev_lng = hop.lat, hop.lng
                    prev_city, prev_country, prev_cc = hop.city, hop.country, hop.country_code
                if hop.rtt_ms is not None:
                    prev_rtt = hop.rtt_ms
            else:
                consecutive_timeouts += 1

            await on_update(result, hop)

            if hop_ip == result.target_ip:
                break
            if consecutive_timeouts >= 4 and ttl >= 10:
                try:
                    proc.terminate()
                except Exception:
                    pass
                break

        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
