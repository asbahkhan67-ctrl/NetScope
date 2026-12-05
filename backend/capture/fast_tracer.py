"""
Ultra-Fast Parallel Native Hop-by-Hop Auto-Tracer (IPv4 + IPv6).
  - Windows: Calls native unprivileged `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`) with
    concurrent TTL 1..max_hops probes — finishes full paths in ~250-900ms with ZERO Admin,
    ZERO Npcap, and ZERO `tracert.exe` subprocess spawns!
  - Linux: Runs fast single-probe `traceroute -n -w 1 -q 1`.
  - Optional Scapy TCP-SYN supplement when Npcap/libpcap is active to penetrate ICMP-blocking firewalls.
  - Enriches every hop with cached rDNS IATA parsing, carrier ASN extraction, speed-of-light
    corridor filtering (prevents bad DB-IP mid-route zig-zags), and live satellite hop detection!
"""

from __future__ import annotations

import ctypes
import ipaddress
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.config import get_platform_name
from backend.enrichment.anycast import (
    detect_anycast_provider,
    is_satellite_asn_or_org,
    parse_hostname_location,
    resolve_intelligent_location,
)
from backend.enrichment.geoip import (
    GeoIPEnricher,
    haversine_km,
    is_local_ipv6_lan,
    is_local_or_private,
)
from backend.models import FlowHopSummary, HomeLocation, TracerouteHop

# Process-wide hop rDNS cache: ip -> (hostname, timestamp)
_HOP_RDNS_LOCK = threading.Lock()
_HOP_RDNS_CACHE: dict[str, tuple[str, float]] = {}

# Win32 iphlpapi status codes
_IP_SUCCESS = 0
_IP_TTL_EXPIRED_TRANSIT = 11013

# Global bounded executor for parallel Win32 TTL probes + hop rDNS
_PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=24, thread_name_prefix="netscope-trace")

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms|(<1)\s*ms", re.IGNORECASE)


@dataclass
class RawHopProbe:
    ttl: int
    ip: str = ""
    rtt_ms: Optional[float] = None
    reached_target: bool = False


@dataclass
class EnrichedTraceSummary:
    target_ip: str
    engine: str
    elapsed_ms: float
    full_hops: list[TracerouteHop] = field(default_factory=list)
    city_hops: list[FlowHopSummary] = field(default_factory=list)
    transit_asns: list[int] = field(default_factory=list)
    transit_orgs: list[str] = field(default_factory=list)
    satellite_detected: bool = False
    satellite_reason: str = ""
    final_hop_rtt_ms: Optional[float] = None
    penultimate_verified_geo: Optional[dict[str, Any]] = None
    domestic_only: bool = False


# ---- Win32 Native Parallel ICMPv4 & ICMPv6 Structures ----
if get_platform_name() == "windows":
    try:
        _IPHLP = ctypes.WinDLL("iphlpapi.dll")

        class _IP_OPTION_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Ttl", ctypes.c_ubyte),
                ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_void_p),
            ]

        class _ICMP_ECHO_REPLY(ctypes.Structure):
            _fields_ = [
                ("Address", ctypes.c_uint32),
                ("Status", ctypes.c_uint32),
                ("RoundTripTime", ctypes.c_uint32),
                ("DataSize", ctypes.c_uint16),
                ("Reserved", ctypes.c_uint16),
                ("Data", ctypes.c_void_p),
                ("Options", _IP_OPTION_INFORMATION),
            ]

        class _SOCKADDR_IN6(ctypes.Structure):
            _fields_ = [
                ("sin6_family", ctypes.c_ushort),
                ("sin6_port", ctypes.c_ushort),
                ("sin6_flowinfo", ctypes.c_uint32),
                ("sin6_addr", ctypes.c_ubyte * 16),
                ("sin6_scope_id", ctypes.c_uint32),
            ]

        class _IPV6_ADDRESS_EX(ctypes.Structure):
            _pack_ = 1
            _fields_ = [
                ("sin6_port", ctypes.c_ushort),
                ("sin6_flowinfo", ctypes.c_uint32),
                ("sin6_addr", ctypes.c_ubyte * 16),
                ("sin6_scope_id", ctypes.c_uint32),
            ]

        class _ICMPV6_ECHO_REPLY_LH(ctypes.Structure):
            _fields_ = [
                ("Address", _IPV6_ADDRESS_EX),
                ("Status", ctypes.c_uint32),
                ("RoundTripTime", ctypes.c_uint32),
            ]

        _IPHLP.IcmpCreateFile.restype = ctypes.c_void_p
        _IPHLP.Icmp6CreateFile.restype = ctypes.c_void_p
        _IPHLP.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        _IPHLP.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.POINTER(_IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        _IPHLP.Icmp6SendEcho2.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(_SOCKADDR_IN6),
            ctypes.POINTER(_SOCKADDR_IN6),
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.POINTER(_IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        _WIN32_ICMP_READY = True
    except Exception:
        _WIN32_ICMP_READY = False
else:
    _WIN32_ICMP_READY = False


def win32_parallel_icmp_ready() -> bool:
    return _WIN32_ICMP_READY


def win32_icmp_min_rtt(ip: str, count: int = 2, timeout_ms: int = 900) -> Optional[float]:
    """
    Locale-independent, zero-subprocess Windows ICMP echo probe using iphlpapi.dll
    (IcmpSendEcho / Icmp6SendEcho2 with TTL=64). Works identically on every Windows language.
    """
    if not _WIN32_ICMP_READY:
        return None
    clean = (ip or "").split("%")[0].strip()
    if not clean:
        return None
    try:
        parsed = ipaddress.ip_address(clean)
        if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
            return None
    except ValueError:
        return None

    samples: list[float] = []
    n = max(1, min(3, count))
    is_v6 = parsed.version == 6
    dst_bytes = parsed.packed if is_v6 else None
    dst_addr = struct.unpack("I", parsed.packed)[0] if not is_v6 else 0

    for _ in range(n):
        probe = (
            _probe_win32_v6_ttl(dst_bytes, parsed.compressed, 64, timeout_ms)  # type: ignore[arg-type]
            if is_v6
            else _probe_win32_v4_ttl(dst_addr, parsed.compressed, 64, timeout_ms)
        )
        if probe.reached_target and probe.rtt_ms is not None and probe.rtt_ms >= 0:
            samples.append(max(0.5, float(probe.rtt_ms)))
    return round(min(samples), 1) if samples else None


def _cached_rdns(ip: str, timeout: float = 0.85) -> str:
    """Fast thread-safe cached reverse-DNS lookup for transit routers (never mutates global socket timeout)."""
    _ = timeout  # Bounded by caller ThreadPoolExecutor / asyncio.wait_for
    if not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
        return ""
    now = time.time()
    with _HOP_RDNS_LOCK:
        hit = _HOP_RDNS_CACHE.get(ip)
        if hit and (now - hit[1]) < 3600.0:
            return hit[0]

    host = ""
    try:
        res = socket.gethostbyaddr(ip.split("%")[0].strip())[0]
        host = res.strip().lower().rstrip(".")
    except Exception:
        host = ""

    with _HOP_RDNS_LOCK:
        if len(_HOP_RDNS_CACHE) > 4096:
            cutoff = now - 1800.0
            stale = [k for k, v in _HOP_RDNS_CACHE.items() if v[1] < cutoff]
            for k in stale[:1024]:
                _HOP_RDNS_CACHE.pop(k, None)
        _HOP_RDNS_CACHE[ip] = (host, now)
    return host


def _probe_win32_v4_ttl(dst_addr: int, target_ip: str, ttl: int, timeout_ms: int) -> RawHopProbe:
    handle = _IPHLP.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return RawHopProbe(ttl=ttl)
    try:
        opt = _IP_OPTION_INFORMATION(ttl, 0, 0, 0, None)
        payload = b"NetScopeHopProbe"
        buf = ctypes.create_string_buffer(256)
        t0 = time.perf_counter()
        rc = _IPHLP.IcmpSendEcho(
            handle, dst_addr, payload, len(payload), ctypes.byref(opt), buf, len(buf), timeout_ms
        )
        elapsed = (time.perf_counter() - t0) * 1000.0
        if rc > 0:
            rep = _ICMP_ECHO_REPLY.from_buffer_copy(buf)
            if rep.Status in (_IP_SUCCESS, _IP_TTL_EXPIRED_TRANSIT):
                ip = socket.inet_ntoa(struct.pack("I", rep.Address))
                rtt = float(rep.RoundTripTime) if rep.RoundTripTime > 0 else round(elapsed, 1)
                return RawHopProbe(
                    ttl=ttl,
                    ip=ip,
                    rtt_ms=round(rtt, 1),
                    reached_target=(rep.Status == _IP_SUCCESS or ip == target_ip),
                )
        return RawHopProbe(ttl=ttl)
    except Exception:
        return RawHopProbe(ttl=ttl)
    finally:
        try:
            _IPHLP.IcmpCloseHandle(handle)
        except Exception:
            pass


def _probe_win32_v6_ttl(dst_bytes: bytes, target_ip: str, ttl: int, timeout_ms: int) -> RawHopProbe:
    handle = _IPHLP.Icmp6CreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return RawHopProbe(ttl=ttl)
    try:
        src = _SOCKADDR_IN6()
        src.sin6_family = socket.AF_INET6
        dst = _SOCKADDR_IN6()
        dst.sin6_family = socket.AF_INET6
        dst.sin6_addr = (ctypes.c_ubyte * 16).from_buffer_copy(dst_bytes)
        opt = _IP_OPTION_INFORMATION(ttl, 0, 0, 0, None)
        payload = b"NetScopeHopPrbV6"
        buf = ctypes.create_string_buffer(512)
        t0 = time.perf_counter()
        rc = _IPHLP.Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            ctypes.byref(src),
            ctypes.byref(dst),
            payload,
            len(payload),
            ctypes.byref(opt),
            buf,
            len(buf),
            timeout_ms,
        )
        elapsed = (time.perf_counter() - t0) * 1000.0
        if rc > 0:
            rep = _ICMPV6_ECHO_REPLY_LH.from_buffer_copy(buf)
            if rep.Status in (_IP_SUCCESS, _IP_TTL_EXPIRED_TRANSIT):
                ip = socket.inet_ntop(socket.AF_INET6, bytes(rep.Address.sin6_addr))
                if ip != "::":
                    rtt = float(rep.RoundTripTime) if rep.RoundTripTime > 0 else round(elapsed, 1)
                    return RawHopProbe(
                        ttl=ttl,
                        ip=ip,
                        rtt_ms=round(rtt, 1),
                        reached_target=(rep.Status == _IP_SUCCESS or ip == target_ip),
                    )
        return RawHopProbe(ttl=ttl)
    except Exception:
        return RawHopProbe(ttl=ttl)
    finally:
        try:
            _IPHLP.IcmpCloseHandle(handle)
        except Exception:
            pass


def _probe_linux_native(target_ip: str, max_hops: int) -> list[RawHopProbe]:
    try:
        parsed = ipaddress.ip_address((target_ip or "").split("%")[0].strip())
        if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
            return []
        target_ip = parsed.compressed
    except ValueError:
        return []
    is_v6 = ":" in target_ip
    cmd = ["traceroute", "-6" if is_v6 else "-4", "-n", "-w", "1", "-q", "1", "-m", str(max_hops), "--", target_ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
        lines = proc.stdout.splitlines()
    except Exception:
        return []

    raw_hops: list[RawHopProbe] = []
    for line in lines:
        m = re.match(r"^\s*(\d{1,2})\s+(.*)$", line)
        if not m:
            continue
        ttl = int(m.group(1))
        rest = m.group(2)
        ip = ""
        m4 = _IPV4_RE.search(rest)
        if m4:
            ip = m4.group(0)
        else:
            for m6 in _IPV6_RE.finditer(rest):
                cand = m6.group(0)
                if ":" in cand:
                    try:
                        ipaddress.ip_address(cand)
                        ip = cand
                        break
                    except ValueError:
                        pass
        rtts = []
        for rm in _RTT_RE.finditer(rest):
            if rm.group(2):
                rtts.append(0.5)
            elif rm.group(1):
                try:
                    rtts.append(float(rm.group(1)))
                except ValueError:
                    pass
        rtt = round(sum(rtts) / len(rtts), 1) if rtts else None
        raw_hops.append(
            RawHopProbe(ttl=ttl, ip=ip, rtt_ms=rtt, reached_target=(bool(ip) and ip == target_ip))
        )
        if ip == target_ip:
            break
    return raw_hops


def _probe_scapy_tcp_supplement(
    target_ip: str, missing_ttls: list[int], remote_port: int = 443
) -> dict[int, RawHopProbe]:
    """When Npcap/libpcap is active and ICMP hits firewall timeouts, probe with TCP SYN."""
    if not missing_ttls or ":" in target_ip:
        return {}
    found: dict[int, RawHopProbe] = {}
    try:
        from scapy.all import IP, TCP, sr1  # type: ignore

        dport = remote_port if remote_port > 0 else 443

        def _one(t: int) -> tuple[int, RawHopProbe]:
            t0 = time.perf_counter()
            pkt = IP(dst=target_ip, ttl=t) / TCP(dport=dport, flags="S")
            rep = sr1(pkt, timeout=0.85, verbose=0)
            if rep is None:
                return (t, RawHopProbe(ttl=t))
            rtt = round((time.perf_counter() - t0) * 1000.0, 1)
            rip = str(rep.src)
            return (t, RawHopProbe(ttl=t, ip=rip, rtt_ms=rtt, reached_target=(rip == target_ip)))

        futs = [_PROBE_EXECUTOR.submit(_one, t) for t in missing_ttls[:8]]
        for f in futs:
            t, hp = f.result(timeout=1.4)
            if hp.ip:
                found[t] = hp
    except Exception:
        pass
    return found


def run_fast_parallel_trace(
    target_ip: str,
    geoip: GeoIPEnricher,
    home: HomeLocation,
    max_hops: int = 18,
    timeout_ms: int = 850,
    remote_port: int = 443,
    scapy_active: bool = False,
    physical_coords: Optional[tuple[float, float]] = None,
) -> EnrichedTraceSummary:
    """
    Execute a sub-second parallel IPv4/IPv6 trace, resolve hop rDNS in parallel,
    and validate every hop against optical-fiber speed-of-light physics + satellite signatures.
    """
    t_start = time.perf_counter()
    clean_ip = target_ip.split("%")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return EnrichedTraceSummary(target_ip=clean_ip, engine="invalid", elapsed_ms=0.0)

    is_v6 = ip_obj.version == 6
    engine = "win32_icmp_parallel" if _WIN32_ICMP_READY else "traceroute"

    raw_hops: list[RawHopProbe] = []
    if _WIN32_ICMP_READY:
        ttls = list(range(1, max_hops + 1))
        if is_v6:
            dst_bytes = socket.inet_pton(socket.AF_INET6, clean_ip)
            futs = [
                _PROBE_EXECUTOR.submit(_probe_win32_v6_ttl, dst_bytes, clean_ip, t, timeout_ms)
                for t in ttls
            ]
        else:
            dst_addr = struct.unpack("I", socket.inet_aton(clean_ip))[0]
            futs = [
                _PROBE_EXECUTOR.submit(_probe_win32_v4_ttl, dst_addr, clean_ip, t, timeout_ms)
                for t in ttls
            ]
        for fut in futs:
            try:
                raw_hops.append(fut.result(timeout=(timeout_ms / 1000.0) + 1.0))
            except Exception:
                pass
    else:
        raw_hops = _probe_linux_native(clean_ip, max_hops=max_hops)

    raw_hops.sort(key=lambda h: h.ttl)

    # Truncate cleanly at the first TTL that reached the target
    trimmed: list[RawHopProbe] = []
    reached = False
    for h in raw_hops:
        trimmed.append(h)
        if h.reached_target or (h.ip and h.ip == clean_ip):
            reached = True
            break

    # If target did not reply to ICMP and Scapy is available, supplement missing tail hops with TCP SYN
    if not reached and scapy_active and not is_v6:
        missing_ttls = [h.ttl for h in trimmed if not h.ip and h.ttl >= 4]
        if missing_ttls:
            tcp_hits = _probe_scapy_tcp_supplement(clean_ip, missing_ttls, remote_port=remote_port)
            if tcp_hits:
                engine = "win32_icmp+scapy_tcp"
                for idx, h in enumerate(trimmed):
                    if not h.ip and h.ttl in tcp_hits:
                        trimmed[idx] = tcp_hits[h.ttl]
                # Re-truncate if TCP SYN reached target
                retrim: list[RawHopProbe] = []
                for h in trimmed:
                    retrim.append(h)
                    if h.reached_target or (h.ip and h.ip == clean_ip):
                        reached = True
                        break
                trimmed = retrim

    # Trim endless trailing timeouts after the last responding router (keep at most 1 trailing timeout)
    last_resp_idx = -1
    for i, h in enumerate(trimmed):
        if h.ip:
            last_resp_idx = i
    if last_resp_idx >= 0 and not reached:
        trimmed = trimmed[: min(len(trimmed), last_resp_idx + 2)]
    elif last_resp_idx < 0:
        trimmed = trimmed[:3]

    # Parallel reverse-DNS resolution for all responding public router IPs
    pub_ips = list(
        dict.fromkeys(
            h.ip
            for h in trimmed
            if h.ip and not is_local_or_private(h.ip) and not is_local_ipv6_lan(h.ip)
        )
    )
    rdns_map: dict[str, str] = {}
    if pub_ips:
        rdns_futs = {ip: _PROBE_EXECUTOR.submit(_cached_rdns, ip, 0.85) for ip in pub_ips}
        for ip, fut in rdns_futs.items():
            try:
                rdns_map[ip] = fut.result(timeout=1.1)
            except Exception:
                rdns_map[ip] = ""

    # Determine if RTT physics applies relative to `home`
    rtt_valid_for_home = bool(
        home.auto_detect
        or (
            physical_coords is not None
            and haversine_km(home.lat, home.lng, physical_coords[0], physical_coords[1]) <= 1500.0
        )
    )

    full_hops: list[TracerouteHop] = []
    city_hops: list[FlowHopSummary] = []
    transit_asns: list[int] = []
    transit_orgs: list[str] = []
    satellite_detected = bool(home.is_satellite_isp)
    satellite_reason = f"Home ISP ({home.isp})" if home.is_satellite_isp else ""
    final_hop_rtt_ms: Optional[float] = None
    penultimate_verified_geo: Optional[dict[str, Any]] = None

    prev_lat: float = home.lat
    prev_lng: float = home.lng
    prev_city: str = home.city
    prev_country: str = home.country
    prev_cc: str = home.country_code
    prev_rtt: Optional[float] = 0.0
    has_left_home = False
    seen_countries: set[str] = {home.country_code.upper()} if home.country_code else set()

    for rh in trimmed:
        if not rh.ip:
            full_hops.append(TracerouteHop(ttl=rh.ttl, is_timeout=True))
            continue

        # Starlink Dishy local gateway signature
        if rh.ip == "192.168.100.1":
            satellite_detected = True
            satellite_reason = "Starlink Dishy terminal gateway (192.168.100.1)"

        is_priv = is_local_or_private(rh.ip) or (rh.ttl <= 2 and is_local_ipv6_lan(rh.ip))
        delta = (
            round(max(0.0, rh.rtt_ms - prev_rtt), 1)
            if (rh.rtt_ms is not None and prev_rtt is not None)
            else rh.rtt_ms
        )

        if is_priv:
            if has_left_home:
                h_city, h_country, h_cc = prev_city, prev_country, prev_cc
                h_lat, h_lng = prev_lat, prev_lng
                h_host = "Carrier Transit Core (Private MPLS)"
                h_org = "Carrier Backbone (Private)"
                vby = "carrier_core"
            else:
                h_city, h_country, h_cc = home.city, home.country, home.country_code
                h_lat, h_lng = home.lat, home.lng
                h_host = "Local Wi-Fi / LAN Gateway" if rh.ttl == 1 else "ISP Access Router"
                h_org = home.isp or "Local / ISP Private Network"
                vby = "home"

            full_hops.append(
                TracerouteHop(
                    ttl=rh.ttl,
                    ip=rh.ip,
                    hostname=h_host,
                    rtt_ms=rh.rtt_ms,
                    org_name=h_org,
                    city=h_city,
                    country=h_country,
                    country_code=h_cc,
                    lat=h_lat,
                    lng=h_lng,
                    is_timeout=False,
                    is_private=True,
                    latency_delta_ms=delta,
                    distance_km=0.0,
                )
            )
            if rh.rtt_ms is not None:
                prev_rtt = rh.rtt_ms
            continue

        # Public router hop enrichment
        hostname = rdns_map.get(rh.ip, "")
        raw_info = geoip.lookup(rh.ip)
        asn = int(raw_info.get("asn") or 0)
        org = str(raw_info.get("org") or "")
        if asn and asn not in transit_asns:
            transit_asns.append(asn)
        if org and org not in transit_orgs:
            transit_orgs.append(org)

        is_sat_hop = is_satellite_asn_or_org(asn, org)
        if is_sat_hop and not satellite_detected:
            satellite_detected = True
            satellite_reason = f"Hop {rh.ttl} traverses {org or 'Satellite Network'} (AS{asn})"

        # Resolve hop coordinates with strict speed-of-light corridor protection
        h_city = str(raw_info.get("city") or "Unknown")
        h_country = str(raw_info.get("country") or "Unknown")
        h_cc = str(raw_info.get("country_code") or "XX")
        h_lat: Optional[float] = raw_info.get("lat")
        h_lng: Optional[float] = raw_info.get("lng")
        vby = "geoip"

        is_target = rh.ip == clean_ip or rh.reached_target
        if is_target and rh.rtt_ms is not None and rh.rtt_ms > 0:
            final_hop_rtt_ms = rh.rtt_ms

        max_phys_km = (
            max(700.0, float(rh.rtt_ms) * 102.0)
            if (rtt_valid_for_home and rh.rtt_ms is not None and rh.rtt_ms > 0)
            else 25000.0
        )

        # 1. Carrier rDNS IATA code (highest confidence if physically consistent with RTT)
        parsed = parse_hostname_location(hostname)
        if parsed:
            p_code, p_city, p_country, p_cc, p_lat, p_lng = parsed
            if haversine_km(home.lat, home.lng, p_lat, p_lng) <= max_phys_km:
                h_city, h_country, h_cc = p_city, p_country, p_cc
                h_lat, h_lng = round(p_lat, 4), round(p_lng, 4)
                vby = "rdns"

        # 2. Target hop uses full intelligent Anycast/RTT resolution
        if is_target and vby != "rdns":
            info = resolve_intelligent_location(
                ip_str=rh.ip,
                raw_geo=raw_info,
                home=home,
                rdns_host=hostname,
                rtt_ms=rh.rtt_ms,
                live_cf_colo=home.cf_colo,
                physical_coords=physical_coords,
            )
            h_city = str(info.get("city") or h_city)
            h_country = str(info.get("country") or h_country)
            h_cc = str(info.get("country_code") or h_cc)
            h_lat = info.get("lat")
            h_lng = info.get("lng")
            vby = "target"
        elif not is_target and vby == "geoip":
            # Intermediate router corridor guard: reject impossible cross-continental GeoIP leaps!
            prov = detect_anycast_provider(rh.ip, asn=asn, org_name=org, domain=hostname)
            bad_dbip = h_lat is None or h_lng is None
            if not bad_dbip and rtt_valid_for_home and rh.rtt_ms is not None and rh.rtt_ms > 1.0:
                hop_home_km = haversine_km(home.lat, home.lng, float(h_lat), float(h_lng))
                if hop_home_km > max_phys_km or (prov and hop_home_km > 2000.0):
                    bad_dbip = True
            if bad_dbip:
                # Anchor cleanly at current verified transit corridor instead of zig-zagging to US HQ!
                h_city, h_country, h_cc = prev_city, prev_country, prev_cc
                h_lat, h_lng = prev_lat, prev_lng
                vby = "carrier_core"

        hop_dist = (
            haversine_km(prev_lat, prev_lng, float(h_lat), float(h_lng))
            if (h_lat is not None and h_lng is not None)
            else 0.0
        )

        # GEO Satellite single-hop latency signature (>= 480ms jump over short ground distance)
        if (
            not satellite_detected
            and delta is not None
            and delta >= 480.0
            and hop_dist < 8000.0
            and rh.ttl >= 2
        ):
            is_sat_hop = True
            satellite_detected = True
            satellite_reason = f"GEO satellite hop signature (+{delta:.0f} ms at TTL {rh.ttl})"

        full_hops.append(
            TracerouteHop(
                ttl=rh.ttl,
                ip=rh.ip,
                hostname=hostname,
                rtt_ms=rh.rtt_ms,
                asn=asn,
                org_name=org,
                city=h_city,
                country=h_country,
                country_code=h_cc,
                lat=h_lat,
                lng=h_lng,
                is_timeout=False,
                is_private=False,
                latency_delta_ms=delta,
                distance_km=hop_dist,
            )
        )

        has_left_home = True
        if h_cc and h_cc != "XX":
            seen_countries.add(h_cc.upper())

        if h_lat is not None and h_lng is not None:
            # Track cleanest verified penultimate transit hop (excluding target & carrier_core placeholders)
            if not is_target and vby in ("rdns", "geoip") and h_city and h_city != "Unknown":
                if not (
                    final_hop_rtt_ms is not None
                    and final_hop_rtt_ms >= 38.0
                    and h_cc == home.country_code
                ):
                    penultimate_verified_geo = {
                        "city": h_city,
                        "country": h_country,
                        "country_code": h_cc,
                        "lat": float(h_lat),
                        "lng": float(h_lng),
                        "source": f"transit router {hostname or rh.ip}",
                    }

            # Append deduplicated INTERMEDIATE transit city waypoint (no repeated cities or backtracking loops!)
            if not is_target and vby in ("rdns", "geoip") and h_city and h_city != "Unknown":
                norm_city = h_city.split("(")[0].strip().lower()
                already_visited = any(
                    ch.city.split("(")[0].strip().lower() == norm_city
                    or haversine_km(ch.lat, ch.lng, float(h_lat), float(h_lng)) < 65.0
                    for ch in city_hops
                )
                same_as_home = haversine_km(home.lat, home.lng, float(h_lat), float(h_lng)) < 45.0
                if not same_as_home and not already_visited and len(city_hops) < 10:
                    city_hops.append(
                        FlowHopSummary(
                            ttl=rh.ttl,
                            ip=rh.ip,
                            hostname=hostname,
                            rtt_ms=rh.rtt_ms,
                            asn=asn,
                            org_name=org,
                            city=h_city,
                            country=h_country,
                            country_code=h_cc,
                            lat=round(float(h_lat), 4),
                            lng=round(float(h_lng), 4),
                            is_private=False,
                            is_satellite=is_sat_hop,
                            verified_by=vby,
                        )
                    )
                elif already_visited and city_hops and haversine_km(city_hops[-1].lat, city_hops[-1].lng, float(h_lat), float(h_lng)) < 65.0:
                    # Refresh latest hop metadata (e.g., carrier ASN/RTT leaving this city)
                    if asn and not city_hops[-1].asn:
                        city_hops[-1].asn = asn
                        city_hops[-1].org_name = org
                    if rh.rtt_ms is not None:
                        city_hops[-1].rtt_ms = rh.rtt_ms

            prev_lat, prev_lng = float(h_lat), float(h_lng)
            prev_city, prev_country, prev_cc = h_city, h_country, h_cc

        if rh.rtt_ms is not None:
            prev_rtt = rh.rtt_ms

    # Re-evaluate penultimate_verified_geo with final_hop_rtt_ms now known
    if penultimate_verified_geo and final_hop_rtt_ms is not None and final_hop_rtt_ms >= 38.0:
        if penultimate_verified_geo.get("country_code") == home.country_code:
            penultimate_verified_geo = None

    domestic_only = bool(
        home.country_code
        and len(seen_countries) == 1
        and home.country_code.upper() in seen_countries
        and reached
    )

    return EnrichedTraceSummary(
        target_ip=clean_ip,
        engine=engine,
        elapsed_ms=round((time.perf_counter() - t_start) * 1000.0, 1),
        full_hops=full_hops,
        city_hops=city_hops,
        transit_asns=transit_asns,
        transit_orgs=transit_orgs[:6],
        satellite_detected=satellite_detected,
        satellite_reason=satellite_reason,
        final_hop_rtt_ms=final_hop_rtt_ms,
        penultimate_verified_geo=penultimate_verified_geo,
        domestic_only=domestic_only,
    )
