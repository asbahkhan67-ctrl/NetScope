"""
Fast Parallel Native Hop-by-Hop Auto-Tracer (IPv4 + IPv6).
  - Windows: Calls native unprivileged `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`) with
    staggered concurrent TTL probes, >= 1500 ms timeout floor (clearing Windows' 500 ms kernel
    timer quantization bucket), 1 automatic retry for dropped intermediate hops, and 2-sample
    min-RTT on the target hop. Zero Admin, zero Npcap, zero `tracert.exe` spawns.
  - Linux: Runs `traceroute -n -w 2 -q 2` with automatic fallback to `tracepath -n`.
  - Dedicated rDNS thread pool bounded by a single shared 1.0 s wall-clock deadline so hanging
    PTR lookups never starve ICMP workers or time out the trace.
  - Enriches every hop with IXP prefix matching, carrier rDNS IATA parsing, cloud-backbone HQ
    rejection, optical-fiber speed-of-light + inter-hop RTT-delta guards (marking ambiguous hops
    honestly as `unlocated` instead of cloning cities), and sustained GEO satellite verification.
"""

from __future__ import annotations

import ctypes
import ipaddress
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from backend.config import get_platform_name
from backend.enrichment.anycast import (
    FiberKmFn,
    detect_anycast_provider,
    is_cloud_backbone_asn,
    is_satellite_asn_or_org,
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
from backend.models import FlowHopSummary, HomeLocation, TraceStatusType, TracerouteHop

# Windows iphlpapi.dll quantizes IcmpSendEcho timeouts into 500 ms kernel timer buckets
# (850 ms -> 137..429 ms; 1000..1200 ms -> ~928 ms; >= 1500 ms -> 1000..1500 ms).
MIN_WIN32_ICMP_TIMEOUT_MS = 1500
RDNS_SHARED_DEADLINE_SEC = 1.0

# Process-wide hop rDNS cache: ip -> (hostname, timestamp)
_HOP_RDNS_LOCK = threading.Lock()
_HOP_RDNS_CACHE: dict[str, tuple[str, float]] = {}

# Win32 iphlpapi status codes
_IP_SUCCESS = 0
_IP_TTL_EXPIRED_TRANSIT = 11013

# Separate bounded pools so slow PTR lookups NEVER starve ICMP probe workers
_ICMP_EXECUTOR = ThreadPoolExecutor(max_workers=22, thread_name_prefix="netscope-icmp")
_RDNS_EXECUTOR = ThreadPoolExecutor(max_workers=12, thread_name_prefix="netscope-rdns")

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
    reached: bool = False
    public_hop_count: int = 0
    trace_status: TraceStatusType = "blocked"
    isp_access_rtts: list[float] = field(default_factory=list)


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


def effective_win32_timeout_ms(timeout_ms: int) -> int:
    """Enforce >= 1500 ms floor to clear Windows iphlpapi 500 ms timer quantization."""
    return max(MIN_WIN32_ICMP_TIMEOUT_MS, int(timeout_ms))


def win32_icmp_min_rtt(
    ip: str, count: int = 2, timeout_ms: int = MIN_WIN32_ICMP_TIMEOUT_MS
) -> Optional[float]:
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

    eff_timeout = effective_win32_timeout_ms(timeout_ms)
    samples: list[float] = []
    n = max(1, min(3, count))
    is_v6 = parsed.version == 6
    dst_bytes = parsed.packed if is_v6 else None
    dst_addr = struct.unpack("I", parsed.packed)[0] if not is_v6 else 0

    for _ in range(n):
        probe = (
            _probe_win32_v6_ttl(dst_bytes, parsed.compressed, 64, eff_timeout)  # type: ignore[arg-type]
            if is_v6
            else _probe_win32_v4_ttl(dst_addr, parsed.compressed, 64, eff_timeout)
        )
        if probe.reached_target and probe.rtt_ms is not None and probe.rtt_ms >= 0:
            samples.append(max(0.5, float(probe.rtt_ms)))
    return round(min(samples), 1) if samples else None


def _cached_rdns(ip: str, timeout: float = 0.85) -> str:
    """Fast thread-safe cached reverse-DNS lookup for transit routers (never mutates global socket timeout)."""
    _ = timeout  # Bounded by caller shared wall-clock deadline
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


def _resolve_rdns_batch(
    pub_ips: list[str],
    deadline_sec: float = RDNS_SHARED_DEADLINE_SEC,
) -> dict[str, str]:
    """
    Resolve PTR records for all responding public router IPs in parallel under ONE shared
    wall-clock deadline (never waiting sequentially per unresponsive IP!).
    """
    if not pub_ips:
        return {}
    rdns_map: dict[str, str] = {}
    pending: dict[Any, str] = {}
    now = time.time()

    with _HOP_RDNS_LOCK:
        for ip in pub_ips:
            hit = _HOP_RDNS_CACHE.get(ip)
            if hit and (now - hit[1]) < 3600.0:
                rdns_map[ip] = hit[0]
            else:
                pending[ip] = ""

    to_submit = list(pending.keys())
    if not to_submit:
        return rdns_map

    fut_to_ip = {_RDNS_EXECUTOR.submit(_cached_rdns, ip): ip for ip in to_submit}
    done, not_done = futures_wait(list(fut_to_ip.keys()), timeout=max(0.15, deadline_sec))
    for fut in done:
        ip = fut_to_ip[fut]
        try:
            rdns_map[ip] = fut.result(timeout=0.0)
        except Exception:
            rdns_map[ip] = ""
    for fut in not_done:
        ip = fut_to_ip[fut]
        rdns_map[ip] = ""
        fut.cancel()
    return rdns_map


def _probe_win32_v4_ttl(dst_addr: int, target_ip: str, ttl: int, timeout_ms: int) -> RawHopProbe:
    eff_timeout = effective_win32_timeout_ms(timeout_ms)
    handle = _IPHLP.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return RawHopProbe(ttl=ttl)
    try:
        opt = _IP_OPTION_INFORMATION(ttl, 0, 0, 0, None)
        payload = b"NetScopeHopProbe"
        buf = ctypes.create_string_buffer(256)
        t0 = time.perf_counter()
        rc = _IPHLP.IcmpSendEcho(
            handle, dst_addr, payload, len(payload), ctypes.byref(opt), buf, len(buf), eff_timeout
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
    eff_timeout = effective_win32_timeout_ms(timeout_ms)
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
            eff_timeout,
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


def _parse_linux_trace_lines(lines: list[str], target_ip: str) -> list[RawHopProbe]:
    """Parse both `traceroute -n` and `tracepath -n` stdout formats."""
    raw_hops: list[RawHopProbe] = []
    seen_ttls: set[int] = set()
    for line in lines:
        m = re.match(r"^\s*(\d{1,2})[:\s]+(.*)$", line)
        if not m:
            continue
        ttl = int(m.group(1))
        if ttl <= 0 or ttl > 64 or ttl in seen_ttls:
            continue
        rest = m.group(2)
        if rest.strip().lower().startswith("no reply"):
            seen_ttls.add(ttl)
            raw_hops.append(RawHopProbe(ttl=ttl))
            continue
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
        # Prefer minimum RTT across multiple probes to avoid single-packet jitter
        rtt = round(min(rtts), 1) if rtts else None
        seen_ttls.add(ttl)
        raw_hops.append(
            RawHopProbe(ttl=ttl, ip=ip, rtt_ms=rtt, reached_target=(bool(ip) and ip == target_ip))
        )
        if ip == target_ip:
            break
    return raw_hops


def _probe_linux_native(target_ip: str, max_hops: int) -> list[RawHopProbe]:
    try:
        parsed = ipaddress.ip_address((target_ip or "").split("%")[0].strip())
        if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
            return []
        target_ip = parsed.compressed
    except ValueError:
        return []
    is_v6 = ":" in target_ip

    commands: list[list[str]] = []
    if shutil.which("traceroute"):
        commands.append(
            ["traceroute", "-6" if is_v6 else "-4", "-n", "-w", "2", "-q", "2", "-m", str(max_hops), "--", target_ip]
        )
    if shutil.which("tracepath"):
        commands.append(
            ["tracepath", "-6" if is_v6 else "-4", "-n", "-m", str(max_hops), target_ip]
        )
    if not commands:
        commands.append(
            ["traceroute", "-6" if is_v6 else "-4", "-n", "-w", "2", "-q", "2", "-m", str(max_hops), "--", target_ip]
        )

    for cmd in commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=12.0)
            hops = _parse_linux_trace_lines(proc.stdout.splitlines(), target_ip)
            if hops:
                return hops
        except Exception:
            continue
    return []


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
            rep = sr1(pkt, timeout=1.1, verbose=0)
            if rep is None:
                return (t, RawHopProbe(ttl=t))
            rtt = round((time.perf_counter() - t0) * 1000.0, 1)
            rip = str(rep.src)
            return (t, RawHopProbe(ttl=t, ip=rip, rtt_ms=rtt, reached_target=(rip == target_ip)))

        futs = [_ICMP_EXECUTOR.submit(_one, t) for t in missing_ttls[:8]]
        for f in futs:
            t, hp = f.result(timeout=1.6)
            if hp.ip:
                found[t] = hp
    except Exception:
        pass
    return found


def _submit_win32_ttls(
    ttls: list[int],
    clean_ip: str,
    is_v6: bool,
    timeout_ms: int,
    stagger_sec: float = 0.015,
) -> dict[int, RawHopProbe]:
    """Launch Win32 TTL probes with a gentle stagger to prevent ICMP router burst rate-limiting."""
    eff_timeout = effective_win32_timeout_ms(timeout_ms)
    futs: list[tuple[int, Any]] = []
    if is_v6:
        dst_bytes = socket.inet_pton(socket.AF_INET6, clean_ip)
        for idx, t in enumerate(ttls):
            if idx > 0 and stagger_sec > 0:
                time.sleep(stagger_sec)
            futs.append((t, _ICMP_EXECUTOR.submit(_probe_win32_v6_ttl, dst_bytes, clean_ip, t, eff_timeout)))
    else:
        dst_addr = struct.unpack("I", socket.inet_aton(clean_ip))[0]
        for idx, t in enumerate(ttls):
            if idx > 0 and stagger_sec > 0:
                time.sleep(stagger_sec)
            futs.append((t, _ICMP_EXECUTOR.submit(_probe_win32_v4_ttl, dst_addr, clean_ip, t, eff_timeout)))

    out: dict[int, RawHopProbe] = {}
    wait_budget = (eff_timeout / 1000.0) + 1.2
    for t, fut in futs:
        try:
            out[t] = fut.result(timeout=wait_budget)
        except Exception:
            out[t] = RawHopProbe(ttl=t)
    return out


def _collect_raw_hops(
    clean_ip: str,
    is_v6: bool,
    max_hops: int,
    timeout_ms: int,
    stagger_sec: float = 0.015,
    retry_dropped: bool = True,
) -> tuple[list[RawHopProbe], str]:
    """Probe TTLs 1..max_hops on Win32 (staggered + 1 retry + 2-sample target min-RTT) or Linux."""
    if not _WIN32_ICMP_READY:
        return _probe_linux_native(clean_ip, max_hops=max_hops), "traceroute"

    eff_timeout = effective_win32_timeout_ms(timeout_ms)
    # Wave 1: launch TTLs 1..min(20, max_hops) concurrently with gentle stagger (covers 95%+ of paths in 1 wave!)
    wave1_end = min(20, max_hops)
    by_ttl = _submit_win32_ttls(
        list(range(1, wave1_end + 1)), clean_ip, is_v6, eff_timeout, stagger_sec=stagger_sec
    )
    reached_ttl = min(
        (t for t, h in by_ttl.items() if h.reached_target or (h.ip and h.ip == clean_ip)),
        default=None,
    )

    # Wave 2 (only if target not reached yet and max_hops > 20)
    if reached_ttl is None and max_hops > wave1_end:
        wave2 = _submit_win32_ttls(
            list(range(wave1_end + 1, max_hops + 1)),
            clean_ip,
            is_v6,
            eff_timeout,
            stagger_sec=stagger_sec,
        )
        by_ttl.update(wave2)
        reached_ttl = min(
            (t for t, h in by_ttl.items() if h.reached_target or (h.ip and h.ip == clean_ip)),
            default=None,
        )

    # Automatic 1-retry pass for dropped public/transit intermediate hops (skip TTL 2 which is commonly silent carrier NAT)
    if retry_dropped:
        last_resp_ttl = max((t for t, h in by_ttl.items() if h.ip), default=0)
        cap_ttl = reached_ttl if reached_ttl is not None else last_resp_ttl
        missing = [
            t for t in range(3, cap_ttl)
            if not by_ttl.get(t, RawHopProbe(ttl=t)).ip
        ][:6]
        if missing:
            retries = _submit_win32_ttls(
                missing, clean_ip, is_v6, eff_timeout, stagger_sec=stagger_sec
            )
            for t, hp in retries.items():
                if hp.ip:
                    by_ttl[t] = hp

    # 2-sample minimum RTT check on the target hop to filter wireless wake-up jitter
    if reached_ttl is not None and reached_ttl in by_ttl:
        target_hp = by_ttl[reached_ttl]
        if target_hp.rtt_ms is not None and target_hp.rtt_ms > 15.0:
            second_rtt = win32_icmp_min_rtt(clean_ip, count=1, timeout_ms=eff_timeout)
            if second_rtt is not None and second_rtt > 0:
                target_hp.rtt_ms = round(min(target_hp.rtt_ms, second_rtt), 1)

    hops = [by_ttl[t] for t in sorted(by_ttl.keys())]
    return hops, "win32_icmp_parallel"


def run_fast_parallel_trace(
    target_ip: str,
    geoip: GeoIPEnricher,
    home: HomeLocation,
    max_hops: int = 24,
    timeout_ms: int = MIN_WIN32_ICMP_TIMEOUT_MS,
    remote_port: int = 443,
    scapy_active: bool = False,
    physical_coords: Optional[tuple[float, float]] = None,
    fiber_km_fn: Optional[FiberKmFn] = None,
    verified_edge_pop: Optional[tuple[str, str]] = None,
    access_baseline_ms: float = 22.0,
    on_progress: Optional[Callable[[list[TracerouteHop]], None]] = None,
) -> EnrichedTraceSummary:
    """
    Execute a parallel IPv4/IPv6 trace, resolve hop rDNS under a shared 1.0 s deadline,
    and validate every hop against IXP prefixes, rDNS IATA, cloud-ASN HQ guards, optical-fiber
    speed-of-light physics, inter-hop RTT-delta plausibility, and sustained satellite checks.
    """
    t_start = time.perf_counter()
    clean_ip = (target_ip or "").split("%")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_loopback:
            return EnrichedTraceSummary(target_ip=clean_ip, engine="invalid", elapsed_ms=0.0)
        clean_ip = ip_obj.compressed
    except ValueError:
        return EnrichedTraceSummary(target_ip=clean_ip, engine="invalid", elapsed_ms=0.0)

    is_v6 = ip_obj.version == 6
    eff_timeout = effective_win32_timeout_ms(timeout_ms)
    baseline = max(5.0, min(90.0, float(access_baseline_ms or 22.0)))

    raw_hops, engine = _collect_raw_hops(
        clean_ip,
        is_v6=is_v6,
        max_hops=max_hops,
        timeout_ms=eff_timeout,
    )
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
                engine = f"{engine}+scapy_tcp"
                for idx, h in enumerate(trimmed):
                    if not h.ip and h.ttl in tcp_hits:
                        trimmed[idx] = tcp_hits[h.ttl]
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

    # Parallel reverse-DNS resolution for all responding public router IPs under ONE shared 1.0s deadline
    pub_ips = list(
        dict.fromkeys(
            h.ip
            for h in trimmed
            if h.ip and not is_local_or_private(h.ip) and not is_local_ipv6_lan(h.ip)
        )
    )
    rdns_map = _resolve_rdns_batch(pub_ips, deadline_sec=RDNS_SHARED_DEADLINE_SEC)

    # Determine if RTT physics applies relative to `home`
    rtt_valid_for_home = bool(
        home.auto_detect
        or (
            physical_coords is not None
            and haversine_km(home.lat, home.lng, physical_coords[0], physical_coords[1]) <= 1500.0
        )
    )

    full_hops: list[TracerouteHop] = []
    transit_asns: list[int] = []
    transit_orgs: list[str] = []
    isp_access_rtts: list[float] = []
    satellite_detected = bool(home.is_satellite_isp)
    satellite_reason = f"Home ISP ({home.isp})" if home.is_satellite_isp else ""
    final_hop_rtt_ms: Optional[float] = None

    prev_lat: float = home.lat
    prev_lng: float = home.lng
    prev_city: str = home.city
    prev_country: str = home.country
    prev_cc: str = home.country_code
    prev_rtt: Optional[float] = 0.0
    has_left_home = False

    # Pass 1: Enrich each hop independently with strict fiber & cloud-ASN HQ guards
    for rh in trimmed:
        if not rh.ip:
            full_hops.append(TracerouteHop(ttl=rh.ttl, is_timeout=True, verified_by="timeout"))
            continue

        # Collect domestic ISP access RTTs (TTL 3..5) for dynamic baseline calibration
        if 3 <= rh.ttl <= 5 and rh.rtt_ms is not None and 2.0 <= rh.rtt_ms <= 120.0:
            isp_access_rtts.append(float(rh.rtt_ms))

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
                h_lat: Optional[float] = prev_lat
                h_lng: Optional[float] = prev_lng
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
                    verified_by=vby,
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

        if is_satellite_asn_or_org(asn, org) and not satellite_detected:
            satellite_detected = True
            satellite_reason = f"Hop {rh.ttl} traverses {org or 'Satellite Network'} (AS{asn})"

        h_city = str(raw_info.get("city") or "")
        h_country = str(raw_info.get("country") or "")
        h_cc = str(raw_info.get("country_code") or "")
        h_lat = raw_info.get("lat")
        h_lng = raw_info.get("lng")
        vby = "geoip"

        is_target = rh.ip == clean_ip or rh.reached_target
        if is_target and rh.rtt_ms is not None and rh.rtt_ms > 0:
            final_hop_rtt_ms = rh.rtt_ms

        max_phys_km = (
            max(1200.0, float(rh.rtt_ms) * 102.0)
            if (rtt_valid_for_home and rh.rtt_ms is not None and rh.rtt_ms > 0)
            else 25000.0
        )
        max_fiber_km = (
            max(1600.0, max(10.0, float(rh.rtt_ms) - baseline * 0.65) * 105.0)
            if (rtt_valid_for_home and rh.rtt_ms is not None and rh.rtt_ms > 0)
            else 30000.0
        )

        # 1. Ground-truth IXP peering LAN prefix (DE-CIX, AMS-IX, LINX, UAE-IX, Equinix)
        ixp_hit = lookup_ixp_location(rh.ip)
        if ixp_hit:
            ixp_name, i_city, i_country, i_cc, i_lat, i_lng = ixp_hit
            if haversine_km(home.lat, home.lng, i_lat, i_lng) <= max_phys_km:
                h_city, h_country, h_cc = i_city, i_country, i_cc
                h_lat, h_lng = round(i_lat, 4), round(i_lng, 4)
                if not org:
                    org = ixp_name
                vby = "ixp"

        # 2. Carrier / cloud rDNS IATA code (highest confidence if physically consistent with RTT)
        if vby not in ("ixp",):
            parsed = parse_hostname_location(hostname)
            if parsed:
                _p_code, p_city, p_country, p_cc, p_lat, p_lng = parsed
                if haversine_km(home.lat, home.lng, p_lat, p_lng) <= max_phys_km:
                    h_city, h_country, h_cc = p_city, p_country, p_cc
                    h_lat, h_lng = round(p_lat, 4), round(p_lng, 4)
                    vby = "rdns"

        # 3. Intermediate router strict guard: reject impossible fiber leaps & cloud-backbone HQ stubs!
        if not is_target and vby == "geoip":
            prov = detect_anycast_provider(rh.ip, asn=asn, org_name=org, domain=hostname)
            bad_dbip = (
                h_lat is None
                or h_lng is None
                or bool(prov)
                or is_cloud_backbone_asn(asn)
            )
            if not bad_dbip and rtt_valid_for_home and rh.rtt_ms is not None and rh.rtt_ms > 1.0:
                hop_home_km = haversine_km(home.lat, home.lng, float(h_lat), float(h_lng))
                if hop_home_km > max_phys_km:
                    bad_dbip = True
                elif fiber_km_fn is not None and hop_home_km > 900.0:
                    fkm = fiber_km_fn(float(h_lat), float(h_lng), h_country)
                    if fkm is not None and fkm > 0 and float(fkm) > max_fiber_km:
                        bad_dbip = True
            if bad_dbip:
                # HONESTY: Mark ambiguous/HQ-stub intermediate routers as unlocated (NEVER clone prev_city!)
                h_city, h_country, h_cc = "", "", ""
                h_lat, h_lng = None, None
                vby = "unlocated"

        hop_dist = (
            haversine_km(prev_lat, prev_lng, float(h_lat), float(h_lng))
            if (h_lat is not None and h_lng is not None)
            else None
        )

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
                lat=round(float(h_lat), 4) if h_lat is not None else None,
                lng=round(float(h_lng), 4) if h_lng is not None else None,
                is_timeout=False,
                is_private=False,
                verified_by=vby,
                latency_delta_ms=delta,
                distance_km=hop_dist,
            )
        )

        has_left_home = True
        if h_lat is not None and h_lng is not None:
            prev_lat, prev_lng = float(h_lat), float(h_lng)
            prev_city, prev_country, prev_cc = h_city, h_country, h_cc
        if rh.rtt_ms is not None:
            prev_rtt = rh.rtt_ms

    # Pass 2: Inter-Hop RTT-Delta & Neighbor Consistency Guard!
    # Catches leased/HQ transit-ISP DB-IP blocks (e.g., AS5405 Sofia, Bulgaria at 0 ms delta from Frankfurt).
    verified_indices = [
        i
        for i, h in enumerate(full_hops)
        if not h.is_timeout
        and not h.is_private
        and h.verified_by in ("rdns", "ixp")
        and h.lat is not None
        and h.lng is not None
    ]
    for i, h in enumerate(full_hops):
        is_target = bool(h.ip == clean_ip)
        if is_target or h.is_timeout or h.is_private or h.verified_by != "geoip":
            continue
        if h.lat is None or h.lng is None:
            continue

        demote = False
        # Compare against nearest verified (rdns/ixp) neighbor on either side
        for vi in verified_indices:
            if abs(vi - i) > 4:
                continue
            vh = full_hops[vi]
            if vh.lat is None or vh.lng is None:
                continue
            dist_nb = haversine_km(float(h.lat), float(h.lng), float(vh.lat), float(vh.lng))
            if dist_nb > 600.0 and h.rtt_ms is not None and vh.rtt_ms is not None:
                rtt_diff = abs(float(h.rtt_ms) - float(vh.rtt_ms))
                if rtt_diff < (dist_nb / 110.0):
                    demote = True
                    break

        # Also catch 1-hop DB-IP detour spikes where prev & next located hops sit close together
        if not demote:
            prev_loc = next(
                (full_hops[j] for j in range(i - 1, -1, -1) if full_hops[j].lat is not None and not full_hops[j].is_timeout),
                None,
            )
            next_loc = next(
                (full_hops[j] for j in range(i + 1, len(full_hops)) if full_hops[j].lat is not None and not full_hops[j].is_timeout),
                None,
            )
            if (
                prev_loc
                and next_loc
                and prev_loc.lat is not None
                and prev_loc.lng is not None
                and next_loc.lat is not None
                and next_loc.lng is not None
            ):
                span = haversine_km(prev_loc.lat, prev_loc.lng, next_loc.lat, next_loc.lng)
                d_prev = haversine_km(prev_loc.lat, prev_loc.lng, float(h.lat), float(h.lng))
                d_next = haversine_km(float(h.lat), float(h.lng), next_loc.lat, next_loc.lng)
                if span < 350.0 and d_prev > 900.0 and d_next > 900.0:
                    demote = True

        if demote:
            h.city = ""
            h.country = ""
            h.country_code = ""
            h.lat = None
            h.lng = None
            h.verified_by = "unlocated"
            h.distance_km = None

    # Pass 3: Extract `penultimate_verified_geo` ONLY from rDNS/IXP intermediate hops when target reached
    # (or RTT closely tracks target) — NEVER let a stalled domestic hop poison international flows!
    penultimate_verified_geo: Optional[dict[str, Any]] = None
    for h in full_hops:
        if h.is_timeout or h.is_private or h.ip == clean_ip:
            continue
        if h.verified_by not in ("rdns", "ixp") or h.lat is None or h.lng is None or not h.city:
            continue
        close_to_target = bool(
            reached
            and (
                final_hop_rtt_ms is None
                or h.rtt_ms is None
                or abs(float(final_hop_rtt_ms) - float(h.rtt_ms)) <= 45.0
                or h.country_code.upper() != (home.country_code or "").upper()
            )
        )
        if not close_to_target:
            continue
        if (
            final_hop_rtt_ms is not None
            and final_hop_rtt_ms >= 38.0
            and h.country_code.upper() == (home.country_code or "").upper()
        ):
            continue
        penultimate_verified_geo = {
            "city": h.city,
            "country": h.country,
            "country_code": h.country_code,
            "lat": float(h.lat),
            "lng": float(h.lng),
            "source": f"transit router {h.hostname or h.ip}",
        }

    # Pass 4: Resolve the target hop consistently using the EXACT same intelligent resolver & fiber fn as flow cards
    for h in full_hops:
        if h.is_timeout or h.is_private or h.ip != clean_ip:
            continue
        if h.verified_by in ("ixp", "rdns"):
            continue
        raw_t = geoip.lookup(h.ip)
        claimed_fiber_rtt: Optional[float] = None
        if fiber_km_fn is not None and raw_t.get("lat") is not None and raw_t.get("lng") is not None:
            tfkm = fiber_km_fn(float(raw_t["lat"]), float(raw_t["lng"]), str(raw_t.get("country") or ""))
            if tfkm is not None and tfkm > 0:
                claimed_fiber_rtt = round(float(tfkm) / 100.0, 1)
        info = resolve_intelligent_location(
            ip_str=h.ip,
            raw_geo=raw_t,
            home=home,
            rdns_host=h.hostname,
            rtt_ms=h.rtt_ms,
            live_cf_colo=home.cf_colo,
            physical_coords=physical_coords,
            claimed_fiber_rtt_ms=claimed_fiber_rtt,
            verified_hop_geo=penultimate_verified_geo,
            verified_edge_pop=verified_edge_pop,
            fiber_km_fn=fiber_km_fn,
            access_baseline_ms=baseline,
        )
        h.city = str(info.get("city") or h.city or "Unknown")
        h.country = str(info.get("country") or h.country or "Unknown")
        h.country_code = str(info.get("country_code") or h.country_code or "XX")
        h.lat = info.get("lat")
        h.lng = info.get("lng")
        h.verified_by = str(info.get("geo_confidence") or "target")

    # Pass 5: Sustained GEO Satellite signature verification!
    # A single router ICMP CPU-punt spike (e.g. TTL 10 = 549 ms, TTL 11 = 194 ms) is NOT a satellite!
    if not satellite_detected:
        for idx, h in enumerate(full_hops):
            if h.is_timeout or h.ttl < 2 or h.latency_delta_ms is None or h.latency_delta_ms < 480.0:
                continue
            if h.distance_km is not None and h.distance_km >= 8000.0:
                continue
            later_rtts = [
                lh.rtt_ms
                for lh in full_hops[idx + 1 :]
                if not lh.is_timeout and lh.rtt_ms is not None
            ]
            sustained = bool(later_rtts) and all(r >= 480.0 for r in later_rtts)
            final_ok = final_hop_rtt_ms is None or final_hop_rtt_ms >= 480.0
            if sustained and final_ok:
                satellite_detected = True
                satellite_reason = f"Sustained GEO satellite RTT step (+{h.latency_delta_ms:.0f} ms at TTL {h.ttl})"
                break

    # Pass 6: Build deduplicated intermediate `city_hops` & accurate `trace_status` / `public_hop_count`
    city_hops: list[FlowHopSummary] = []
    seen_countries: set[str] = {home.country_code.upper()} if home.country_code else set()
    public_hop_count = 0

    for h in full_hops:
        if h.is_timeout:
            continue
        if not h.is_private:
            public_hop_count += 1
        if h.country_code and h.country_code != "XX":
            seen_countries.add(h.country_code.upper())

        is_target = h.ip == clean_ip
        if (
            not is_target
            and not h.is_private
            and h.verified_by in ("rdns", "ixp", "geoip")
            and h.lat is not None
            and h.lng is not None
            and h.city
            and h.city != "Unknown"
        ):
            norm_city = h.city.split("(")[0].strip().lower()
            already_visited = any(
                ch.city.split("(")[0].strip().lower() == norm_city
                or haversine_km(ch.lat, ch.lng, float(h.lat), float(h.lng)) < 65.0
                for ch in city_hops
            )
            same_as_home = haversine_km(home.lat, home.lng, float(h.lat), float(h.lng)) < 45.0
            if not same_as_home and not already_visited and len(city_hops) < 10:
                city_hops.append(
                    FlowHopSummary(
                        ttl=h.ttl,
                        ip=h.ip,
                        hostname=h.hostname,
                        rtt_ms=h.rtt_ms,
                        asn=h.asn,
                        org_name=h.org_name,
                        city=h.city,
                        country=h.country,
                        country_code=h.country_code,
                        lat=round(float(h.lat), 4),
                        lng=round(float(h.lng), 4),
                        is_private=False,
                        is_satellite=is_satellite_asn_or_org(h.asn, h.org_name),
                        verified_by=h.verified_by,
                    )
                )
            elif (
                already_visited
                and city_hops
                and haversine_km(city_hops[-1].lat, city_hops[-1].lng, float(h.lat), float(h.lng)) < 65.0
            ):
                if h.asn and not city_hops[-1].asn:
                    city_hops[-1].asn = h.asn
                    city_hops[-1].org_name = h.org_name
                if h.rtt_ms is not None:
                    city_hops[-1].rtt_ms = h.rtt_ms
                if h.verified_by in ("rdns", "ixp") and city_hops[-1].verified_by == "geoip":
                    city_hops[-1].verified_by = h.verified_by

    if on_progress is not None and full_hops:
        try:
            on_progress(full_hops)
        except Exception:
            pass

    domestic_only = bool(
        home.country_code
        and len(seen_countries) == 1
        and home.country_code.upper() in seen_countries
        and reached
    )

    if public_hop_count == 0:
        trace_status: TraceStatusType = "blocked"
    elif reached:
        trace_status = "full"
    else:
        trace_status = "partial"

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
        reached=reached,
        public_hop_count=public_hop_count,
        trace_status=trace_status,
        isp_access_rtts=isp_access_rtts,
    )
