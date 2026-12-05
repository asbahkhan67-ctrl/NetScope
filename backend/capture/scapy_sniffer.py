"""
Passive Scapy Packet Header Sniffer (Npcap on Windows, libpcap on Linux).
Privacy-First:
  - Extracts ONLY DNS A/AAAA/CNAME replies (Layer 7)
  - Extracts ONLY unencrypted TLS ClientHello SNI hostnames (recovers domains under DoH!)
  - Counts ONLY IP packet sizes per remote endpoint (never inspects payloads or private data)
Fails gracefully when Npcap/libpcap or elevated permissions are absent.
"""

from __future__ import annotations

import ipaddress
import struct
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from backend.config import is_pcap_driver_present
from backend.enrichment.geoip import is_local_ipv6_lan, is_local_or_private


def _normalize_ip(ip_str: str) -> str:
    clean = ip_str.split("%")[0].strip().lower()
    if not clean:
        return ""
    try:
        return ipaddress.ip_address(clean).compressed
    except ValueError:
        return clean


def _collect_host_ips() -> set[str]:
    """Collect all IPv4 & global/link-local IPv6 addresses assigned to this host's adapters."""
    ips: set[str] = set()
    try:
        import psutil
        import socket as _sock

        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (_sock.AF_INET, _sock.AF_INET6) and a.address:
                    norm = _normalize_ip(a.address)
                    if norm:
                        ips.add(norm)
    except Exception:
        pass
    return ips


@dataclass
class DomainRecord:
    domain: str
    cname_chain: list[str] = field(default_factory=list)
    source: str = "dns"
    updated_at: float = 0.0


@dataclass
class FlowByteStats:
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    last_seen: float = 0.0


def parse_tls_client_hello_sni(payload: bytes) -> Optional[str]:
    """
    Lightweight, zero-decryption parser for TLS ClientHello SNI extension (RFC 5246/8446).
    Returns the requested server hostname (e.g. 'youtube.com') or None.
    """
    try:
        if len(payload) < 43:
            return None
        # TLS Record Header: ContentType 0x16 (Handshake), Version 0x03 0x00..0x04
        if payload[0] != 0x16 or payload[1] != 0x03:
            return None
        # Handshake Type 0x01 (ClientHello)
        if payload[5] != 0x01:
            return None

        idx = 5 + 4 + 2 + 32  # record(5) + handshake hdr(4) + client version(2) + random(32)
        if idx >= len(payload):
            return None

        # Session ID
        sess_len = payload[idx]
        idx += 1 + sess_len
        if idx + 2 > len(payload):
            return None

        # Cipher Suites
        cs_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cs_len
        if idx + 1 > len(payload):
            return None

        # Compression Methods
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return None

        # Extensions block
        ext_total_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end_ext = min(len(payload), idx + ext_total_len)

        while idx + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0x0000:  # server_name extension
                if idx + 5 <= end_ext:
                    # server_name_list_length (2), name_type (1 = host_name 0x00), name_len (2)
                    name_type = payload[idx + 2]
                    name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                    if name_type == 0x00 and idx + 5 + name_len <= end_ext:
                        host = payload[idx + 5 : idx + 5 + name_len].decode("ascii", errors="ignore").strip().lower()
                        if "." in host and len(host) <= 253:
                            return host
                return None
            idx += ext_len
    except Exception:
        return None
    return None


class ScapySniffer:
    """Thread-safe passive Scapy sniffer with graceful degradation."""

    def __init__(self) -> None:
        self.active: bool = False
        self.error_reason: str = ""
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        # ip -> DomainRecord
        self._ip_domains: dict[str, DomainRecord] = {}
        # (remote_ip, remote_port, proto) -> FlowByteStats (aggregate)
        self._byte_stats: dict[tuple[str, int, str], FlowByteStats] = defaultdict(FlowByteStats)
        # (local_port, remote_ip, remote_port, proto) -> FlowByteStats (per-socket attribution)
        self._byte_stats_by_lport: dict[tuple[int, str, int, str], FlowByteStats] = defaultdict(FlowByteStats)
        # (local_port, remote_ip, remote_port) -> last_seen timestamp (catches unconnected UDP game & QUIC flows!)
        self._udp_peers: dict[tuple[int, str, int], float] = {}
        self._host_ips: set[str] = _collect_host_ips()
        self._host_ips_ts: float = time.time()

    def is_host_ip(self, ip_str: str) -> bool:
        """Return True if ip_str belongs to this machine (local IPv4/LAN or any assigned global IPv6)."""
        norm = _normalize_ip(ip_str)
        if not norm:
            return False
        return (norm in self._host_ips) or is_local_or_private(norm) or is_local_ipv6_lan(norm)

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active

        # Fast-fail cleanly on Windows when Npcap/WinPcap is not installed (prevents race condition!)
        if sys.platform == "win32" and not is_pcap_driver_present():
            self.error_reason = "Npcap not installed (standard TCP/OS mode active)"
            self.active = False
            return False

        try:
            from scapy.all import conf  # noqa: F401
            if sys.platform == "win32" and not getattr(conf, "use_pcap", False):
                # Re-enable libpcap provider if Npcap was installed while NetScope was running
                try:
                    conf.use_pcap = True
                except Exception:
                    pass
        except Exception as exc:
            self.error_reason = f"Scapy unavailable: {exc}"
            self.active = False
            return False

        self._stop_event.clear()
        ready_event = threading.Event()

        def _worker() -> None:
            try:
                from scapy.all import sniff, DNS, DNSRR, IP, IPv6, TCP, UDP, Raw

                def _handle_packet(pkt) -> None:
                    now = time.time()
                    src_ip = ""
                    dst_ip = ""
                    if IP in pkt:
                        src_ip = str(pkt[IP].src)
                        dst_ip = str(pkt[IP].dst)
                    elif IPv6 in pkt:
                        src_ip = str(pkt[IPv6].src)
                        dst_ip = str(pkt[IPv6].dst)
                    else:
                        return

                    pkt_len = len(pkt)

                    # 1. DNS Response inspection (Layer 7)
                    if pkt.haslayer(DNS) and pkt[DNS].qr == 1:
                        try:
                            dns_layer = pkt[DNS]
                            qname = ""
                            if dns_layer.qd and getattr(dns_layer.qd, "qname", None):
                                qname = dns_layer.qd.qname.decode("utf-8", errors="ignore").rstrip(".").lower()

                            cnames: list[str] = []
                            ips: list[str] = []
                            an = dns_layer.an
                            ancount = int(dns_layer.ancount or 0)
                            for i in range(min(ancount, 20)):
                                rr = an[i] if hasattr(an, "__getitem__") else an
                                if not isinstance(rr, DNSRR):
                                    continue
                                rtype = rr.type
                                rdata = rr.rdata
                                if rtype == 5:  # CNAME
                                    cn = (
                                        rdata.decode("utf-8", errors="ignore")
                                        if isinstance(rdata, bytes)
                                        else str(rdata)
                                    ).rstrip(".").lower()
                                    if cn and cn != qname:
                                        cnames.append(cn)
                                elif rtype in (1, 28):  # A or AAAA
                                    ip_val = _normalize_ip(str(rdata))
                                    if ip_val and not is_local_or_private(ip_val):
                                        ips.append(ip_val)

                            if qname and ips:
                                with self._lock:
                                    for ip_val in ips:
                                        self._ip_domains[ip_val] = DomainRecord(
                                            domain=qname,
                                            cname_chain=cnames[:6],
                                            source="dns",
                                            updated_at=now,
                                        )
                        except Exception:
                            pass

                    # 2. Byte / Packet counters + TLS ClientHello SNI extraction
                    l4_proto = ""
                    sport = 0
                    dport = 0
                    if TCP in pkt:
                        l4_proto = "TCP"
                        sport = int(pkt[TCP].sport)
                        dport = int(pkt[TCP].dport)
                        # Check TLS ClientHello SNI on outbound TLS ports
                        if dport in (443, 8443, 853, 993, 465) and Raw in pkt:
                            raw_bytes = bytes(pkt[Raw].load)
                            if raw_bytes and raw_bytes[0] == 0x16:
                                sni = parse_tls_client_hello_sni(raw_bytes)
                                dst_key = _normalize_ip(dst_ip)
                                if sni and dst_key and not is_local_or_private(dst_key):
                                    with self._lock:
                                        existing = self._ip_domains.get(dst_key)
                                        cnames = existing.cname_chain if existing else []
                                        self._ip_domains[dst_key] = DomainRecord(
                                            domain=sni,
                                            cname_chain=cnames,
                                            source="tls_sni",
                                            updated_at=now,
                                        )
                    elif UDP in pkt:
                        l4_proto = "UDP"
                        sport = int(pkt[UDP].sport)
                        dport = int(pkt[UDP].dport)
                    else:
                        return

                    # Refresh host interface IPv4 + global IPv6 table every 15s so global IPv6 traffic is NEVER dropped!
                    if (now - self._host_ips_ts) >= 15.0:
                        self._host_ips = _collect_host_ips()
                        self._host_ips_ts = now

                    src_norm = _normalize_ip(src_ip)
                    dst_norm = _normalize_ip(dst_ip)
                    src_is_me = self.is_host_ip(src_norm)
                    dst_is_me = self.is_host_ip(dst_norm)
                    if src_is_me == dst_is_me:
                        return  # Ignore LAN-to-LAN or transit packets not owned by this host

                    with self._lock:
                        if src_is_me and not dst_is_me:
                            st = self._byte_stats[(dst_norm, dport, l4_proto)]
                            st.bytes_sent += pkt_len
                            st.packets_sent += 1
                            st.last_seen = now
                            if sport > 0:
                                st_lp = self._byte_stats_by_lport[(sport, dst_norm, dport, l4_proto)]
                                st_lp.bytes_sent += pkt_len
                                st_lp.packets_sent += 1
                                st_lp.last_seen = now
                            if l4_proto == "UDP" and dport not in (53, 123, 137, 138, 1900, 5353, 5355):
                                self._udp_peers[(sport, dst_norm, dport)] = now
                        elif dst_is_me and not src_is_me:
                            st = self._byte_stats[(src_norm, sport, l4_proto)]
                            st.bytes_recv += pkt_len
                            st.packets_recv += 1
                            st.last_seen = now
                            if dport > 0:
                                st_lp = self._byte_stats_by_lport[(dport, src_norm, sport, l4_proto)]
                                st_lp.bytes_recv += pkt_len
                                st_lp.packets_recv += 1
                                st_lp.last_seen = now
                            if l4_proto == "UDP" and sport not in (53, 123, 137, 138, 1900, 5353, 5355):
                                self._udp_peers[(dport, src_norm, sport)] = now

                def _on_sniff_started() -> None:
                    self.active = True
                    self.error_reason = ""
                    ready_event.set()

                sniff(
                    prn=_handle_packet,
                    store=False,
                    started_callback=_on_sniff_started,
                    stop_filter=lambda _p: self._stop_event.is_set(),
                )
            except Exception as exc:
                self.active = False
                self.error_reason = str(exc)
                ready_event.set()

        self._thread = threading.Thread(target=_worker, name="netscope-scapy-sniffer", daemon=True)
        self._thread.start()
        ready_event.wait(timeout=2.0)
        return self.active

    def stop(self) -> None:
        self._stop_event.set()
        self.active = False

    def lookup_domain(self, ip: str) -> Optional[DomainRecord]:
        key = _normalize_ip(ip)
        with self._lock:
            return self._ip_domains.get(key)

    def get_active_udp_peers(self, max_age_sec: float = 15.0) -> list[tuple[int, str, int]]:
        """Return recently observed unconnected UDP flows as (local_port, remote_ip, remote_port)."""
        now = time.time()
        active: list[tuple[int, str, int]] = []
        with self._lock:
            stale = []
            for key, ts in self._udp_peers.items():
                if (now - ts) <= max_age_sec:
                    active.append(key)
                else:
                    stale.append(key)
            for key in stale:
                self._udp_peers.pop(key, None)
        return active

    def get_byte_stats(
        self,
        remote_ip: str,
        remote_port: int,
        protocol: str,
        local_ports: Optional[tuple[int, ...]] = None,
    ) -> Optional[FlowByteStats]:
        norm_ip = _normalize_ip(remote_ip)
        with self._lock:
            valid_lports = tuple(p for p in (local_ports or ()) if p > 0)
            if valid_lports and self._byte_stats_by_lport:
                matched = [
                    self._byte_stats_by_lport.get((lp, norm_ip, remote_port, protocol))
                    for lp in valid_lports
                ]
                present = [m for m in matched if m is not None]
                if present:
                    return FlowByteStats(
                        bytes_sent=sum(m.bytes_sent for m in present),
                        bytes_recv=sum(m.bytes_recv for m in present),
                        packets_sent=sum(m.packets_sent for m in present),
                        packets_recv=sum(m.packets_recv for m in present),
                        last_seen=max(m.last_seen for m in present),
                    )
                if (norm_ip, remote_port, protocol) in self._byte_stats:
                    return None
            st = self._byte_stats.get((norm_ip, remote_port, protocol))
            if not st:
                return None
            return FlowByteStats(
                bytes_sent=st.bytes_sent,
                bytes_recv=st.bytes_recv,
                packets_sent=st.packets_sent,
                packets_recv=st.packets_recv,
                last_seen=st.last_seen,
            )

    def prune(self, now: float, ttl_sec: float = 1800.0, max_entries: int = 4096) -> None:
        """Bound in-memory domain, byte-stat, and UDP peer caches for long-running sessions."""
        cutoff = now - ttl_sec
        with self._lock:
            for k in [k for k, v in self._ip_domains.items() if v.updated_at < cutoff]:
                self._ip_domains.pop(k, None)
            if len(self._ip_domains) > max_entries:
                ordered = sorted(self._ip_domains.items(), key=lambda kv: kv[1].updated_at)
                for k, _ in ordered[: len(self._ip_domains) - max_entries]:
                    self._ip_domains.pop(k, None)
            for table in (self._byte_stats, self._byte_stats_by_lport):
                for k in [k for k, v in table.items() if v.last_seen < cutoff]:
                    table.pop(k, None)
                if len(table) > max_entries:
                    ordered = sorted(table.items(), key=lambda kv: kv[1].last_seen)
                    for k, _ in ordered[: len(table) - max_entries]:
                        table.pop(k, None)
            udp_cutoff = now - 60.0
            for k in [k for k, ts in self._udp_peers.items() if ts < udp_cutoff]:
                self._udp_peers.pop(k, None)
