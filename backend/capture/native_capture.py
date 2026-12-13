"""
Cross-Platform Zero-Driver Native Kernel Capture Engine (Windows ETW + Linux AF_PACKET).

Captures live IPv4 & IPv6 UDP/TCP connections, exact per-flow byte counts, and live DNS
WITHOUT requiring Npcap (Windows) or libpcap/Scapy (Linux):
  - Windows 10/11 (when Admin):
      * Microsoft-Windows-Kernel-Network ETW ({7dd42a49-5329-4832-8dfd-43d979153a88})
        -> Live IPv4 + IPv6 UDP & TCP remote IP, remote port, local port, exact bytes, AND exact Process PID!
      * Microsoft-Windows-DNS-Client ETW ({1c95126e-7eea-49a9-a3fe-a378b03ddb4d})
        -> Live DNS domain -> IPv4/IPv6 answers straight from Windows DNS Client!
      * Privacy-First: Metadata-only kernel events — physically cannot read payloads, passwords, or messages.
      * Zero drivers installed; tracing session stops cleanly the instant NetScope exits.
  - Linux (when root or granted CAP_NET_RAW):
      * Built-in kernel socket.AF_PACKET (SOCK_RAW, ETH_P_ALL) — zero libpcap dependency!
      * Parses Ethernet (+ 802.1Q VLAN) -> IPv4/IPv6 -> TCP/UDP headers in pure Python.
      * Extracts live IPv4 + IPv6 UDP peers, exact bytes, RFC 1035 DNS A/AAAA/CNAME replies,
        and TLS ClientHello SNI hostnames.

Gracefully returns active=False when run unprivileged so NetScope opens with zero UAC/sudo friction
and lets the user opt in whenever they want live UDP game / QUIC tracking.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional

from backend.capture.psutil_poller import get_self_pid_tree
from backend.capture.scapy_sniffer import (
    DomainRecord,
    FlowByteStats,
    _collect_host_ips,
    _normalize_ip,
    parse_tls_client_hello_sni,
)
from backend.config import get_platform_name, is_admin_user

_INVALID_ETW_PIDS: set[int] = {0, 4, 0xFFFFFFFF}


def sanitize_etw_pid(payload_pid: int, header_pid: int = 0) -> int:
    """
    Validate a Windows ETW PID, rejecting kernel DPC sentinel values (`0`, `4` System, `0xFFFFFFFF`).
    Prefers payload PID when valid, falling back to EventHeader.ProcessId only if valid.
    """
    if payload_pid > 0 and payload_pid not in _INVALID_ETW_PIDS:
        return int(payload_pid)
    if header_pid > 0 and header_pid not in _INVALID_ETW_PIDS:
        return int(header_pid)
    return 0
from backend.enrichment.geoip import is_local_ipv6_lan, is_local_or_private

# Well-known local/noise UDP ports excluded from internet UDP peer synthesis
_NOISE_UDP_PORTS = frozenset({53, 67, 68, 123, 137, 138, 1900, 5353, 5355})


@dataclass(slots=True)
class ParsedKernelEvent:
    protocol: str          # "TCP" | "UDP"
    direction: str         # "out" | "in"
    pid: int               # Exact kernel PID (Windows ETW) or 0 (Linux AF_PACKET)
    size: int              # Bytes transferred
    local_port: int
    remote_ip: str         # Canonical IPv4 or compressed IPv6
    remote_port: int
    sni: Optional[str] = None
    dns_answer: Optional[tuple[str, list[str], list[str]]] = None


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Convert IPv4-mapped IPv6 (::ffff:1.2.3.4) to plain IPv4 and compress normal IPv6."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return str(ip_obj.ipv4_mapped)
    return ip_obj.compressed


# =============================================================================
# 1. PURE PARSERS — WINDOWS KERNEL-NETWORK & DNS-CLIENT ETW BINARY TEMPLATES
# =============================================================================
# Verified directly against Windows 11 `Get-WinEvent -ListProvider` schemas:
#   ID 10: TCPv4 Send  | ID 11: TCPv4 Recv  | ID 42: UDPv4 Send | ID 43: UDPv4 Recv
#     [0..4] PID (<I), [4..8] size (<I), [8..12] daddr (IPv4), [12..16] saddr (IPv4),
#     [16..18] dport (!H), [18..20] sport (!H)
#   ID 26: TCPv6 Send  | ID 27: TCPv6 Recv  | ID 58: UDPv6 Send | ID 59: UDPv6 Recv
#     [0..4] PID (<I), [4..8] size (<I), [8..24] daddr (IPv6 16B), [24..40] saddr (IPv6 16B),
#     [40..42] dport (!H), [42..44] sport (!H)

_ETW_IPV4_EVENTS: dict[int, tuple[str, str]] = {
    10: ("TCP", "out"),
    11: ("TCP", "in"),
    42: ("UDP", "out"),
    43: ("UDP", "in"),
}
_ETW_IPV6_EVENTS: dict[int, tuple[str, str]] = {
    26: ("TCP", "out"),
    27: ("TCP", "in"),
    58: ("UDP", "out"),
    59: ("UDP", "in"),
}


def parse_windows_etw_network_event(event_id: int, user_data: bytes) -> Optional[ParsedKernelEvent]:
    """Parse Microsoft-Windows-Kernel-Network binary UserData into a normalized network event."""
    if event_id in _ETW_IPV4_EVENTS:
        if len(user_data) < 20:
            return None
        proto, direction = _ETW_IPV4_EVENTS[event_id]
        pid, size = struct.unpack_from("<II", user_data, 0)
        daddr = str(ipaddress.IPv4Address(user_data[8:12]))
        saddr = str(ipaddress.IPv4Address(user_data[12:16]))
        dport, sport = struct.unpack_from("!HH", user_data, 16)
    elif event_id in _ETW_IPV6_EVENTS:
        if len(user_data) < 44:
            return None
        proto, direction = _ETW_IPV6_EVENTS[event_id]
        pid, size = struct.unpack_from("<II", user_data, 0)
        daddr = _unwrap_ip(ipaddress.IPv6Address(user_data[8:24]))
        saddr = _unwrap_ip(ipaddress.IPv6Address(user_data[24:40]))
        dport, sport = struct.unpack_from("!HH", user_data, 40)
    else:
        return None

    if direction == "out":
        remote_ip, remote_port, local_port = daddr, dport, sport
    else:
        remote_ip, remote_port, local_port = saddr, sport, dport

    if not remote_ip or remote_port <= 0:
        return None
    if is_local_or_private(remote_ip) or is_local_ipv6_lan(remote_ip):
        return None

    return ParsedKernelEvent(
        protocol=proto,
        direction=direction,
        pid=int(pid),
        size=int(size),
        local_port=int(local_port),
        remote_ip=remote_ip,
        remote_port=int(remote_port),
    )


def _read_utf16le_z(buf: bytes, offset: int) -> tuple[str, int]:
    """Read a NUL-terminated UTF-16LE string from buf starting at offset."""
    end = offset
    n = len(buf)
    while end + 1 < n:
        if buf[end] == 0 and buf[end + 1] == 0:
            return buf[offset:end].decode("utf-16-le", errors="ignore"), end + 2
        end += 2
    return buf[offset:].decode("utf-16-le", errors="ignore"), n


def parse_windows_etw_dns_event(user_data: bytes) -> Optional[tuple[str, list[str], list[str]]]:
    """
    Parse Microsoft-Windows-DNS-Client Event ID 3008 (QueryCompleted):
      QueryName (UTF-16LE NUL), QueryType (UInt32), QueryOptions (UInt64),
      QueryStatus (UInt32), QueryResults (UTF-16LE NUL)
    Returns (domain, [public_ips], [cnames]) or None.
    """
    if len(user_data) < 20:
        return None
    qname, idx = _read_utf16le_z(user_data, 0)
    qname = qname.strip().rstrip(".").lower()
    if not qname or "." not in qname:
        return None
    if idx + 16 > len(user_data):
        return None
    _qtype, _qopts, qstatus = struct.unpack_from("<IQI", user_data, idx)
    idx += 16
    if qstatus != 0:
        return None
    results_str, _ = _read_utf16le_z(user_data, idx)
    if not results_str:
        return None

    ips: list[str] = []
    cnames: list[str] = []
    for raw_tok in results_str.split(";"):
        tok = raw_tok.strip()
        if not tok:
            continue
        # Windows formats CNAMEs as "type: 5 target.cdn.example.com"
        if tok.lower().startswith("type:"):
            parts = tok.split()
            if len(parts) >= 3:
                val = parts[-1].strip().rstrip(".").lower()
                if parts[1] == "5" and "." in val and val != qname:
                    cnames.append(val)
                else:
                    tok = val
            else:
                continue
        try:
            ip_obj = ipaddress.ip_address(tok)
            norm = _unwrap_ip(ip_obj)
            if norm and not is_local_or_private(norm) and not is_local_ipv6_lan(norm):
                ips.append(norm)
        except ValueError:
            continue

    if not ips:
        return None
    return qname, ips, cnames[:6]


# =============================================================================
# 2. PURE PARSERS — LINUX AF_PACKET ETHERNET + IPv4/IPv6 + DNS WIRE PARSER
# =============================================================================

def _decode_dns_name(payload: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Decode an RFC 1035 DNS name with compression-pointer cycle guard."""
    if depth > 8 or offset >= len(payload):
        return "", offset
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    n = len(payload)

    for _ in range(64):
        if pos >= n:
            break
        length = payload[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                break
            ptr = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            if ptr >= n or ptr == pos:
                break
            sub, _ = _decode_dns_name(payload, ptr, depth + 1)
            if sub:
                labels.append(sub)
            break
        pos += 1
        if pos + length > n:
            break
        labels.append(payload[pos : pos + length].decode("ascii", errors="ignore"))
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(p for p in labels if p).rstrip(".").lower(), end_pos


def parse_dns_wire_response(payload: bytes) -> Optional[tuple[str, list[str], list[str]]]:
    """Parse a raw UDP DNS response (RFC 1035) into (qname, [public_ips], [cnames])."""
    if len(payload) < 12:
        return None
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", payload, 0)
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    if not is_response or rcode != 0 or ancount == 0 or qdcount == 0:
        return None

    pos = 12
    qname = ""
    for i in range(min(qdcount, 4)):
        name, pos = _decode_dns_name(payload, pos)
        if i == 0:
            qname = name
        pos += 4  # QTYPE (2) + QCLASS (2)
        if pos > len(payload):
            return None

    if not qname or "." not in qname:
        return None

    ips: list[str] = []
    cnames: list[str] = []
    for _ in range(min(ancount, 24)):
        if pos >= len(payload):
            break
        _rname, pos = _decode_dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", payload, pos)
        pos += 10
        if pos + rdlen > len(payload):
            break
        rdata = payload[pos : pos + rdlen]
        if rtype == 1 and rdlen == 4:  # A
            ip_str = str(ipaddress.IPv4Address(rdata))
            if not is_local_or_private(ip_str):
                ips.append(ip_str)
        elif rtype == 28 and rdlen == 16:  # AAAA
            ip_str = _unwrap_ip(ipaddress.IPv6Address(rdata))
            if not is_local_or_private(ip_str) and not is_local_ipv6_lan(ip_str):
                ips.append(ip_str)
        elif rtype == 5:  # CNAME
            cn, _ = _decode_dns_name(payload, pos)
            if cn and cn != qname:
                cnames.append(cn)
        pos += rdlen

    if not ips:
        return None
    return qname, ips, cnames[:6]


def parse_ethernet_ip_frame(
    frame: bytes, host_ips: set[str]
) -> Optional[ParsedKernelEvent]:
    """
    Pure-Python parser for raw Linux AF_PACKET frames (Ethernet II + optional 802.1Q VLAN
    -> IPv4 or IPv6 -> TCP/UDP), extracting direction, endpoints, byte length, DNS, and TLS SNI.
    """
    n = len(frame)
    if n < 34:
        return None

    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    # Peel up to two 802.1Q / QinQ VLAN tags
    for _ in range(2):
        if ethertype in (0x8100, 0x88A8) and offset + 4 <= n:
            ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        else:
            break

    l4_proto_num = 0
    src_ip = ""
    dst_ip = ""
    l4_off = 0

    if ethertype == 0x0800:  # IPv4
        if offset + 20 > n:
            return None
        ver_ihl = frame[offset]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or offset + ihl > n:
            return None
        l4_proto_num = frame[offset + 9]
        src_ip = str(ipaddress.IPv4Address(frame[offset + 12 : offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[offset + 16 : offset + 20]))
        l4_off = offset + ihl
    elif ethertype == 0x86DD:  # IPv6
        if offset + 40 > n:
            return None
        if (frame[offset] >> 4) != 6:
            return None
        l4_proto_num = frame[offset + 6]
        src_ip = _unwrap_ip(ipaddress.IPv6Address(frame[offset + 8 : offset + 24]))
        dst_ip = _unwrap_ip(ipaddress.IPv6Address(frame[offset + 24 : offset + 40]))
        l4_off = offset + 40
        # Walk common IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
        for _ in range(4):
            if l4_proto_num in (0, 43, 60) and l4_off + 2 <= n:
                ext_len = (frame[l4_off + 1] + 1) * 8
                l4_proto_num = frame[l4_off]
                l4_off += ext_len
            elif l4_proto_num == 44 and l4_off + 8 <= n:
                l4_proto_num = frame[l4_off]
                l4_off += 8
            else:
                break
    else:
        return None

    if l4_proto_num == 6:  # TCP
        if l4_off + 20 > n:
            return None
        sport, dport = struct.unpack_from("!HH", frame, l4_off)
        tcp_hdr_len = ((frame[l4_off + 12] >> 4) & 0x0F) * 4
        payload = frame[l4_off + tcp_hdr_len :] if tcp_hdr_len >= 20 and l4_off + tcp_hdr_len <= n else b""
        proto = "TCP"
    elif l4_proto_num == 17:  # UDP
        if l4_off + 8 > n:
            return None
        sport, dport = struct.unpack_from("!HH", frame, l4_off)
        payload = frame[l4_off + 8 :]
        proto = "UDP"
    else:
        return None

    dns_answer: Optional[tuple[str, list[str], list[str]]] = None
    if proto == "UDP" and sport == 53 and payload:
        dns_answer = parse_dns_wire_response(payload)

    src_is_me = (src_ip in host_ips) or is_local_or_private(src_ip) or is_local_ipv6_lan(src_ip)
    dst_is_me = (dst_ip in host_ips) or is_local_or_private(dst_ip) or is_local_ipv6_lan(dst_ip)

    # Even if DNS server is on LAN (192.168.1.1 -> 192.168.1.42), still surface dns_answer!
    if src_is_me == dst_is_me:
        if dns_answer:
            return ParsedKernelEvent(
                protocol="UDP",
                direction="in",
                pid=0,
                size=n,
                local_port=dport,
                remote_ip="",
                remote_port=0,
                dns_answer=dns_answer,
            )
        return None

    sni: Optional[str] = None
    if src_is_me and not dst_is_me:
        direction = "out"
        remote_ip, remote_port, local_port = dst_ip, dport, sport
        if proto == "TCP" and dport in (443, 8443, 853, 993, 465) and payload and payload[0] == 0x16:
            sni = parse_tls_client_hello_sni(payload)
    else:
        direction = "in"
        remote_ip, remote_port, local_port = src_ip, sport, dport

    return ParsedKernelEvent(
        protocol=proto,
        direction=direction,
        pid=0,
        size=n,
        local_port=int(local_port),
        remote_ip=remote_ip,
        remote_port=int(remote_port),
        sni=sni,
        dns_answer=dns_answer,
    )


# =============================================================================
# 3. WINDOWS NATIVE ETW CONSUMER (ctypes -> advapi32.dll, ZERO NPCAP!)
# =============================================================================

_ETW_SESSION_NAME = "NetScope-Kernel-Net"

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    def _make_guid(d1: int, d2: int, d3: int, d4: tuple[int, ...]) -> _GUID:
        return _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))

    # {7dd42a49-5329-4832-8dfd-43d979153a88} Microsoft-Windows-Kernel-Network
    _GUID_KERNEL_NETWORK = _make_guid(0x7DD42A49, 0x5329, 0x4832, (0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88))
    # {1c95126e-7eea-49a9-a3fe-a378b03ddb4d} Microsoft-Windows-DNS-Client
    _GUID_DNS_CLIENT = _make_guid(0x1C95126E, 0x7EEA, 0x49A9, (0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D))
    # Custom NetScope session GUID
    _GUID_NETSCOPE_SESSION = _make_guid(0xA49C6F12, 0x8E43, 0x4C51, (0xB1, 0x9E, 0x2F, 0x7A, 0x51, 0x0C, 0x88, 0xE1))

    class _WNODE_HEADER(ctypes.Structure):
        _fields_ = [
            ("BufferSize", wintypes.ULONG),
            ("ProviderId", wintypes.ULONG),
            ("HistoricalContext", ctypes.c_uint64),
            ("TimeStamp", ctypes.c_int64),
            ("Guid", _GUID),
            ("ClientContext", wintypes.ULONG),
            ("Flags", wintypes.ULONG),
        ]

    class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
        _fields_ = [
            ("Wnode", _WNODE_HEADER),
            ("BufferSize", wintypes.ULONG),
            ("MinimumBuffers", wintypes.ULONG),
            ("MaximumBuffers", wintypes.ULONG),
            ("MaximumFileSize", wintypes.ULONG),
            ("LogFileMode", wintypes.ULONG),
            ("FlushTimer", wintypes.ULONG),
            ("EnableFlags", wintypes.ULONG),
            ("AgeLimit", wintypes.LONG),
            ("NumberOfBuffers", wintypes.ULONG),
            ("FreeBuffers", wintypes.ULONG),
            ("EventsLost", wintypes.ULONG),
            ("BuffersWritten", wintypes.ULONG),
            ("LogBuffersLost", wintypes.ULONG),
            ("RealTimeBuffersLost", wintypes.ULONG),
            ("LoggerThreadId", wintypes.HANDLE),
            ("LogFileNameOffset", wintypes.ULONG),
            ("LoggerNameOffset", wintypes.ULONG),
        ]

    class _EVENT_DESCRIPTOR(ctypes.Structure):
        _fields_ = [
            ("Id", wintypes.USHORT),
            ("Version", ctypes.c_ubyte),
            ("Channel", ctypes.c_ubyte),
            ("Level", ctypes.c_ubyte),
            ("Opcode", ctypes.c_ubyte),
            ("Task", wintypes.USHORT),
            ("Keyword", ctypes.c_uint64),
        ]

    class _EVENT_HEADER(ctypes.Structure):
        _fields_ = [
            ("Size", wintypes.USHORT),
            ("HeaderType", wintypes.USHORT),
            ("Flags", wintypes.USHORT),
            ("EventProperty", wintypes.USHORT),
            ("ThreadId", wintypes.ULONG),
            ("ProcessId", wintypes.ULONG),
            ("TimeStamp", ctypes.c_int64),
            ("ProviderId", _GUID),
            ("EventDescriptor", _EVENT_DESCRIPTOR),
            ("ProcessorTime", ctypes.c_uint64),
            ("ActivityId", _GUID),
        ]

    class _ETW_BUFFER_CONTEXT(ctypes.Structure):
        _fields_ = [
            ("ProcessorNumber", ctypes.c_ubyte),
            ("Alignment", ctypes.c_ubyte),
            ("LoggerId", wintypes.USHORT),
        ]

    class _EVENT_RECORD(ctypes.Structure):
        _fields_ = [
            ("EventHeader", _EVENT_HEADER),
            ("BufferContext", _ETW_BUFFER_CONTEXT),
            ("ExtendedDataCount", wintypes.USHORT),
            ("UserDataLength", wintypes.USHORT),
            ("ExtendedData", ctypes.c_void_p),
            ("UserData", ctypes.c_void_p),
            ("UserContext", ctypes.c_void_p),
        ]

    class _EVENT_TRACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("Size", wintypes.USHORT),
            ("FieldTypeFlags", wintypes.USHORT),
            ("Type", ctypes.c_ubyte),
            ("Level", ctypes.c_ubyte),
            ("Version", wintypes.USHORT),
            ("ThreadId", wintypes.ULONG),
            ("ProcessId", wintypes.ULONG),
            ("TimeStamp", ctypes.c_int64),
            ("Guid", _GUID),
            ("ProcessorTime", ctypes.c_uint64),
        ]

    class _EVENT_TRACE(ctypes.Structure):
        _fields_ = [
            ("Header", _EVENT_TRACE_HEADER),
            ("InstanceId", wintypes.ULONG),
            ("ParentInstanceId", wintypes.ULONG),
            ("ParentGuid", _GUID),
            ("MofData", ctypes.c_void_p),
            ("MofLength", wintypes.ULONG),
            ("BufferContext", _ETW_BUFFER_CONTEXT),
        ]

    class _SYSTEMTIME(ctypes.Structure):
        _fields_ = [
            ("wYear", wintypes.WORD),
            ("wMonth", wintypes.WORD),
            ("wDayOfWeek", wintypes.WORD),
            ("wDay", wintypes.WORD),
            ("wHour", wintypes.WORD),
            ("wMinute", wintypes.WORD),
            ("wSecond", wintypes.WORD),
            ("wMilliseconds", wintypes.WORD),
        ]

    class _TIME_ZONE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Bias", wintypes.LONG),
            ("StandardName", wintypes.WCHAR * 32),
            ("StandardDate", _SYSTEMTIME),
            ("StandardBias", wintypes.LONG),
            ("DaylightName", wintypes.WCHAR * 32),
            ("DaylightDate", _SYSTEMTIME),
            ("DaylightBias", wintypes.LONG),
        ]

    class _TRACE_LOGFILE_HEADER(ctypes.Structure):
        _fields_ = [
            ("BufferSize", wintypes.ULONG),
            ("Version", wintypes.ULONG),
            ("ProviderVersion", wintypes.ULONG),
            ("NumberOfProcessors", wintypes.ULONG),
            ("EndTime", ctypes.c_int64),
            ("TimerResolution", wintypes.ULONG),
            ("MaximumFileSize", wintypes.ULONG),
            ("LogFileMode", wintypes.ULONG),
            ("BuffersWritten", wintypes.ULONG),
            ("LogInstanceGuid", _GUID),
            ("LoggerName", wintypes.LPWSTR),
            ("LogFileName", wintypes.LPWSTR),
            ("TimeZone", _TIME_ZONE_INFORMATION),
            ("BootTime", ctypes.c_int64),
            ("PerfFreq", ctypes.c_int64),
            ("StartTime", ctypes.c_int64),
            ("ReservedFlags", wintypes.ULONG),
            ("BuffersLost", wintypes.ULONG),
        ]

    _EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EVENT_RECORD))
    _BUFFER_CALLBACK = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)

    class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
        _fields_ = [
            ("LogFileName", wintypes.LPWSTR),
            ("LoggerName", wintypes.LPWSTR),
            ("CurrentTime", ctypes.c_int64),
            ("BuffersRead", wintypes.ULONG),
            ("ProcessTraceMode", wintypes.ULONG),
            ("CurrentEvent", _EVENT_TRACE),
            ("LogfileHeader", _TRACE_LOGFILE_HEADER),
            ("BufferCallback", _BUFFER_CALLBACK),
            ("BufferSize", wintypes.ULONG),
            ("Filled", wintypes.ULONG),
            ("EventsLost", wintypes.ULONG),
            ("EventRecordCallback", _EVENT_RECORD_CALLBACK),
            ("IsKernelTrace", wintypes.ULONG),
            ("Context", ctypes.c_void_p),
        ]

    _WNODE_FLAG_TRACED_GUID = 0x00020000
    _EVENT_TRACE_REAL_TIME_MODE = 0x00000100
    _PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
    _PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
    _EVENT_TRACE_CONTROL_STOP = 1
    _EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
    _TRACE_LEVEL_INFORMATION = 4
    _INVALID_PROCESSTRACE_HANDLE = ctypes.c_uint64(-1).value
    _ERROR_ALREADY_EXISTS = 183

    def _alloc_etw_properties(session_name: str) -> ctypes.Array:
        name_bytes = (session_name + "\x00").encode("utf-16-le")
        prop_size = ctypes.sizeof(_EVENT_TRACE_PROPERTIES)
        total_size = prop_size + len(name_bytes) + 64
        buf = ctypes.create_string_buffer(total_size)
        props = _EVENT_TRACE_PROPERTIES.from_buffer(buf)
        props.Wnode.BufferSize = total_size
        props.Wnode.Guid = _GUID_NETSCOPE_SESSION
        props.Wnode.ClientContext = 1  # QPC
        props.Wnode.Flags = _WNODE_FLAG_TRACED_GUID
        props.BufferSize = 64  # KB
        props.MinimumBuffers = 4
        props.MaximumBuffers = 16
        props.LogFileMode = _EVENT_TRACE_REAL_TIME_MODE
        props.FlushTimer = 1  # 1 second max buffer flush
        props.LoggerNameOffset = prop_size
        ctypes.memmove(ctypes.addressof(buf) + prop_size, name_bytes, len(name_bytes))
        return buf


# =============================================================================
# 4. UNIFIED CROSS-PLATFORM NATIVE CAPTURE ENGINE
# =============================================================================

class NativeKernelCapture:
    """
    Thread-safe cross-platform zero-driver capture engine:
      - Windows: built-in Kernel-Network + DNS-Client ETW (when Admin)
      - Linux: built-in AF_PACKET SOCK_RAW (when root or CAP_NET_RAW)
    """

    def __init__(self) -> None:
        self.active: bool = False
        self.engine_name: str = ""
        self.error_reason: str = ""
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        # ip -> DomainRecord
        self._ip_domains: dict[str, DomainRecord] = {}
        # Aggregate fallback (remote_ip, remote_port, proto) -> FlowByteStats
        self._byte_stats: dict[tuple[str, int, str], FlowByteStats] = defaultdict(FlowByteStats)
        # Per-PID attribution (Windows ETW): (pid, remote_ip, remote_port, proto) -> FlowByteStats
        self._byte_stats_by_pid: dict[tuple[int, str, int, str], FlowByteStats] = defaultdict(FlowByteStats)
        # Per-local-port attribution (Linux AF_PACKET / Windows): (lport, remote_ip, remote_port, proto) -> FlowByteStats
        self._byte_stats_by_lport: dict[tuple[int, str, int, str], FlowByteStats] = defaultdict(FlowByteStats)
        # (local_port, remote_ip, remote_port) -> (last_seen_ts, pid)
        self._udp_peers: dict[tuple[int, str, int], tuple[float, int]] = {}
        # Sticky (local_port, protocol) -> (pid, last_seen_ts) for DPC pid=0 / AF_PACKET attribution
        self._port_pid_cache: dict[tuple[int, str], tuple[int, float]] = {}

        # Platform handles for clean shutdown
        self._win_session_handle: int = 0
        self._win_trace_handle: int = 0
        self._win_cb_ref = None
        self._win_buf_cb_ref = None
        self._win_logfile = None
        self._linux_sock: Optional[socket.socket] = None
        self._host_ips: set[str] = _collect_host_ips()
        self._host_ips_ts: float = time.time()

    def _record_event(self, ev: ParsedKernelEvent, now: float) -> None:
        eff_pid = sanitize_etw_pid(ev.pid, 0)
        if eff_pid > 0 and eff_pid in get_self_pid_tree():
            return
        with self._lock:
            if ev.dns_answer:
                qname, ips, cnames = ev.dns_answer
                for ip_val in ips:
                    self._ip_domains[ip_val] = DomainRecord(
                        domain=qname,
                        cname_chain=cnames,
                        source="dns",
                        updated_at=now,
                    )
            if not ev.remote_ip or ev.remote_port <= 0:
                return
            if ev.sni:
                existing = self._ip_domains.get(ev.remote_ip)
                cnames = existing.cname_chain if existing else []
                self._ip_domains[ev.remote_ip] = DomainRecord(
                    domain=ev.sni,
                    cname_chain=cnames,
                    source="tls_sni",
                    updated_at=now,
                )

            # Maintain sticky (local_port, protocol) -> PID cache so inbound DPC pid=0 packets
            # inherit the sending process immediately without flickering to anonymous flows!
            if ev.local_port > 0:
                pk = (ev.local_port, ev.protocol)
                if eff_pid > 0:
                    self._port_pid_cache[pk] = (eff_pid, now)
                else:
                    cached_p = self._port_pid_cache.get(pk)
                    if cached_p and (now - cached_p[1]) <= 60.0:
                        eff_pid = cached_p[0]
                        if eff_pid in get_self_pid_tree():
                            return

            def _bump(st: FlowByteStats) -> None:
                if ev.direction == "out":
                    st.bytes_sent += ev.size
                    st.packets_sent += 1
                else:
                    st.bytes_recv += ev.size
                    st.packets_recv += 1
                st.last_seen = now

            _bump(self._byte_stats[(ev.remote_ip, ev.remote_port, ev.protocol)])
            if eff_pid > 0:
                _bump(self._byte_stats_by_pid[(eff_pid, ev.remote_ip, ev.remote_port, ev.protocol)])
            if ev.local_port > 0:
                _bump(self._byte_stats_by_lport[(ev.local_port, ev.remote_ip, ev.remote_port, ev.protocol)])

            if ev.protocol == "UDP" and ev.remote_port not in _NOISE_UDP_PORTS:
                key = (ev.local_port, ev.remote_ip, ev.remote_port)
                prev = self._udp_peers.get(key)
                best_pid = eff_pid if eff_pid > 0 else (prev[1] if prev else 0)
                self._udp_peers[key] = (now, best_pid)

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active

        plat = get_platform_name()
        if plat == "windows":
            return self._start_windows_etw()
        if plat == "linux":
            return self._start_linux_af_packet()
        self.error_reason = f"Native kernel capture not implemented for {plat}"
        return False

    def _start_windows_etw(self) -> bool:
        if sys.platform != "win32":
            return False
        if not is_admin_user():
            self.active = False
            self.engine_name = ""
            self.error_reason = "Standard user mode (click 'Unlock Live UDP' to start built-in Windows Kernel ETW)"
            return False

        advapi32 = ctypes.windll.advapi32
        advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.c_void_p]
        advapi32.StartTraceW.restype = wintypes.ULONG
        advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG]
        advapi32.ControlTraceW.restype = wintypes.ULONG
        advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(_GUID),
            wintypes.ULONG,
            ctypes.c_ubyte,
            ctypes.c_uint64,
            ctypes.c_uint64,
            wintypes.ULONG,
            ctypes.c_void_p,
        ]
        advapi32.EnableTraceEx2.restype = wintypes.ULONG
        advapi32.OpenTraceW.argtypes = [ctypes.POINTER(_EVENT_TRACE_LOGFILEW)]
        advapi32.OpenTraceW.restype = ctypes.c_uint64
        advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.ProcessTrace.restype = wintypes.ULONG
        advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
        advapi32.CloseTrace.restype = wintypes.ULONG

        # Stop any stale session from an unexpected prior crash
        stop_buf = _alloc_etw_properties(_ETW_SESSION_NAME)
        advapi32.ControlTraceW(0, _ETW_SESSION_NAME, ctypes.byref(stop_buf), _EVENT_TRACE_CONTROL_STOP)

        session_handle = ctypes.c_uint64(0)
        props_buf = _alloc_etw_properties(_ETW_SESSION_NAME)
        status = advapi32.StartTraceW(ctypes.byref(session_handle), _ETW_SESSION_NAME, ctypes.byref(props_buf))
        if status == _ERROR_ALREADY_EXISTS:
            stop_buf2 = _alloc_etw_properties(_ETW_SESSION_NAME)
            advapi32.ControlTraceW(0, _ETW_SESSION_NAME, ctypes.byref(stop_buf2), _EVENT_TRACE_CONTROL_STOP)
            props_buf = _alloc_etw_properties(_ETW_SESSION_NAME)
            status = advapi32.StartTraceW(ctypes.byref(session_handle), _ETW_SESSION_NAME, ctypes.byref(props_buf))

        if status != 0:
            self.active = False
            self.error_reason = f"Windows ETW StartTraceW failed (code {status})"
            return False

        # Enable Microsoft-Windows-Kernel-Network (IPv4=0x10 | IPv6=0x20 -> 0x30)
        rc_net = advapi32.EnableTraceEx2(
            session_handle.value,
            ctypes.byref(_GUID_KERNEL_NETWORK),
            _EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            _TRACE_LEVEL_INFORMATION,
            0x30,
            0,
            0,
            None,
        )
        if rc_net != 0:
            stop_buf3 = _alloc_etw_properties(_ETW_SESSION_NAME)
            advapi32.ControlTraceW(session_handle.value, _ETW_SESSION_NAME, ctypes.byref(stop_buf3), _EVENT_TRACE_CONTROL_STOP)
            self.active = False
            self.error_reason = f"Windows ETW EnableTraceEx2(Kernel-Network) failed (code {rc_net})"
            return False

        # Best-effort: also enable Microsoft-Windows-DNS-Client for live DNS domain answers
        advapi32.EnableTraceEx2(
            session_handle.value,
            ctypes.byref(_GUID_DNS_CLIENT),
            _EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            _TRACE_LEVEL_INFORMATION,
            0xFFFFFFFFFFFFFFFF,
            0,
            0,
            None,
        )

        self._win_session_handle = session_handle.value
        self._stop_event.clear()

        kn_d1 = _GUID_KERNEL_NETWORK.Data1
        dns_d1 = _GUID_DNS_CLIENT.Data1

        def _on_event_record(rec_ptr) -> None:
            if self._stop_event.is_set() or not rec_ptr:
                return
            try:
                rec = rec_ptr.contents
                ud_len = rec.UserDataLength
                ud_ptr = rec.UserData
                if ud_len <= 0 or not ud_ptr:
                    return
                prov_d1 = rec.EventHeader.ProviderId.Data1
                ev_id = rec.EventHeader.EventDescriptor.Id
                now = time.time()

                if prov_d1 == kn_d1:
                    if ev_id not in _ETW_IPV4_EVENTS and ev_id not in _ETW_IPV6_EVENTS:
                        return
                    raw = ctypes.string_at(ud_ptr, min(ud_len, 64))
                    parsed = parse_windows_etw_network_event(ev_id, raw)
                    if parsed:
                        # Validate payload & header PIDs, rejecting kernel DPC sentinels (0, 4, 0xFFFFFFFF)
                        parsed.pid = sanitize_etw_pid(parsed.pid, int(rec.EventHeader.ProcessId))
                        self._record_event(parsed, now)
                elif prov_d1 == dns_d1 and ev_id == 3008:
                    raw = ctypes.string_at(ud_ptr, min(ud_len, 4096))
                    dns_res = parse_windows_etw_dns_event(raw)
                    if dns_res:
                        qname, ips, cnames = dns_res
                        with self._lock:
                            for ip_val in ips:
                                self._ip_domains[ip_val] = DomainRecord(
                                    domain=qname,
                                    cname_chain=cnames,
                                    source="dns",
                                    updated_at=now,
                                )
            except Exception:
                pass

        def _on_buffer(_buf_ptr) -> int:
            return 0 if self._stop_event.is_set() else 1

        self._win_cb_ref = _EVENT_RECORD_CALLBACK(_on_event_record)
        self._win_buf_cb_ref = _BUFFER_CALLBACK(_on_buffer)

        logfile = _EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = _ETW_SESSION_NAME
        logfile.ProcessTraceMode = _PROCESS_TRACE_MODE_REAL_TIME | _PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._win_cb_ref
        logfile.BufferCallback = self._win_buf_cb_ref
        self._win_logfile = logfile

        trace_handle = advapi32.OpenTraceW(ctypes.byref(logfile))
        if trace_handle == _INVALID_PROCESSTRACE_HANDLE:
            err = ctypes.GetLastError()
            stop_buf4 = _alloc_etw_properties(_ETW_SESSION_NAME)
            advapi32.ControlTraceW(self._win_session_handle, _ETW_SESSION_NAME, ctypes.byref(stop_buf4), _EVENT_TRACE_CONTROL_STOP)
            self._win_session_handle = 0
            self.active = False
            self.error_reason = f"Windows ETW OpenTraceW failed (code {err})"
            return False

        self._win_trace_handle = trace_handle
        self.active = True
        self.engine_name = "windows_etw"
        self.error_reason = ""

        def _worker() -> None:
            handles = (ctypes.c_uint64 * 1)(trace_handle)
            try:
                advapi32.ProcessTrace(handles, 1, None, None)
            except Exception as exc:
                self.error_reason = str(exc)
            finally:
                self.active = False

        self._thread = threading.Thread(target=_worker, name="netscope-windows-etw", daemon=True)
        self._thread.start()
        return True

    def _start_linux_af_packet(self) -> bool:
        if not hasattr(socket, "AF_PACKET"):
            self.error_reason = "AF_PACKET unavailable on this platform"
            return False
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.settimeout(0.5)
        except PermissionError:
            self.active = False
            self.engine_name = ""
            self.error_reason = "Needs CAP_NET_RAW or elevated session (click 'Unlock Live UDP' or run setcap)"
            return False
        except OSError as exc:
            self.active = False
            self.engine_name = ""
            self.error_reason = str(exc)
            return False

        self._linux_sock = sock
        self._stop_event.clear()
        self.active = True
        self.engine_name = "linux_af_packet"
        self.error_reason = ""

        def _worker() -> None:
            try:
                while not self._stop_event.is_set():
                    try:
                        frame = sock.recv(65535)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    now = time.time()
                    if (now - self._host_ips_ts) >= 15.0:
                        self._host_ips = _collect_host_ips()
                        self._host_ips_ts = now
                    ev = parse_ethernet_ip_frame(frame, self._host_ips)
                    if ev:
                        self._record_event(ev, now)
            finally:
                self.active = False
                try:
                    sock.close()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_worker, name="netscope-linux-af-packet", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        self.active = False
        if sys.platform == "win32":
            try:
                advapi32 = ctypes.windll.advapi32
                if self._win_trace_handle:
                    advapi32.CloseTrace(ctypes.c_uint64(self._win_trace_handle))
                    self._win_trace_handle = 0
                if self._win_session_handle:
                    stop_buf = _alloc_etw_properties(_ETW_SESSION_NAME)
                    advapi32.ControlTraceW(
                        ctypes.c_uint64(self._win_session_handle),
                        _ETW_SESSION_NAME,
                        ctypes.byref(stop_buf),
                        _EVENT_TRACE_CONTROL_STOP,
                    )
                    self._win_session_handle = 0
            except Exception:
                pass
        if self._linux_sock is not None:
            try:
                self._linux_sock.close()
            except Exception:
                pass
            self._linux_sock = None

    def lookup_domain(self, ip: str) -> Optional[DomainRecord]:
        key = _normalize_ip(ip)
        with self._lock:
            return self._ip_domains.get(key)

    def lookup_port_pid(self, local_port: int, protocol: str = "UDP", max_age_sec: float = 60.0) -> int:
        if local_port <= 0:
            return 0
        now = time.time()
        with self._lock:
            hit = self._port_pid_cache.get((local_port, protocol))
            if hit and (now - hit[1]) <= max_age_sec:
                return hit[0]
        return 0

    def get_active_udp_peers(self, max_age_sec: float = 30.0) -> list[tuple[int, str, int, int]]:
        """Return recently observed live UDP flows as (local_port, remote_ip, remote_port, pid)."""
        now = time.time()
        active: list[tuple[int, str, int, int]] = []
        with self._lock:
            stale = []
            for key, (ts, pid) in self._udp_peers.items():
                if (now - ts) <= max_age_sec:
                    eff_pid = pid
                    if eff_pid <= 0 and key[0] > 0:
                        cached_p = self._port_pid_cache.get((key[0], "UDP"))
                        if cached_p and (now - cached_p[1]) <= 60.0:
                            eff_pid = cached_p[0]
                    active.append((key[0], key[1], key[2], eff_pid))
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
        pids: Optional[tuple[int, ...]] = None,
        local_ports: Optional[tuple[int, ...]] = None,
    ) -> Optional[FlowByteStats]:
        norm_ip = _normalize_ip(remote_ip)
        with self._lock:
            valid_pids = tuple(p for p in (pids or ()) if p > 0)
            valid_lports = tuple(p for p in (local_ports or ()) if p > 0)

            pid_stats: Optional[FlowByteStats] = None
            if valid_pids and self._byte_stats_by_pid:
                matched = [
                    self._byte_stats_by_pid.get((pid, norm_ip, remote_port, protocol))
                    for pid in valid_pids
                ]
                present = [m for m in matched if m is not None]
                if present:
                    pid_stats = FlowByteStats(
                        bytes_sent=sum(m.bytes_sent for m in present),
                        bytes_recv=sum(m.bytes_recv for m in present),
                        packets_sent=sum(m.packets_sent for m in present),
                        packets_recv=sum(m.packets_recv for m in present),
                        last_seen=max(m.last_seen for m in present),
                    )

            lport_stats: Optional[FlowByteStats] = None
            if valid_lports and self._byte_stats_by_lport:
                matched = [
                    self._byte_stats_by_lport.get((lp, norm_ip, remote_port, protocol))
                    for lp in valid_lports
                ]
                present = [m for m in matched if m is not None]
                if present:
                    lport_stats = FlowByteStats(
                        bytes_sent=sum(m.bytes_sent for m in present),
                        bytes_recv=sum(m.bytes_recv for m in present),
                        packets_sent=sum(m.packets_sent for m in present),
                        packets_recv=sum(m.packets_recv for m in present),
                        last_seen=max(m.last_seen for m in present),
                    )

            # Merge per-PID and per-local-port stats using max() per counter so Windows ETW
            # DPC inbound packets (pid=0, captured in _byte_stats_by_lport) are NEVER lost
            # while still preventing cross-app double counting!
            if pid_stats is not None and lport_stats is not None:
                return FlowByteStats(
                    bytes_sent=max(pid_stats.bytes_sent, lport_stats.bytes_sent),
                    bytes_recv=max(pid_stats.bytes_recv, lport_stats.bytes_recv),
                    packets_sent=max(pid_stats.packets_sent, lport_stats.packets_sent),
                    packets_recv=max(pid_stats.packets_recv, lport_stats.packets_recv),
                    last_seen=max(pid_stats.last_seen, lport_stats.last_seen),
                )
            if lport_stats is not None:
                return lport_stats
            if pid_stats is not None:
                return pid_stats

            # If caller requested specific PIDs or local_ports and another process owns stats
            # for this shared endpoint, return None rather than bleeding another app's bytes.
            if (valid_pids or valid_lports) and (norm_ip, remote_port, protocol) in self._byte_stats:
                return None

            # Direct endpoint lookup (when caller did not specify pids/local_ports)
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

            for table in (self._byte_stats, self._byte_stats_by_pid, self._byte_stats_by_lport):
                for k in [k for k, v in table.items() if v.last_seen < cutoff]:
                    table.pop(k, None)
                if len(table) > max_entries:
                    ordered = sorted(table.items(), key=lambda kv: kv[1].last_seen)
                    for k, _ in ordered[: len(table) - max_entries]:
                        table.pop(k, None)

            udp_cutoff = now - 90.0
            for k in [k for k, (ts, _pid) in self._udp_peers.items() if ts < udp_cutoff]:
                self._udp_peers.pop(k, None)
            port_cutoff = now - 60.0
            for k in [k for k, (_pid, ts) in self._port_pid_cache.items() if ts < port_cutoff]:
                self._port_pid_cache.pop(k, None)


# =============================================================================
# 5. CROSS-PLATFORM OPTIONAL ELEVATION HELPER (Windows UAC + Linux pkexec)
# =============================================================================

def can_request_elevation() -> bool:
    """Return True if this OS supports optional 1-click elevation for live kernel UDP capture."""
    if is_admin_user():
        return False
    plat = get_platform_name()
    if plat == "windows":
        return True
    if plat == "linux":
        return bool(shutil.which("pkexec"))
    return False


def get_linux_setcap_command() -> str:
    """Return the least-privilege one-liner so Linux users can capture live UDP without running as root."""
    if getattr(sys, "frozen", False):
        return f"sudo setcap cap_net_raw,cap_net_admin=eip '{sys.executable}'"
    return f"sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f '{sys.executable}')"


def request_elevated_relaunch(
    host: str = "127.0.0.1",
    port: int = 8765,
    browser: bool = False,
    server_only: bool = False,
) -> tuple[bool, str]:
    """
    Trigger a user-consented OS elevation prompt (Windows UAC 'runas' or Linux 'pkexec')
    to relaunch NetScope with built-in kernel UDP capture. Never forces elevation at startup.
    Uses explicit safe CLI flags (`--host`, `--port`, `--wait-port`) so uvicorn flags are never forwarded
    and the elevated process cleanly reclaims the exact same port.
    Returns (launched, message).
    """
    if is_admin_user():
        return False, "NetScope is already running with elevated privileges."

    plat = get_platform_name()
    is_frozen = getattr(sys, "frozen", False)
    safe_args = ["--host", str(host), "--port", str(int(port)), "--wait-port"]
    if browser:
        safe_args.append("--browser")
    if server_only:
        safe_args.append("--server-only")

    if plat == "windows":
        import ctypes
        from ctypes import wintypes

        exe = sys.executable
        if is_frozen:
            params = subprocess.list2cmdline(safe_args)
        else:
            # Relaunch `python -m backend.main ...` with explicit safe flags
            mod_args = ["-m", "backend.main", *safe_args]
            params = subprocess.list2cmdline(mod_args)

        cwd = os.getcwd()
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [
            wintypes.HWND,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        ret = shell32.ShellExecuteW(None, "runas", exe, params, cwd, 1)
        code = int(ret or 0)
        if code > 32:
            return True, "Elevated NetScope launched with built-in Windows Kernel ETW (zero Npcap). Closing standard instance..."
        return False, "Administrator prompt was cancelled — staying safely in Standard Mode."

    if plat == "linux":
        pkexec = shutil.which("pkexec")
        if not pkexec:
            cmd = get_linux_setcap_command()
            return False, f"pkexec not available. Run `{cmd}` once for permanent non-root live UDP capture."

        env_vars = []
        for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            v = os.environ.get(k)
            if v:
                env_vars.append(f"{k}={v}")

        target_cmd = [sys.executable, *safe_args] if is_frozen else [sys.executable, "-m", "backend.main", *safe_args]
        full_cmd = [pkexec, "env", *env_vars, *target_cmd]
        try:
            subprocess.Popen(full_cmd, cwd=os.getcwd(), start_new_session=True)
            return True, "Authentication prompt opened via pkexec — launching Linux AF_PACKET kernel capture..."
        except Exception as exc:
            return False, f"Could not invoke pkexec ({exc}). Run `{get_linux_setcap_command()}` instead."

    return False, f"Automatic elevation is not supported on {plat}."
