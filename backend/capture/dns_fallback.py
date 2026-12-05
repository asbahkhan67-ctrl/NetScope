"""
Cross-Platform DNS & TLS Certificate Fallback Resolver:
  1. OS DNS Client Cache (`ipconfig /displaydns` when permitted)
  2. Async Reverse DNS (`PTR`) with raw carrier/CDN hostname preservation
  3. Zero-privilege TLS Peer Certificate SAN/CN inspection (recovers exact service & tracker domains
     under Browser DoH on Windows 11 & Linux even without Npcap or Administrator elevation!)
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Optional

from backend.config import get_platform_name
from backend.enrichment.geoip import is_local_ipv6_lan, is_local_or_private

TLS_CERT_PORTS = {443, 8443, 853, 993, 465}

# Dummy or generic shared-infrastructure certificate names that should not overwrite a better name
_INVALID_CERT_NAMES = {
    "invalid2.invalid",
    "invalid",
    "localhost",
    "localhost.localdomain",
    "default",
    "example.com",
    "sni.cloudflaressl.com",
    "ssl.cloudflaressl.com",
    "ingress.local",
}

# Generic reverse-DNS domains that should still allow TLS certificate upgrade for exact app/tracker naming
_GENERIC_PTR_DOMAINS = {
    "googleusercontent.com",
    "1e100.net",
    "google.com",
    "amazonaws.com",
    "cloudfront.net",
    "akamaitechnologies.com",
    "akamai.net",
    "cloudflare.com",
    "fastly.net",
    "azure.com",
    "fbcdn.net",
}


def _normalize_cert_domain(raw: str) -> str:
    """Clean a certificate CN or DNS SAN entry, returning '' if invalid or placeholder."""
    d = (raw or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if not d or "." not in d or " " in d or "/" in d or len(d) > 253:
        return ""
    if d in _INVALID_CERT_NAMES or d.endswith((".invalid", ".local", ".internal", ".arpa")):
        return ""
    if d.endswith("akamaihd-staging.net"):
        return ""
    if d in ("a248.e.akamai.net", "e.akamai.net"):
        return "akamai.net"
    try:
        ipaddress.ip_address(d)
        return ""
    except ValueError:
        pass
    return d


_OID_COMMON_NAME = b"\x55\x04\x03"      # 2.5.4.3
_OID_SUBJECT_ALT_NAME = b"\x55\x1d\x11" # 2.5.29.17


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one ASN.1 DER Tag-Length-Value tuple, returning (tag, value_bytes, next_offset)."""
    n = len(data)
    if offset >= n:
        raise ValueError("Unexpected end of DER")
    tag = data[offset]
    pos = offset + 1
    if pos >= n:
        raise ValueError("Truncated DER length")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > n:
            raise ValueError("Unsupported DER length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > n:
        raise ValueError("Truncated DER value")
    return tag, data[pos:end], end


def _iter_der_children(seq_bytes: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    n = len(seq_bytes)
    while pos < n:
        tag, val, pos = _read_der_tlv(seq_bytes, pos)
        out.append((tag, val))
    return out


def parse_x509_der_domains(der: bytes) -> tuple[str, list[str]]:
    """
    Pure-Python in-memory ASN.1 DER extractor for X.509 subject commonName (OID 2.5.4.3)
    and subjectAltName dNSName (OID 2.5.29.17, tag 0x82). Zero temp files, zero private CPython APIs.
    """
    cn = ""
    sans: list[str] = []
    try:
        tag, cert_body, _ = _read_der_tlv(der, 0)
        if tag != 0x30:
            return ("", [])
        cert_children = _iter_der_children(cert_body)
        if not cert_children or cert_children[0][0] != 0x30:
            return ("", [])
        tbs_children = _iter_der_children(cert_children[0][1])

        # tbsCertificate fields: optional [0] version (0xA0), serial, signature, issuer, validity, subject, spki, ... [3] extensions (0xA3)
        idx = 1 if (tbs_children and tbs_children[0][0] == 0xA0) else 0
        subject_idx = idx + 4  # serial(0), sig(1), issuer(2), validity(3), subject(4)
        if subject_idx < len(tbs_children) and tbs_children[subject_idx][0] == 0x30:
            for rdn_tag, rdn_val in _iter_der_children(tbs_children[subject_idx][1]):
                if rdn_tag != 0x31:  # SET
                    continue
                for atv_tag, atv_val in _iter_der_children(rdn_val):
                    if atv_tag != 0x30:
                        continue
                    parts = _iter_der_children(atv_val)
                    if len(parts) >= 2 and parts[0][0] == 0x06 and parts[0][1] == _OID_COMMON_NAME:
                        raw_cn = parts[1][1].decode("utf-8", errors="ignore")
                        norm = _normalize_cert_domain(raw_cn)
                        if norm and not cn:
                            cn = norm

        # Locate [3] extensions (tag 0xA3) -> SEQUENCE of Extension
        for child_tag, child_val in tbs_children[subject_idx + 1 :]:
            if child_tag != 0xA3:
                continue
            ext_outer = _iter_der_children(child_val)
            if not ext_outer or ext_outer[0][0] != 0x30:
                continue
            for ext_tag, ext_val in _iter_der_children(ext_outer[0][1]):
                if ext_tag != 0x30:
                    continue
                ext_parts = _iter_der_children(ext_val)
                if not ext_parts or ext_parts[0][0] != 0x06 or ext_parts[0][1] != _OID_SUBJECT_ALT_NAME:
                    continue
                # Find the OCTET STRING (tag 0x04) holding GeneralNames SEQUENCE
                for p_tag, p_val in ext_parts[1:]:
                    if p_tag != 0x04:
                        continue
                    gn_tag, gn_val, _ = _read_der_tlv(p_val, 0)
                    if gn_tag != 0x30:
                        continue
                    for name_tag, name_val in _iter_der_children(gn_val):
                        if name_tag == 0x82:  # GeneralName.dNSName (IA5String)
                            norm = _normalize_cert_domain(name_val.decode("ascii", errors="ignore"))
                            if norm and norm not in sans:
                                sans.append(norm)
    except Exception:
        return ("", [])
    return (cn, sans)


def extract_tls_peer_cert_domains(ip: str, port: int = 443, timeout: float = 1.6) -> tuple[str, list[str]]:
    """
    Perform a lightweight TLS handshake (no SNI, read-only peer cert) and return
    (primary_domain, san_domains) from the server's X.509 certificate.
    Decodes DER purely in memory (zero temp files); falls back to ssl._test_decode_cert only if needed.
    """
    clean_ip = ip.split("%")[0].strip()
    fam = socket.AF_INET6 if ":" in clean_ip else socket.AF_INET
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    der: Optional[bytes] = None
    with socket.socket(fam, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((clean_ip, port))
        with ctx.wrap_socket(sock) as ssock:
            der = ssock.getpeercert(binary_form=True)

    if not der:
        return ("", [])

    cn, sans = parse_x509_der_domains(der)

    # Last-resort fallback if an unusual BER/X.509 encoding wasn't parsed in memory
    if not cn and not sans:
        pem = ssl.DER_cert_to_PEM_cert(der)
        tmp_path = ""
        info: dict = {}
        try:
            with tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".pem", delete=False) as tf:
                tf.write(pem)
                tmp_path = tf.name
            decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
            if callable(decoder):
                info = decoder(tmp_path) or {}
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        for rdn in info.get("subject", ()):
            for k, v in rdn:
                if k == "commonName" and isinstance(v, str):
                    cn = _normalize_cert_domain(v)
                    if cn:
                        break
        for k, v in info.get("subjectAltName", ()):
            if k == "DNS" and isinstance(v, str):
                norm = _normalize_cert_domain(v)
                if norm and norm not in sans:
                    sans.append(norm)

    primary = cn if cn else (sans[0] if sans else "")
    if not primary:
        return ("", [])

    # Prefer a more specific customer/service domain over generic shared CDN wildcard if present in SANs
    if primary in ("cloudfront.net", "azureedge.net", "akamai.net", "fastly.net"):
        for s in sans:
            if s not in ("cloudfront.net", "azureedge.net", "akamai.net", "fastly.net"):
                primary = s
                break

    extras = [s for s in sans if s != primary][:6]
    return (primary, extras)


@dataclass
class CachedDomain:
    domain: str
    cname_chain: list[str] = field(default_factory=list)
    source: str = "os_cache"
    raw_ptr: str = ""
    updated_at: float = 0.0


class DnsFallbackResolver:
    """Harvests OS DNS client cache + performs non-blocking async PTR & TLS cert lookups."""

    def __init__(self) -> None:
        self._cache: dict[str, CachedDomain] = {}
        self._pending_rdns: set[str] = set()
        self._failed_rdns: dict[str, float] = {}
        self._pending_tls: set[str] = set()
        self._failed_tls: dict[str, float] = {}
        self._last_os_harvest = 0.0
        self._os_cache_blocked = False
        self._platform = get_platform_name()

    def harvest_windows_dns_cache(self) -> int:
        """
        Read Windows DNS client cache using locale-independent PowerShell `Get-DnsClientCache`
        (integer record types 1=A, 28=AAAA, 5=CNAME work on every Windows display language!),
        falling back to `ipconfig /displaydns` only if PowerShell is unavailable.
        """
        if self._platform != "windows" or self._os_cache_blocked:
            return 0
        now = time.time()
        if (now - self._last_os_harvest) < 5.0:
            return 0
        self._last_os_harvest = now

        # 1. Locale-independent structured PowerShell query (works identically in EN/DE/FR/ES/TR/ZH/etc.)
        try:
            ps_proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-DnsClientCache | Select-Object Entry,Name,Type,Data | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=3.5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if ps_proc.returncode == 0 and ps_proc.stdout.strip():
                parsed = json.loads(ps_proc.stdout.strip())
                rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
                added = 0
                cname_roots: dict[str, str] = {}
                cnames_for: dict[str, list[str]] = {}
                # First pass: map CNAME (Type 5) aliases
                for row in rows:
                    rtype = int(row.get("Type") or 0)
                    if rtype == 5:
                        entry = str(row.get("Entry") or row.get("Name") or "").strip().lower().rstrip(".")
                        target = str(row.get("Data") or "").strip().lower().rstrip(".")
                        if entry and target and entry != target:
                            cname_roots.setdefault(target, entry)
                            cnames_for.setdefault(entry, []).append(target)
                # Second pass: map A (Type 1) and AAAA (Type 28) records
                for row in rows:
                    rtype = int(row.get("Type") or 0)
                    if rtype not in (1, 28):
                        continue
                    ip_val = str(row.get("Data") or "").strip()
                    name = str(row.get("Entry") or row.get("Name") or "").strip().lower().rstrip(".")
                    if not ip_val or not name or is_local_or_private(ip_val) or is_local_ipv6_lan(ip_val):
                        continue
                    try:
                        norm_ip = ipaddress.ip_address(ip_val.split("%")[0]).compressed
                    except ValueError:
                        continue
                    primary = cname_roots.get(name, name)
                    chain = list(cnames_for.get(primary, []))
                    if name != primary and name not in chain:
                        chain.append(name)
                    prev = self._cache.get(norm_ip)
                    self._cache[norm_ip] = CachedDomain(
                        domain=primary,
                        cname_chain=chain[:6],
                        source="os_cache",
                        raw_ptr=prev.raw_ptr if prev else "",
                        updated_at=now,
                    )
                    added += 1
                return added
            err_text = ((ps_proc.stdout or "") + "\n" + (ps_proc.stderr or "")).lower()
            if "access is denied" in err_text or "requires elevation" in err_text:
                self._os_cache_blocked = True
                return 0
        except Exception:
            pass

        # 2. Fallback: `ipconfig /displaydns`
        try:
            proc = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                timeout=3.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            out_combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if "requires elevation" in out_combined.lower():
                self._os_cache_blocked = True
                return 0
            if proc.returncode != 0 or not proc.stdout:
                return 0
        except Exception:
            return 0

        added = 0
        current_name = ""
        current_cnames: list[str] = []
        cname_aliases: dict[str, list[str]] = {}

        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("Record Name"):
                val = line.split(":", 1)[-1].strip().lower().rstrip(".")
                if val != current_name:
                    current_name = val
                    current_cnames = []
            elif "CNAME Record" in line and ":" in line:
                cn = line.split(":", 1)[-1].strip().lower().rstrip(".")
                if cn and current_name:
                    current_cnames.append(cn)
                    cname_aliases.setdefault(cn, []).append(current_name)
            elif ("A (Host) Record" in line or "AAAA Record" in line) and ":" in line:
                ip_val = line.split(":", 1)[-1].strip()
                if ip_val and current_name and not is_local_or_private(ip_val):
                    roots = cname_aliases.get(current_name, [])
                    primary_domain = roots[0] if roots else current_name
                    chain = list(current_cnames)
                    if roots and current_name not in chain:
                        chain.append(current_name)
                    prev = self._cache.get(ip_val)
                    self._cache[ip_val] = CachedDomain(
                        domain=primary_domain,
                        cname_chain=chain[:6],
                        source="os_cache",
                        raw_ptr=prev.raw_ptr if prev else "",
                        updated_at=now,
                    )
                    added += 1
        return added

    def schedule_rdns(self, ip: str, loop: asyncio.AbstractEventLoop) -> None:
        """Schedule a non-blocking PTR lookup so carrier/CDN IATA router codes are captured."""
        if not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        existing = self._cache.get(ip)
        if (existing and existing.raw_ptr) or ip in self._pending_rdns:
            return
        now = time.time()
        last_fail = self._failed_rdns.get(ip, 0.0)
        if (now - last_fail) < 180.0:
            return
        if len(self._pending_rdns) > 28:
            return

        self._pending_rdns.add(ip)

        def _do_ptr() -> Optional[str]:
            try:
                host, _, _ = socket.gethostbyaddr(ip.split("%")[0].strip())
                return host.strip().lower().rstrip(".")
            except Exception:
                return None

        async def _runner() -> None:
            try:
                host = await asyncio.wait_for(loop.run_in_executor(None, _do_ptr), timeout=2.5)
                if host and host != ip:
                    cleaned = self._clean_ptr_hostname(host)
                    cur = self._cache.get(ip)
                    if cur and cur.source in ("os_cache", "tls_cert"):
                        # Keep higher-specificity service domain while attaching ground-truth PTR!
                        cur.raw_ptr = host
                    else:
                        self._cache[ip] = CachedDomain(
                            domain=cleaned,
                            cname_chain=[host] if host != cleaned else [],
                            source="rdns",
                            raw_ptr=host,
                            updated_at=time.time(),
                        )
                else:
                    self._failed_rdns[ip] = time.time()
            except Exception:
                self._failed_rdns[ip] = time.time()
            finally:
                self._pending_rdns.discard(ip)

        loop.create_task(_runner())

    def schedule_tls_cert(self, ip: str, port: int, loop: asyncio.AbstractEventLoop) -> None:
        """
        Inspect the peer X.509 certificate on TLS ports when DNS cache / Scapy SNI is unavailable
        (or when PTR only returned a generic cloud/CDN hostname like googleusercontent/akamai).
        """
        if port not in TLS_CERT_PORTS or not ip or is_local_or_private(ip) or is_local_ipv6_lan(ip):
            return
        if ip in self._pending_tls:
            return
        existing = self._cache.get(ip)
        if existing:
            if existing.source in ("os_cache", "tls_cert"):
                return
            if existing.source == "rdns" and existing.domain not in _GENERIC_PTR_DOMAINS:
                return

        now = time.time()
        if (now - self._failed_tls.get(ip, 0.0)) < 300.0:
            return
        if len(self._pending_tls) >= 10:
            return

        self._pending_tls.add(ip)

        async def _runner() -> None:
            try:
                primary, extras = await asyncio.wait_for(
                    loop.run_in_executor(None, extract_tls_peer_cert_domains, ip, port, 1.6),
                    timeout=2.6,
                )
                if primary:
                    cur = self._cache.get(ip)
                    raw_ptr = cur.raw_ptr if cur else ""
                    # Don't downgrade a specific PTR with a generic shared CDN wildcard
                    if (
                        cur
                        and cur.source == "rdns"
                        and primary in ("cloudfront.net", "azureedge.net", "akamai.net")
                        and cur.domain not in _GENERIC_PTR_DOMAINS
                    ):
                        return
                    self._cache[ip] = CachedDomain(
                        domain=primary,
                        cname_chain=extras,
                        source="tls_cert",
                        raw_ptr=raw_ptr,
                        updated_at=time.time(),
                    )
                else:
                    self._failed_tls[ip] = time.time()
            except Exception:
                self._failed_tls[ip] = time.time()
            finally:
                self._pending_tls.discard(ip)

        loop.create_task(_runner())

    @staticmethod
    def _clean_ptr_hostname(host: str) -> str:
        """Normalize noisy reverse-DNS patterns while preserving readable service domains."""
        h = host.lower().rstrip(".")
        if h.endswith(".1e100.net"):
            return "google.com"
        if h.endswith(".bc.googleusercontent.com"):
            return "googleusercontent.com"
        if re.match(r"^ec2-\d+-\d+-\d+-\d+\..*\.amazonaws\.com$", h):
            return "amazonaws.com"
        if h.endswith(".cloudfront.net"):
            return "cloudfront.net"
        if h.endswith((".akamaitechnologies.com", ".akamai.net")):
            return "akamaitechnologies.com"
        if h.endswith(".fbcdn.net"):
            return "fbcdn.net"
        if h.endswith(".facebook.com") and ("edge-" in h or "shv-" in h):
            return "facebook.com"
        if h.endswith(".wikimedia.org") and "text-lb" in h:
            return "wikipedia.org"
        if h.endswith(".cdn.cloudflare.net") or h == "one.one.one.one":
            return "cloudflare.com"
        return h

    def lookup(self, ip: str) -> Optional[CachedDomain]:
        return self._cache.get(ip)

    def prune(self, now: float, ttl_sec: float = 1800.0, max_entries: int = 4096) -> None:
        """Bound in-memory DNS/PTR/TLS cert caches and negative-lookup tables."""
        cutoff = now - ttl_sec
        for k in [k for k, v in self._cache.items() if v.updated_at < cutoff]:
            self._cache.pop(k, None)
        if len(self._cache) > max_entries:
            ordered = sorted(self._cache.items(), key=lambda kv: kv[1].updated_at)
            for k, _ in ordered[: len(self._cache) - max_entries]:
                self._cache.pop(k, None)
        for neg_map in (self._failed_rdns, self._failed_tls):
            for k in [k for k, ts in neg_map.items() if ts < cutoff]:
                neg_map.pop(k, None)
            if len(neg_map) > max_entries:
                ordered = sorted(neg_map.items(), key=lambda kv: kv[1])
                for k, _ in ordered[: len(neg_map) - max_entries]:
                    neg_map.pop(k, None)
