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


def extract_tls_peer_cert_domains(ip: str, port: int = 443, timeout: float = 1.6) -> tuple[str, list[str]]:
    """
    Perform a lightweight TLS handshake (no SNI, read-only peer cert) and return
    (primary_domain, san_domains) from the server's X.509 certificate.
    Uses only Python stdlib (`ssl`) and never transmits user data.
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

    cn = ""
    for rdn in info.get("subject", ()):
        for k, v in rdn:
            if k == "commonName" and isinstance(v, str):
                cn = _normalize_cert_domain(v)
                if cn:
                    break

    sans: list[str] = []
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
        """Read `ipconfig /displaydns` when permitted; back off cleanly if elevation is required."""
        if self._platform != "windows" or self._os_cache_blocked:
            return 0
        now = time.time()
        if (now - self._last_os_harvest) < 5.0:
            return 0
        self._last_os_harvest = now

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
