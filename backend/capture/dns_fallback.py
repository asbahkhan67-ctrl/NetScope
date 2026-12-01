"""
Cross-Platform DNS Fallback Resolver (OS DNS Cache + Async Reverse DNS PTR).
Ensures rich Layer 7 website names appear even without Npcap or Administrator privileges!
"""

from __future__ import annotations

import asyncio
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

from backend.config import get_platform_name
from backend.enrichment.geoip import is_local_or_private


@dataclass
class CachedDomain:
    domain: str
    cname_chain: list[str] = field(default_factory=list)
    source: str = "os_cache"
    updated_at: float = 0.0


class DnsFallbackResolver:
    """Harvests OS DNS client cache + performs non-blocking async PTR reverse lookups."""

    def __init__(self) -> None:
        self._cache: dict[str, CachedDomain] = {}
        self._pending_rdns: set[str] = set()
        self._failed_rdns: dict[str, float] = {}
        self._last_os_harvest = 0.0
        self._platform = get_platform_name()

    def harvest_windows_dns_cache(self) -> int:
        """Read `ipconfig /displaydns` (works unprivileged on Windows) to map IPs to exact domains."""
        if self._platform != "windows":
            return 0
        now = time.time()
        if (now - self._last_os_harvest) < 4.0:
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
                    # If current_name was itself a CNAME target, prefer the original queried hostname
                    roots = cname_aliases.get(current_name, [])
                    primary_domain = roots[0] if roots else current_name
                    chain = list(current_cnames)
                    if roots and current_name not in chain:
                        chain.append(current_name)
                    self._cache[ip_val] = CachedDomain(
                        domain=primary_domain,
                        cname_chain=chain[:6],
                        source="os_cache",
                        updated_at=now,
                    )
                    added += 1
        return added

    def schedule_rdns(self, ip: str, loop: asyncio.AbstractEventLoop) -> None:
        """Schedule a non-blocking PTR lookup if the IP is not yet resolved."""
        if not ip or is_local_or_private(ip):
            return
        if ip in self._cache or ip in self._pending_rdns:
            return
        now = time.time()
        last_fail = self._failed_rdns.get(ip, 0.0)
        if (now - last_fail) < 120.0:
            return
        if len(self._pending_rdns) > 32:
            return

        self._pending_rdns.add(ip)

        def _do_ptr() -> Optional[str]:
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                return host.strip().lower().rstrip(".")
            except Exception:
                return None

        async def _runner() -> None:
            try:
                host = await asyncio.wait_for(loop.run_in_executor(None, _do_ptr), timeout=2.5)
                if host and host != ip:
                    # Clean well-known Google 1e100 / AWS / Cloudfront PTRs cleanly while preserving real hostname
                    self._cache[ip] = CachedDomain(
                        domain=self._clean_ptr_hostname(host),
                        cname_chain=[host] if host != self._clean_ptr_hostname(host) else [],
                        source="rdns",
                        updated_at=time.time(),
                    )
                else:
                    self._failed_rdns[ip] = time.time()
            except Exception:
                self._failed_rdns[ip] = time.time()
            finally:
                self._pending_rdns.discard(ip)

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
        if h.endswith(".akamaitechnologies.com"):
            return "akamaitechnologies.com"
        if h.endswith(".fbcdn.net"):
            return "fbcdn.net"
        if h.endswith(".cdn.cloudflare.net") or h == "one.one.one.one":
            return "cloudflare.com"
        return h

    def lookup(self, ip: str) -> Optional[CachedDomain]:
        return self._cache.get(ip)
