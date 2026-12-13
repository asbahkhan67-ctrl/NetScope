"""Offline GeoIP (City + ASN) Lookup Engine supporting DB-IP Lite & MaxMind GeoLite2."""

from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import json
import math
import re
import shutil
import socket
import subprocess
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from backend.config import GEOIP_DIR, get_platform_name
from backend.models import HomeLocation

_ALLOWED_MAPS_HOSTS: set[str] = {
    "maps.app.goo.gl",
    "goo.gl",
    "maps.google.com",
    "www.google.com",
    "google.com",
}

_DECIMAL_PAIR_RE = re.compile(
    r"^\s*([+-]?\d{1,2}(?:\.\d+)?)\s*[,;\s]\s*([+-]?\d{1,3}(?:\.\d+)?)\s*$"
)
_DMS_RE = re.compile(
    r"""(\d{1,2})\s*[°d]\s*(\d{1,2})\s*['’m]\s*(\d{1,2}(?:\.\d+)?)\s*["”s]?\s*([NS])[\s,;]+"""
    r"""(\d{1,3})\s*[°d]\s*(\d{1,2})\s*['’m]\s*(\d{1,2}(?:\.\d+)?)\s*["”s]?\s*([EW])""",
    re.IGNORECASE,
)
_MAPS_URL_COORD_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"!3d([+-]?\d{1,2}\.\d+)!4d([+-]?\d{1,3}\.\d+)"),
    re.compile(r"@([+-]?\d{1,2}\.\d+),([+-]?\d{1,3}\.\d+)"),
    re.compile(r"[?&](?:q|ll|query|center|destination)=([+-]?\d{1,2}\.\d+)(?:%2C|,)([+-]?\d{1,3}\.\d+)", re.IGNORECASE),
    re.compile(r"geo:([+-]?\d{1,2}\.\d+),([+-]?\d{1,3}\.\d+)", re.IGNORECASE),
]

# Fallback country centroids so valid public IPs never render at Null Island (0, 0)
COUNTRY_CENTROIDS: dict[str, tuple[float, float]] = {
    "US": (39.8283, -98.5795),
    "GB": (51.5074, -0.1278),
    "DE": (50.1109, 8.6821),
    "FR": (48.8566, 2.3522),
    "NL": (52.3676, 4.9041),
    "SG": (1.3521, 103.8198),
    "JP": (35.6762, 139.6503),
    "IN": (19.0760, 72.8777),
    "PK": (33.6844, 73.0479),
    "AE": (25.2048, 55.2708),
    "IE": (53.3498, -6.2603),
    "SE": (59.3293, 18.0686),
    "CH": (47.3769, 8.5417),
    "CA": (43.6532, -79.3832),
    "AU": (-33.8688, 151.2093),
    "KR": (37.5665, 126.9780),
    "HK": (22.3193, 114.1694),
    "BR": (-23.5505, -46.6333),
    "IT": (45.4642, 9.1900),
    "ES": (40.4168, -3.7038),
    "PL": (52.2297, 21.0122),
    "FI": (60.1699, 24.9384),
    "CN": (31.2304, 121.4737),
    "TW": (25.0330, 121.5654),
    "TR": (41.0082, 28.9784),
    "SA": (24.7136, 46.6753),
    "QA": (25.2854, 51.5310),
    "OM": (23.5880, 58.3829),
    "MY": (3.1390, 101.6869),
    "ZA": (-26.2041, 28.0473),
    "RU": (55.7558, 37.6173),
}

# Well-known public anycast resolvers for cleaner labeling
KNOWN_ANYCAST_IPS: dict[str, dict[str, Any]] = {
    "1.1.1.1": {"city": "Global Edge (Cloudflare)", "country": "United States", "country_code": "US", "lat": 37.7749, "lng": -122.4194, "asn": 13335, "org": "Cloudflare, Inc."},
    "1.0.0.1": {"city": "Global Edge (Cloudflare)", "country": "United States", "country_code": "US", "lat": 37.7749, "lng": -122.4194, "asn": 13335, "org": "Cloudflare, Inc."},
    "8.8.8.8": {"city": "Mountain View (Google DNS)", "country": "United States", "country_code": "US", "lat": 37.4056, "lng": -122.0775, "asn": 15169, "org": "Google LLC"},
    "8.8.4.4": {"city": "Mountain View (Google DNS)", "country": "United States", "country_code": "US", "lat": 37.4056, "lng": -122.0775, "asn": 15169, "org": "Google LLC"},
    "9.9.9.9": {"city": "Zurich (Quad9 DNS)", "country": "Switzerland", "country_code": "CH", "lat": 47.3769, "lng": 8.5417, "asn": 19281, "org": "Quad9"},
}


_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_LOCAL_IPV6_PREFIXES_CACHE: tuple[float, list[ipaddress.IPv6Network]] = (0.0, [])


def _get_local_ipv6_subnets() -> list[ipaddress.IPv6Network]:
    """Return cached global /64 IPv6 subnets assigned to this host's local network interfaces."""
    global _LOCAL_IPV6_PREFIXES_CACHE
    import time

    now = time.time()
    if (now - _LOCAL_IPV6_PREFIXES_CACHE[0]) < 30.0:
        return _LOCAL_IPV6_PREFIXES_CACHE[1]

    nets: list[ipaddress.IPv6Network] = []
    try:
        import psutil
        import socket as _sock

        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == _sock.AF_INET6 and a.address:
                    raw = a.address.split("%")[0].strip()
                    try:
                        ip6 = ipaddress.IPv6Address(raw)
                        if not (ip6.is_loopback or ip6.is_link_local or ip6.is_private or ip6.is_multicast):
                            net = ipaddress.IPv6Network((ip6, 64), strict=False)
                            if net not in nets:
                                nets.append(net)
                    except ValueError:
                        continue
    except Exception:
        pass

    _LOCAL_IPV6_PREFIXES_CACHE = (now, nets)
    return nets


def is_local_ipv6_lan(ip_str: str) -> bool:
    """Return True if an IPv6 address belongs to this host's own on-link /64 LAN/Wi-Fi router subnet."""
    if not ip_str or ":" not in ip_str:
        return False
    try:
        ip6 = ipaddress.IPv6Address(ip_str.split("%")[0].strip())
        for net in _get_local_ipv6_subnets():
            if ip6 in net:
                return True
    except ValueError:
        pass
    return False


def is_local_or_private(ip_str: str) -> bool:
    """Return True for RFC1918, RFC6598 CGNAT, loopback, link-local, multicast, or unspecified IPs."""
    if not ip_str:
        return True
    try:
        clean = ip_str.split("%")[0].strip()
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
            return True
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Compute great-circle distance between two coordinates in kilometers."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a))), 1)


class GeoIPEnricher:
    """Offline MMDB City + ASN reader with fast LRU caching."""

    def __init__(self, geoip_dir: Path = GEOIP_DIR) -> None:
        self.geoip_dir = geoip_dir
        self._city_reader = None
        self._asn_reader = None
        self.city_loaded = False
        self.asn_loaded = False
        self._load_readers()

    def _find_mmdb(self, candidates: list[str]) -> Optional[Path]:
        for name in candidates:
            p = self.geoip_dir / name
            if p.exists() and p.stat().st_size > 100_000:
                return p
        return None

    def _load_readers(self) -> None:
        try:
            import geoip2.database
        except ImportError:
            return

        city_path = self._find_mmdb(["dbip-city-lite.mmdb", "GeoLite2-City.mmdb"])
        if city_path:
            try:
                self._city_reader = geoip2.database.Reader(str(city_path))
                self.city_loaded = True
            except Exception:
                self._city_reader = None

        asn_path = self._find_mmdb(["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb"])
        if asn_path:
            try:
                self._asn_reader = geoip2.database.Reader(str(asn_path))
                self.asn_loaded = True
            except Exception:
                self._asn_reader = None

    @lru_cache(maxsize=8192)
    def lookup(self, ip_str: str) -> dict[str, Any]:
        """Lookup offline City, Country, Coordinates, ASN, and Organization."""
        clean_ip = ip_str.split("%")[0].strip()
        if clean_ip in KNOWN_ANYCAST_IPS:
            return dict(KNOWN_ANYCAST_IPS[clean_ip])

        result: dict[str, Any] = {
            "city": "Unknown",
            "country": "Unknown",
            "country_code": "XX",
            "lat": None,
            "lng": None,
            "asn": 0,
            "org": "",
        }

        if is_local_or_private(clean_ip):
            result["city"] = "Local Network"
            result["country"] = "LAN"
            result["country_code"] = "LAN"
            return result

        if self._city_reader is not None:
            try:
                resp = self._city_reader.city(clean_ip)
                cc = (resp.country.iso_code or "XX").upper()
                country_name = resp.country.name or "Unknown"
                city_name = resp.city.name or (
                    resp.subdivisions.most_specific.name if resp.subdivisions else None
                ) or country_name
                lat = resp.location.latitude
                lng = resp.location.longitude
                if (lat is None or lng is None or (abs(lat) < 0.001 and abs(lng) < 0.001)) and cc in COUNTRY_CENTROIDS:
                    lat, lng = COUNTRY_CENTROIDS[cc]
                result["city"] = city_name or "Unknown"
                result["country"] = country_name
                result["country_code"] = cc
                result["lat"] = round(float(lat), 4) if lat is not None else None
                result["lng"] = round(float(lng), 4) if lng is not None else None
            except Exception:
                pass

        if self._asn_reader is not None:
            try:
                asn_resp = self._asn_reader.asn(clean_ip)
                result["asn"] = int(asn_resp.autonomous_system_number or 0)
                result["org"] = str(asn_resp.autonomous_system_organization or "")
            except Exception:
                pass

        return result

    def close(self) -> None:
        if self._city_reader is not None:
            try:
                self._city_reader.close()
            except Exception:
                pass
        if self._asn_reader is not None:
            try:
                self._asn_reader.close()
            except Exception:
                pass


# Offline curated global city gazetteer so worldwide location search & reverse geocoding work 100% offline too
WORLD_CITIES: list[dict[str, Any]] = [
    # Pakistan
    {"city": "Mianwali", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 32.5839, "lng": 71.5370},
    {"city": "Islamabad", "region": "ICT", "country": "Pakistan", "country_code": "PK", "lat": 33.6844, "lng": 73.0479},
    {"city": "Rawalpindi", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 33.5651, "lng": 73.0169},
    {"city": "Lahore", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 31.5204, "lng": 74.3587},
    {"city": "Karachi", "region": "Sindh", "country": "Pakistan", "country_code": "PK", "lat": 24.8607, "lng": 67.0011},
    {"city": "Faisalabad", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 31.4504, "lng": 73.1350},
    {"city": "Multan", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 30.1575, "lng": 71.5249},
    {"city": "Peshawar", "region": "KPK", "country": "Pakistan", "country_code": "PK", "lat": 34.0151, "lng": 71.5249},
    {"city": "Quetta", "region": "Balochistan", "country": "Pakistan", "country_code": "PK", "lat": 30.1798, "lng": 66.9750},
    {"city": "Sargodha", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 32.0836, "lng": 72.6711},
    {"city": "Gujranwala", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 32.1877, "lng": 74.1945},
    {"city": "Sialkot", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 32.4945, "lng": 74.5229},
    {"city": "Bahawalpur", "region": "Punjab", "country": "Pakistan", "country_code": "PK", "lat": 29.3956, "lng": 71.6836},
    {"city": "Abbottabad", "region": "KPK", "country": "Pakistan", "country_code": "PK", "lat": 34.1688, "lng": 73.2215},
    {"city": "Hyderabad", "region": "Sindh", "country": "Pakistan", "country_code": "PK", "lat": 25.3960, "lng": 68.3578},
    {"city": "Sukkur", "region": "Sindh", "country": "Pakistan", "country_code": "PK", "lat": 27.7052, "lng": 68.8574},
    {"city": "Gilgit", "region": "Gilgit-Baltistan", "country": "Pakistan", "country_code": "PK", "lat": 35.9208, "lng": 74.3144},
    {"city": "Gwadar", "region": "Balochistan", "country": "Pakistan", "country_code": "PK", "lat": 25.1264, "lng": 62.3225},
    # Middle East
    {"city": "Dubai", "region": "Dubai", "country": "United Arab Emirates", "country_code": "AE", "lat": 25.2048, "lng": 55.2708},
    {"city": "Abu Dhabi", "region": "Abu Dhabi", "country": "United Arab Emirates", "country_code": "AE", "lat": 24.4539, "lng": 54.3773},
    {"city": "Fujairah", "region": "Fujairah", "country": "United Arab Emirates", "country_code": "AE", "lat": 25.1288, "lng": 56.3265},
    {"city": "Manama", "region": "Capital", "country": "Bahrain", "country_code": "BH", "lat": 26.2285, "lng": 50.5860},
    {"city": "Doha", "region": "Ad Dawhah", "country": "Qatar", "country_code": "QA", "lat": 25.2854, "lng": 51.5310},
    {"city": "Riyadh", "region": "Riyadh", "country": "Saudi Arabia", "country_code": "SA", "lat": 24.7136, "lng": 46.6753},
    {"city": "Jeddah", "region": "Makkah", "country": "Saudi Arabia", "country_code": "SA", "lat": 21.4858, "lng": 39.1925},
    {"city": "Dammam", "region": "Eastern Province", "country": "Saudi Arabia", "country_code": "SA", "lat": 26.4207, "lng": 50.0888},
    {"city": "Muscat", "region": "Muscat", "country": "Oman", "country_code": "OM", "lat": 23.5880, "lng": 58.3829},
    {"city": "Kuwait City", "region": "Al Asimah", "country": "Kuwait", "country_code": "KW", "lat": 29.3759, "lng": 47.9774},
    {"city": "Amman", "region": "Amman", "country": "Jordan", "country_code": "JO", "lat": 31.9454, "lng": 35.9284},
    {"city": "Cairo", "region": "Cairo", "country": "Egypt", "country_code": "EG", "lat": 30.0444, "lng": 31.2357},
    {"city": "Istanbul", "region": "Istanbul", "country": "Turkey", "country_code": "TR", "lat": 41.0082, "lng": 28.9784},
    {"city": "Ankara", "region": "Ankara", "country": "Turkey", "country_code": "TR", "lat": 39.9334, "lng": 32.8597},
    # South & East Asia & Oceania
    {"city": "Mumbai", "region": "Maharashtra", "country": "India", "country_code": "IN", "lat": 19.0760, "lng": 72.8777},
    {"city": "New Delhi", "region": "Delhi", "country": "India", "country_code": "IN", "lat": 28.6139, "lng": 77.2090},
    {"city": "Bengaluru", "region": "Karnataka", "country": "India", "country_code": "IN", "lat": 12.9716, "lng": 77.5946},
    {"city": "Chennai", "region": "Tamil Nadu", "country": "India", "country_code": "IN", "lat": 13.0827, "lng": 80.2707},
    {"city": "Dhaka", "region": "Dhaka", "country": "Bangladesh", "country_code": "BD", "lat": 23.8103, "lng": 90.4125},
    {"city": "Colombo", "region": "Western", "country": "Sri Lanka", "country_code": "LK", "lat": 6.9271, "lng": 79.8612},
    {"city": "Singapore", "region": "Central", "country": "Singapore", "country_code": "SG", "lat": 1.3521, "lng": 103.8198},
    {"city": "Kuala Lumpur", "region": "KL", "country": "Malaysia", "country_code": "MY", "lat": 3.1390, "lng": 101.6869},
    {"city": "Bangkok", "region": "Bangkok", "country": "Thailand", "country_code": "TH", "lat": 13.7563, "lng": 100.5018},
    {"city": "Jakarta", "region": "Jakarta", "country": "Indonesia", "country_code": "ID", "lat": -6.2088, "lng": 106.8456},
    {"city": "Hong Kong", "region": "Hong Kong", "country": "Hong Kong", "country_code": "HK", "lat": 22.3193, "lng": 114.1694},
    {"city": "Shanghai", "region": "Shanghai", "country": "China", "country_code": "CN", "lat": 31.2304, "lng": 121.4737},
    {"city": "Beijing", "region": "Beijing", "country": "China", "country_code": "CN", "lat": 39.9042, "lng": 116.4074},
    {"city": "Taipei", "region": "Taipei", "country": "Taiwan", "country_code": "TW", "lat": 25.0330, "lng": 121.5654},
    {"city": "Tokyo", "region": "Tokyo", "country": "Japan", "country_code": "JP", "lat": 35.6762, "lng": 139.6503},
    {"city": "Osaka", "region": "Osaka", "country": "Japan", "country_code": "JP", "lat": 34.6937, "lng": 135.5023},
    {"city": "Seoul", "region": "Seoul", "country": "South Korea", "country_code": "KR", "lat": 37.5665, "lng": 126.9780},
    {"city": "Sydney", "region": "NSW", "country": "Australia", "country_code": "AU", "lat": -33.8688, "lng": 151.2093},
    {"city": "Melbourne", "region": "VIC", "country": "Australia", "country_code": "AU", "lat": -37.8136, "lng": 144.9631},
    {"city": "Perth", "region": "WA", "country": "Australia", "country_code": "AU", "lat": -31.9505, "lng": 115.8605},
    {"city": "Auckland", "region": "Auckland", "country": "New Zealand", "country_code": "NZ", "lat": -36.8485, "lng": 174.7633},
    # Europe
    {"city": "London", "region": "England", "country": "United Kingdom", "country_code": "GB", "lat": 51.5074, "lng": -0.1278},
    {"city": "Manchester", "region": "England", "country": "United Kingdom", "country_code": "GB", "lat": 53.4808, "lng": -2.2426},
    {"city": "Dublin", "region": "Leinster", "country": "Ireland", "country_code": "IE", "lat": 53.3498, "lng": -6.2603},
    {"city": "Frankfurt", "region": "Hesse", "country": "Germany", "country_code": "DE", "lat": 50.1109, "lng": 8.6821},
    {"city": "Berlin", "region": "Berlin", "country": "Germany", "country_code": "DE", "lat": 52.5200, "lng": 13.4050},
    {"city": "Munich", "region": "Bavaria", "country": "Germany", "country_code": "DE", "lat": 48.1351, "lng": 11.5820},
    {"city": "Amsterdam", "region": "North Holland", "country": "Netherlands", "country_code": "NL", "lat": 52.3676, "lng": 4.9041},
    {"city": "Paris", "region": "Ile-de-France", "country": "France", "country_code": "FR", "lat": 48.8566, "lng": 2.3522},
    {"city": "Marseille", "region": "PACA", "country": "France", "country_code": "FR", "lat": 43.2965, "lng": 5.3698},
    {"city": "Madrid", "region": "Madrid", "country": "Spain", "country_code": "ES", "lat": 40.4168, "lng": -3.7038},
    {"city": "Lisbon", "region": "Lisbon", "country": "Portugal", "country_code": "PT", "lat": 38.7223, "lng": -9.1393},
    {"city": "Milan", "region": "Lombardy", "country": "Italy", "country_code": "IT", "lat": 45.4642, "lng": 9.1900},
    {"city": "Rome", "region": "Lazio", "country": "Italy", "country_code": "IT", "lat": 41.9028, "lng": 12.4964},
    {"city": "Zurich", "region": "Zurich", "country": "Switzerland", "country_code": "CH", "lat": 47.3769, "lng": 8.5417},
    {"city": "Vienna", "region": "Vienna", "country": "Austria", "country_code": "AT", "lat": 48.2082, "lng": 16.3738},
    {"city": "Stockholm", "region": "Stockholm", "country": "Sweden", "country_code": "SE", "lat": 59.3293, "lng": 18.0686},
    {"city": "Oslo", "region": "Oslo", "country": "Norway", "country_code": "NO", "lat": 59.9139, "lng": 10.7522},
    {"city": "Helsinki", "region": "Uusimaa", "country": "Finland", "country_code": "FI", "lat": 60.1699, "lng": 24.9384},
    {"city": "Warsaw", "region": "Masovia", "country": "Poland", "country_code": "PL", "lat": 52.2297, "lng": 21.0122},
    {"city": "Athens", "region": "Attica", "country": "Greece", "country_code": "GR", "lat": 37.9838, "lng": 23.7275},
    {"city": "Moscow", "region": "Moscow", "country": "Russia", "country_code": "RU", "lat": 55.7558, "lng": 37.6173},
    # Americas & Africa
    {"city": "New York", "region": "New York", "country": "United States", "country_code": "US", "lat": 40.7128, "lng": -74.0060},
    {"city": "Ashburn", "region": "Virginia", "country": "United States", "country_code": "US", "lat": 39.0438, "lng": -77.4874},
    {"city": "San Francisco", "region": "California", "country": "United States", "country_code": "US", "lat": 37.7749, "lng": -122.4194},
    {"city": "Los Angeles", "region": "California", "country": "United States", "country_code": "US", "lat": 34.0522, "lng": -118.2437},
    {"city": "Seattle", "region": "Washington", "country": "United States", "country_code": "US", "lat": 47.6062, "lng": -122.3321},
    {"city": "Chicago", "region": "Illinois", "country": "United States", "country_code": "US", "lat": 41.8781, "lng": -87.6298},
    {"city": "Dallas", "region": "Texas", "country": "United States", "country_code": "US", "lat": 32.7767, "lng": -96.7970},
    {"city": "Miami", "region": "Florida", "country": "United States", "country_code": "US", "lat": 25.7617, "lng": -80.1918},
    {"city": "Toronto", "region": "Ontario", "country": "Canada", "country_code": "CA", "lat": 43.6532, "lng": -79.3832},
    {"city": "Montreal", "region": "Quebec", "country": "Canada", "country_code": "CA", "lat": 45.5017, "lng": -73.5673},
    {"city": "Vancouver", "region": "BC", "country": "Canada", "country_code": "CA", "lat": 49.2827, "lng": -123.1207},
    {"city": "Mexico City", "region": "CDMX", "country": "Mexico", "country_code": "MX", "lat": 19.4326, "lng": -99.1332},
    {"city": "Sao Paulo", "region": "SP", "country": "Brazil", "country_code": "BR", "lat": -23.5505, "lng": -46.6333},
    {"city": "Buenos Aires", "region": "BA", "country": "Argentina", "country_code": "AR", "lat": -34.6037, "lng": -58.3816},
    {"city": "Johannesburg", "region": "Gauteng", "country": "South Africa", "country_code": "ZA", "lat": -26.2041, "lng": 28.0473},
    {"city": "Cape Town", "region": "Western Cape", "country": "South Africa", "country_code": "ZA", "lat": -33.9249, "lng": 18.4241},
    {"city": "Lagos", "region": "Lagos", "country": "Nigeria", "country_code": "NG", "lat": 6.5244, "lng": 3.3792},
    {"city": "Nairobi", "region": "Nairobi", "country": "Kenya", "country_code": "KE", "lat": -1.2921, "lng": 36.8219},
    {"city": "Casablanca", "region": "Casablanca", "country": "Morocco", "country_code": "MA", "lat": 33.5731, "lng": -7.5898},
]


def parse_location_string(text: str) -> Optional[tuple[float, float, str]]:
    """
    Parse exact coordinates from:
      - Decimal pairs: `32.583912, 71.537044`
      - DMS format: `32°35'02.1"N 71°32'13.4"E`
      - Google Maps / geo: URLs (`@lat,lng`, `?q=lat,lng`, `!3dlat!4dlng`, `ll=lat,lng`, `geo:lat,lng`)
    Returns `(lat, lng, source_hint)` or None.
    """
    raw = (text or "").strip()
    if not raw:
        return None

    m_dec = _DECIMAL_PAIR_RE.match(raw)
    if m_dec:
        lat, lng = float(m_dec.group(1)), float(m_dec.group(2))
        if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
            return (round(lat, 5), round(lng, 5), "Coordinates")

    m_dms = _DMS_RE.search(raw)
    if m_dms:
        lat = float(m_dms.group(1)) + float(m_dms.group(2)) / 60.0 + float(m_dms.group(3)) / 3600.0
        if m_dms.group(4).upper() == "S":
            lat = -lat
        lng = float(m_dms.group(5)) + float(m_dms.group(6)) / 60.0 + float(m_dms.group(7)) / 3600.0
        if m_dms.group(8).upper() == "W":
            lng = -lng
        if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
            return (round(lat, 5), round(lng, 5), "DMS Coordinates")

    for pat in _MAPS_URL_COORD_PATTERNS:
        m = pat.search(raw)
        if m:
            lat, lng = float(m.group(1)), float(m.group(2))
            if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
                return (round(lat, 5), round(lng, 5), "Google Maps Link")
    return None


async def resolve_maps_short_url(text: str) -> Optional[tuple[float, float, str]]:
    """Resolve an allowlisted Google Maps share link (`maps.app.goo.gl` / `goo.gl/maps`) to exact coordinates."""
    raw = (text or "").strip()
    direct = parse_location_string(raw)
    if direct:
        return direct
    if not raw.lower().startswith(("http://", "https://")):
        return None
    try:
        parsed_url = urlparse(raw)
        host = (parsed_url.hostname or "").lower()
        if host not in _ALLOWED_MAPS_HOSTS:
            return None
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
            resp = await client.get(raw, headers={"User-Agent": "Mozilla/5.0 NetScope/1.0"})
            hit = parse_location_string(str(resp.url))
            if hit:
                return (hit[0], hit[1], "Google Maps Share Link")
            # Some maps.app.goo.gl pages embed coordinates inside meta/canonical tags
            hit_body = parse_location_string(resp.text[:16000])
            if hit_body:
                return (hit_body[0], hit_body[1], "Google Maps Share Link")
    except Exception:
        pass
    return None


async def geocode_search(query: str, limit: int = 8) -> list[dict[str, Any]]:
    """
    Search ANY street, neighborhood, campus, landmark, city, pasted coordinate, or Google Maps share link:
      0. Direct coordinates / DMS / Google Maps share link (`maps.app.goo.gl`, `@lat,lng`, `?q=lat,lng`)
      1. OpenStreetMap Nominatim (street-level / neighborhood / campus / landmark accuracy)
      2. Open-Meteo Geocoding API (fast global city fallback)
      3. Curated offline global city gazetteer
    """
    q = (query or "").strip()
    if len(q) < 2:
        return WORLD_CITIES[:limit]

    # 0. Direct coordinates or pasted Google Maps URL
    direct_coords = await resolve_maps_short_url(q)
    if direct_coords:
        lat, lng, src_hint = direct_coords
        rev = await reverse_geocode(lat, lng)
        return [{
            "city": rev.get("city") or f"Pinned ({lat:.4f}, {lng:.4f})",
            "region": f"{src_hint} ({lat:.5f}, {lng:.5f})",
            "country": rev.get("country") or "Unknown",
            "country_code": rev.get("country_code") or "XX",
            "lat": round(lat, 5),
            "lng": round(lng, 5),
            "source_hint": src_hint,
        }]

    results: list[dict[str, Any]] = []
    seen_coords: set[tuple[float, float]] = set()

    # 1. OpenStreetMap Nominatim (supports streets, sectors, universities, towns, postal codes!)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                "https://nominatim.openstreetmap.org/search",
                params={
                    "q": q,
                    "format": "jsonv2",
                    "addressdetails": "1",
                    "limit": str(min(limit, 8)),
                    "accept-language": "en",
                },
                headers={"User-Agent": "NetScope-Desktop/1.0 (Computer Networks Visualizer)"},
            )
            if resp.status_code == 200:
                for item in resp.json() or []:
                    if item.get("lat") is None or item.get("lon") is None:
                        continue
                    lat = round(float(item["lat"]), 5)
                    lng = round(float(item["lon"]), 5)
                    ck = (round(lat, 3), round(lng, 3))
                    if ck in seen_coords:
                        continue
                    seen_coords.add(ck)
                    addr = item.get("address") or {}
                    city = (
                        item.get("name")
                        or addr.get("suburb")
                        or addr.get("neighbourhood")
                        or addr.get("city")
                        or addr.get("town")
                        or addr.get("village")
                        or addr.get("county")
                        or q
                    )
                    region_parts = [
                        p
                        for p in (
                            addr.get("road") if addr.get("road") != city else "",
                            addr.get("city") or addr.get("town") or addr.get("county") or "",
                            addr.get("state") or "",
                        )
                        if p and p != city
                    ]
                    results.append({
                        "city": str(city),
                        "region": ", ".join(dict.fromkeys(region_parts))[:80],
                        "country": str(addr.get("country") or "Unknown"),
                        "country_code": str(addr.get("country_code") or "XX").upper(),
                        "lat": lat,
                        "lng": lng,
                    })
    except Exception:
        pass

    # 2. Open-Meteo city geocoder supplement/fallback
    if len(results) < limit:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "https://geocoding-api.open-meteo.com/v1/search",
                    params={"name": q, "count": limit, "language": "en", "format": "json"},
                    headers={"User-Agent": "NetScope/1.0"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    for item in data.get("results") or []:
                        if item.get("latitude") is None or item.get("longitude") is None:
                            continue
                        lat = round(float(item["latitude"]), 5)
                        lng = round(float(item["longitude"]), 5)
                        ck = (round(lat, 3), round(lng, 3))
                        if ck in seen_coords:
                            continue
                        seen_coords.add(ck)
                        results.append({
                            "city": str(item.get("name") or q),
                            "region": str(item.get("admin1") or ""),
                            "country": str(item.get("country") or "Unknown"),
                            "country_code": str(item.get("country_code") or "XX").upper(),
                            "lat": lat,
                            "lng": lng,
                        })
        except Exception:
            pass

    if results:
        return results[:limit]

    # 3. Offline fallback search across curated global cities
    ql = q.lower()
    offline_hits = [
        c for c in WORLD_CITIES
        if ql in c["city"].lower() or ql in c["country"].lower() or ql in c["region"].lower()
    ]
    return offline_hits[:limit]


async def reverse_geocode(lat: float, lng: float) -> dict[str, Any]:
    """
    Reverse-geocode ANY clicked point on the 3D globe into Neighborhood/City, Country, and Country Code.
    Tries OpenStreetMap Nominatim with graceful offline nearest-city fallback.
    """
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                "https://nominatim.openstreetmap.org/reverse",
                params={"lat": round(lat, 5), "lon": round(lng, 5), "format": "jsonv2", "accept-language": "en"},
                headers={"User-Agent": "NetScope-Desktop/1.0 (Computer Networks Visualizer)"},
            )
            if resp.status_code == 200:
                data = resp.json()
                addr = data.get("address") or {}
                city = (
                    addr.get("city")
                    or addr.get("town")
                    or addr.get("village")
                    or addr.get("municipality")
                    or addr.get("suburb")
                    or addr.get("county")
                    or addr.get("state")
                    or data.get("name")
                    or ""
                )
                country = str(addr.get("country") or "")
                cc = str(addr.get("country_code") or "").upper()
                if city or country:
                    return {
                        "city": str(city or country),
                        "country": country or "International Waters",
                        "country_code": cc or "XX",
                        "lat": round(float(lat), 5),
                        "lng": round(float(lng), 5),
                    }
    except Exception:
        pass

    # Offline fallback: find nearest known city within 280 km, otherwise format custom coordinates
    nearest = min(WORLD_CITIES, key=lambda c: haversine_km(lat, lng, c["lat"], c["lng"]))
    dist = haversine_km(lat, lng, nearest["lat"], nearest["lng"])
    if dist <= 280.0:
        return {
            "city": f"Near {nearest['city']}" if dist > 35.0 else nearest["city"],
            "country": nearest["country"],
            "country_code": nearest["country_code"],
            "lat": round(float(lat), 5),
            "lng": round(float(lng), 5),
        }
    return {
        "city": f"Custom ({lat:.2f}°, {lng:.2f}°)",
        "country": "Selected Point",
        "country_code": "XX",
        "lat": round(float(lat), 5),
        "lng": round(float(lng), 5),
    }


async def detect_home_location(
    current: HomeLocation, geoip: GeoIPEnricher, force: bool = False
) -> HomeLocation:
    """
    Privacy-safe multi-provider internet origin detector.
    Only queries our own public IP & Cloudflare edge PoP (never transmits connection data).
    Cross-checks ipwho.is, ip-api.com, 1.1.1.1/cdn-cgi/trace, and offline DB-IP fallback.
    """
    if not force and not current.auto_detect:
        return current

    from backend.enrichment.anycast import is_satellite_asn_or_org, probe_cloudflare_edge

    cf_trace = await probe_cloudflare_edge()
    cf_colo = cf_trace.get("colo", "").upper()

    detected: Optional[dict[str, Any]] = None
    try:
        async with httpx.AsyncClient(timeout=5.5) as client:
            # Provider 1: ipwho.is (HTTPS, supports IPv4 & IPv6, returns ISP + ASN)
            try:
                resp = await client.get("https://ipwho.is/", headers={"User-Agent": "NetScope/1.0"})
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("success", True) and data.get("latitude") is not None:
                        conn = data.get("connection") or {}
                        detected = {
                            "city": str(data.get("city") or ""),
                            "country": str(data.get("country") or ""),
                            "country_code": str(data.get("country_code") or "").upper(),
                            "lat": round(float(data["latitude"]), 4),
                            "lng": round(float(data["longitude"]), 4),
                            "public_ip": str(data.get("ip") or cf_trace.get("ip") or ""),
                            "isp": str(conn.get("isp") or conn.get("org") or ""),
                            "asn": int(conn.get("asn") or 0),
                        }
            except Exception:
                pass

            # Provider 2: ipapi.co (HTTPS-only ISP/City geolocation fallback — never cleartext HTTP)
            if detected is None:
                try:
                    resp2 = await client.get(
                        "https://ipapi.co/json/",
                        headers={"User-Agent": "NetScope/1.0"},
                    )
                    if resp2.status_code == 200:
                        d2 = resp2.json()
                        if not d2.get("error") and d2.get("latitude") is not None and d2.get("longitude") is not None:
                            as_str = str(d2.get("asn") or "")
                            asn_num = 0
                            if as_str.upper().startswith("AS"):
                                try:
                                    asn_num = int(as_str[2:])
                                except Exception:
                                    asn_num = 0
                            detected = {
                                "city": str(d2.get("city") or ""),
                                "country": str(d2.get("country_name") or ""),
                                "country_code": str(d2.get("country_code") or "").upper(),
                                "lat": round(float(d2["latitude"]), 4),
                                "lng": round(float(d2["longitude"]), 4),
                                "public_ip": str(d2.get("ip") or cf_trace.get("ip") or ""),
                                "isp": str(d2.get("org") or ""),
                                "asn": asn_num,
                            }
                except Exception:
                    pass
    except Exception:
        pass

    # Provider 3: Offline DB-IP lookup on our own public IP from 1.1.1.1/cdn-cgi/trace
    if detected is None and cf_trace.get("ip"):
        local_hit = geoip.lookup(cf_trace["ip"])
        if local_hit.get("lat") is not None and local_hit.get("lng") is not None:
            detected = {
                "city": str(local_hit.get("city") or current.city),
                "country": str(local_hit.get("country") or current.country),
                "country_code": str(local_hit.get("country_code") or current.country_code).upper(),
                "lat": round(float(local_hit["lat"]), 4),
                "lng": round(float(local_hit["lng"]), 4),
                "public_ip": cf_trace["ip"],
                "isp": str(local_hit.get("org") or ""),
                "asn": int(local_hit.get("asn") or 0),
            }

    if detected:
        isp_name = detected.get("isp") or ""
        asn_val = int(detected.get("asn") or 0)
        if (not asn_val or not isp_name) and detected.get("public_ip"):
            local_meta = geoip.lookup(detected["public_ip"])
            asn_val = asn_val or int(local_meta.get("asn") or 0)
            isp_name = isp_name or str(local_meta.get("org") or "")

        return HomeLocation(
            city=detected["city"] or current.city,
            country=detected["country"] or current.country,
            country_code=detected["country_code"] or current.country_code,
            lat=detected["lat"],
            lng=detected["lng"],
            public_ip=detected["public_ip"] or current.public_ip,
            auto_detect=True,
            isp=isp_name,
            asn=asn_val,
            cf_colo=cf_colo or current.cf_colo,
            is_satellite_isp=is_satellite_asn_or_org(asn_val, isp_name),
            detected_method="ip_auto",
        )

    # Even if IP geo endpoints failed, keep fresh Cloudflare colo if detected
    if cf_colo and cf_colo != current.cf_colo:
        return current.model_copy(update={"cf_colo": cf_colo})
    return current


def is_randomized_mac(bssid: str) -> bool:
    """
    Return True if the MAC address has the IEEE 802 locally-administered bit set (bit 1 of octet 0),
    which identifies randomized mobile hotspots / private MACs that cannot be geolocated reliably.
    """
    clean = (bssid or "").strip().replace("-", ":")
    parts = clean.split(":")
    if len(parts) != 6:
        return True
    try:
        first_octet = int(parts[0], 16)
        if first_octet == 0 and all(int(p, 16) == 0 for p in parts):
            return True
        return bool(first_octet & 0x02)
    except ValueError:
        return True


def parse_netsh_wifi_output(text: str) -> list[dict[str, Any]]:
    """Parse `netsh wlan show networks mode=bssid` output into [{macAddress, signalStrength, channel}]."""
    aps: list[dict[str, Any]] = []
    cur_mac = ""
    cur_sig = -70
    cur_chan = 0
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        m_mac = re.search(r"BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line, re.IGNORECASE)
        if m_mac:
            if cur_mac:
                aps.append({"macAddress": cur_mac, "signalStrength": cur_sig, "channel": cur_chan})
            cur_mac = m_mac.group(1).lower()
            cur_sig = -70
            cur_chan = 0
            continue
        if cur_mac:
            m_sig = re.search(r"(\d{1,3})\s*%", line)
            if m_sig and ("signal" in line.lower() or "%" in line):
                pct = max(0, min(100, int(m_sig.group(1))))
                cur_sig = int(round((pct / 2.0) - 100.0))
            m_ch = re.search(r"(?:channel|kanal|canal)\s*:\s*(\d{1,3})", line, re.IGNORECASE)
            if m_ch:
                cur_chan = int(m_ch.group(1))
    if cur_mac:
        aps.append({"macAddress": cur_mac, "signalStrength": cur_sig, "channel": cur_chan})
    return aps


def parse_nmcli_wifi_output(text: str) -> list[dict[str, Any]]:
    """Parse `nmcli -t -f BSSID,SIGNAL,FREQ dev wifi list` output."""
    aps: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        # nmcli escapes colons in BSSID as `\:`
        unesc = line.replace(r"\:", "|")
        parts = unesc.split(":")
        if len(parts) < 2:
            continue
        mac = parts[0].replace("|", ":").strip().lower()
        if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
            continue
        try:
            pct = max(0, min(100, int(parts[1].strip())))
            sig_dbm = int(round((pct / 2.0) - 100.0))
        except ValueError:
            sig_dbm = -70
        aps.append({"macAddress": mac, "signalStrength": sig_dbm})
    return aps


def parse_iw_scan_output(text: str) -> list[dict[str, Any]]:
    """Parse `iw dev <iface> scan` output into [{macAddress, signalStrength}]."""
    aps: list[dict[str, Any]] = []
    cur_mac = ""
    cur_sig = -70
    for line in (text or "").splitlines():
        m_bss = re.match(r"^BSS\s+([0-9a-fA-F:]{17})", line.strip())
        if m_bss:
            if cur_mac:
                aps.append({"macAddress": cur_mac, "signalStrength": cur_sig})
            cur_mac = m_bss.group(1).lower()
            cur_sig = -70
            continue
        if cur_mac:
            m_sig = re.search(r"signal:\s*([+-]?\d+(?:\.\d+)?)\s*dBm", line, re.IGNORECASE)
            if m_sig:
                cur_sig = int(round(float(m_sig.group(1))))
    if cur_mac:
        aps.append({"macAddress": cur_mac, "signalStrength": cur_sig})
    return aps


def _scan_windows_wlanapi() -> list[dict[str, Any]]:
    """Trigger an active non-Admin Wi-Fi scan via Win32 wlanapi.dll and collect nearby BSSIDs."""
    try:
        wlan = ctypes.WinDLL("wlanapi.dll")

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", _GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_uint32),
            ]

        class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
            _fields_ = [
                ("dwNumberOfItems", ctypes.c_uint32),
                ("dwIndex", ctypes.c_uint32),
                ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1),
            ]

        class _DOT11_SSID(ctypes.Structure):
            _fields_ = [
                ("uSSIDLength", ctypes.c_uint32),
                ("ucSSID", ctypes.c_ubyte * 32),
            ]

        class _WLAN_BSS_ENTRY(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", _DOT11_SSID),
                ("uPhyId", ctypes.c_uint32),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11BssType", ctypes.c_uint32),
                ("dot11BssPhyType", ctypes.c_uint32),
                ("lRssi", ctypes.c_int32),
                ("uLinkQuality", ctypes.c_uint32),
                ("bInRegDomain", ctypes.c_int32),
                ("usBeaconPeriod", ctypes.c_uint16),
                ("ullTimestamp", ctypes.c_uint64),
                ("ullHostTimestamp", ctypes.c_uint64),
                ("usCapabilityInformation", ctypes.c_uint16),
                ("ulChCenterFrequency", ctypes.c_uint32),
                ("wlanRateSet", ctypes.c_ubyte * 256),
                ("ulIeOffset", ctypes.c_uint32),
                ("ulIeSize", ctypes.c_uint32),
            ]

        class _WLAN_BSS_LIST(ctypes.Structure):
            _fields_ = [
                ("dwTotalSize", ctypes.c_uint32),
                ("dwNumberOfItems", ctypes.c_uint32),
                ("wlanBssEntries", _WLAN_BSS_ENTRY * 1),
            ]

        neg_ver = ctypes.c_uint32(0)
        handle = ctypes.c_void_p()
        if wlan.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(handle)) != 0:
            return []

        aps: list[dict[str, Any]] = []
        seen: set[str] = set()
        if_list_ptr = ctypes.c_void_p()
        try:
            if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(if_list_ptr)) != 0 or not if_list_ptr.value:
                return []
            if_list = ctypes.cast(if_list_ptr, ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)).contents
            n_if = min(int(if_list.dwNumberOfItems), 8)
            base_if_addr = ctypes.addressof(if_list.InterfaceInfo)
            guids = []
            for idx in range(n_if):
                info = _WLAN_INTERFACE_INFO.from_address(base_if_addr + idx * ctypes.sizeof(_WLAN_INTERFACE_INFO))
                guids.append(info.InterfaceGuid)
                try:
                    wlan.WlanScan(handle, ctypes.byref(info.InterfaceGuid), None, None, None)
                except Exception:
                    pass
            if guids:
                time.sleep(1.5)
            for guid in guids:
                bss_ptr = ctypes.c_void_p()
                rc = wlan.WlanGetNetworkBssList(
                    handle, ctypes.byref(guid), None, 3, False, None, ctypes.byref(bss_ptr)
                )
                if rc != 0 or not bss_ptr.value:
                    continue
                try:
                    bss_list = ctypes.cast(bss_ptr, ctypes.POINTER(_WLAN_BSS_LIST)).contents
                    n_bss = min(int(bss_list.dwNumberOfItems), 64)
                    base_bss = ctypes.addressof(bss_list.wlanBssEntries)
                    entry_size = ctypes.sizeof(_WLAN_BSS_ENTRY)
                    for i in range(n_bss):
                        ent = _WLAN_BSS_ENTRY.from_address(base_bss + i * entry_size)
                        mac = ":".join(f"{b:02x}" for b in ent.dot11Bssid)
                        if mac in seen or mac == "00:00:00:00:00:00":
                            continue
                        seen.add(mac)
                        aps.append({
                            "macAddress": mac,
                            "signalStrength": int(ent.lRssi),
                        })
                finally:
                    wlan.WlanFreeMemory(bss_ptr)
        finally:
            if if_list_ptr.value:
                wlan.WlanFreeMemory(if_list_ptr)
            wlan.WlanCloseHandle(handle, None)
        return aps
    except Exception:
        return []


def scan_wifi_bssids() -> list[dict[str, Any]]:
    """Cross-platform zero-Admin active Wi-Fi BSSID scanner (Windows wlanapi/netsh, Linux nmcli/iw)."""
    plat = get_platform_name()
    if plat == "windows":
        aps = _scan_windows_wlanapi()
        if aps:
            return aps
        try:
            proc = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True,
                text=True,
                timeout=4.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            return parse_netsh_wifi_output(proc.stdout)
        except Exception:
            return []
    if plat == "linux":
        if shutil.which("nmcli"):
            try:
                proc = subprocess.run(
                    ["nmcli", "-t", "-f", "BSSID,SIGNAL,FREQ", "dev", "wifi", "list", "--rescan", "yes"],
                    capture_output=True,
                    text=True,
                    timeout=6.0,
                )
                aps = parse_nmcli_wifi_output(proc.stdout)
                if aps:
                    return aps
            except Exception:
                pass
        if shutil.which("iw"):
            try:
                dev_proc = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=3.0)
                m = re.search(r"Interface\s+(\S+)", dev_proc.stdout)
                if m:
                    scan_proc = subprocess.run(
                        ["iw", "dev", m.group(1), "scan"], capture_output=True, text=True, timeout=6.0
                    )
                    return parse_iw_scan_output(scan_proc.stdout)
            except Exception:
                pass
    return []


async def geolocate_via_wifi_bssids(
    aps: list[dict[str, Any]],
    google_api_key: str = "",
) -> Optional[dict[str, Any]]:
    """
    Triangulate exact street-level coordinates from nearby non-randomized Wi-Fi BSSIDs.
      1. Optional user-supplied Google Geolocation API key (exact Google Maps Wi-Fi database)
      2. Free zero-key BeaconDB (`https://api.beacondb.net/v1/geolocate`, `considerIp: false`)
    Rejects coarse fixes (> 5000 m) and never falls back to IP geolocation.
    """
    fixed_aps = [
        {"macAddress": ap["macAddress"], "signalStrength": int(ap.get("signalStrength", -70))}
        for ap in aps
        if ap.get("macAddress") and not is_randomized_mac(str(ap["macAddress"]))
    ]
    if len(fixed_aps) < 2 and not (google_api_key.strip() and len(fixed_aps) >= 1):
        return None

    payload = {"considerIp": False, "wifiAccessPoints": fixed_aps[:25]}
    endpoints: list[tuple[str, str]] = []
    if google_api_key.strip():
        endpoints.append((
            f"https://www.googleapis.com/geolocation/v1/geolocate?key={google_api_key.strip()}",
            "Google Wi-Fi Positioning",
        ))
    endpoints.append(("https://api.beacondb.net/v1/geolocate", "BeaconDB Wi-Fi"))

    try:
        async with httpx.AsyncClient(timeout=5.5) as client:
            for url, label in endpoints:
                try:
                    resp = await client.post(
                        url,
                        json=payload,
                        headers={"User-Agent": "NetScope/1.0 (Desktop Network Visualizer)"},
                    )
                    if resp.status_code != 200:
                        continue
                    data = resp.json()
                    loc = data.get("location") or {}
                    lat = loc.get("lat")
                    lng = loc.get("lng")
                    acc = float(data.get("accuracy") or 999999.0)
                    if (
                        lat is not None
                        and lng is not None
                        and -90.0 <= float(lat) <= 90.0
                        and -180.0 <= float(lng) <= 180.0
                        and acc <= 5000.0
                    ):
                        return {
                            "lat": round(float(lat), 5),
                            "lng": round(float(lng), 5),
                            "accuracy_m": round(acc, 1),
                            "source": label,
                            "method": "wifi_bssid",
                            "ap_count": len(fixed_aps),
                        }
                except Exception:
                    continue
    except Exception:
        pass
    return None


def parse_gpsd_tpv_line(line: str) -> Optional[dict[str, Any]]:
    """Parse a gpsd JSON TPV (Time-Position-Velocity) message into a high-accuracy GPS fix."""
    try:
        obj = json.loads(line)
        if obj.get("class") != "TPV":
            return None
        mode = int(obj.get("mode") or 0)
        if mode < 2:
            return None
        lat = float(obj["lat"])
        lng = float(obj["lon"])
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
            return None
        epx = float(obj.get("epx") or 0.0)
        epy = float(obj.get("epy") or 0.0)
        acc = round(max(5.0, math.hypot(epx, epy)), 1) if (epx > 0 or epy > 0) else 15.0
        return {"lat": round(lat, 5), "lng": round(lng, 5), "accuracy_m": acc, "source": "Linux gpsd GNSS", "os_status": "ready"}
    except Exception:
        return None


def _probe_linux_gpsd(timeout_sec: float = 1.8) -> Optional[dict[str, Any]]:
    """Query local Linux gpsd daemon (127.0.0.1:2947) if running (pure stdlib socket)."""
    try:
        with socket.create_connection(("127.0.0.1", 2947), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            sock.sendall(b'?WATCH={"enable":true,"json":true};\n')
            buf = b""
            deadline = time.time() + timeout_sec
            while time.time() < deadline:
                chunk = sock.recv(2048)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    fix = parse_gpsd_tpv_line(raw_line.decode("utf-8", errors="ignore"))
                    if fix:
                        return fix
    except Exception:
        pass
    return None


def parse_geoclue_output(text: str) -> Optional[dict[str, Any]]:
    """Parse GeoClue2 `where-am-i` or gdbus output containing Latitude/Longitude/Accuracy."""
    m_lat = re.search(r"Latitude:\s*([+-]?\d+(?:\.\d+)?)", text, re.IGNORECASE)
    m_lng = re.search(r"Longitude:\s*([+-]?\d+(?:\.\d+)?)", text, re.IGNORECASE)
    if not (m_lat and m_lng):
        return None
    lat, lng = float(m_lat.group(1)), float(m_lng.group(1))
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        return None
    m_acc = re.search(r"Accuracy:\s*(\d+(?:\.\d+)?)\s*(km|m)?", text, re.IGNORECASE)
    acc = 100.0
    if m_acc:
        acc = float(m_acc.group(1))
        if (m_acc.group(2) or "").lower() == "km":
            acc *= 1000.0
    return {
        "lat": round(lat, 5),
        "lng": round(lng, 5),
        "accuracy_m": round(acc, 1),
        "source": "Linux GeoClue2",
        "os_status": "ready" if acc <= 5000.0 else "ip_fallback",
    }


async def detect_os_device_location() -> Optional[dict[str, Any]]:
    """
    Cross-platform OS Device Location Service:
      - Windows: WinRT `Windows.Devices.Geolocation.Geolocator` with `DesiredAccuracyInMeters=10`,
        `maximumAge=0`, `timeout=10s`, plus `RequestAccessAsync()` & `LocationStatus` diagnostics.
      - Linux: local `gpsd` GNSS daemon (`127.0.0.1:2947`) -> GeoClue2 (`where-am-i` / D-Bus).
    """
    plat = get_platform_name()

    if plat == "linux":
        loop = asyncio.get_running_loop()
        gpsd_hit = await loop.run_in_executor(None, _probe_linux_gpsd, 1.5)
        if gpsd_hit:
            return gpsd_hit
        for cmd in (
            ["/usr/libexec/geoclue-2.0/demos/where-am-i", "-t", "5"],
            ["/usr/lib/geoclue-2.0/demos/where-am-i", "-t", "5"],
        ):
            if not Path(cmd[0]).exists():
                continue
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=6.5)
                parsed = parse_geoclue_output(stdout.decode("utf-8", errors="ignore"))
                if parsed:
                    return parsed
            except Exception:
                pass
        return {"os_status": "unavailable"}

    if plat != "windows":
        return {"os_status": "unavailable"}

    ps_script = (
        "$ErrorActionPreference='Stop';"
        "$null=[Windows.Devices.Geolocation.Geolocator,Windows.Devices.Geolocation,ContentType=WindowsRuntime];"
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
        "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods()|"
        "Where-Object{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
        "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0];"
        "$mAcc=$asTask.MakeGenericMethod([Windows.Devices.Geolocation.GeolocationAccessStatus]);"
        "$tAcc=$mAcc.Invoke($null,@([Windows.Devices.Geolocation.Geolocator]::RequestAccessAsync()));"
        "$accStr='Unspecified';if($tAcc.Wait(3000)){$accStr=$tAcc.Result.ToString()};"
        "if($accStr -eq 'Denied'){@{os_status='denied';access=$accStr}|ConvertTo-Json -Compress;exit 0};"
        "$geo=New-Object Windows.Devices.Geolocation.Geolocator;"
        "$geo.DesiredAccuracyInMeters=10;"
        "$locStatus=$geo.LocationStatus.ToString();"
        "if($locStatus -eq 'Disabled'){@{os_status='disabled';access=$accStr;loc_status=$locStatus}|ConvertTo-Json -Compress;exit 0};"
        "$mPos=$asTask.MakeGenericMethod([Windows.Devices.Geolocation.Geoposition]);"
        "$tPos=$mPos.Invoke($null,@($geo.GetGeopositionAsync([TimeSpan]::FromSeconds(0),[TimeSpan]::FromSeconds(10))));"
        "if(-not $tPos.Wait(10500)){@{os_status='timeout';access=$accStr;loc_status=$locStatus}|ConvertTo-Json -Compress;exit 0};"
        "$p=$tPos.Result.Coordinate;"
        "$src=$p.PositionSource.ToString();"
        "$out=@{os_status='ready';access=$accStr;loc_status=$locStatus;"
        "lat=$p.Point.Position.Latitude;lng=$p.Point.Position.Longitude;"
        "accuracy_m=$p.Accuracy;source=$src};"
        "$out|ConvertTo-Json -Compress"
    )
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_script,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            creationflags=getattr(asyncio.subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=12.5)
        raw = stdout.decode("utf-8", errors="ignore").strip()
        if not raw or not raw.startswith("{"):
            return {"os_status": "unavailable"}
        data = json.loads(raw)
        os_status = str(data.get("os_status") or "unavailable")
        if os_status != "ready" or data.get("lat") is None or data.get("lng") is None:
            return {"os_status": os_status}
        lat = float(data["lat"])
        lng = float(data["lng"])
        acc = float(data.get("accuracy_m") or 0.0)
        src = str(data.get("source") or "Unknown")
        if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
            return {
                "lat": round(lat, 5),
                "lng": round(lng, 5),
                "accuracy_m": round(acc, 1),
                "source": src,
                "os_status": "ready" if (src.lower() in ("satellite", "wifi", "cellular") or acc <= 5000.0) else "ip_fallback",
            }
    except Exception:
        pass
    return {"os_status": "unavailable"}


async def detect_device_home_location(
    current: HomeLocation,
    geoip: GeoIPEnricher,
    google_api_key: str = "",
) -> dict[str, Any]:
    """
    Google-Maps-style cross-platform device location detector:
      1. Queries OS GPS / Wi-Fi / Cellular Location Service (WinRT / Linux gpsd + GeoClue2)
      2. Runs active zero-Admin Wi-Fi BSSID scan -> BeaconDB / optional Google Geolocation API
      3. Fetches live ISP / ASN / Cloudflare PoP metadata in parallel
      4. Picks the highest-accuracy genuine fix (<= 5 km), preserves 5-decimal precision, and
         locks origin coordinates (`auto_detect=False`) so periodic IP refreshes NEVER overwrite them!
      5. On desktop PCs without GPS or >= 2 mapped fixed Wi-Fi APs, reports transparently why
         and recommends 1-tap Phone GPS Sync or Google Maps link paste.
    """
    loop = asyncio.get_running_loop()
    os_loc, wifi_aps, ip_home = await asyncio.gather(
        detect_os_device_location(),
        loop.run_in_executor(None, scan_wifi_bssids),
        detect_home_location(current, geoip, force=True),
    )

    fixed_wifi = [ap for ap in wifi_aps if not is_randomized_mac(str(ap.get("macAddress", "")))]
    wifi_fix = await geolocate_via_wifi_bssids(wifi_aps, google_api_key=google_api_key)

    candidates: list[dict[str, Any]] = []
    os_status = str((os_loc or {}).get("os_status") or "unavailable")
    if os_loc and os_loc.get("lat") is not None and os_loc.get("lng") is not None:
        acc_m = float(os_loc.get("accuracy_m") or 999999.0)
        src = str(os_loc.get("source") or "Unknown")
        if src.lower() in ("satellite", "wifi", "cellular", "linux gpsd gnss", "linux geoclue2") and acc_m <= 5000.0:
            method = "device_gps" if ("satellite" in src.lower() or "gnss" in src.lower()) else "os_wifi"
            candidates.append({
                "lat": float(os_loc["lat"]),
                "lng": float(os_loc["lng"]),
                "accuracy_m": acc_m,
                "source": f"OS {src}",
                "method": method,
            })

    if wifi_fix:
        candidates.append(wifi_fix)

    if candidates:
        best = min(candidates, key=lambda c: float(c.get("accuracy_m") or 999999.0))
        acc_m = float(best["accuracy_m"])
        src = str(best["source"])
        rev = await reverse_geocode(best["lat"], best["lng"])
        precise_home = ip_home.model_copy(
            update={
                "city": rev.get("city") or ip_home.city,
                "country": rev.get("country") or ip_home.country,
                "country_code": rev.get("country_code") or ip_home.country_code,
                "lat": round(float(best["lat"]), 5),
                "lng": round(float(best["lng"]), 5),
                "auto_detect": False,
                "detected_method": str(best["method"]),
                "accuracy_m": round(acc_m, 1),
                "location_source": src,
            }
        )
        return {
            "precise": True,
            "source": src,
            "accuracy_m": round(acc_m, 1),
            "os_status": "ready",
            "wifi_aps_found": len(wifi_aps),
            "wifi_fixed_aps": len(fixed_wifi),
            "message": f"Exact device location locked via {src} (±{int(round(acc_m))} m)",
            "home": precise_home,
        }

    # No street-level sensor fix available on this PC right now — report exact hardware cause honestly!
    raw_acc = os_loc.get("accuracy_m") if os_loc else None
    raw_src = str((os_loc or {}).get("source") or "IPAddress")
    if os_status in ("denied", "disabled"):
        msg = (
            f"Windows Location permission is {os_status}. Open Windows Location Settings to enable it, "
            "or paste a Google Maps link / use Phone GPS Sync below for exact ±5 m GPS accuracy."
        )
    elif len(fixed_wifi) < 2:
        km_str = f" (±{max(1, int(round(float(raw_acc) / 1000.0)))} km)" if raw_acc else ""
        msg = (
            f"OS Location returned {raw_src}{km_str} and Wi-Fi scan found only {len(fixed_wifi)} fixed AP(s) "
            "(2+ fixed routers needed for Wi-Fi triangulation). Use Phone GPS Sync or paste a Google Maps link below for exact ±5 m location."
        )
    else:
        msg = (
            f"Scanned {len(fixed_wifi)} Wi-Fi router(s), none mapped in BeaconDB yet. "
            "Paste a Google Maps link, use Phone GPS Sync, or add an optional Google Geolocation API key below."
        )

    fallback_home = ip_home.model_copy(
        update={
            "accuracy_m": round(float(raw_acc), 1) if raw_acc is not None else None,
            "location_source": raw_src,
        }
    )
    return {
        "precise": False,
        "source": raw_src,
        "accuracy_m": round(float(raw_acc), 1) if raw_acc is not None else None,
        "os_status": os_status,
        "wifi_aps_found": len(wifi_aps),
        "wifi_fixed_aps": len(fixed_wifi),
        "message": msg,
        "home": fallback_home,
    }
