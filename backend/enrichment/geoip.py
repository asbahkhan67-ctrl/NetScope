"""Offline GeoIP (City + ASN) Lookup Engine supporting DB-IP Lite & MaxMind GeoLite2."""

from __future__ import annotations

import ipaddress
import math
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import httpx

from backend.config import GEOIP_DIR
from backend.models import HomeLocation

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


async def geocode_search(query: str, limit: int = 8) -> list[dict[str, Any]]:
    """
    Search ANY city/location worldwide using Open-Meteo Geocoding API (zero API key),
    augmented with an instant offline global city gazetteer fallback.
    """
    q = (query or "").strip()
    if len(q) < 2:
        return WORLD_CITIES[:limit]

    results: list[dict[str, Any]] = []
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
                    results.append({
                        "city": str(item.get("name") or q),
                        "region": str(item.get("admin1") or ""),
                        "country": str(item.get("country") or "Unknown"),
                        "country_code": str(item.get("country_code") or "XX").upper(),
                        "lat": round(float(item["latitude"]), 4),
                        "lng": round(float(item["longitude"]), 4),
                    })
    except Exception:
        pass

    if results:
        return results[:limit]

    # Offline fallback search across curated global cities
    ql = q.lower()
    offline_hits = [
        c for c in WORLD_CITIES
        if ql in c["city"].lower() or ql in c["country"].lower() or ql in c["region"].lower()
    ]
    return offline_hits[:limit]


async def reverse_geocode(lat: float, lng: float) -> dict[str, Any]:
    """
    Reverse-geocode ANY clicked point on the 3D globe into City, Country, and Country Code.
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
                        "lat": round(float(lat), 4),
                        "lng": round(float(lng), 4),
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
            "lat": round(float(lat), 4),
            "lng": round(float(lng), 4),
        }
    return {
        "city": f"Custom ({lat:.2f}°, {lng:.2f}°)",
        "country": "Selected Point",
        "country_code": "XX",
        "lat": round(float(lat), 4),
        "lng": round(float(lng), 4),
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

            # Provider 2: ip-api.com (reliable IPv4 ISP/City geolocation fallback)
            if detected is None:
                try:
                    resp2 = await client.get(
                        "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,isp,org,as,query",
                        headers={"User-Agent": "NetScope/1.0"},
                    )
                    if resp2.status_code == 200:
                        d2 = resp2.json()
                        if d2.get("status") == "success" and d2.get("lat") is not None:
                            as_str = str(d2.get("as") or "")
                            asn_num = 0
                            if as_str.upper().startswith("AS"):
                                try:
                                    asn_num = int(as_str.split()[0][2:])
                                except Exception:
                                    asn_num = 0
                            detected = {
                                "city": str(d2.get("city") or ""),
                                "country": str(d2.get("country") or ""),
                                "country_code": str(d2.get("countryCode") or "").upper(),
                                "lat": round(float(d2["lat"]), 4),
                                "lng": round(float(d2["lon"]), 4),
                                "public_ip": str(d2.get("query") or cf_trace.get("ip") or ""),
                                "isp": str(d2.get("isp") or d2.get("org") or ""),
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


async def detect_os_device_location() -> Optional[dict[str, Any]]:
    """
    Query Windows native WinRT Location Service (`Windows.Devices.Geolocation.Geolocator`),
    the exact same Wi-Fi BSSID / Cellular / GPS positioning service used by Google Maps & Edge.
    Returns {lat, lng, accuracy_m, source} or None if unavailable.
    """
    import asyncio
    import json
    from backend.config import get_platform_name

    if get_platform_name() != "windows":
        return None

    ps_script = (
        "$ErrorActionPreference='Stop';"
        "$null=[Windows.Devices.Geolocation.Geolocator,Windows.Devices.Geolocation,ContentType=WindowsRuntime];"
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
        "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods()|"
        "Where-Object{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
        "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0];"
        "$m=$asTask.MakeGenericMethod([Windows.Devices.Geolocation.Geoposition]);"
        "$geo=New-Object Windows.Devices.Geolocation.Geolocator;"
        "$geo.DesiredAccuracy='High';"
        "$t=$m.Invoke($null,@($geo.GetGeopositionAsync()));"
        "if(-not $t.Wait(6500)){exit 2};"
        "$p=$t.Result.Coordinate;"
        "$out=@{lat=$p.Point.Position.Latitude;lng=$p.Point.Position.Longitude;"
        "accuracy_m=$p.Accuracy;source=$p.PositionSource.ToString()};"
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
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8.5)
        raw = stdout.decode("utf-8", errors="ignore").strip()
        if not raw or not raw.startswith("{"):
            return None
        data = json.loads(raw)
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
            }
    except Exception:
        pass
    return None


async def detect_device_home_location(
    current: HomeLocation, geoip: GeoIPEnricher
) -> dict[str, Any]:
    """
    Google-Maps-style device location detector:
      1. Queries OS Wi-Fi / GPS / Cell positioning (`Windows.Devices.Geolocation.Geolocator`)
      2. Always fetches live ISP / ASN / Cloudflare PoP metadata in parallel
      3. If OS returns true Wi-Fi / GPS / Cellular accuracy (<= 5 km), reverse-geocodes exact town/city
      4. If OS only has IP-level accuracy (> 5 km, e.g., wired Ethernet desktop with Wi-Fi off),
         reports that transparently so the user knows why and can enable Wi-Fi or keep their pinned town.
    """
    import asyncio

    os_loc, ip_home = await asyncio.gather(
        detect_os_device_location(),
        detect_home_location(current, geoip, force=True),
    )

    if os_loc:
        acc_m = float(os_loc.get("accuracy_m") or 999999.0)
        src = str(os_loc.get("source") or "Unknown")
        is_precise = src.lower() in ("satellite", "wifi", "cellular") or acc_m <= 5000.0
        if is_precise:
            rev = await reverse_geocode(os_loc["lat"], os_loc["lng"])
            method = "device_gps" if src.lower() == "satellite" else "os_wifi"
            precise_home = ip_home.model_copy(
                update={
                    "city": rev.get("city") or ip_home.city,
                    "country": rev.get("country") or ip_home.country,
                    "country_code": rev.get("country_code") or ip_home.country_code,
                    "lat": round(float(os_loc["lat"]), 4),
                    "lng": round(float(os_loc["lng"]), 4),
                    "auto_detect": True,
                    "detected_method": method,
                    "accuracy_m": round(acc_m, 1),
                    "location_source": src,
                }
            )
            return {
                "precise": True,
                "source": src,
                "accuracy_m": round(acc_m, 1),
                "message": f"Exact device location via Windows {src} (±{int(round(acc_m))} m)",
                "home": precise_home,
            }

        # OS Location fell back to IPAddress (e.g. Ethernet desktop without Wi-Fi/GPS)
        fallback_home = ip_home.model_copy(
            update={
                "accuracy_m": round(acc_m, 1),
                "location_source": src,
            }
        )
        return {
            "precise": False,
            "source": src,
            "accuracy_m": round(acc_m, 1),
            "message": (
                f"Windows Location returned {src} accuracy (±{max(1, int(round(acc_m / 1000.0)))} km) — "
                "enable Wi-Fi on this PC for street-level detection, or pick your exact city below."
            ),
            "home": fallback_home,
        }

    return {
        "precise": False,
        "source": "IPAddress",
        "accuracy_m": None,
        "message": "OS Location Service unavailable — using ISP IP geolocation (enable Windows Location + Wi-Fi for exact GPS/Wi-Fi positioning).",
        "home": ip_home.model_copy(update={"location_source": "IPAddress"}),
    }
