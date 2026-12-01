"""
Real-Time Intelligent GeoIP Engine:
  1. Live Cloudflare BGP Anycast PoP discovery via 1.1.1.1/cdn-cgi/trace
  2. Anycast CIDR/ASN detection (Cloudflare, Fastly, AWS CloudFront/GlobalAccelerator, Quad9, Google DNS)
  3. rDNS / PTR Backbone Router IATA Airport & City Code extraction (MSN, Arelion, PTCL, OVH, NTT, Tata, Cogent)
  4. Speed-of-Light Optical Fiber RTT Physics validation (catches stale DB-IP HQ registrations like Toronto/Seattle!)
  5. Satellite ISP detection (Starlink, OneWeb, Viasat, HughesNet, Iridium, Inmarsat, SES/O3b)
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional

import httpx

from backend.enrichment.geoip import haversine_km
from backend.models import HomeLocation

# Global Internet Exchange / Anycast PoP coordinates indexed by 3-letter IATA / operator code
# Format: CODE -> (City, Country, CountryCode, Lat, Lng)
POP_COORDS: dict[str, tuple[str, str, str, float, float]] = {
    # Pakistan & South Asia
    "KHI": ("Karachi", "Pakistan", "PK", 24.8607, 67.0011),
    "ISB": ("Islamabad", "Pakistan", "PK", 33.6844, 73.0479),
    "LHE": ("Lahore", "Pakistan", "PK", 31.5204, 74.3587),
    "MUX": ("Multan", "Pakistan", "PK", 30.1575, 71.5249),
    "PEW": ("Peshawar", "Pakistan", "PK", 34.0151, 71.5249),
    "BOM": ("Mumbai", "India", "IN", 19.0760, 72.8777),
    "DEL": ("New Delhi", "India", "IN", 28.6139, 77.2090),
    "MAA": ("Chennai", "India", "IN", 13.0827, 80.2707),
    "PNQ": ("Pune", "India", "IN", 18.5204, 73.8567),
    "HYD": ("Hyderabad", "India", "IN", 17.3850, 78.4867),
    "BLR": ("Bengaluru", "India", "IN", 12.9716, 77.5946),
    "CCU": ("Kolkata", "India", "IN", 22.5726, 88.3639),
    "AMD": ("Ahmedabad", "India", "IN", 23.0225, 72.5714),
    "CMB": ("Colombo", "Sri Lanka", "LK", 6.9271, 79.8612),
    "DAC": ("Dhaka", "Bangladesh", "BD", 23.8103, 90.4125),
    "KTM": ("Kathmandu", "Nepal", "NP", 27.7172, 85.3240),
    # Middle East & Gulf
    "DXB": ("Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708),
    "AUH": ("Abu Dhabi", "United Arab Emirates", "AE", 24.4539, 54.3773),
    "FJR": ("Fujairah", "United Arab Emirates", "AE", 25.1288, 56.3265),
    "BAH": ("Manama", "Bahrain", "BH", 26.2285, 50.5860),
    "DOH": ("Doha", "Qatar", "QA", 25.2854, 51.5310),
    "RUH": ("Riyadh", "Saudi Arabia", "SA", 24.7136, 46.6753),
    "JED": ("Jeddah", "Saudi Arabia", "SA", 21.4858, 39.1925),
    "DMM": ("Dammam", "Saudi Arabia", "SA", 26.4207, 50.0888),
    "MCT": ("Muscat", "Oman", "OM", 23.5880, 58.3829),
    "KWI": ("Kuwait City", "Kuwait", "KW", 29.3759, 47.9774),
    "AMM": ("Amman", "Jordan", "JO", 31.9454, 35.9284),
    "CAI": ("Cairo", "Egypt", "EG", 30.0444, 31.2357),
    "IST": ("Istanbul", "Turkey", "TR", 41.0082, 28.9784),
    "TLV": ("Tel Aviv", "Israel", "IL", 32.0853, 34.7818),
    "BGW": ("Baghdad", "Iraq", "IQ", 33.3152, 44.3661),
    "BEY": ("Beirut", "Lebanon", "LB", 33.8938, 35.5018),
    # Europe
    "FRA": ("Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    "FFM": ("Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    "MUC": ("Munich", "Germany", "DE", 48.1351, 11.5820),
    "HAM": ("Hamburg", "Germany", "DE", 53.5511, 9.9937),
    "BER": ("Berlin", "Germany", "DE", 52.5200, 13.4050),
    "DUS": ("Dusseldorf", "Germany", "DE", 51.2277, 6.7735),
    "AMS": ("Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    "ADM": ("Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    "LHR": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "LON": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "LDN": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "MAN": ("Manchester", "United Kingdom", "GB", 53.4808, -2.2426),
    "CDG": ("Paris", "France", "FR", 48.8566, 2.3522),
    "PAR": ("Paris", "France", "FR", 48.8566, 2.3522),
    "PRS": ("Paris", "France", "FR", 48.8566, 2.3522),
    "MRS": ("Marseille", "France", "FR", 43.2965, 5.3698),
    "GRA": ("Gravelines", "France", "FR", 50.9869, 2.1276),
    "RBX": ("Roubaix", "France", "FR", 50.6927, 3.1778),
    "LIL": ("Lille", "France", "FR", 50.6292, 3.0573),
    "MXP": ("Milan", "Italy", "IT", 45.4642, 9.1900),
    "MIL": ("Milan", "Italy", "IT", 45.4642, 9.1900),
    "FCO": ("Rome", "Italy", "IT", 41.9028, 12.4964),
    "PMO": ("Palermo", "Italy", "IT", 38.1157, 13.3615),
    "DUB": ("Dublin", "Ireland", "IE", 53.3498, -6.2603),
    "MAD": ("Madrid", "Spain", "ES", 40.4168, -3.7038),
    "BCN": ("Barcelona", "Spain", "ES", 41.3874, 2.1686),
    "LIS": ("Lisbon", "Portugal", "PT", 38.7223, -9.1393),
    "ZRH": ("Zurich", "Switzerland", "CH", 47.3769, 8.5417),
    "VIE": ("Vienna", "Austria", "AT", 48.2082, 16.3738),
    "ARN": ("Stockholm", "Sweden", "SE", 59.3293, 18.0686),
    "STO": ("Stockholm", "Sweden", "SE", 59.3293, 18.0686),
    "WAW": ("Warsaw", "Poland", "PL", 52.2297, 21.0122),
    "PRG": ("Prague", "Czechia", "CZ", 50.0755, 14.4378),
    "BUD": ("Budapest", "Hungary", "HU", 47.4979, 19.0402),
    "ATH": ("Athens", "Greece", "GR", 37.9838, 23.7275),
    "SOF": ("Sofia", "Bulgaria", "BG", 42.6977, 23.3219),
    "HEL": ("Helsinki", "Finland", "FI", 60.1699, 24.9384),
    "CPH": ("Copenhagen", "Denmark", "DK", 55.6761, 12.5683),
    "OSL": ("Oslo", "Norway", "NO", 59.9139, 10.7522),
    "BRU": ("Brussels", "Belgium", "BE", 50.8503, 4.3517),
    "OTP": ("Bucharest", "Romania", "RO", 44.4268, 26.1025),
    # Asia-Pacific
    "SIN": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "SNG": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "SGP": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "HKG": ("Hong Kong", "Hong Kong", "HK", 22.3193, 114.1694),
    "NRT": ("Tokyo", "Japan", "JP", 35.6762, 139.6503),
    "TYO": ("Tokyo", "Japan", "JP", 35.6762, 139.6503),
    "KIX": ("Osaka", "Japan", "JP", 34.6937, 135.5023),
    "ICN": ("Seoul", "South Korea", "KR", 37.5665, 126.9780),
    "SEL": ("Seoul", "South Korea", "KR", 37.5665, 126.9780),
    "TPE": ("Taipei", "Taiwan", "TW", 25.0330, 121.5654),
    "KUL": ("Kuala Lumpur", "Malaysia", "MY", 3.1390, 101.6869),
    "BKK": ("Bangkok", "Thailand", "TH", 13.7563, 100.5018),
    "CGK": ("Jakarta", "Indonesia", "ID", -6.2088, 106.8456),
    "MNL": ("Manila", "Philippines", "PH", 14.5995, 120.9842),
    "SGN": ("Ho Chi Minh City", "Vietnam", "VN", 10.8231, 106.6297),
    "SYD": ("Sydney", "Australia", "AU", -33.8688, 151.2093),
    "MEL": ("Melbourne", "Australia", "AU", -37.8136, 144.9631),
    "PER": ("Perth", "Australia", "AU", -31.9505, 115.8605),
    "BNE": ("Brisbane", "Australia", "AU", -27.4698, 153.0251),
    "AKL": ("Auckland", "New Zealand", "NZ", -36.8485, 174.7633),
    # North & South America
    "IAD": ("Ashburn", "United States", "US", 39.0438, -77.4874),
    "ASH": ("Ashburn", "United States", "US", 39.0438, -77.4874),
    "EWR": ("Newark", "United States", "US", 40.7357, -74.1724),
    "JFK": ("New York", "United States", "US", 40.7128, -74.0060),
    "NYC": ("New York", "United States", "US", 40.7128, -74.0060),
    "NYK": ("New York", "United States", "US", 40.7128, -74.0060),
    "BOS": ("Boston", "United States", "US", 42.3601, -71.0589),
    "ORD": ("Chicago", "United States", "US", 41.8781, -87.6298),
    "CHI": ("Chicago", "United States", "US", 41.8781, -87.6298),
    "ATL": ("Atlanta", "United States", "US", 33.7490, -84.3880),
    "MIA": ("Miami", "United States", "US", 25.7617, -80.1918),
    "DFW": ("Dallas", "United States", "US", 32.7767, -96.7970),
    "IAH": ("Houston", "United States", "US", 29.7604, -95.3698),
    "DEN": ("Denver", "United States", "US", 39.7392, -104.9903),
    "LAX": ("Los Angeles", "United States", "US", 34.0522, -118.2437),
    "SJC": ("San Jose", "United States", "US", 37.3382, -121.8863),
    "SFO": ("San Francisco", "United States", "US", 37.7749, -122.4194),
    "SEA": ("Seattle", "United States", "US", 47.6062, -122.3321),
    "YYZ": ("Toronto", "Canada", "CA", 43.6532, -79.3832),
    "YUL": ("Montreal", "Canada", "CA", 45.5017, -73.5673),
    "BHS": ("Beauharnois", "Canada", "CA", 45.3156, -73.8732),
    "YVR": ("Vancouver", "Canada", "CA", 49.2827, -123.1207),
    "YHZ": ("Halifax", "Canada", "CA", 44.6488, -63.5752),
    "MEX": ("Mexico City", "Mexico", "MX", 19.4326, -99.1332),
    "GRU": ("Sao Paulo", "Brazil", "BR", -23.5505, -46.6333),
    "EZE": ("Buenos Aires", "Argentina", "AR", -34.6037, -58.3816),
    "SCL": ("Santiago", "Chile", "CL", -33.4489, -70.6693),
    "BOG": ("Bogota", "Colombia", "CO", 4.7110, -74.0721),
    "LIM": ("Lima", "Peru", "PE", -12.0464, -77.0428),
    # Africa
    "JNB": ("Johannesburg", "South Africa", "ZA", -26.2041, 28.0473),
    "CPT": ("Cape Town", "South Africa", "ZA", -33.9249, 18.4241),
    "LOS": ("Lagos", "Nigeria", "NG", 6.5244, 3.3792),
    "NBO": ("Nairobi", "Kenya", "KE", -1.2921, 36.8219),
    "CMN": ("Casablanca", "Morocco", "MA", 33.5731, -7.5898),
}

# Real-world PoP footprints for major global Anycast networks
CLOUDFLARE_POPS = (
    "KHI", "ISB", "LHE", "DXB", "BAH", "DOH", "RUH", "JED", "DMM", "MCT", "KWI", "AMM", "CAI", "IST",
    "BOM", "DEL", "MAA", "HYD", "BLR", "CCU", "CMB", "DAC", "SIN", "HKG", "NRT", "KIX", "ICN", "TPE",
    "KUL", "BKK", "CGK", "MNL", "SYD", "MEL", "PER", "AKL", "FRA", "AMS", "LHR", "CDG", "MRS", "MXP",
    "DUB", "MAD", "LIS", "ZRH", "VIE", "ARN", "WAW", "PRG", "ATH", "HEL", "CPH", "OSL", "BRU",
    "IAD", "EWR", "BOS", "ORD", "ATL", "MIA", "DFW", "DEN", "LAX", "SJC", "SEA", "YYZ", "YUL", "YVR",
    "MEX", "GRU", "EZE", "SCL", "BOG", "JNB", "CPT", "LOS", "NBO",
)

FASTLY_POPS = (
    "FJR", "DXB", "BOM", "DEL", "MAA", "HYD", "SIN", "HKG", "NRT", "KIX", "ICN", "KUL", "BKK",
    "SYD", "MEL", "PER", "AKL", "FRA", "AMS", "LHR", "CDG", "MRS", "MXP", "DUB", "MAD", "ARN", "VIE",
    "IAD", "JFK", "BOS", "ORD", "ATL", "MIA", "DFW", "DEN", "LAX", "SJC", "SEA", "YYZ", "YUL", "YVR",
    "GRU", "EZE", "SCL", "BOG", "JNB", "CPT",
)

CLOUDFRONT_POPS = (
    "DXB", "FJR", "BAH", "MCT", "RUH", "DOH", "CAI", "IST", "BOM", "DEL", "MAA", "HYD", "BLR", "CCU",
    "SIN", "HKG", "NRT", "KIX", "ICN", "TPE", "KUL", "BKK", "CGK", "MNL", "SYD", "MEL", "PER", "AKL",
    "FRA", "AMS", "LHR", "CDG", "MRS", "MXP", "DUB", "MAD", "LIS", "ZRH", "VIE", "ARN", "WAW", "ATH",
    "IAD", "EWR", "BOS", "ORD", "ATL", "MIA", "DFW", "DEN", "LAX", "SJC", "SEA", "YYZ", "YUL", "YVR",
    "MEX", "GRU", "EZE", "SCL", "BOG", "JNB", "CPT", "NBO",
)

GOOGLE_EDGE_POPS = (
    "KHI", "LHE", "ISB", "DXB", "DOH", "BAH", "RUH", "MCT", "IST", "BOM", "DEL", "MAA", "SIN", "HKG",
    "NRT", "ICN", "TPE", "SYD", "FRA", "AMS", "LHR", "CDG", "MRS", "MXP", "DUB", "MAD", "ZRH", "ARN",
    "IAD", "JFK", "ORD", "ATL", "MIA", "DFW", "LAX", "SJC", "SEA", "YYZ", "GRU", "JNB",
)

QUAD9_POPS = (
    "DXB", "BAH", "MCT", "BOM", "DEL", "SIN", "HKG", "NRT", "SYD", "FRA", "AMS", "LHR", "CDG", "ZRH",
    "IAD", "JFK", "ORD", "LAX", "SJC", "YYZ", "GRU", "JNB",
)

MICROSOFT_EDGE_POPS = (
    "DXB", "AUH", "DOH", "BAH", "MCT", "BOM", "PNQ", "MAA", "DEL", "SIN", "HKG", "NRT", "KIX", "ICN",
    "SYD", "MEL", "FRA", "AMS", "LHR", "CDG", "MRS", "MXP", "DUB", "MAD", "ZRH", "ARN", "WAW",
    "IAD", "EWR", "ORD", "ATL", "MIA", "DFW", "LAX", "SJC", "SEA", "YYZ", "GRU", "JNB", "CPT",
)

# Real-world Riot Games / League of Legends / VALORANT regional server hubs (ME1 Bahrain, Dubai, Mumbai, EUW, etc.)
RIOT_POPS = (
    "BAH", "DXB", "BOM", "SIN", "IST", "FRA", "LHR", "CDG", "MAD", "ARN", "WAW",
    "NRT", "ICN", "HKG", "SYD", "IAD", "ORD", "DFW", "LAX", "SJC", "MIA", "MEX", "GRU", "SCL",
)

AKAMAI_POPS = (
    "KHI", "DXB", "FJR", "BAH", "DOH", "RUH", "MCT", "CAI", "IST", "BOM", "MAA", "SIN", "HKG",
    "NRT", "ICN", "SYD", "FRA", "AMS", "LHR", "CDG", "MRS", "MXP", "DUB", "MAD", "ARN", "WAW",
    "IAD", "EWR", "ORD", "ATL", "MIA", "DFW", "LAX", "SJC", "SEA", "YYZ", "GRU", "JNB",
)

ASIAN_GAME_CLOUD_POPS = (
    "DXB", "BAH", "RUH", "BOM", "SIN", "HKG", "NRT", "ICN", "TPE", "KUL", "BKK", "CGK",
    "FRA", "LHR", "AMS", "IAD", "SJC", "LAX", "SYD",
)

PROVIDER_POPS: dict[str, tuple[str, ...]] = {
    "Cloudflare": CLOUDFLARE_POPS,
    "Fastly": FASTLY_POPS,
    "AWS CloudFront": CLOUDFRONT_POPS,
    "Google Edge": GOOGLE_EDGE_POPS,
    "Quad9": QUAD9_POPS,
    "Microsoft Edge": MICROSOFT_EDGE_POPS,
    "Riot Direct": RIOT_POPS,
    "Akamai": AKAMAI_POPS,
    "Cloud Game Edge": ASIAN_GAME_CLOUD_POPS,
}

# Cloud provider region tokens inside hostnames (AWS EC2, GCP, Azure, Alibaba, Tencent)
CLOUD_REGION_TO_POP: dict[str, str] = {
    "me-south-1": "BAH",
    "me-central-1": "DXB",
    "me-west1": "TLV",
    "me-central1": "DOH",
    "me-central2": "DMM",
    "ap-south-1": "BOM",
    "ap-south-2": "HYD",
    "ap-southeast-1": "SIN",
    "ap-southeast-2": "SYD",
    "ap-northeast-1": "NRT",
    "ap-northeast-2": "ICN",
    "ap-east-1": "HKG",
    "eu-central-1": "FRA",
    "eu-west-1": "DUB",
    "eu-west-2": "LHR",
    "eu-west-3": "CDG",
    "eu-south-1": "MXP",
    "eu-north-1": "ARN",
    "us-east-1": "IAD",
    "us-east-2": "ORD",
    "us-west-1": "SJC",
    "us-west-2": "SEA",
    "ca-central-1": "YUL",
    "sa-east-1": "GRU",
    "af-south-1": "CPT",
    "uaenorth": "DXB",
    "uaecentral": "AUH",
    "qatarcentral": "DOH",
    "centralindia": "PNQ",
    "southeastasia": "SIN",
    "westeurope": "AMS",
    "northeurope": "DUB",
    "germanywestcentral": "FRA",
    "uksouth": "LHR",
    "eastus": "IAD",
    "westus": "SJC",
}

# Pre-parsed IP prefixes for major global Anycast networks (catches even ASN=0 entries in DB-IP Lite!)
_ANYCAST_CIDRS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = [
    # Cloudflare Anycast
    (ipaddress.ip_network("1.1.1.0/24"), "Cloudflare"),
    (ipaddress.ip_network("1.0.0.0/24"), "Cloudflare"),
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare"),
    (ipaddress.ip_network("162.158.0.0/15"), "Cloudflare"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare"),
    (ipaddress.ip_network("188.114.96.0/20"), "Cloudflare"),
    (ipaddress.ip_network("198.41.128.0/17"), "Cloudflare"),
    (ipaddress.ip_network("197.234.240.0/22"), "Cloudflare"),
    (ipaddress.ip_network("190.93.240.0/20"), "Cloudflare"),
    (ipaddress.ip_network("131.0.72.0/22"), "Cloudflare"),
    (ipaddress.ip_network("2606:4700::/32"), "Cloudflare"),
    (ipaddress.ip_network("2803:f800::/32"), "Cloudflare"),
    (ipaddress.ip_network("2400:cb00::/32"), "Cloudflare"),
    # Fastly Anycast
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly"),
    (ipaddress.ip_network("199.232.0.0/16"), "Fastly"),
    (ipaddress.ip_network("146.75.0.0/16"), "Fastly"),
    (ipaddress.ip_network("2a04:4e42::/32"), "Fastly"),
    # AWS CloudFront, Edge IPv6 Transit & Global Accelerator Anycast
    (ipaddress.ip_network("2600:9000::/28"), "AWS CloudFront"),
    (ipaddress.ip_network("2620:107:4000::/44"), "AWS CloudFront"),
    (ipaddress.ip_network("13.32.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("13.35.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("13.224.0.0/14"), "AWS CloudFront"),
    (ipaddress.ip_network("13.249.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("18.64.0.0/14"), "AWS CloudFront"),
    (ipaddress.ip_network("18.154.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("18.160.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("18.164.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("18.238.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("18.244.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("52.84.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("54.182.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("54.192.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("54.230.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("65.8.0.0/14"), "AWS CloudFront"),
    (ipaddress.ip_network("75.2.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("99.83.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("99.84.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("99.86.0.0/16"), "AWS CloudFront"),
    (ipaddress.ip_network("108.138.0.0/15"), "AWS CloudFront"),
    (ipaddress.ip_network("108.156.0.0/14"), "AWS CloudFront"),
    (ipaddress.ip_network("143.204.0.0/16"), "AWS CloudFront"),
    # Microsoft Global Anycast Edge (Azure Front Door / M365 / Bing / Xbox)
    (ipaddress.ip_network("13.107.0.0/16"), "Microsoft Edge"),
    (ipaddress.ip_network("204.79.197.0/24"), "Microsoft Edge"),
    (ipaddress.ip_network("2620:1ec::/32"), "Microsoft Edge"),
    # Google Public DNS / Anycast
    (ipaddress.ip_network("8.8.8.0/24"), "Google Edge"),
    (ipaddress.ip_network("8.8.4.0/24"), "Google Edge"),
    (ipaddress.ip_network("2001:4860:4860::/48"), "Google Edge"),
    # Quad9
    (ipaddress.ip_network("9.9.9.0/24"), "Quad9"),
    (ipaddress.ip_network("149.112.112.0/24"), "Quad9"),
]

# Real Satellite ISP Autonomous Systems & organization markers
SATELLITE_ASNS: set[int] = {
    14593,   # SpaceX Starlink
    800,     # OneWeb
    7155,    # Viasat
    6621,    # HughesNet (Hughes Network Systems)
    10955,   # Iridium
    25400,   # Inmarsat
    50436,   # SES / O3b
    396528,  # O3b / SES
    36492,   # Google Loon / Sat
    22351,   # Intelsat
    19108,   # Gilat Satellite
}

SATELLITE_ORG_KEYWORDS: tuple[str, ...] = (
    "starlink",
    "spacex",
    "oneweb",
    "viasat",
    "hughesnet",
    "hughes network",
    "iridium",
    "inmarsat",
    "intelsat",
    "eutelsat",
    "thuraya",
    "globalstar",
    "o3b",
)

# Unambiguous backbone router rDNS patterns encoding exact city/airport codes
_RDNS_PATTERNS: list[re.Pattern[str]] = [
    # Microsoft Global Backbone: ae61-0.ier01.dxb20.ntwk.msn.net -> dxb
    re.compile(r"\.([a-z]{3})\d{1,2}\.ntwk\.msn\.net$", re.IGNORECASE),
    # Arelion / Telia: ffm-b5-link.ip.twelve99.net -> ffm
    re.compile(r"^([a-z]{3})-[a-z0-9-]+-link\.ip\.twelve99\.net$", re.IGNORECASE),
    # PTCL / Pakistan Internet Exchange: static.khi77.pie.net.pk / core-lhr-02.pie.net.pk
    re.compile(r"(?:^|[.-])(khi|isb|lhe|lhr|mux|pew)\d*(?:\.|-).*(?:pie|ptcl)\.net\.pk$", re.IGNORECASE),
    # OVH Backbone: be102.ams-gsa1-sbb2-nc5.nl.eu / be105.lil2-gra1-sbb2-nc5.fr.eu
    re.compile(r"\.([a-z]{3})\d*-[a-z0-9]+-(?:sbb|n\d|a\d|b\d)[a-z0-9-]*\.[a-z]{2}\.eu$", re.IGNORECASE),
    re.compile(r"(?:^|\.)([a-z]{3})\d*\.(?:ovh\.net|ovh\.ca)$", re.IGNORECASE),
    # Tata / NTT / Cogent / GTT / Sparkle / Level3 / Hurricane Electric / PCCW
    re.compile(r"\.([a-z]{3})\d*\.(?:ntt\.net|cogentco\.com|gtt\.net|level3\.net|seabone\.net|he\.net|pccwbtn\.net|tatacommunications\.com)$", re.IGNORECASE),
    re.compile(r"(?:^|[.-])([a-z]{3})\d*(?:[.-]|$).*?(?:ntt\.net|cogentco\.com|twelve99\.net|seabone\.net|sparkle\.it)$", re.IGNORECASE),
    # Google 1e100.net edge hostnames: e.g. mct01s01-in-f14.1e100.net, dxb01s02-in-f4.1e100.net, bom07s15-in-f14.1e100.net
    re.compile(r"^([a-z]{3})\d{2}s\d{2}-in-[a-z0-9]+\.1e100\.net$", re.IGNORECASE),
    # Amazon CloudFront edge POP: server-18-160-x-x.dxb50.r.cloudfront.net
    re.compile(r"\.([a-z]{3})\d{1,3}\.r\.cloudfront\.net$", re.IGNORECASE),
]


def is_satellite_asn_or_org(asn: int = 0, org_name: str = "") -> bool:
    """Return True if the ASN or organization belongs to a real satellite internet operator."""
    if asn and asn in SATELLITE_ASNS:
        return True
    low = (org_name or "").lower()
    return bool(low and any(kw in low for kw in SATELLITE_ORG_KEYWORDS))


def detect_anycast_provider(
    ip_str: str, asn: int = 0, org_name: str = "", domain: str = ""
) -> Optional[str]:
    """Identify if an IP belongs to a globally anycasted edge network (Cloudflare, Fastly, CloudFront, etc.)."""
    clean_ip = ip_str.split("%")[0].strip()
    if clean_ip:
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            for net, provider in _ANYCAST_CIDRS:
                if ip_obj.version == net.version and ip_obj in net:
                    return provider
        except ValueError:
            pass

    if asn in (13335, 209242):
        return "Cloudflare"
    if asn == 54113:
        return "Fastly"
    if asn == 19281:
        return "Quad9"
    if asn in (20940, 16625):
        return "Akamai"
    if asn == 6507:
        return "Riot Direct"

    dom_low = (domain or "").lower()
    org_low = (org_name or "").lower()
    if "cloudflare" in org_low or dom_low.endswith(("cloudflare.com", "cloudflare.net")):
        return "Cloudflare"
    if "fastly" in org_low or dom_low.endswith(("fastly.net", "fastlylb.net")):
        return "Fastly"
    if dom_low.endswith("cloudfront.net"):
        return "AWS CloudFront"
    if "akamai" in org_low or dom_low.endswith(("akamai.net", "akamaiedge.net", "akamaitechnologies.com", "akamaihd.net")):
        return "Akamai"
    if "riot games" in org_low:
        return "Riot Direct"
    return None


def parse_hostname_location(hostname: str) -> Optional[tuple[str, str, str, str, float, float]]:
    """
    Extract exact (code, city, country, country_code, lat, lng) from carrier/cloud rDNS hostnames
    like `ae61-0.ier01.dxb20.ntwk.msn.net` (Dubai), `ec2-...me-south-1.compute.amazonaws.com` (Bahrain),
    or `ffm-b5-link.ip.twelve99.net` (Frankfurt).
    """
    if not hostname or "." not in hostname:
        return None
    h = hostname.strip().lower().rstrip(".")
    # Check cloud region identifiers first (AWS/GCP/Azure region slugs)
    for region_slug, pop_code in CLOUD_REGION_TO_POP.items():
        if region_slug in h and pop_code in POP_COORDS:
            city, country, cc, lat, lng = POP_COORDS[pop_code]
            return (pop_code, city, country, cc, lat, lng)

    for pat in _RDNS_PATTERNS:
        m = pat.search(h)
        if m:
            code = m.group(1).upper()
            # In PTCL/Pakistan hostnames, "lhr" means Lahore (not London Heathrow!)
            if code == "LHR" and (".pk" in h or "ptcl" in h or "pie.net" in h):
                code = "LHE"
            if code in POP_COORDS:
                city, country, cc, lat, lng = POP_COORDS[code]
                return (code, city, country, cc, lat, lng)
    return None


def _filter_reachable_pops(
    codes: tuple[str, ...], home_country_code: str = ""
) -> tuple[str, ...]:
    """
    Respect real-world regional subsea/terrestrial internet peering boundaries:
    Pakistan (PK) has no direct overland peering to New Delhi (DEL); international traffic
    exits via Karachi subsea cables to the Gulf (DXB/FJR/BAH/MCT), Mumbai (BOM), or Singapore (SIN).
    """
    if (home_country_code or "").upper() == "PK":
        filtered = tuple(c for c in codes if c != "DEL")
        if filtered:
            return filtered
    return codes


def nearest_pop(
    lat: float,
    lng: float,
    provider: Optional[str] = None,
    max_km: Optional[float] = None,
    home_country_code: str = "",
    target_km: Optional[float] = None,
) -> tuple[str, str, str, str, float, float, float]:
    """
    Return the closest (or RTT-distance-matched) real PoP
    (code, city, country, cc, lat, lng, dist_km) to (lat, lng).
    """
    raw_codes = PROVIDER_POPS.get(provider or "", tuple(POP_COORDS.keys()))
    codes = _filter_reachable_pops(raw_codes, home_country_code)
    best: Optional[tuple[str, str, str, str, float, float, float]] = None
    best_score = 1e18
    for code in codes:
        info = POP_COORDS.get(code)
        if not info:
            continue
        city, country, cc, plat, plng = info
        d = haversine_km(lat, lng, plat, plng)
        if max_km is not None and d > max_km:
            continue
        score = abs(d - target_km) if target_km is not None else d
        if score < best_score:
            best_score = score
            best = (code, city, country, cc, plat, plng, d)
    if best is not None:
        return best
    if max_km is not None or target_km is not None:
        return nearest_pop(
            lat, lng, provider=provider, max_km=None, home_country_code=home_country_code, target_km=None
        )
    # Absolute fallback
    city, country, cc, plat, plng = POP_COORDS["DXB"]
    return ("DXB", city, country, cc, plat, plng, haversine_km(lat, lng, plat, plng))


def pop_info(code: str) -> Optional[tuple[str, str, str, float, float]]:
    return POP_COORDS.get((code or "").strip().upper())


async def probe_cloudflare_edge() -> dict[str, str]:
    """
    Privacy-safe live probe of `https://1.1.1.1/cdn-cgi/trace`.
    Returns the exact real-time Cloudflare BGP PoP IATA code (e.g. `KHI`, `DXB`, `LHR`),
    public IPv4, country code, and whether WARP VPN is active.
    """
    result: dict[str, str] = {"colo": "", "ip": "", "loc": "", "warp": ""}
    try:
        async with httpx.AsyncClient(timeout=4.5) as client:
            resp = await client.get(
                "https://1.1.1.1/cdn-cgi/trace",
                headers={"User-Agent": "NetScope/1.0"},
            )
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        k = k.strip().lower()
                        if k in result:
                            result[k] = v.strip()
    except Exception:
        pass
    return result


def resolve_intelligent_location(
    ip_str: str,
    raw_geo: dict[str, Any],
    home: HomeLocation,
    domain: str = "",
    rdns_host: str = "",
    rtt_ms: Optional[float] = None,
    live_cf_colo: str = "",
    physical_coords: Optional[tuple[float, float]] = None,
    claimed_fiber_rtt_ms: Optional[float] = None,
    verified_hop_geo: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    Combine offline DB-IP GeoIP with universal real-time network intelligence for EVERY app:
      1. Carrier/cloud rDNS IATA & cloud-region extraction (ground-truth accuracy)
      1.5. Background penultimate transit router verification (ground-truth for any physics-violating IP)
      2. Global BGP Anycast edge resolution (Cloudflare live colo, Fastly, CloudFront, Akamai, Riot Direct, Microsoft Edge, Google DNS, Quad9)
      3. Real Subsea-Fiber Speed-of-Light RTT physics check (uses actual submarine cable fiber floor when available!)
      4. Satellite ISP detection (Starlink, OneWeb, Viasat, etc.)
    Returns an enriched copy of `raw_geo` with metadata flags and confidence tier.
    """
    out = dict(raw_geo)
    orig_city = str(raw_geo.get("city") or "Unknown")
    orig_country = str(raw_geo.get("country") or "Unknown")
    orig_label = f"{orig_city}, {orig_country}" if orig_city != orig_country else orig_country
    asn = int(raw_geo.get("asn") or 0)
    org_name = str(raw_geo.get("org") or "")

    out["is_anycast"] = False
    out["geo_corrected"] = False
    out["geo_note"] = ""
    out["geo_confidence"] = "geoip"
    out["raw_geo_location"] = orig_label
    out["transport_medium"] = (
        "satellite" if (home.is_satellite_isp or is_satellite_asn_or_org(asn, org_name)) else "subsea_fiber"
    )

    # Physical-machine RTT & hop probes are ONLY valid relative to `home` when `home` is auto-detected
    # OR manually pinned within 1500 km of the user's real internet gateway (e.g. Mianwali vs Lahore).
    rtt_valid_for_home = bool(
        home.auto_detect
        or (
            physical_coords is not None
            and haversine_km(home.lat, home.lng, physical_coords[0], physical_coords[1]) <= 1500.0
        )
    )

    # 1. Ground-truth rDNS IATA / cloud-region code
    for host_candidate in (rdns_host, domain):
        parsed = parse_hostname_location(host_candidate)
        if parsed:
            code, city, country, cc, lat, lng = parsed
            changed = (
                out.get("lat") is None
                or haversine_km(float(out["lat"]), float(out["lng"]), lat, lng) > 120.0
            )
            out["city"] = city
            out["country"] = country
            out["country_code"] = cc
            out["lat"] = round(lat, 4)
            out["lng"] = round(lng, 4)
            out["geo_confidence"] = "verified_rdns"
            if changed:
                out["geo_corrected"] = True
                out["geo_note"] = f"Verified via DNS/router code ({code}) · DB-IP listed {orig_label}"
            return out

    # 1.5. Universal Background Transit-Router Hop Verification (catches ANY game/cloud server globally!)
    if rtt_valid_for_home and verified_hop_geo and verified_hop_geo.get("lat") is not None:
        h_city = str(verified_hop_geo.get("city") or "Unknown")
        h_country = str(verified_hop_geo.get("country") or "Unknown")
        h_cc = str(verified_hop_geo.get("country_code") or "XX")
        h_lat = float(verified_hop_geo["lat"])
        h_lng = float(verified_hop_geo["lng"])
        hop_src = str(verified_hop_geo.get("source") or "transit router")
        rtt_part = f" · {rtt_ms:.0f}ms RTT" if (rtt_ms is not None and rtt_ms > 0) else ""
        out["city"] = f"{h_city} (Verified Route)"
        out["country"] = h_country
        out["country_code"] = h_cc
        out["lat"] = round(h_lat, 4)
        out["lng"] = round(h_lng, 4)
        out["is_anycast"] = True
        out["geo_corrected"] = True
        out["geo_confidence"] = "verified_hop"
        out["geo_note"] = f"Verified via live {hop_src}{rtt_part} · DB-IP listed {orig_label}"
        return out

    # 2. Global BGP Anycast Network Resolution (fixes Cloudflare -> Toronto/Montreal, Fastly -> Montreal, CloudFront -> Seattle!)
    provider = detect_anycast_provider(ip_str, asn=asn, org_name=org_name, domain=domain)
    if provider:
        out["is_anycast"] = True
        if provider == "Cloudflare" and not out.get("org"):
            out["org"] = "Cloudflare, Inc."
            out["asn"] = 13335
        elif provider == "AWS CloudFront" and not out.get("org"):
            out["org"] = "Amazon CloudFront / AWS Edge"
            out["asn"] = 16509
        elif provider == "Microsoft Edge" and not out.get("org"):
            out["org"] = "Microsoft Corporation"
            out["asn"] = 8075

        resolved_pop: Optional[tuple[str, str, str, str, float, float]] = None

        # Prefer live measured Cloudflare BGP colo (from 1.1.1.1/cdn-cgi/trace) when home is near real physical location
        if provider == "Cloudflare" and live_cf_colo:
            cf_info = pop_info(live_cf_colo)
            if cf_info:
                c_city, c_country, c_cc, c_lat, c_lng = cf_info
                if rtt_valid_for_home or haversine_km(home.lat, home.lng, c_lat, c_lng) <= 2200.0:
                    resolved_pop = (live_cf_colo.upper(), c_city, c_country, c_cc, c_lat, c_lng)

        if resolved_pop is None:
            # Use measured RTT (when valid for home) to pick the realistic subsea/regional PoP
            # (e.g. Pakistan CloudFront at 80-95ms exits Karachi TW1 to Fujairah/Dubai/Bahrain, not overland to Delhi!)
            est_target_km: Optional[float] = None
            max_phys_km: Optional[float] = None
            if rtt_valid_for_home and rtt_ms is not None and rtt_ms > 20.0:
                est_target_km = max(150.0, (rtt_ms - 28.0) * 40.0)
                max_phys_km = max(700.0, rtt_ms * 75.0)
            code, c_city, c_country, c_cc, c_lat, c_lng, _ = nearest_pop(
                home.lat,
                home.lng,
                provider=provider,
                max_km=max_phys_km,
                home_country_code=home.country_code,
                target_km=est_target_km,
            )
            resolved_pop = (code, c_city, c_country, c_cc, c_lat, c_lng)

        p_code, p_city, p_country, p_cc, p_lat, p_lng = resolved_pop
        out["city"] = f"{p_city} ({provider} Edge)"
        out["country"] = p_country
        out["country_code"] = p_cc
        out["lat"] = round(p_lat, 4)
        out["lng"] = round(p_lng, 4)
        out["geo_confidence"] = "anycast_edge"
        if out["transport_medium"] != "satellite":
            out["transport_medium"] = "anycast_edge"

        old_lat = raw_geo.get("lat")
        old_lng = raw_geo.get("lng")
        moved_km = (
            haversine_km(float(old_lat), float(old_lng), p_lat, p_lng)
            if (old_lat is not None and old_lng is not None)
            else 9999.0
        )
        if moved_km > 250.0:
            out["geo_corrected"] = True
            rtt_part = f" · {rtt_ms:.0f}ms RTT" if (rtt_valid_for_home and rtt_ms is not None and rtt_ms > 0) else ""
            via_part = (
                "live BGP trace"
                if (provider == "Cloudflare" and p_code == live_cf_colo.upper() and rtt_valid_for_home)
                else ("RTT-matched regional PoP" if (rtt_valid_for_home and rtt_ms and rtt_ms > 20.0) else "nearest regional PoP")
            )
            out["geo_note"] = (
                f"{provider} Anycast Edge ({p_code}) via {via_part}{rtt_part} · "
                f"DB-IP registry listed {orig_label}"
            )
        return out

    # 3. Real Subsea-Fiber Speed-of-Light RTT Physics Validation (Universal for EVERY App & Server!)
    # Light in optical fiber travels ~200 km/ms => round-trip floor = fiber_km / 100.0 ms.
    # Using ACTUAL submarine cable fiber distance catches Canada/US stale registrations (184ms floor!)
    # even when Middle East/Europe ping is 95-145ms!
    lat_val = out.get("lat")
    lng_val = out.get("lng")
    if (
        rtt_valid_for_home
        and rtt_ms is not None
        and rtt_ms > 1.0
        and lat_val is not None
        and lng_val is not None
    ):
        claimed_km = haversine_km(home.lat, home.lng, float(lat_val), float(lng_val))
        direct_floor = claimed_km / 100.0
        # Use actual subsea cable optical floor when available, discounted 14% for tolerance
        fiber_floor = (
            max(direct_floor, float(claimed_fiber_rtt_ms) * 0.86)
            if (claimed_fiber_rtt_ms is not None and claimed_fiber_rtt_ms > 0)
            else direct_floor
        )
        if claimed_km > 2200.0 and rtt_ms < (fiber_floor * 0.88):
            # Realistic ISP last-mile (~25ms) + optical cable route factor (~1.4x)
            max_phys_km = max(550.0, rtt_ms * 75.0)
            target_est_km = max(140.0, (rtt_ms - 25.0) * 40.0)

            org_low = org_name.lower()
            label_suffix = "Regional Edge"
            if asn == 6507 or "riot games" in org_low:
                cand_codes = RIOT_POPS
                label_suffix = "Riot Server"
            elif asn == 15169 or "google" in org_low:
                cand_codes = GOOGLE_EDGE_POPS
            elif asn in (16509, 14618) or "amazon" in org_low:
                cand_codes = CLOUDFRONT_POPS
            elif asn in (8068, 8075) or "microsoft" in org_low:
                cand_codes = MICROSOFT_EDGE_POPS
            elif asn in (20940, 16625) or "akamai" in org_low:
                cand_codes = AKAMAI_POPS
            elif asn in (45102, 132203, 37963) or any(k in org_low for k in ("alibaba", "aliyun", "tencent", "lilith", "bytedance")):
                cand_codes = ASIAN_GAME_CLOUD_POPS
                label_suffix = "Game Cloud Edge"
            else:
                cand_codes = CLOUDFLARE_POPS

            cand_codes = _filter_reachable_pops(cand_codes, home.country_code)

            best_pop = None
            best_err = 1e18
            for code in cand_codes:
                info = POP_COORDS.get(code)
                if not info:
                    continue
                c_city, c_country, c_cc, p_lat, p_lng = info
                d = haversine_km(home.lat, home.lng, p_lat, p_lng)
                if d <= max_phys_km:
                    err = abs(d - target_est_km)
                    if err < best_err:
                        best_err = err
                        best_pop = (code, c_city, c_country, c_cc, p_lat, p_lng)
            if best_pop:
                p_code, p_city, p_country, p_cc, p_lat, p_lng = best_pop
                out["city"] = f"{p_city} ({label_suffix})"
                out["country"] = p_country
                out["country_code"] = p_cc
                out["lat"] = round(p_lat, 4)
                out["lng"] = round(p_lng, 4)
                out["is_anycast"] = True
                out["geo_corrected"] = True
                out["geo_confidence"] = "rtt_physics"
                out["geo_note"] = (
                    f"RTT {rtt_ms:.0f}ms < {fiber_floor:.0f}ms subsea fiber limit for {orig_label} "
                    f"· resolved to {label_suffix.lower()} ({p_code})"
                )

    return out
