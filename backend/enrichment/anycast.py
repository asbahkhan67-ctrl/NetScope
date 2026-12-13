"""
Real-Time Intelligent GeoIP & Edge Verification Engine:
  1. Live CDN Edge Header PoP Verification (`CF-RAY`, `/cdn-cgi/trace`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`)
  2. Live Cloudflare BGP Anycast PoP discovery via `1.1.1.1/cdn-cgi/trace` (with RTT consistency guard)
  3. True BGP Anycast CIDR/ASN detection (Cloudflare, Fastly, AWS CloudFront, Microsoft Edge, Google Edge, Quad9, Riot Direct)
  4. Carrier/CDN rDNS Backbone Router IATA & Cloud-Region extraction with speed-of-light guard
  5. Subsea-Fiber Speed-of-Light RTT Physics validation & fiber-distance PoP matching
  6. Satellite ISP detection (Starlink, OneWeb, Viasat, HughesNet, Iridium, Inmarsat, SES/O3b)
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Optional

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
    "NAG": ("Nagpur", "India", "IN", 21.1458, 79.0882),
    "COK": ("Kochi", "India", "IN", 9.9312, 76.2673),
    "CMB": ("Colombo", "Sri Lanka", "LK", 6.9271, 79.8612),
    "MLE": ("Male", "Maldives", "MV", 4.1755, 73.5093),
    "DAC": ("Dhaka", "Bangladesh", "BD", 23.8103, 90.4125),
    "CGP": ("Chittagong", "Bangladesh", "BD", 22.3569, 91.7832),
    "KTM": ("Kathmandu", "Nepal", "NP", 27.7172, 85.3240),
    # Middle East, Gulf & Central Asia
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
    "LCA": ("Nicosia", "Cyprus", "CY", 35.1856, 33.3823),
    "TLV": ("Tel Aviv", "Israel", "IL", 32.0853, 34.7818),
    "BGW": ("Baghdad", "Iraq", "IQ", 33.3152, 44.3661),
    "BEY": ("Beirut", "Lebanon", "LB", 33.8938, 35.5018),
    "TBS": ("Tbilisi", "Georgia", "GE", 41.7151, 44.8271),
    "EVN": ("Yerevan", "Armenia", "AM", 40.1792, 44.4991),
    "ALA": ("Almaty", "Kazakhstan", "KZ", 43.2220, 76.8512),
    "TAS": ("Tashkent", "Uzbekistan", "UZ", 41.2995, 69.2401),
    # Europe
    "FRA": ("Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    "FFM": ("Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    "MUC": ("Munich", "Germany", "DE", 48.1351, 11.5820),
    "HAM": ("Hamburg", "Germany", "DE", 53.5511, 9.9937),
    "BER": ("Berlin", "Germany", "DE", 52.5200, 13.4050),
    "DUS": ("Dusseldorf", "Germany", "DE", 51.2277, 6.7735),
    "STR": ("Stuttgart", "Germany", "DE", 48.7758, 9.1829),
    "AMS": ("Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    "ADM": ("Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    "LHR": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "LON": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "LDN": ("London", "United Kingdom", "GB", 51.5074, -0.1278),
    "MAN": ("Manchester", "United Kingdom", "GB", 53.4808, -2.2426),
    "EDI": ("Edinburgh", "United Kingdom", "GB", 55.9533, -3.1883),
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
    "GVA": ("Geneva", "Switzerland", "CH", 46.2044, 6.1432),
    "VIE": ("Vienna", "Austria", "AT", 48.2082, 16.3738),
    "ARN": ("Stockholm", "Sweden", "SE", 59.3293, 18.0686),
    "STO": ("Stockholm", "Sweden", "SE", 59.3293, 18.0686),
    "WAW": ("Warsaw", "Poland", "PL", 52.2297, 21.0122),
    "PRG": ("Prague", "Czechia", "CZ", 50.0755, 14.4378),
    "BUD": ("Budapest", "Hungary", "HU", 47.4979, 19.0402),
    "ATH": ("Athens", "Greece", "GR", 37.9838, 23.7275),
    "SOF": ("Sofia", "Bulgaria", "BG", 42.6977, 23.3219),
    "BEG": ("Belgrade", "Serbia", "RS", 44.7866, 20.4489),
    "ZAG": ("Zagreb", "Croatia", "HR", 45.8150, 15.9819),
    "HEL": ("Helsinki", "Finland", "FI", 60.1699, 24.9384),
    "CPH": ("Copenhagen", "Denmark", "DK", 55.6761, 12.5683),
    "OSL": ("Oslo", "Norway", "NO", 59.9139, 10.7522),
    "KEF": ("Reykjavik", "Iceland", "IS", 64.1466, -21.9426),
    "BRU": ("Brussels", "Belgium", "BE", 50.8503, 4.3517),
    "LUX": ("Luxembourg", "Luxembourg", "LU", 49.6116, 6.1319),
    "OTP": ("Bucharest", "Romania", "RO", 44.4268, 26.1025),
    # Asia-Pacific
    "SIN": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "SNG": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "SGP": ("Singapore", "Singapore", "SG", 1.3521, 103.8198),
    "HKG": ("Hong Kong", "Hong Kong", "HK", 22.3193, 114.1694),
    "NRT": ("Tokyo", "Japan", "JP", 35.6762, 139.6503),
    "HND": ("Tokyo", "Japan", "JP", 35.5494, 139.7798),
    "TYO": ("Tokyo", "Japan", "JP", 35.6762, 139.6503),
    "KIX": ("Osaka", "Japan", "JP", 34.6937, 135.5023),
    "ICN": ("Seoul", "South Korea", "KR", 37.5665, 126.9780),
    "SEL": ("Seoul", "South Korea", "KR", 37.5665, 126.9780),
    "TPE": ("Taipei", "Taiwan", "TW", 25.0330, 121.5654),
    "KUL": ("Kuala Lumpur", "Malaysia", "MY", 3.1390, 101.6869),
    "JHB": ("Johor Bahru", "Malaysia", "MY", 1.4927, 103.7414),
    "BKK": ("Bangkok", "Thailand", "TH", 13.7563, 100.5018),
    "CGK": ("Jakarta", "Indonesia", "ID", -6.2088, 106.8456),
    "MNL": ("Manila", "Philippines", "PH", 14.5995, 120.9842),
    "CEB": ("Cebu", "Philippines", "PH", 10.3157, 123.8854),
    "SGN": ("Ho Chi Minh City", "Vietnam", "VN", 10.8231, 106.6297),
    "HAN": ("Hanoi", "Vietnam", "VN", 21.0285, 105.8542),
    "PNH": ("Phnom Penh", "Cambodia", "KH", 11.5564, 104.9282),
    "SYD": ("Sydney", "Australia", "AU", -33.8688, 151.2093),
    "MEL": ("Melbourne", "Australia", "AU", -37.8136, 144.9631),
    "PER": ("Perth", "Australia", "AU", -31.9505, 115.8605),
    "BNE": ("Brisbane", "Australia", "AU", -27.4698, 153.0251),
    "ADL": ("Adelaide", "Australia", "AU", -34.9285, 138.6007),
    "AKL": ("Auckland", "New Zealand", "NZ", -36.8485, 174.7633),
    # North & South America
    "IAD": ("Ashburn", "United States", "US", 39.0438, -77.4874),
    "ASH": ("Ashburn", "United States", "US", 39.0438, -77.4874),
    "EWR": ("Newark", "United States", "US", 40.7357, -74.1724),
    "JFK": ("New York", "United States", "US", 40.7128, -74.0060),
    "NYC": ("New York", "United States", "US", 40.7128, -74.0060),
    "NYK": ("New York", "United States", "US", 40.7128, -74.0060),
    "BOS": ("Boston", "United States", "US", 42.3601, -71.0589),
    "PHL": ("Philadelphia", "United States", "US", 39.9526, -75.1652),
    "PIT": ("Pittsburgh", "United States", "US", 40.4406, -79.9959),
    "CLT": ("Charlotte", "United States", "US", 35.2271, -80.8431),
    "ORD": ("Chicago", "United States", "US", 41.8781, -87.6298),
    "CHI": ("Chicago", "United States", "US", 41.8781, -87.6298),
    "DTW": ("Detroit", "United States", "US", 42.3314, -83.0458),
    "MSP": ("Minneapolis", "United States", "US", 44.9778, -93.2650),
    "STL": ("St. Louis", "United States", "US", 38.6270, -90.1994),
    "MCI": ("Kansas City", "United States", "US", 39.0997, -94.5786),
    "ATL": ("Atlanta", "United States", "US", 33.7490, -84.3880),
    "MIA": ("Miami", "United States", "US", 25.7617, -80.1918),
    "TPA": ("Tampa", "United States", "US", 27.9506, -82.4572),
    "MCO": ("Orlando", "United States", "US", 28.5383, -81.3792),
    "DFW": ("Dallas", "United States", "US", 32.7767, -96.7970),
    "IAH": ("Houston", "United States", "US", 29.7604, -95.3698),
    "AUS": ("Austin", "United States", "US", 30.2672, -97.7431),
    "DEN": ("Denver", "United States", "US", 39.7392, -104.9903),
    "SLC": ("Salt Lake City", "United States", "US", 40.7608, -111.8910),
    "PHX": ("Phoenix", "United States", "US", 33.4484, -112.0740),
    "LAS": ("Las Vegas", "United States", "US", 36.1699, -115.1398),
    "LAX": ("Los Angeles", "United States", "US", 34.0522, -118.2437),
    "SAN": ("San Diego", "United States", "US", 32.7157, -117.1611),
    "SJC": ("San Jose", "United States", "US", 37.3382, -121.8863),
    "SFO": ("San Francisco", "United States", "US", 37.7749, -122.4194),
    "PDX": ("Portland", "United States", "US", 45.5152, -122.6784),
    "SEA": ("Seattle", "United States", "US", 47.6062, -122.3321),
    "YYZ": ("Toronto", "Canada", "CA", 43.6532, -79.3832),
    "YUL": ("Montreal", "Canada", "CA", 45.5017, -73.5673),
    "YOW": ("Ottawa", "Canada", "CA", 45.4215, -75.6972),
    "YYC": ("Calgary", "Canada", "CA", 51.0447, -114.0719),
    "BHS": ("Beauharnois", "Canada", "CA", 45.3156, -73.8732),
    "YVR": ("Vancouver", "Canada", "CA", 49.2827, -123.1207),
    "YHZ": ("Halifax", "Canada", "CA", 44.6488, -63.5752),
    "MEX": ("Mexico City", "Mexico", "MX", 19.4326, -99.1332),
    "QRO": ("Queretaro", "Mexico", "MX", 20.5888, -100.3899),
    "GRU": ("Sao Paulo", "Brazil", "BR", -23.5505, -46.6333),
    "GIG": ("Rio de Janeiro", "Brazil", "BR", -22.9068, -43.1729),
    "FOR": ("Fortaleza", "Brazil", "BR", -3.7172, -38.5433),
    "EZE": ("Buenos Aires", "Argentina", "AR", -34.6037, -58.3816),
    "SCL": ("Santiago", "Chile", "CL", -33.4489, -70.6693),
    "BOG": ("Bogota", "Colombia", "CO", 4.7110, -74.0721),
    "LIM": ("Lima", "Peru", "PE", -12.0464, -77.0428),
    # Africa
    "JNB": ("Johannesburg", "South Africa", "ZA", -26.2041, 28.0473),
    "CPT": ("Cape Town", "South Africa", "ZA", -33.9249, 18.4241),
    "DUR": ("Durban", "South Africa", "ZA", -29.8587, 31.0218),
    "LOS": ("Lagos", "Nigeria", "NG", 6.5244, 3.3792),
    "ACC": ("Accra", "Ghana", "GH", 5.6037, -0.1870),
    "DKR": ("Dakar", "Senegal", "SN", 14.7167, -17.4677),
    "NBO": ("Nairobi", "Kenya", "KE", -1.2921, 36.8219),
    "MBA": ("Mombasa", "Kenya", "KE", -4.0435, 39.6682),
    "CMN": ("Casablanca", "Morocco", "MA", 33.5731, -7.5898),
    "TUN": ("Tunis", "Tunisia", "TN", 36.8065, 10.1815),
    "ALG": ("Algiers", "Algeria", "DZ", 36.7538, 3.0588),
}

# Real-world PoP footprints for major global Anycast networks
CLOUDFLARE_POPS = (
    "KHI", "ISB", "LHE", "FJR", "DXB", "BAH", "DOH", "RUH", "JED", "DMM", "MCT", "KWI", "AMM", "CAI", "IST",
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
    "KHI", "LHE", "ISB", "FJR", "DXB", "DOH", "BAH", "RUH", "MCT", "IST", "BOM", "DEL", "MAA", "SIN", "HKG",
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

# Cloud provider region tokens inside hostnames (AWS EC2, GCP, Azure)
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

# Pre-parsed IP prefixes for TRUE global BGP Anycast networks
# (Note: Akamai is DNS-routed Unicast + local ISP caches, NOT Anycast — handled via Step 3 physics if stale!)
_ANYCAST_CIDRS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = [
    # Cloudflare Anycast (incl. Anthropic Magic Transit edge)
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
    (ipaddress.ip_network("160.79.104.0/23"), "Cloudflare"),
    (ipaddress.ip_network("2606:4700::/32"), "Cloudflare"),
    (ipaddress.ip_network("2803:f800::/32"), "Cloudflare"),
    (ipaddress.ip_network("2400:cb00::/32"), "Cloudflare"),
    (ipaddress.ip_network("2607:6bc0::/32"), "Cloudflare"),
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
    # Google Public DNS & Google Cloud Global Load Balancer Anycast
    (ipaddress.ip_network("8.8.8.0/24"), "Google Edge"),
    (ipaddress.ip_network("8.8.4.0/24"), "Google Edge"),
    (ipaddress.ip_network("34.107.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("34.110.128.0/17"), "Google Edge"),
    (ipaddress.ip_network("34.111.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("34.117.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("34.120.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("34.128.128.0/17"), "Google Edge"),
    (ipaddress.ip_network("34.149.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("34.160.0.0/16"), "Google Edge"),
    (ipaddress.ip_network("35.190.0.0/17"), "Google Edge"),
    (ipaddress.ip_network("35.201.64.0/18"), "Google Edge"),
    (ipaddress.ip_network("35.227.192.0/18"), "Google Edge"),
    (ipaddress.ip_network("35.241.0.0/18"), "Google Edge"),
    (ipaddress.ip_network("35.244.128.0/17"), "Google Edge"),
    (ipaddress.ip_network("2001:4860:4860::/48"), "Google Edge"),
    (ipaddress.ip_network("2600:1901::/48"), "Google Edge"),
    # Quad9
    (ipaddress.ip_network("9.9.9.0/24"), "Quad9"),
    (ipaddress.ip_network("149.112.112.0/24"), "Quad9"),
]

# Major Internet Exchange Point (IXP) peering LAN prefixes -> ground-truth physical exchange city!
# Format: (IPNetwork, IXP Name, City, Country, CountryCode, Lat, Lng)
_IXP_PREFIXES: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str, str, str, float, float]] = [
    (ipaddress.ip_network("80.81.192.0/21"), "DE-CIX Frankfurt", "Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    (ipaddress.ip_network("2001:7f8::/48"), "DE-CIX Frankfurt", "Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    (ipaddress.ip_network("80.249.208.0/21"), "AMS-IX Amsterdam", "Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    (ipaddress.ip_network("2001:7f8:1::/48"), "AMS-IX Amsterdam", "Amsterdam", "Netherlands", "NL", 52.3676, 4.9041),
    (ipaddress.ip_network("195.66.224.0/22"), "LINX London", "London", "United Kingdom", "GB", 51.5074, -0.1278),
    (ipaddress.ip_network("195.66.236.0/22"), "LINX London", "London", "United Kingdom", "GB", 51.5074, -0.1278),
    (ipaddress.ip_network("2001:7f8:4::/48"), "LINX London", "London", "United Kingdom", "GB", 51.5074, -0.1278),
    (ipaddress.ip_network("185.1.33.0/24"), "UAE-IX Dubai", "Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708),
    (ipaddress.ip_network("185.1.16.0/24"), "UAE-IX Dubai", "Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708),
    (ipaddress.ip_network("185.1.242.0/24"), "UAE-IX Dubai", "Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708),
    (ipaddress.ip_network("206.126.236.0/22"), "Equinix Ashburn", "Ashburn", "United States", "US", 39.0438, -77.4874),
    (ipaddress.ip_network("27.111.228.0/22"), "Equinix Singapore", "Singapore", "Singapore", "SG", 1.3521, 103.8198),
    (ipaddress.ip_network("103.16.102.0/23"), "Equinix Singapore", "Singapore", "Singapore", "SG", 1.3521, 103.8198),
    (ipaddress.ip_network("123.255.90.0/23"), "HKIX Hong Kong", "Hong Kong", "Hong Kong", "HK", 22.3193, 114.1694),
    (ipaddress.ip_network("212.119.27.0/24"), "France-IX Paris", "Paris", "France", "FR", 48.8566, 2.3522),
    (ipaddress.ip_network("195.69.144.0/22"), "Equinix Frankfurt", "Frankfurt", "Germany", "DE", 50.1109, 8.6821),
    (ipaddress.ip_network("202.167.228.0/23"), "Equinix Tokyo", "Tokyo", "Japan", "JP", 35.6762, 139.6503),
]

# Major global cloud / CDN backbone ASNs whose raw DB-IP registry records often point to HQ
# (Mountain View, Redmond, Seattle, San Francisco, Ashburn) rather than the physical transit router city.
CLOUD_BACKBONE_ASNS: set[int] = {
    15169,   # Google
    396982,  # Google Cloud
    8075,    # Microsoft
    8068,    # Microsoft
    16509,   # Amazon AWS
    14618,   # Amazon AWS
    13335,   # Cloudflare
    209242,  # Cloudflare
    32934,   # Meta / Facebook
    54113,   # Fastly
    20940,   # Akamai
    16625,   # Akamai
    36459,   # GitHub
    6507,    # Riot Direct
    45102,   # Alibaba Cloud
    132203,  # Tencent Cloud
}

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

# Unambiguous backbone router & CDN rDNS patterns encoding exact 3-letter IATA city/airport codes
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
    # Google 1e100.net edge hostnames: mct01s01-in-f14.1e100.net, fjr02s04-in-x0e.1e100.net
    re.compile(r"(?:^|\.)([a-z]{3})\d{2}s\d{2}-in-[a-z0-9]+\.1e100\.net$", re.IGNORECASE),
    # Amazon CloudFront edge POP: server-18-66-154-106.mct50.r.cloudfront.net
    re.compile(r"\.([a-z]{3})\d{1,3}\.r\.cloudfront\.net$", re.IGNORECASE),
    # Meta / Facebook / Instagram edge caches: edge-star-mini6-shv-02-mct1.facebook.com, fmct1-1.fna.fbcdn.net
    re.compile(r"(?:shv-\d+-|edge-[a-z0-9-]+-)([a-z]{3})\d+\.(?:facebook\.com|fbcdn\.net|cdninstagram\.com)$", re.IGNORECASE),
    re.compile(r"(?:^|\.)f([a-z]{3})\d+-\d+\.fna\.(?:fbcdn\.net|whatsapp\.net)$", re.IGNORECASE),
    # Wikimedia Equinix edge: text-lb.eqsin.wikimedia.org -> sin, text-lb.eqiad.wikimedia.org -> iad
    re.compile(r"\beq([a-z]{3})\.wikimedia\.org$", re.IGNORECASE),
    # Netflix OpenConnect edge: ipv6-c001-lhr001-ix.1.oca.nflxvideo.net -> lhr
    re.compile(r"-([a-z]{3})\d{3}-[a-z0-9.-]+\.oca\.nflxvideo\.net$", re.IGNORECASE),
    # GitHub load balancers: lb-140-82-121-4-fra.github.com -> fra, lb-140-82-112-4-iad.github.com -> iad
    re.compile(r"^lb-\d+-\d+-\d+-\d+-([a-z]{3})\.github\.com$", re.IGNORECASE),
    # Inter.link / European & global transit routers: r6-fra3-de.as5405.net, cr1-ams2-nl.example.net
    re.compile(
        r"(?:^|[.-])(fra|ffm|ams|lhr|lon|cdg|par|mrs|mxp|mil|mad|bcn|zrh|vie|muc|ber|dus|ham|dub|arn|waw|prg|ath|sof|bru|sin|hkg|dxb|auh|fjr|bah|doh|ruh|jed|mct|bom|maa|pnq|nrt|tyo|kix|icn|tpe|kul|bkk|syd|mel|iad|ewr|jfk|ord|dfw|lax|sjc|sfo|sea|mia|atl|yyz|yul|yvr|jnb|cpt|gru|khi|isb|lhe)\d*(?:[.-](?:de|nl|uk|gb|fr|it|es|ch|at|ie|se|pl|cz|gr|bg|be|sg|hk|ae|bh|qa|sa|om|in|jp|kr|tw|my|th|au|us|ca|za|br|pk)(?:\.|$)|\.as\d+\.)",
        re.IGNORECASE,
    ),
    # Valve / Riot / Akamai / Equinix / Telia / PCCW / Tata / DigitalOcean / Hetzner router labels
    re.compile(
        r"(?:^|[.-])(fra|ffm|ams|lhr|lon|cdg|mrs|mxp|mad|zrh|vie|sin|hkg|dxb|fjr|bah|mct|bom|nrt|icn|syd|iad|ewr|jfk|ord|dfw|lax|sjc|sea|mia|atl|jnb|gru)\d*\.(?:valve\.net|riotgames\.com|equinix\.com|telia\.net|pccw\.com|tatacommunications\.com|cloudflare\.com|amazonaws\.com|googleusercontent\.com)$",
        re.IGNORECASE,
    ),
]

FiberKmFn = Callable[[float, float, str], Optional[float]]


def lookup_ixp_location(ip_str: str) -> Optional[tuple[str, str, str, str, float, float]]:
    """Return (ixp_name, city, country, country_code, lat, lng) if IP sits on a known public IXP LAN."""
    clean = (ip_str or "").split("%")[0].strip()
    if not clean:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return None
    for net, ixp_name, city, country, cc, lat, lng in _IXP_PREFIXES:
        if ip_obj.version == net.version and ip_obj in net:
            return (ixp_name, city, country, cc, lat, lng)
    return None


def is_cloud_backbone_asn(asn: int = 0) -> bool:
    """Return True if raw DB-IP coordinates on intermediate hops for this ASN are unreliable HQ stubs."""
    return bool(asn and int(asn) in CLOUD_BACKBONE_ASNS)


def is_satellite_asn_or_org(asn: int = 0, org_name: str = "") -> bool:
    """Return True if the ASN or organization belongs to a real satellite internet operator."""
    if asn and asn in SATELLITE_ASNS:
        return True
    low = (org_name or "").lower()
    return bool(low and any(kw in low for kw in SATELLITE_ORG_KEYWORDS))


def detect_anycast_provider(
    ip_str: str, asn: int = 0, org_name: str = "", domain: str = ""
) -> Optional[str]:
    """Identify if an IP belongs to a globally BGP-anycasted edge network."""
    clean_ip = ip_str.split("%")[0].strip()
    if clean_ip:
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            for net, provider in _ANYCAST_CIDRS:
                if ip_obj.version == net.version and ip_obj in net:
                    return provider
        except ValueError:
            pass

    if asn in (13335, 209242, 399358):
        return "Cloudflare"
    if asn == 54113:
        return "Fastly"
    if asn == 19281:
        return "Quad9"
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
    if "riot games" in org_low:
        return "Riot Direct"
    return None


def parse_hostname_location(hostname: str) -> Optional[tuple[str, str, str, str, float, float]]:
    """
    Extract exact (code, city, country, country_code, lat, lng) from carrier/cloud rDNS hostnames
    like `ae61-0.ier01.dxb20.ntwk.msn.net` (Dubai), `edge-star-mini6-shv-02-mct1.facebook.com` (Muscat),
    `text-lb.eqsin.wikimedia.org` (Singapore), or `ffm-b5-link.ip.twelve99.net` (Frankfurt).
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


def _extract_pop_from_headers(headers: httpx.Headers, body: str = "") -> Optional[tuple[str, str]]:
    """Parse exact 3-letter IATA PoP code from standard CDN edge response headers or trace body."""
    # 1. Cloudflare /cdn-cgi/trace body (`colo=SIN`) or CF-RAY (`a633da80cc2efd39-SIN`)
    if body:
        for line in body.splitlines():
            if line.startswith("colo="):
                cand = line.split("=", 1)[1].strip().upper()
                if cand in POP_COORDS:
                    return (cand, f"Cloudflare edge trace ({cand})")

    cf_ray = headers.get("cf-ray", "")
    if cf_ray and "-" in cf_ray:
        cand = cf_ray.rsplit("-", 1)[-1].strip().upper()
        if len(cand) == 3 and cand in POP_COORDS:
            return (cand, f"CF-RAY header ({cand})")

    # 2. AWS CloudFront (`X-Amz-Cf-Pop: MCT50-P5`)
    amz_pop = headers.get("x-amz-cf-pop", "")
    if amz_pop:
        m = re.match(r"^([A-Za-z]{3})", amz_pop.strip())
        if m and m.group(1).upper() in POP_COORDS:
            code = m.group(1).upper()
            return (code, f"CloudFront X-Amz-Cf-Pop ({amz_pop.strip()})")

    # 3. Fastly / Varnish (`X-Served-By: cache-fjr990021-FJR` or comma-separated shield+edge)
    served_by = headers.get("x-served-by", "")
    if served_by:
        parts = [p.strip() for p in served_by.split(",") if p.strip()]
        for part in reversed(parts):
            m = re.search(r"-([A-Za-z]{3})$", part)
            if m and m.group(1).upper() in POP_COORDS:
                code = m.group(1).upper()
                return (code, f"Fastly X-Served-By ({part})")

    # 4. Microsoft Edge / Azure Front Door (`X-MSEdge-Ref: Ref A: ... Ref B: FRA261110505034 ...`)
    ms_ref = headers.get("x-msedge-ref", "")
    if ms_ref:
        m = re.search(r"\bRef B:\s*([A-Za-z]{3})[A-Za-z0-9]+", ms_ref)
        if m and m.group(1).upper() in POP_COORDS:
            code = m.group(1).upper()
            return (code, f"Azure X-MSEdge-Ref ({code})")

    return None


async def probe_edge_pop_header(
    ip_str: str,
    port: int = 443,
    domain: str = "",
    provider: Optional[str] = None,
) -> Optional[tuple[str, str]]:
    """
    Lightweight, zero-payload response-header check on Anycast/CDN endpoints.
    Privacy-hardened: NEVER sends cleartext HTTP port-80 probes or user Host headers for
    encrypted TLS connections (443/8443). Returns `(pop_code, source_description)` when
    the edge server explicitly reports its IATA PoP.
    """
    if port not in (80, 443, 8080, 8443):
        return None
    clean_ip = ip_str.split("%")[0].strip()
    if not clean_ip:
        return None
    host_lit = f"[{clean_ip}]" if ":" in clean_ip else clean_ip
    is_tls_port = port in (443, 8443)
    scheme = "https" if is_tls_port else "http"
    port_part = "" if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f":{port}"

    try:
        async with httpx.AsyncClient(
            verify=False,
            timeout=2.2,
            follow_redirects=False,
        ) as client:
            # Fast path for Cloudflare: query /cdn-cgi/trace over the observed scheme ONLY,
            # using a neutral Host header so user domains are never transmitted needlessly.
            if provider == "Cloudflare":
                url = f"{scheme}://{host_lit}{port_part}/cdn-cgi/trace"
                try:
                    resp = await client.get(
                        url,
                        headers={"Host": "www.cloudflare.com", "User-Agent": "NetScope/1.0"},
                    )
                    hit = _extract_pop_from_headers(resp.headers, resp.text)
                    if hit:
                        return hit
                except Exception:
                    pass

            # Standard HEAD probe strictly on the observed port/scheme (NO HTTP/80 fallback for TLS!)
            url = f"{scheme}://{host_lit}{port_part}/"
            host_hdr = (
                domain
                if (is_tls_port and domain and "." in domain)
                else "netscope-edge-check.invalid"
            )
            try:
                resp = await client.head(
                    url,
                    headers={"Host": host_hdr, "User-Agent": "NetScope/1.0"},
                )
                hit = _extract_pop_from_headers(resp.headers)
                if hit:
                    return hit
                # Fastly Varnish emits X-Served-By on unconfigured Host headers when customer VCL strips it
                if provider == "Fastly" and host_hdr != "netscope-edge-check.invalid":
                    resp2 = await client.head(
                        url,
                        headers={"Host": "netscope-edge-check.invalid", "User-Agent": "NetScope/1.0"},
                    )
                    hit2 = _extract_pop_from_headers(resp2.headers)
                    if hit2:
                        return hit2
            except Exception:
                pass
    except Exception:
        pass
    return None


def _filter_reachable_pops(
    codes: tuple[str, ...], home_country_code: str = ""
) -> tuple[str, ...]:
    """
    Respect real-world regional subsea/terrestrial internet peering boundaries:
    Pakistan (PK) has no direct overland peering to New Delhi (DEL); international traffic
    exits via Karachi subsea cables to the Gulf (DXB/FJR/BAH/MCT), Mumbai (BOM), Singapore (SIN), or Europe.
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
    fiber_km_fn: Optional[FiberKmFn] = None,
    target_fiber_km: Optional[float] = None,
    max_fiber_km: Optional[float] = None,
) -> tuple[str, str, str, str, float, float, float]:
    """
    Return the closest (or real subsea-fiber RTT-matched) PoP
    (code, city, country, cc, lat, lng, dist_km) to (lat, lng).
    """
    raw_codes = PROVIDER_POPS.get(provider or "", tuple(POP_COORDS.keys()))
    codes = _filter_reachable_pops(raw_codes, home_country_code)
    best: Optional[tuple[str, str, str, str, float, float, float]] = None
    best_score = 1e18

    use_fiber = fiber_km_fn is not None and target_fiber_km is not None
    for code in codes:
        info = POP_COORDS.get(code)
        if not info:
            continue
        city, country, cc, plat, plng = info
        d = haversine_km(lat, lng, plat, plng)
        if max_km is not None and d > max_km:
            continue

        if use_fiber:
            fkm = fiber_km_fn(plat, plng, country) if fiber_km_fn else None
            eff_fkm = float(fkm) if (fkm is not None and fkm > 0) else (d * 1.38)
            if max_fiber_km is not None and eff_fkm > max_fiber_km:
                continue
            score = abs(eff_fkm - float(target_fiber_km))
        else:
            score = abs(d - target_km) if target_km is not None else d

        if score < best_score:
            best_score = score
            best = (code, city, country, cc, plat, plng, d)

    if best is not None:
        return best
    if max_km is not None or target_km is not None or target_fiber_km is not None:
        return nearest_pop(
            lat,
            lng,
            provider=provider,
            max_km=None,
            home_country_code=home_country_code,
            target_km=None,
            fiber_km_fn=None,
            target_fiber_km=None,
            max_fiber_km=None,
        )
    city, country, cc, plat, plng = POP_COORDS["DXB"]
    return ("DXB", city, country, cc, plat, plng, haversine_km(lat, lng, plat, plng))


def pop_info(code: str) -> Optional[tuple[str, str, str, float, float]]:
    return POP_COORDS.get((code or "").strip().upper())


async def probe_cloudflare_edge() -> dict[str, str]:
    """
    Privacy-safe live probe of `https://1.1.1.1/cdn-cgi/trace`.
    Returns the exact real-time Cloudflare BGP PoP IATA code (e.g. `KHI`, `DXB`, `LHR`),
    public IP, country code, and whether WARP VPN is active.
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
    verified_edge_pop: Optional[tuple[str, str]] = None,
    fiber_km_fn: Optional[FiberKmFn] = None,
    access_baseline_ms: float = 22.0,
) -> dict[str, Any]:
    """
    Combine offline DB-IP GeoIP with honest, evidence-first real-time network intelligence:
      0. Live CDN Edge Response Header PoP (`CF-RAY`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`)
      1. Ground-truth IXP peering LAN prefix or carrier/cloud rDNS IATA (fiber speed-of-light guarded)
      2. Verified penultimate traceroute router (`rdns` / `ixp` from a completed trace) — ABOVE guessing!
      3. Global BGP Anycast edge resolution (tightly regional RTT <= 95ms above access baseline only;
         never spins cross-continental roulette on ambiguous high-RTT circles!)
      4. Strict Optical-Fiber Speed-of-Light validation (known providers within regional radius only;
         unknown ASNs or ambiguous multi-continent RTTs honestly report `rtt_mismatch`!)
      5. Satellite ISP detection (Starlink, OneWeb, Viasat, etc.)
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

    baseline = max(5.0, min(90.0, float(access_baseline_ms or 22.0)))

    # Physical-machine RTT, edge header & hop probes apply relative to `home` when `home` is auto-detected
    # OR manually pinned within 1500 km of the user's real internet gateway (e.g., Mianwali vs Lahore).
    # For Tier 0 verified edge headers, also allow when physical_coords is unknown (not simulating a distant city).
    distant_sim = bool(
        not home.auto_detect
        and physical_coords is not None
        and haversine_km(home.lat, home.lng, physical_coords[0], physical_coords[1]) > 1500.0
    )
    rtt_valid_for_home = bool(
        home.auto_detect
        or (
            physical_coords is not None
            and haversine_km(home.lat, home.lng, physical_coords[0], physical_coords[1]) <= 1500.0
        )
    )
    allow_live_edge = not distant_sim

    provider = detect_anycast_provider(ip_str, asn=asn, org_name=org_name, domain=domain)

    # 0. Ground-Truth Live Edge PoP Header Verification (`CF-RAY`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`)
    if allow_live_edge and verified_edge_pop:
        e_code, e_src = verified_edge_pop
        e_info = pop_info(e_code)
        if e_info:
            e_city, e_country, e_cc, e_lat, e_lng = e_info
            if provider:
                edge_label = provider if provider.endswith("Edge") else f"{provider} Edge"
            else:
                edge_label = "Verified Edge"
            out["city"] = f"{e_city} ({edge_label})"
            out["country"] = e_country
            out["country_code"] = e_cc
            out["lat"] = round(e_lat, 4)
            out["lng"] = round(e_lng, 4)
            out["is_anycast"] = True
            out["geo_confidence"] = "verified_edge"
            if out["transport_medium"] != "satellite":
                out["transport_medium"] = "anycast_edge"
            old_lat, old_lng = raw_geo.get("lat"), raw_geo.get("lng")
            moved_km = (
                haversine_km(float(old_lat), float(old_lng), e_lat, e_lng)
                if (old_lat is not None and old_lng is not None)
                else 9999.0
            )
            rtt_part = f" · {rtt_ms:.0f}ms RTT" if (rtt_ms is not None and rtt_ms > 0) else ""
            out["geo_corrected"] = moved_km > 150.0
            out["geo_note"] = (
                f"Verified via live {e_src}{rtt_part}"
                + (f" · DB-IP listed {orig_label}" if moved_km > 150.0 else "")
            )
            return out

    # 1a. Ground-truth IXP peering LAN prefix (DE-CIX, AMS-IX, LINX, UAE-IX, Equinix)
    ixp_hit = lookup_ixp_location(ip_str)
    if ixp_hit:
        ixp_name, city, country, cc, lat, lng = ixp_hit
        changed = (
            out.get("lat") is None
            or haversine_km(float(out["lat"]), float(out["lng"]), lat, lng) > 80.0
        )
        out["city"] = city
        out["country"] = country
        out["country_code"] = cc
        out["lat"] = round(lat, 4)
        out["lng"] = round(lng, 4)
        out["geo_confidence"] = "verified_rdns"
        if changed:
            out["geo_corrected"] = True
            out["geo_note"] = f"Verified IXP peering LAN ({ixp_name}) · DB-IP listed {orig_label}"
        return out

    # 1b. Ground-truth rDNS IATA / cloud-region code (guarded by subsea-fiber speed-of-light RTT physics!)
    for host_candidate in (rdns_host, domain):
        parsed = parse_hostname_location(host_candidate)
        if parsed:
            code, city, country, cc, lat, lng = parsed
            cand_km = haversine_km(home.lat, home.lng, lat, lng)
            cand_floor_ms = cand_km / 102.5
            if fiber_km_fn is not None and cand_km > 1800.0:
                cf_km = fiber_km_fn(lat, lng, country)
                if cf_km is not None and cf_km > 0:
                    cand_floor_ms = max(cand_floor_ms, (float(cf_km) / 100.0) * 0.85)
            # Never trust a hostname token if measured RTT beats the speed of light in optical fiber!
            if (
                rtt_valid_for_home
                and rtt_ms is not None
                and rtt_ms > 1.0
                and cand_km > 1800.0
                and rtt_ms < cand_floor_ms
            ):
                continue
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

    # Compute raw DB-IP optical-fiber floor once for Tiers 2-4
    lat_val = out.get("lat")
    lng_val = out.get("lng")
    claimed_km = (
        haversine_km(home.lat, home.lng, float(lat_val), float(lng_val))
        if (lat_val is not None and lng_val is not None)
        else None
    )
    direct_floor = (
        ((claimed_km * 1.22) / 102.0 + baseline * 0.5)
        if (claimed_km is not None and claimed_km > 3000.0)
        else ((claimed_km / 102.0) if claimed_km is not None else 0.0)
    )
    fiber_floor = (
        max(direct_floor, float(claimed_fiber_rtt_ms) * 0.85)
        if (claimed_fiber_rtt_ms is not None and claimed_fiber_rtt_ms > 0)
        else direct_floor
    )

    # 2. Verified Penultimate Traceroute Router (rDNS / IXP from completed trace — PRIORITIZED ABOVE Anycast PoP guessing!)
    if rtt_valid_for_home and verified_hop_geo and verified_hop_geo.get("lat") is not None:
        h_lat = float(verified_hop_geo["lat"])
        h_lng = float(verified_hop_geo["lng"])
        h_dist = haversine_km(home.lat, home.lng, h_lat, h_lng)
        hop_phys_ok = (
            rtt_ms is None
            or rtt_ms <= 1.0
            or h_dist <= max(750.0, rtt_ms * 102.0)
        )
        # Apply verified penultimate hop whenever this is Anycast OR DB-IP violates fiber speed of light
        dbip_impossible = bool(
            rtt_ms is not None
            and rtt_ms > 1.0
            and claimed_km is not None
            and claimed_km > 1800.0
            and rtt_ms < fiber_floor
        )
        if hop_phys_ok and (provider or dbip_impossible or lat_val is None):
            h_city = str(verified_hop_geo.get("city") or "Unknown")
            h_country = str(verified_hop_geo.get("country") or "Unknown")
            h_cc = str(verified_hop_geo.get("country_code") or "XX")
            hop_src = str(verified_hop_geo.get("source") or "transit router")
            old_lat, old_lng = raw_geo.get("lat"), raw_geo.get("lng")
            moved_km = (
                haversine_km(float(old_lat), float(old_lng), h_lat, h_lng)
                if (old_lat is not None and old_lng is not None)
                else 9999.0
            )
            out["city"] = f"{h_city} (Verified Route)"
            out["country"] = h_country
            out["country_code"] = h_cc
            out["lat"] = round(h_lat, 4)
            out["lng"] = round(h_lng, 4)
            out["is_anycast"] = bool(provider or moved_km > 250.0)
            out["geo_corrected"] = moved_km > 150.0
            out["geo_confidence"] = "verified_hop"
            if provider and out["transport_medium"] != "satellite":
                out["transport_medium"] = "anycast_edge"
            rtt_part = f" · {rtt_ms:.0f}ms RTT" if (rtt_ms is not None and rtt_ms > 0) else ""
            out["geo_note"] = (
                f"Verified via live {hop_src}{rtt_part}"
                + (f" · DB-IP listed {orig_label}" if moved_km > 150.0 else "")
            )
            return out

    # 3. Global BGP Anycast Network Resolution (Honest Regional Guard — NO Cross-Continental Roulette!)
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
        elif provider == "Google Edge" and not out.get("org"):
            out["org"] = "Google Cloud Edge"
            out["asn"] = 15169

        resolved_pop: Optional[tuple[str, str, str, str, float, float]] = None
        net_rtt: Optional[float] = (
            max(0.0, float(rtt_ms) - baseline)
            if (rtt_valid_for_home and rtt_ms is not None and rtt_ms > 1.0)
            else None
        )

        # Confirm `live_cf_colo` (from 1.1.1.1) when RTT is consistent with that local PoP
        if provider == "Cloudflare" and live_cf_colo:
            cf_info = pop_info(live_cf_colo)
            if cf_info:
                c_city, c_country, c_cc, c_lat, c_lng = cf_info
                c_dist = haversine_km(home.lat, home.lng, c_lat, c_lng)
                max_expected_colo_rtt = max(85.0, baseline + c_dist / 32.0 + 35.0)
                colo_rtt_ok = (
                    not rtt_valid_for_home
                    or rtt_ms is None
                    or rtt_ms <= max_expected_colo_rtt
                )
                if colo_rtt_ok and (rtt_valid_for_home or c_dist <= 2200.0):
                    resolved_pop = (live_cf_colo.upper(), c_city, c_country, c_cc, c_lat, c_lng)

        # If measured RTT puts us in the ambiguous multi-continent ring (> 95ms above access baseline)
        # where Europe, East Asia, and South Africa overlap, DO NOT spin the PoP roulette wheel!
        if resolved_pop is None and net_rtt is not None and net_rtt > 95.0:
            if out["transport_medium"] != "satellite":
                out["transport_medium"] = "anycast_edge"
            dbip_impossible = bool(
                claimed_km is not None and claimed_km > 1800.0 and float(rtt_ms or 0.0) < fiber_floor
            )
            if dbip_impossible or lat_val is None:
                out["geo_confidence"] = "rtt_mismatch"
                out["geo_corrected"] = False
                if lat_val is None:
                    # Ensure flow can still render cleanly if raw DB-IP lacked coordinates
                    code, c_city, c_country, c_cc, c_lat, c_lng, _ = nearest_pop(
                        home.lat, home.lng, provider=provider, home_country_code=home.country_code
                    )
                    out["city"] = f"{c_city} ({provider} — Est.)"
                    out["country"] = c_country
                    out["country_code"] = c_cc
                    out["lat"] = round(c_lat, 4)
                    out["lng"] = round(c_lng, 4)
                out["geo_note"] = (
                    f"{provider} Anycast · Measured {rtt_ms:.0f}ms RTT is faster than optical fiber limit "
                    f"to {orig_label} (~{fiber_floor:.0f}ms) — exact regional edge hidden by CDN/ICMP filtering"
                )
            else:
                out["geo_confidence"] = "anycast_edge"
                out["geo_note"] = f"{provider} Anycast · {rtt_ms:.0f}ms RTT consistent with {orig_label}"
            return out

        if resolved_pop is None:
            est_target_km: Optional[float] = None
            max_phys_km: Optional[float] = None
            est_fiber_km: Optional[float] = None
            max_fiber_km: Optional[float] = None
            if net_rtt is not None and rtt_ms is not None and rtt_ms > 20.0:
                est_target_km = max(140.0, net_rtt * 44.0)
                max_phys_km = max(700.0, float(rtt_ms) * 98.0)
                est_fiber_km = max(180.0, net_rtt * 72.0)
                max_fiber_km = max(950.0, float(rtt_ms) * 102.0)
            code, c_city, c_country, c_cc, c_lat, c_lng, _ = nearest_pop(
                home.lat,
                home.lng,
                provider=provider,
                max_km=max_phys_km,
                home_country_code=home.country_code,
                target_km=est_target_km,
                fiber_km_fn=fiber_km_fn if rtt_valid_for_home else None,
                target_fiber_km=est_fiber_km,
                max_fiber_km=max_fiber_km,
            )
            resolved_pop = (code, c_city, c_country, c_cc, c_lat, c_lng)

        p_code, p_city, p_country, p_cc, p_lat, p_lng = resolved_pop
        prov_label = provider if provider.endswith("Edge") else f"{provider} Edge"
        out["city"] = f"{p_city} ({prov_label})"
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
                else ("regional fiber-RTT matched PoP" if (rtt_valid_for_home and rtt_ms and rtt_ms > 20.0) else "nearest regional PoP")
            )
            out["geo_note"] = (
                f"{provider} Anycast Edge ({p_code}) via {via_part}{rtt_part} · "
                f"DB-IP registry listed {orig_label}"
            )
        return out

    # 4. Strict Speed-of-Light Optical Fiber RTT Physics Validation (Non-Anycast Servers)
    # Light in silica fiber (n ≈ 1.468) travels at ~204.2 km/ms one-way => round-trip floor = km / 102.1 ms.
    if (
        rtt_valid_for_home
        and rtt_ms is not None
        and rtt_ms > 1.0
        and claimed_km is not None
        and claimed_km > 1800.0
        and rtt_ms < fiber_floor
    ):
        net_rtt = max(0.0, float(rtt_ms) - baseline)
        org_low = org_name.lower()
        cand_codes: Optional[tuple[str, ...]] = None
        label_suffix = "Regional Edge"
        if asn == 6507 or "riot games" in org_low:
            cand_codes = RIOT_POPS
            label_suffix = "Riot Server"
        elif asn in (15169, 396982) or "google" in org_low:
            cand_codes = GOOGLE_EDGE_POPS
        elif asn in (16509, 14618) or "amazon" in org_low:
            cand_codes = CLOUDFRONT_POPS
        elif asn in (8068, 8075) or "microsoft" in org_low:
            cand_codes = MICROSOFT_EDGE_POPS
        elif asn in (20940, 16625) or "akamai" in org_low:
            cand_codes = AKAMAI_POPS
        elif asn in (45102, 132203, 37963) or any(
            k in org_low for k in ("alibaba", "aliyun", "tencent", "lilith", "bytedance")
        ):
            cand_codes = ASIAN_GAME_CLOUD_POPS
            label_suffix = "Game Cloud Edge"

        # Only resolve to a regional PoP when BOTH the provider footprint is known AND RTT is
        # tightly bounded regionally (<= 95ms above access baseline). NEVER fall back to
        # CLOUDFLARE_POPS for unknown ASNs and NEVER guess across continents!
        if cand_codes is not None and net_rtt <= 95.0:
            max_phys_km = max(600.0, float(rtt_ms) * 98.0)
            target_est_km = max(140.0, net_rtt * 44.0)
            target_est_fiber_km = max(180.0, net_rtt * 72.0)
            max_est_fiber_km = max(950.0, float(rtt_ms) * 102.0)

            filtered_codes = _filter_reachable_pops(cand_codes, home.country_code)
            best_pop = None
            best_err = 1e18
            for code in filtered_codes:
                info = POP_COORDS.get(code)
                if not info:
                    continue
                c_city, c_country, c_cc, p_lat, p_lng = info
                d = haversine_km(home.lat, home.lng, p_lat, p_lng)
                if d > max_phys_km:
                    continue
                if fiber_km_fn is not None:
                    fkm = fiber_km_fn(p_lat, p_lng, c_country)
                    eff_fkm = float(fkm) if (fkm is not None and fkm > 0) else (d * 1.38)
                    if eff_fkm > max_est_fiber_km:
                        continue
                    err = abs(eff_fkm - target_est_fiber_km)
                else:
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
                    f"RTT {rtt_ms:.0f}ms < {fiber_floor:.0f}ms optical fiber limit for {orig_label} "
                    f"· estimated regional {label_suffix.lower()} ({p_code})"
                )
                return out

        # Honest mismatch reporting: unknown ASN or ambiguous intercontinental RTT radius!
        out["geo_confidence"] = "rtt_mismatch"
        out["geo_corrected"] = False
        out["geo_note"] = (
            f"Measured {rtt_ms:.0f}ms RTT is faster than optical fiber limit to {orig_label} "
            f"(~{fiber_floor:.0f}ms) — exact regional edge hidden by CDN/ICMP filtering"
        )

    return out
