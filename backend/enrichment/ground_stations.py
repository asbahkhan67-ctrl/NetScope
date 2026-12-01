"""
Global Physical Ground Stations Registry for NetScope.
Unifies three real internet ground-infrastructure layers:
  1. Submarine Cable Landing Stations (CLS) — enriched live with actual TeleGeography cables landing nearby
  2. Major Internet Exchange Points & Regional Carrier Gateways (IXPs)
  3. Satellite Ground Gateways & Earth Teleports (PAKSAT, Starlink, GEO/LEO Teleports)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.config import CABLES_DIR
from backend.enrichment.geoip import haversine_km

# Curated major global physical Ground Stations (CLS, IXP, Satellite Teleport)
CURATED_GROUND_STATIONS: list[dict[str, Any]] = [
    # --- PAKISTAN & SOUTH ASIA ---
    {
        "id": "cls-karachi",
        "name": "Karachi Submarine Cable Landing Station",
        "short_name": "Karachi CLS",
        "station_type": "cls",
        "city": "Karachi",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 24.8450,
        "lng": 66.9900,
        "operator": "PTCL / Transworld (TW1) / Cybernet (PEACE)",
        "description": "Primary international subsea gateway for Pakistan connecting domestic fiber to Europe, Middle East, Africa, and Asia.",
        "cables": ["PEACE Cable", "Transworld (TW1)", "SeaMeWe-4", "SeaMeWe-5", "IMEWE", "AAE-1", "2Africa"],
    },
    {
        "id": "cls-gwadar",
        "name": "Gwadar Cable Landing Station",
        "short_name": "Gwadar CLS",
        "station_type": "cls",
        "city": "Gwadar",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 25.1264,
        "lng": 62.3225,
        "operator": "PTCL / International Subsea Consortium",
        "description": "Western Arabian Sea coastal landing hub linking Pakistan toward Oman and the Persian Gulf.",
        "cables": ["PEACE Cable", "Gulf-Arabian Subsea Branch"],
    },
    {
        "id": "ixp-pie-islamabad",
        "name": "PIE / PKIX Islamabad National Core",
        "short_name": "PIE Islamabad",
        "station_type": "ixp",
        "city": "Islamabad",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 33.6844,
        "lng": 73.0479,
        "operator": "Pakistan Internet Exchange (PTCL / PTA)",
        "description": "Northern Pakistan national peering exchange aggregating Islamabad, Rawalpindi, Mianwali, and KPK ISP traffic.",
        "cables": ["National Terrestrial Fiber Backbone (North-South)"],
    },
    {
        "id": "ixp-pie-lahore",
        "name": "PIE / PKIX Lahore Core Exchange",
        "short_name": "PIE Lahore",
        "station_type": "ixp",
        "city": "Lahore",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 31.5204,
        "lng": 74.3587,
        "operator": "Pakistan Internet Exchange / Local CDNs",
        "description": "Central Punjab regional carrier exchange hosting Google Global Cache, Cloudflare, and Meta local PoPs.",
        "cables": ["National Terrestrial Fiber Backbone (Punjab → Karachi)"],
    },
    {
        "id": "tp-paksat-lahore",
        "name": "PAKSAT SUPARCO Earth Station (Lahore)",
        "short_name": "PAKSAT Lahore",
        "station_type": "teleport",
        "city": "Lahore",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 31.4697,
        "lng": 74.2728,
        "operator": "SUPARCO / PAKSAT International",
        "description": "Satellite ground control and broadband gateway communicating with PAKSAT-1R & PAKSAT-MM1 geostationary satellites.",
        "cables": ["PAKSAT-MM1 (38.2°E GEO)", "C/Ku/Ka-Band Uplink"],
    },
    {
        "id": "cls-mumbai",
        "name": "Mumbai Versova / Mahim CLS",
        "short_name": "Mumbai CLS",
        "station_type": "cls",
        "city": "Mumbai",
        "country": "India",
        "country_code": "IN",
        "lat": 19.0760,
        "lng": 72.8300,
        "operator": "Tata Communications / Bharti Airtel / Reliance Jio",
        "description": "Major Indian Ocean submarine cable landing hub connecting South Asia to the Gulf, Europe, and Singapore.",
        "cables": ["SeaMeWe-4", "IMEWE", "EIG", "BBG", "MIST", "2Africa", "IEX"],
    },
    # --- MIDDLE EAST & GULF ---
    {
        "id": "cls-fujairah",
        "name": "Fujairah SmartHub Cable Landing Station",
        "short_name": "Fujairah CLS",
        "station_type": "cls",
        "city": "Fujairah",
        "country": "United Arab Emirates",
        "country_code": "AE",
        "lat": 25.1288,
        "lng": 56.3265,
        "operator": "e& (Etisalat) SmartHub",
        "description": "Key Arabian Sea submarine gateway landing TW1, SEA-ME-WE, AAE-1, and Gulf cables before feeding Dubai/Bahrain.",
        "cables": ["Transworld (TW1)", "SeaMeWe-4", "SeaMeWe-5", "AAE-1", "EIG", "GBI"],
    },
    {
        "id": "ixp-uae-dubai",
        "name": "UAE-IX / Equinix DX1 (Dubai)",
        "short_name": "UAE-IX Dubai",
        "station_type": "ixp",
        "city": "Dubai",
        "country": "United Arab Emirates",
        "country_code": "AE",
        "lat": 25.2048,
        "lng": 55.2708,
        "operator": "DE-CIX / du / Equinix",
        "description": "Largest Middle East internet exchange hosting AWS me-central-1, Microsoft UAE North, Cloudflare, and regional game PoPs.",
        "cables": ["Fujairah Terrestrial Corridor", "Gulf Ring Fiber"],
    },
    {
        "id": "ixp-bahrain",
        "name": "Bahrain IX & AWS me-south-1 Hub (Manama)",
        "short_name": "Bahrain IX",
        "station_type": "ixp",
        "city": "Manama",
        "country": "Bahrain",
        "country_code": "BH",
        "lat": 26.2285,
        "lng": 50.5860,
        "operator": "Batelco / AWS me-south-1 / Riot ME1",
        "description": "Major Middle East cloud & gaming hub hosting AWS Middle East (me-south-1) and Riot Games Middle East (ME1) match servers.",
        "cables": ["FOG", "GBI", "2Africa", "Batelco Gulf Fiber"],
    },
    {
        "id": "cls-muscat",
        "name": "Muscat / Barka Cable Landing Station",
        "short_name": "Muscat CLS",
        "station_type": "cls",
        "city": "Muscat",
        "country": "Oman",
        "country_code": "OM",
        "lat": 23.6100,
        "lng": 58.5400,
        "operator": "Omantel / Equinix MC1",
        "description": "Strategic Gulf of Oman subsea hub linking South Asia, East Africa, and Red Sea trunk cables.",
        "cables": ["EIG", "BBG", "AAE-1", "2Africa", "Silk Route Gateway"],
    },
    {
        "id": "cls-jeddah",
        "name": "Jeddah Red Sea Cable Landing Station",
        "short_name": "Jeddah CLS",
        "station_type": "cls",
        "city": "Jeddah",
        "country": "Saudi Arabia",
        "country_code": "SA",
        "lat": 21.4858,
        "lng": 39.1800,
        "operator": "stc / Mobily",
        "description": "Primary Red Sea subsea transit station along the Asia-to-Europe corridor.",
        "cables": ["SeaMeWe-4", "SeaMeWe-5", "IMEWE", "AAE-1", "2Africa", "EIG"],
    },
    {
        "id": "cls-suez-zafarana",
        "name": "Zafarana / Suez Red Sea CLS",
        "short_name": "Suez CLS",
        "station_type": "cls",
        "city": "Suez",
        "country": "Egypt",
        "country_code": "EG",
        "lat": 29.9668,
        "lng": 32.5498,
        "operator": "Telecom Egypt",
        "description": "Red Sea landing station where intercontinental cables transition onto terrestrial Egyptian fiber across the Suez corridor.",
        "cables": ["SeaMeWe-4", "SeaMeWe-5", "PEACE Cable", "AAE-1", "2Africa", "EIG"],
    },
    {
        "id": "cls-alexandria",
        "name": "Abu Talat / Alexandria Mediterranean CLS",
        "short_name": "Alexandria CLS",
        "station_type": "cls",
        "city": "Alexandria",
        "country": "Egypt",
        "country_code": "EG",
        "lat": 31.2001,
        "lng": 29.9187,
        "operator": "Telecom Egypt",
        "description": "Mediterranean exit gateway launching Asia-Europe cables toward Marseille, Palermo, and Genoa.",
        "cables": ["PEACE Cable", "SeaMeWe-4", "SeaMeWe-5", "IMEWE", "AAE-1", "2Africa"],
    },
    {
        "id": "tp-doha-leo",
        "name": "Doha / Gulf Satellite Teleport",
        "short_name": "Doha Teleport",
        "station_type": "teleport",
        "city": "Doha",
        "country": "Qatar",
        "country_code": "QA",
        "lat": 25.2854,
        "lng": 51.5310,
        "operator": "Es'hailSat / Regional LEO Gateway",
        "description": "Middle East satellite earth station relaying Ka/Ku-band GEO and regional LEO broadband traffic.",
        "cables": ["Es'hail-2 GEO", "LEO Regional Gateway"],
    },
    # --- EUROPE ---
    {
        "id": "cls-marseille",
        "name": "Marseille Interxion / Digital Realty CLS",
        "short_name": "Marseille CLS",
        "station_type": "cls",
        "city": "Marseille",
        "country": "France",
        "country_code": "FR",
        "lat": 43.2965,
        "lng": 5.3698,
        "operator": "Digital Realty / Orange / France-IX",
        "description": "Europe's #1 Mediterranean subsea gateway terminating 15+ cables from Asia, Middle East, and Africa before terrestrial fiber to Frankfurt/Paris/London.",
        "cables": ["PEACE Cable", "SeaMeWe-4", "SeaMeWe-5", "IMEWE", "AAE-1", "2Africa", "BlueMed"],
    },
    {
        "id": "cls-palermo",
        "name": "Palermo Sicily Hub CLS",
        "short_name": "Palermo CLS",
        "station_type": "cls",
        "city": "Palermo",
        "country": "Italy",
        "country_code": "IT",
        "lat": 38.1157,
        "lng": 13.3615,
        "operator": "Sparkle (Telecom Italia)",
        "description": "Central Mediterranean subsea hub linking Egypt, Greece, and North Africa into continental Italy and Germany.",
        "cables": ["SeaMeWe-4", "SeaMeWe-5", "BlueMed", "IMEWE"],
    },
    {
        "id": "ixp-decix-frankfurt",
        "name": "DE-CIX Frankfurt Core Exchange",
        "short_name": "DE-CIX Frankfurt",
        "station_type": "ixp",
        "city": "Frankfurt",
        "country": "Germany",
        "country_code": "DE",
        "lat": 50.1109,
        "lng": 8.6821,
        "operator": "DE-CIX / Equinix FR5",
        "description": "World's busiest internet exchange by peak throughput, connecting Marseille/Amsterdam subsea routes to Google, AWS eu-central-1, and European game servers.",
        "cables": ["Marseille-Frankfurt Dark Fiber", "Rhine-Ruhr Backbone"],
    },
    {
        "id": "ixp-amsix",
        "name": "AMS-IX Amsterdam Exchange",
        "short_name": "AMS-IX",
        "station_type": "ixp",
        "city": "Amsterdam",
        "country": "Netherlands",
        "country_code": "NL",
        "lat": 52.3676,
        "lng": 4.9041,
        "operator": "AMS-IX / Nikhef / Equinix AM5",
        "description": "Major North Sea & European peering hub hosting gaming, CDN, and North Atlantic transit routes.",
        "cables": ["North Sea Subsea Rings", "Transatlantic Backhaul"],
    },
    {
        "id": "ixp-linx-london",
        "name": "LINX London Docklands Exchange",
        "short_name": "LINX London",
        "station_type": "ixp",
        "city": "London",
        "country": "United Kingdom",
        "country_code": "GB",
        "lat": 51.5074,
        "lng": -0.0200,
        "operator": "LINX / Telehouse North",
        "description": "Primary UK internet exchange connecting Transatlantic cables from Bude/Cornwall to Europe.",
        "cables": ["Cornwall-London Backbone", "UK-NL / UK-FR Crossings"],
    },
    {
        "id": "cls-bude",
        "name": "Bude / Widemouth Bay Transatlantic CLS",
        "short_name": "Bude CLS",
        "station_type": "cls",
        "city": "Bude",
        "country": "United Kingdom",
        "country_code": "GB",
        "lat": 50.8270,
        "lng": -4.5440,
        "operator": "Vodafone / BT / Subsea Consortia",
        "description": "Historic Atlantic cable landing station linking the UK and Europe directly to New York and Virginia.",
        "cables": ["Apollo", "Grace Hopper", "Amitié", "EIG", "TAT-14"],
    },
    {
        "id": "tp-goonhilly",
        "name": "Goonhilly Earth Station (Cornwall)",
        "short_name": "Goonhilly Teleport",
        "station_type": "teleport",
        "city": "Cornwall",
        "country": "United Kingdom",
        "country_code": "GB",
        "lat": 50.0481,
        "lng": -5.1820,
        "operator": "Goonhilly Earth Station Ltd / Starlink UK",
        "description": "Deep-space, GEO, and Starlink LEO gateway teleport on the UK's Lizard Peninsula.",
        "cables": ["Starlink UK Gateway", "OneWeb / GEO Dishes"],
    },
    # --- ASIA-PACIFIC ---
    {
        "id": "cls-tuas-singapore",
        "name": "Tuas / Changi Submarine CLS (Singapore)",
        "short_name": "Tuas CLS",
        "station_type": "cls",
        "city": "Singapore",
        "country": "Singapore",
        "country_code": "SG",
        "lat": 1.3200,
        "lng": 103.6400,
        "operator": "Singtel / Equinix SG3",
        "description": "Asia-Pacific's primary subsea crossroads linking Indian Ocean cables from Karachi/Mumbai to Hong Kong, Japan, Australia, and the Pacific.",
        "cables": ["SeaMeWe-4", "SeaMeWe-5", "MIST", "AAE-1", "APG", "SJC", "ASC"],
    },
    {
        "id": "ixp-hkix",
        "name": "HKIX / Tseung Kwan O Hub (Hong Kong)",
        "short_name": "HKIX Hong Kong",
        "station_type": "ixp",
        "city": "Hong Kong",
        "country": "Hong Kong",
        "country_code": "HK",
        "lat": 22.3193,
        "lng": 114.2700,
        "operator": "HKIX / MEGA-i",
        "description": "East Asian peering & subsea gateway hosting APAC gaming clouds (Alibaba, Tencent, AWS ap-east-1).",
        "cables": ["APG", "AAE-1", "EAC-C2C", "SJC2"],
    },
    {
        "id": "cls-maruyama-japan",
        "name": "Maruyama / Chikura Trans-Pacific CLS",
        "short_name": "Maruyama CLS",
        "station_type": "cls",
        "city": "Minamiboso",
        "country": "Japan",
        "country_code": "JP",
        "lat": 35.0350,
        "lng": 139.9600,
        "operator": "KDDI / SoftBank / NTT",
        "description": "Primary Japanese Pacific Ocean gateway launching trans-Pacific fiber cables to Oregon and California.",
        "cables": ["FASTER", "JUPITER", "Unity", "APG", "PC-1"],
    },
    {
        "id": "tp-ibaraki-japan",
        "name": "Ibaraki / Yamaguchi Satellite Teleport",
        "short_name": "Ibaraki Teleport",
        "station_type": "teleport",
        "city": "Ibaraki",
        "country": "Japan",
        "country_code": "JP",
        "lat": 36.6900,
        "lng": 140.6900,
        "operator": "KDDI / Starlink Japan Gateway",
        "description": "East Asian LEO & GEO satellite earth station serving Pacific orbital links.",
        "cables": ["Starlink Japan Gateway", "Pacific GEO Links"],
    },
    # --- AMERICAS ---
    {
        "id": "cls-virginia-beach",
        "name": "Virginia Beach Transatlantic CLS",
        "short_name": "Virginia Beach CLS",
        "station_type": "cls",
        "city": "Virginia Beach",
        "country": "United States",
        "country_code": "US",
        "lat": 36.8529,
        "lng": -75.9780,
        "operator": "Telxius / Meta / Microsoft / Equinix",
        "description": "Ultra-high-capacity US East Coast cable landing hub feeding directly into Ashburn's Data Center Alley.",
        "cables": ["MAREA", "Dunant", "BRUSA", "SAEx"],
    },
    {
        "id": "ixp-equinix-ashburn",
        "name": "Equinix DC / Data Center Alley (Ashburn)",
        "short_name": "Ashburn IX",
        "station_type": "ixp",
        "city": "Ashburn",
        "country": "United States",
        "country_code": "US",
        "lat": 39.0438,
        "lng": -77.4874,
        "operator": "Equinix / AWS us-east-1",
        "description": "Largest concentration of internet cloud & peering infrastructure in North America.",
        "cables": ["Virginia Beach Fiber Corridor", "US East Backbone"],
    },
    {
        "id": "cls-bandon-oregon",
        "name": "Bandon / Hillsboro Trans-Pacific CLS",
        "short_name": "Oregon CLS",
        "station_type": "cls",
        "city": "Bandon",
        "country": "United States",
        "country_code": "US",
        "lat": 43.1190,
        "lng": -124.4084,
        "operator": "Google / Edge Cable / AWS",
        "description": "US West Coast landing station receiving FASTER, JUPITER, and NCP trans-Pacific cables from Japan and Asia.",
        "cables": ["FASTER", "JUPITER", "New Cross Pacific (NCP)", "Hawaiki"],
    },
    {
        "id": "tp-brewster-us",
        "name": "Brewster Earth Station & Starlink Gateway",
        "short_name": "Brewster Teleport",
        "station_type": "teleport",
        "city": "Brewster, WA",
        "country": "United States",
        "country_code": "US",
        "lat": 48.1460,
        "lng": -119.6930,
        "operator": "SpaceX Starlink / US Electrodynamics",
        "description": "Major North American satellite gateway teleport connecting LEO/GEO orbital relays to US fiber backbones.",
        "cables": ["Starlink US Gateway", "Trans-Pacific GEO"],
    },
]


class GroundStationRegistry:
    """Provides physical Ground Stations enriched with TeleGeography cable links."""

    def __init__(self, cables_dir: Path = CABLES_DIR) -> None:
        self.cables_dir = cables_dir
        self.stations: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        stations = [dict(s) for s in CURATED_GROUND_STATIONS]

        # Enrich CLS stations dynamically with nearby real cable names from TeleGeography cables.geojson
        cables_path = self.cables_dir / "cables.geojson"
        if cables_path.exists():
            try:
                geo = json.loads(cables_path.read_text(encoding="utf-8"))
                cable_endpoints: list[tuple[float, float, str]] = []
                for feat in geo.get("features", []):
                    cname = str((feat.get("properties") or {}).get("name") or "")
                    if not cname:
                        continue
                    geom = feat.get("geometry") or {}
                    lines = geom.get("coordinates") or []
                    if geom.get("type") == "LineString":
                        lines = [lines]
                    for line in lines:
                        if isinstance(line, list) and len(line) >= 2:
                            cable_endpoints.append((float(line[0][1]), float(line[0][0]), cname))
                            cable_endpoints.append((float(line[-1][1]), float(line[-1][0]), cname))

                for st in stations:
                    if st["station_type"] != "cls":
                        continue
                    found = list(st.get("cables") or [])
                    seen = {c.lower() for c in found}
                    slat, slng = float(st["lat"]), float(st["lng"])
                    for elat, elng, cname in cable_endpoints:
                        if abs(elat - slat) > 0.7 or abs(elng - slng) > 0.7:
                            continue
                        if haversine_km(slat, slng, elat, elng) <= 55.0:
                            if cname.lower() not in seen:
                                seen.add(cname.lower())
                                found.append(cname)
                    st["cables"] = found[:14]
            except Exception:
                pass

        self.stations = stations

    def get_payload(self) -> dict[str, Any]:
        return {
            "stations": self.stations,
            "count": len(self.stations),
        }
