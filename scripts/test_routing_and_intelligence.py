"""
Comprehensive automated verification suite for NetScope:
  1. BU-welded SubmarineCableRouter accuracy across multiple global origins
  2. Real-time Anycast Edge, rDNS IATA extraction, Speed-of-Light RTT physics & Satellite ISP detection
  3. Traceroute private-hop zig-zag prevention & hostname/anycast hop correction
  4. Live CelesTrak orbital satellite propagation & LEO relay routing
  5. End-to-end REST & WebSocket API checks (when --live is passed)
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx

from backend.capture.native_capture import (
    NativeKernelCapture,
    get_linux_setcap_command,
    parse_dns_wire_response,
    parse_ethernet_ip_frame,
    parse_windows_etw_dns_event,
    parse_windows_etw_network_event,
)
from backend.capture.psutil_poller import (
    PsutilPoller,
    classify_app_category,
    infer_service_name,
)
from backend.capture.scapy_sniffer import ScapySniffer
from backend.capture.traceroute import TracerouteRunner
from backend.enrichment.anycast import (
    is_satellite_asn_or_org,
    parse_hostname_location,
    resolve_intelligent_location,
)
from backend.enrichment.cable_router import SubmarineCableRouter
from backend.enrichment.geoip import (
    GeoIPEnricher,
    geocode_search,
    haversine_km,
    is_local_or_private,
    reverse_geocode,
)
from backend.enrichment.satellites import (
    FALLBACK_ELEMENTS,
    SatelliteTracker,
    _llh_to_ecef,
    _parse_epoch_unix,
    propagate_gp_element,
)
from backend.models import ConnectionFlow, HomeLocation, TracerouteResult
from backend.storage.database import NetScopeDatabase


def test_submarine_cable_router() -> None:
    print("\n[TEST 1] BU-Welded Submarine Cable Router...")
    router = SubmarineCableRouter()
    assert router.ready, "Cable router failed to initialize"
    assert len(router.landing_nodes) > 900, f"Unexpected landing node count: {len(router.landing_nodes)}"

    # 1a. Pakistan -> regional & intercontinental targets
    pk_cases = [
        ("Dubai", 25.2048, 55.2708, "United Arab Emirates", "subsea", 3000.0, "Karachi"),
        ("Bahrain", 26.2285, 50.5860, "Bahrain", "subsea", 3600.0, "Karachi"),
        ("Riyadh", 24.7136, 46.6753, "Saudi Arabia", "subsea", 4200.0, "Karachi"),
        ("Mumbai", 19.0760, 72.8777, "India", "subsea", 2600.0, "Karachi"),
        ("Singapore", 1.3521, 103.8198, "Singapore", "subsea", 8500.0, "Karachi"),
        ("Frankfurt", 50.1109, 8.6821, "Germany", "subsea", 11800.0, "Karachi"),
        ("London", 51.5074, -0.1278, "United Kingdom", "subsea", 14500.0, "Karachi"),
        ("Dublin", 53.3498, -6.2603, "Ireland", "subsea", 14800.0, "Karachi"),
        ("Ashburn", 39.0438, -77.4874, "United States", "subsea", 19500.0, "Karachi"),
        ("Montreal", 45.5017, -73.5673, "Canada", "subsea", 20000.0, "Karachi"),
        ("Toronto", 43.6532, -79.3832, "Canada", "subsea", 20000.0, "Karachi"),
        ("Tokyo", 35.6762, 139.6503, "Japan", "subsea", 14500.0, "Karachi"),
        ("Sydney", -33.8688, 151.2093, "Australia", "subsea", 17500.0, "Karachi"),
    ]
    for name, lat, lng, country, exp_type, max_km, exp_gw0 in pk_cases:
        r = router.compute_route(32.58, 71.54, "Pakistan", lat, lng, country)
        assert r["route_type"] == exp_type, f"{name}: expected {exp_type}, got {r['route_type']}"
        assert r["fiber_km"] <= max_km, f"{name}: fiber_km {r['fiber_km']} exceeded {max_km}"
        assert len(r["cables"]) >= 1, f"{name}: expected real subsea cables"
        assert len(r["subsea_coords"]) >= 1, f"{name}: missing subsea geometry"
        assert exp_gw0 in r["landing_stations"][0], f"{name}: expected origin {exp_gw0}, got {r['landing_stations']}"
        # Ensure NO freshwater lake or offshore island artifacts
        joined = " | ".join(r["landing_stations"])
        assert "Konstanz" not in joined, f"{name}: Lake Constance artifact in {joined}"
        assert "Bermuda" not in joined, f"{name}: Bermuda island artifact in {joined}"
        # Ensure destination landing station isn't thousands of km across an ocean from target
        end_pt = r["full_path"][-1]
        assert haversine_km(lat, lng, end_pt[1], end_pt[0]) < 15.0, f"{name}: full_path does not terminate at target"

    # 1b. Domestic short route stays terrestrial
    r_dom = router.compute_route(32.58, 71.54, "Pakistan", 31.52, 74.36, "Pakistan")
    assert r_dom["route_type"] == "terrestrial", f"Domestic PK->Lahore should be terrestrial, got {r_dom['route_type']}"

    # 1c. Paris must land in Marseille (not detour 13,000km around Spain/Portugal to Plerin!)
    r_paris = router.compute_route(32.58, 71.54, "Pakistan", 48.8566, 2.3522, "France")
    assert r_paris["route_type"] == "subsea", f"Paris should be subsea, got {r_paris['route_type']}"
    assert r_paris["fiber_km"] <= 11200.0, f"Paris detoured too far: {r_paris['fiber_km']} km via {r_paris['landing_stations']}"
    assert any("Marseille" in s for s in r_paris["landing_stations"]), f"Paris missed Marseille: {r_paris['landing_stations']}"

    # 1d. Narrow cross-sea corridors & PK<->IN subsea peering (no fake overland across closed border)
    for label, args in [
        ("Dubai->Doha", (25.20, 55.27, "United Arab Emirates", 25.29, 51.53, "Qatar")),
        ("London->Amsterdam", (51.51, -0.13, "United Kingdom", 52.37, 4.90, "Netherlands")),
        ("Lahore->NewDelhi", (31.56, 74.35, "Pakistan", 28.61, 77.21, "India")),
    ]:
        r_short = router.compute_route(*args)
        assert r_short["route_type"] == "subsea" and len(r_short["cables"]) >= 1, (
            f"{label} should route over real submarine cable, got {r_short['route_type']}"
        )

    # 1e. Global arbitrary origins ("choose my location anywhere")
    global_pairs = [
        ("London->NewYork", 51.51, -0.13, "United Kingdom", 40.71, -74.01, "United States"),
        ("Dubai->Singapore", 25.20, 55.27, "United Arab Emirates", 1.35, 103.82, "Singapore"),
        ("Tokyo->SanJose", 35.68, 139.65, "Japan", 37.34, -121.89, "United States"),
        ("NewYork->Frankfurt", 40.71, -74.01, "United States", 50.11, 8.68, "Germany"),
    ]
    for label, hlat, hlng, hc, tlat, tlng, tc in global_pairs:
        r = router.compute_route(hlat, hlng, hc, tlat, tlng, tc)
        assert r["route_type"] == "subsea" and len(r["cables"]) >= 1, f"{label} failed subsea routing"

    # 1f. Carrier-ASN Cable Matching (AS38193 Transworld Associates -> TW1 / SEA-ME-WE 5 / 2Africa!)
    r_twa = router.compute_hop_anchored_route(
        32.58, 71.54, "Pakistan",
        25.20, 55.27, "United Arab Emirates",
        waypoints=[(33.68, 73.05, "Pakistan"), (24.86, 67.00, "Pakistan")],
        transit_asns=(59257, 38193),
    )
    assert r_twa["route_type"] == "subsea" and r_twa["hop_anchored"] is True, f"Hop-anchored route failed: {r_twa}"
    assert r_twa["carrier_matched"] is True, f"Carrier AS38193 cable match failed: {r_twa['cables']}"
    assert any("Transworld" in c for c in r_twa["matched_carriers"]), f"Missing Transworld carrier label: {r_twa}"
    print("  PASS: All 22 submarine cable routes + Carrier-ASN & hop-anchored routing verified!")


def test_anycast_rdns_and_physics() -> None:
    print("\n[TEST 2] Real-Time Anycast, rDNS IATA & Speed-of-Light RTT Physics...")
    geoip = GeoIPEnricher()
    home_pk = HomeLocation(
        city="Mianwali",
        country="Pakistan",
        country_code="PK",
        lat=32.5839,
        lng=71.5370,
        auto_detect=True,
        cf_colo="KHI",
    )

    # 2a. User's EXACT League of Legends / Riot Cloudflare & CloudFront IPs must NEVER route to Canada or Seattle!
    anycast_cases = [
        ("104.16.55.40", "League of Legends Cloudflare", 52.0, "PK", "Karachi"),
        ("104.16.56.40", "Riot Client Cloudflare", 65.0, "PK", "Karachi"),
        ("172.64.0.1", "Cloudflare ASN=0 block", 48.0, "PK", "Karachi"),
        ("162.159.135.234", "Discord Cloudflare", 50.0, "PK", "Karachi"),
        ("151.101.1.69", "Fastly Anycast", 62.0, None, None),
        ("2600:9000:2381:be00:18:3d46:fdc0:93a1", "Riot CloudFront IPv6", 91.7, None, None),
        ("2620:107:4000:cfff::f208:7c51", "AWS Edge IPv6 Hop 14", 109.7, None, None),
        ("13.107.42.14", "Microsoft Edge Anycast", 60.0, None, None),
    ]
    for ip, desc, rtt, exp_cc, exp_city_sub in anycast_cases:
        raw = geoip.lookup(ip)
        res = resolve_intelligent_location(
            ip_str=ip, raw_geo=raw, home=home_pk, rtt_ms=rtt, live_cf_colo="KHI"
        )
        assert res["is_anycast"], f"{desc} ({ip}) not flagged as anycast"
        assert res["country_code"] not in ("CA", "US"), f"{desc} ({ip}) STILL resolved to {res['country']}!"
        assert "New Delhi" not in res["city"], f"{desc} ({ip}) falsely routed overland from PK to New Delhi: {res}"
        assert res["geo_corrected"], f"{desc} ({ip}) should be marked geo_corrected"
        assert res["geo_note"], f"{desc} ({ip}) missing explanation note"
        if exp_cc:
            assert res["country_code"] == exp_cc, f"{desc}: expected {exp_cc}, got {res['country_code']}"
        if exp_city_sub:
            assert exp_city_sub in res["city"], f"{desc}: expected {exp_city_sub} in {res['city']}"

    # 2a-ii. Riot Games AS6507 Middle East traffic resolves to real Riot regional hub (Bahrain/Dubai/Mumbai, NOT Karachi or LA!)
    riot_raw = geoip.lookup("104.160.131.3")
    riot_res = resolve_intelligent_location("104.160.131.3", riot_raw, home_pk, rtt_ms=65.0, live_cf_colo="KHI")
    assert riot_res["geo_corrected"] and riot_res["country_code"] in ("BH", "AE", "IN"), (
        f"Riot AS6507 at 65ms resolved to wrong region: {riot_res}"
    )

    # 2b. When user moves custom location to New York/London:
    #     - Anycast resolves to London/New York (NOT Karachi or Toronto)
    #     - Real non-Anycast servers (e.g. Islamabad, Pakistan at 31ms physical RTT) are NEVER corrupted to Newark!
    home_uk = HomeLocation(
        city="London", country="United Kingdom", country_code="GB", lat=51.5074, lng=-0.1278, auto_detect=False, cf_colo="KHI"
    )
    res_uk = resolve_intelligent_location(
        "104.16.55.40", geoip.lookup("104.16.55.40"), home_uk, live_cf_colo="KHI", physical_coords=(31.56, 74.35)
    )
    assert res_uk["country_code"] == "GB" and "London" in res_uk["city"], f"London Anycast failed: {res_uk}"

    home_ny = HomeLocation(
        city="New York", country="United States", country_code="US", lat=40.7128, lng=-74.0060, auto_detect=False, cf_colo="KHI"
    )
    pk_isp_geo = {"city": "Islamabad", "country": "Pakistan", "country_code": "PK", "lat": 33.6844, "lng": 73.0479, "asn": 59257, "org": "CMPak Limited"}
    res_ny_pk = resolve_intelligent_location(
        "2402:ad80:20:11::795b:29b9", pk_isp_geo, home_ny, rtt_ms=30.9, live_cf_colo="KHI", physical_coords=(31.56, 74.35)
    )
    assert not res_ny_pk["geo_corrected"] and res_ny_pk["country_code"] == "PK", (
        f"Custom New York origin corrupted real PK server via local RTT: {res_ny_pk}"
    )

    # Pinning a nearby hometown (Mianwali near physical Lahore) STILL applies RTT physics accurately!
    home_mianwali_manual = HomeLocation(
        city="Mianwali", country="Pakistan", country_code="PK", lat=32.5839, lng=71.5370, auto_detect=False, cf_colo="KHI"
    )
    fake_ca = {"city": "Toronto", "country": "Canada", "country_code": "CA", "lat": 43.6532, "lng": -79.3832, "asn": 15169, "org": "Google LLC"}
    res_mw = resolve_intelligent_location(
        "2001:4860:4845:400::", fake_ca, home_mianwali_manual, rtt_ms=62.0, live_cf_colo="KHI", physical_coords=(31.56, 74.35)
    )
    assert res_mw["geo_corrected"] and res_mw["country_code"] != "CA", (
        f"Nearby manual pin Mianwali should still run RTT physics: {res_mw}"
    )

    # RFC 6598 CGNAT 100.64.0.0/10 is recognized as local/private ISP range
    assert is_local_or_private("100.64.0.1") and is_local_or_private("100.127.255.254")
    assert not is_local_or_private("104.16.55.40")

    # 2c. Real carrier rDNS IATA hostnames from user's own traceroutes
    rdns_cases = [
        ("ae61-0.ier01.dxb20.ntwk.msn.net", "DXB", "Dubai", "AE"),
        ("be1013.owr02.dxb21.ntwk.msn.net", "DXB", "Dubai", "AE"),
        ("be13.owr02.bom32.ntwk.msn.net", "BOM", "Mumbai", "IN"),
        ("ae124-0.rwa03.pnq21.ntwk.msn.net", "PNQ", "Pune", "IN"),
        ("ffm-b5-link.ip.twelve99.net", "FFM", "Frankfurt", "DE"),
        ("static.khi77.pie.net.pk", "KHI", "Karachi", "PK"),
        ("core-lhr-02.pie.net.pk", "LHE", "Lahore", "PK"),
        ("mct01s01-in-f14.1e100.net", "MCT", "Muscat", "OM"),
        ("fjr02s04-in-x0e.1e100.net", "FJR", "Fujairah", "AE"),
        ("edge-star-mini6-shv-02-mct1.facebook.com", "MCT", "Muscat", "OM"),
        ("text-lb.eqsin.wikimedia.org", "SIN", "Singapore", "SG"),
        ("ipv6-c001-lhr001-ix.1.oca.nflxvideo.net", "LHR", "London", "GB"),
    ]
    for host, exp_code, exp_city, exp_cc in rdns_cases:
        parsed = parse_hostname_location(host)
        assert parsed is not None, f"Failed to parse rDNS {host}"
        assert parsed[0] == exp_code and parsed[1] == exp_city and parsed[3] == exp_cc, f"Mismatch for {host}: {parsed}"

    # 2d. Speed-of-Light RTT Physics check on unknown non-anycast ASN with impossible latency
    #     Honesty contract: NEVER fabricate a city from CLOUDFLARE_POPS for an unknown ASN — flag `rtt_mismatch`!
    fake_far_geo = {
        "city": "Toronto", "country": "Canada", "country_code": "CA",
        "lat": 43.6532, "lng": -79.3832, "asn": 12345, "org": "Some Game Host",
    }
    res_fast = resolve_intelligent_location("203.0.113.10", fake_far_geo, home_pk, rtt_ms=42.0)
    assert res_fast["geo_confidence"] == "rtt_mismatch" and not res_fast["geo_corrected"], (
        f"Unknown ASN 42ms Toronto should honestly report rtt_mismatch: {res_fast}"
    )
    assert "fiber limit" in res_fast["geo_note"].lower(), f"Missing explanation in rtt_mismatch note: {res_fast}"
    res_real = resolve_intelligent_location("203.0.113.10", fake_far_geo, home_pk, rtt_ms=225.0)
    assert not res_real["geo_corrected"] and res_real["country_code"] == "CA" and res_real["geo_confidence"] == "geoip", (
        f"Physics falsely overrode 225ms Toronto: {res_real}"
    )

    # 2f. Live Edge Header PoP Verification, High-RTT Cloudflare Guard, Unicast Akamai & Subsea Fiber Matching
    cable_router = SubmarineCableRouter()
    fiber_fn = lambda tlat, tlng, tc: cable_router.compute_route(
        home_pk.lat, home_pk.lng, home_pk.country, tlat, tlng, tc
    ).get("fiber_km")

    cf_sin_raw = geoip.lookup("2606:4700::6810:89d1")
    cf_sin_hdr = resolve_intelligent_location(
        "2606:4700::6810:89d1",
        cf_sin_raw,
        home_pk,
        rtt_ms=128.0,
        live_cf_colo="KHI",
        verified_edge_pop=("SIN", "CF-RAY header (SIN)"),
        fiber_km_fn=fiber_fn,
    )
    assert cf_sin_hdr["country_code"] == "SG" and cf_sin_hdr["geo_confidence"] == "verified_edge", (
        f"Verified CF-RAY SIN failed: {cf_sin_hdr}"
    )

    cf_sin_pre = resolve_intelligent_location(
        "2606:4700::6810:89d1",
        cf_sin_raw,
        home_pk,
        rtt_ms=128.0,
        live_cf_colo="KHI",
        fiber_km_fn=fiber_fn,
    )
    assert "Karachi" not in cf_sin_pre["city"], (
        f"128ms Cloudflare IP falsely forced to local KHI PoP: {cf_sin_pre}"
    )

    ms_edge_raw = geoip.lookup("2620:1ec:33::11")
    ms_edge_res = resolve_intelligent_location(
        "2620:1ec:33::11",
        ms_edge_raw,
        home_pk,
        rtt_ms=156.0,
        fiber_km_fn=fiber_fn,
    )
    assert ms_edge_res["country_code"] != "KR" and "Edge Edge" not in ms_edge_res["city"], (
        f"MS Edge fiber-distance matching picked impossible Seoul route or doubled label: {ms_edge_res}"
    )

    # Akamai Unicast HK server must NOT be overwritten to Johannesburg!
    akamai_hk_raw = {
        "city": "Tseung Kwan O", "country": "Hong Kong", "country_code": "HK",
        "lat": 22.3119, "lng": 114.257, "asn": 20940, "org": "Akamai International B.V.",
    }
    akamai_hk_res = resolve_intelligent_location(
        "2600:1417:8400:1c82::1aca", akamai_hk_raw, home_pk, rtt_ms=230.0, fiber_km_fn=fiber_fn
    )
    assert akamai_hk_res["country_code"] == "HK" and not akamai_hk_res["geo_corrected"], (
        f"Unicast Akamai HK falsely overwritten: {akamai_hk_res}"
    )

    # Google Cloud Global LB (34.120.108.227) & Anthropic Anycast (2607:6bc0::10) at 45-60ms must NEVER stay in US!
    for g_ip, g_rtt in [("34.120.108.227", 59.0), ("2607:6bc0::10", 46.0)]:
        g_res = resolve_intelligent_location(
            g_ip, geoip.lookup(g_ip), home_pk, rtt_ms=g_rtt, live_cf_colo="KHI", fiber_km_fn=fiber_fn
        )
        assert g_res["country_code"] != "US" and g_res["geo_corrected"], (
            f"Anycast {g_ip} at {g_rtt}ms violated speed of light to US: {g_res}"
        )

    # Misleading region slug in service hostname (`us-west-2`) on a 135ms London server must be rejected by physics guard!
    london_nflx = {
        "city": "London", "country": "United Kingdom", "country_code": "GB",
        "lat": 51.5074, "lng": -0.1278, "asn": 2906, "org": "Netflix Streaming Services",
    }
    nflx_res = resolve_intelligent_location(
        "2a00:86c0:2043::1",
        london_nflx,
        home_pk,
        domain="website.apiproxy.us-west-2.prod.netflix.net",
        rtt_ms=135.0,
        fiber_km_fn=fiber_fn,
    )
    assert nflx_res["country_code"] == "GB", f"Misleading hostname beat speed-of-light guard: {nflx_res}"

    # 2e. Satellite ISP detection
    assert is_satellite_asn_or_org(14593, "SpaceX Services, Inc.")
    assert is_satellite_asn_or_org(0, "Viasat Satellite Broadband")
    assert not is_satellite_asn_or_org(17557, "Pakistan Telecommunication Company Limited")
    print("  PASS: Anycast correction, rDNS IATA codes, speed-of-light RTT physics & Satellite ISP verified!")


def test_traceroute_hop_enrichment() -> None:
    print("\n[TEST 3] Traceroute Private-Hop Zig-Zag Prevention & Anycast Correction...")
    geoip = GeoIPEnricher()
    runner = TracerouteRunner(geoip=geoip, scapy_active=False)
    home = HomeLocation(
        city="Mianwali", country="Pakistan", country_code="PK", lat=32.5839, lng=71.5370, auto_detect=True, cf_colo="KHI"
    )

    # Hop 1: Home router
    h1 = runner._enrich_hop(1, "192.168.1.1", 0.6, False, home, home.lat, home.lng, 0.0, has_left_home=False)
    assert h1.city == "Mianwali" and h1.is_private
    # Hop 7: Karachi PTCL public router
    h7 = runner._enrich_hop(7, "119.156.25.49", 33.0, False, home, h1.lat, h1.lng, h1.rtt_ms, has_left_home=False)
    assert h7.country_code == "PK" and not h7.is_private and h7.lat is not None
    # Hop 8: Private MPLS 10.253.8.20 AFTER leaving home -> must stay anchored at Hop 7 (NOT snap back to Mianwali!)
    h8 = runner._enrich_hop(
        8, "10.253.8.20", 36.0, False, home, h7.lat, h7.lng, h7.rtt_ms,
        has_left_home=True, prev_city=h7.city, prev_country=h7.country, prev_cc=h7.country_code,
    )
    assert h8.lat == h7.lat and h8.lng == h7.lng and h8.city == h7.city, f"Private hop snapped back! {h8}"
    # Hop 11: Microsoft router whose DB-IP says Bangkok but rDNS says dxb20 (Dubai)
    h11 = runner._enrich_hop(
        11, "104.44.36.139", 68.0, False, home, h8.lat, h8.lng, h8.rtt_ms,
        hostname="ae61-0.ier01.dxb20.ntwk.msn.net", has_left_home=True,
    )
    assert h11.city == "Dubai" and h11.country_code == "AE", f"rDNS override failed: {h11}"
    # Hop 12: League of Legends Cloudflare IP 104.16.55.40 at 52ms -> must NOT jump to Toronto!
    h12 = runner._enrich_hop(
        12, "104.16.55.40", 52.0, False, home, h8.lat, h8.lng, h8.rtt_ms, has_left_home=True
    )
    assert h12.country_code == "PK" and "Karachi" in h12.city, f"Anycast hop jumped to Canada! {h12}"
    print("  PASS: Traceroute private MPLS anchoring, rDNS IATA & Anycast hop correction verified!")


def test_satellites() -> None:
    print("\n[TEST 4] Live Orbital Satellite Propagator & LEO Relay Router...")
    st = SatelliteTracker()
    assert st.ready and len(st.elements) >= 80, f"Satellite catalog too small: {len(st.elements)}"

    t0 = time.time()
    snap1 = st.snapshot(32.5839, 71.5370, ts=t0, include_tracks=True)
    snap2 = st.snapshot(32.5839, 71.5370, ts=t0 + 60.0, include_tracks=False)
    assert snap1["count"] >= 80
    assert len(snap1["tracks"]) >= 1, "Missing orbital ground tracks for space stations"

    for s in snap1["satellites"]:
        assert -90.0 <= s["lat"] <= 90.0, f"Invalid lat: {s}"
        assert -180.0 <= s["lng"] <= 180.0, f"Invalid lng: {s}"
        assert s["alt_km"] > 200.0, f"Invalid altitude: {s}"
        assert 2.0 <= s["velocity_kms"] <= 9.0, f"Invalid orbital velocity: {s}"

    # Verify ISS actually moved over 60 seconds (~460 km!)
    iss1 = next(s for s in snap1["satellites"] if s["constellation"] == "station")
    iss2 = next(s for s in snap2["satellites"] if s["norad_id"] == iss1["norad_id"])
    moved = haversine_km(iss1["lat"], iss1["lng"], iss2["lat"], iss2["lng"])
    assert 250.0 < moved < 600.0, f"Unexpected 60s ISS ground motion: {moved} km"

    # Verify fallback GEO longitude calibration (PAKSAT-MM1 at 38.2°E)
    paksat = next(e for e in FALLBACK_ELEMENTS if "PAKSAT" in e["OBJECT_NAME"])
    paksat_pos = propagate_gp_element(paksat, _parse_epoch_unix(paksat["EPOCH"]))
    assert paksat_pos is not None and abs(paksat_pos["lng"] - 38.2) < 2.0, (
        f"Fallback PAKSAT-MM1 GEO longitude miscalibrated: {paksat_pos}"
    )

    # Verify LEO Satellite relay route (regional + trans-Pacific + antipodal single-constellation & clearance >= 50 km!)
    r = st.compute_satellite_route(32.5839, 71.5370, 50.1109, 8.6821, ts=t0)
    assert r["route_type"] == "satellite"
    assert len(r["satellites"]) >= 1
    assert r["slant_km"] >= r["direct_km"]
    assert 20.0 <= r["min_sat_rtt_ms"] <= 180.0

    # Regression [P1-1]: Pakistan -> San Francisco AND Pakistan -> Santiago must stay in ONE constellation
    # and every 3D ISL chord must clear Earth's atmosphere by >= 50 km (never cutting underground!)
    for label, dlat, dlng in [
        ("Pakistan -> San Francisco", 37.7749, -122.4194),
        ("Pakistan -> Santiago", -33.4489, -70.6693),
    ]:
        rr = st.compute_satellite_route(32.5839, 71.5370, dlat, dlng, ts=t0)
        sats_used = rr["satellites"]
        assert len(sats_used) >= 2, f"{label}: expected multi-hop ISL chain, got {sats_used}"
        consts = {s["constellation"] for s in sats_used}
        assert len(consts) == 1, f"{label}: mixed constellations in same ISL chain! {consts}"
        ecefs = [_llh_to_ecef(s["lat"], s["lng"], s["alt_km"]) for s in sats_used]
        for a_e, b_e in zip(ecefs, ecefs[1:]):
            min_alt = SatelliteTracker._segment_min_alt_km(a_e, b_e)
            assert min_alt >= 50.0, f"{label}: ISL chord cut below 50 km altitude ({min_alt:.1f} km)!"

    print(f"  PASS: {snap1['count']} live satellites, ISS moved {moved:.1f}km/min, single-constellation ISL >= 50km clearance verified!")


def test_focus_services_udp_and_ipv6_sniffer() -> None:
    print("\n[TEST 5b] Service Labeling, Focus Categories, Windows UDP Counter & IPv6 Sniffer...")
    # 1. Service labeling for user's major apps/tabs
    svc_cases = [
        ("chatgpt.com", "OpenAI", "Microsoft Edge", "ChatGPT"),
        ("cdn.oaistatic.com", "Cloudflare", "Microsoft Edge", "ChatGPT"),
        ("api.openai.com", "OpenAI", "ChatGPT", "ChatGPT"),
        ("rr4---sn-4g5e6nze.googlevideo.com", "Google Global Cache", "Microsoft Edge", "YouTube"),
        ("www.youtube.com", "Google LLC", "Google Chrome", "YouTube"),
        ("claude.ai", "Anthropic", "Microsoft Edge", "Claude AI"),
        ("me1-game.riotgames.com", "Riot Games", "League of Legends", "League of Legends"),
        ("game.lilithgames.com", "Lilith", "Rise of Kingdoms", "Rise of Kingdoms"),
        ("api.github.com", "GitHub, Inc.", "VS Code", "GitHub"),
        ("g.whatsapp.net", "Meta", "WhatsApp", "WhatsApp"),
        ("ap-gew4.spotify.com", "Spotify", "Spotify", "Spotify"),
        ("ipv6-c001-lhr001-ix.1.oca.nflxvideo.net", "Netflix", "Microsoft Edge", "Netflix"),
        ("", "OpenAI, L.L.C.", "ChatGPT", "ChatGPT"),
        ("", "", "Windows System", ""),
    ]
    for dom, org, app, expected in svc_cases:
        got = infer_service_name(domain=dom, org_name=org, app_name=app)
        assert got == expected, f"infer_service_name({dom}, {org}, {app}) = {got!r}, expected {expected!r}"

    # 2. App category classification (Main vs System/Background)
    assert classify_app_category("Microsoft Edge", "msedge.exe", "") == "Browsers"
    assert classify_app_category("ChatGPT", "ChatGPT.exe", "") == "Communication"
    assert classify_app_category("League of Legends", "League of Legends.exe", "") == "Games"
    assert classify_app_category("Spotify", "Spotify.exe", "") == "Media"
    for proc_app, proc_exe in [
        ("Windows Lock Screen", "LockApp.exe"),
        ("Microsoft Defender", "MpDefenderCoreService.exe"),
        ("Edge WebView2", "msedgewebview2.exe"),
        ("Windows Widgets", "Widgets.exe"),
        ("Windows Update", "MoUsoCoreWorker.exe"),
    ]:
        cat = classify_app_category(proc_app, proc_exe, "")
        assert cat == "System", f"{proc_exe} should be System, got {cat}"

    # 3. Windows hidden UDP socket counter runs cleanly
    poller = PsutilPoller()
    udp_hidden = poller.poll_udp_hidden_count()
    assert isinstance(udp_hidden, int) and udp_hidden >= 0, f"Invalid udp_hidden count: {udp_hidden}"

    # 4. ScapySniffer global IPv6 direction matching (fixes old IPv6 packet-dropping bug!)
    sniffer = ScapySniffer()
    sniffer._host_ips.add("2402:ad80:20:11::1234")
    assert sniffer.is_host_ip("2402:ad80:0020:0011::1234"), "Canonical IPv6 host IP not recognized!"
    assert not sniffer.is_host_ip("2606:4700::6810:202f"), "Remote Cloudflare IPv6 falsely marked as local!"
    assert sniffer.is_host_ip("192.168.1.42"), "Private IPv4 not recognized as local!"
    assert not sniffer.is_host_ip("104.18.32.47"), "Remote IPv4 falsely marked as local!"
    print(f"  PASS: Service names, Focus categories, UDP hidden counter ({udp_hidden}) & IPv6 sniffer verified!")


def test_cross_platform_native_kernel_capture() -> None:
    print("\n[TEST 5c] Zero-Driver Windows ETW & Linux AF_PACKET Native Capture Parsers...")
    import ipaddress
    import struct

    # 1. Windows ETW UDPv4 Send (ID 42): League of Legends UDP/5119 from PID 4321
    daddr_v4 = ipaddress.IPv4Address("104.160.131.3").packed
    saddr_v4 = ipaddress.IPv4Address("192.168.1.42").packed
    etw_udp4_out = struct.pack("<II", 4321, 188) + daddr_v4 + saddr_v4 + struct.pack("!HH", 5119, 54321)
    ev = parse_windows_etw_network_event(42, etw_udp4_out)
    assert ev is not None and ev.protocol == "UDP" and ev.direction == "out"
    assert ev.pid == 4321 and ev.size == 188 and ev.remote_ip == "104.160.131.3" and ev.remote_port == 5119 and ev.local_port == 54321

    # 2. Windows ETW UDPv4 Recv (ID 43): saddr/sport is REMOTE, daddr/dport is LOCAL
    etw_udp4_in = struct.pack("<II", 4321, 312) + saddr_v4 + daddr_v4 + struct.pack("!HH", 54321, 5119)
    ev_in = parse_windows_etw_network_event(43, etw_udp4_in)
    assert ev_in is not None and ev_in.direction == "in" and ev_in.remote_ip == "104.160.131.3" and ev_in.remote_port == 5119 and ev_in.local_port == 54321

    # 3. Windows ETW UDPv6 Send (ID 58): YouTube QUIC UDP/443 over IPv6
    daddr_v6 = ipaddress.IPv6Address("2606:4700::6810:202f").packed
    saddr_v6 = ipaddress.IPv6Address("2402:ad80:20:11::1234").packed
    etw_udp6_out = struct.pack("<II", 8899, 1280) + daddr_v6 + saddr_v6 + struct.pack("!HH", 443, 61001)
    ev6 = parse_windows_etw_network_event(58, etw_udp6_out)
    assert ev6 is not None and ev6.protocol == "UDP" and ev6.pid == 8899 and ev6.remote_ip == "2606:4700::6810:202f" and ev6.remote_port == 443

    # 4. Windows ETW IPv4-mapped IPv6 unwrapping + LAN packet filtering
    mapped_v6 = ipaddress.IPv6Address("::ffff:142.250.185.142").packed
    ev_map = parse_windows_etw_network_event(27, struct.pack("<II", 900, 512) + saddr_v6 + mapped_v6 + struct.pack("!HH", 55000, 443))
    assert ev_map is not None and ev_map.protocol == "TCP" and ev_map.remote_ip == "142.250.185.142"
    lan_v4 = ipaddress.IPv4Address("192.168.1.1").packed
    assert parse_windows_etw_network_event(42, struct.pack("<II", 10, 64) + lan_v4 + saddr_v4 + struct.pack("!HH", 53, 50000)) is None

    # 5. Windows ETW DNS-Client Event 3008 (UTF-16LE QueryName + CNAME + IPv4-mapped + IPv6)
    dns_ud = (
        "chatgpt.com\x00".encode("utf-16-le")
        + struct.pack("<IQI", 1, 0, 0)
        + "type: 5 chatgpt.com.cdn.cloudflare.net;::ffff:104.18.32.47;2606:4700::6812:202f;\x00".encode("utf-16-le")
    )
    dns_res = parse_windows_etw_dns_event(dns_ud)
    assert dns_res is not None
    qname, ips, cnames = dns_res
    assert qname == "chatgpt.com" and "104.18.32.47" in ips and "2606:4700::6812:202f" in ips
    assert "chatgpt.com.cdn.cloudflare.net" in cnames

    # 6. Linux AF_PACKET Ethernet + 802.1Q VLAN + IPv4 UDP Game Packet
    eth_vlan = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x8100, 100, 0x0800)
    udp_hdr = struct.pack("!HHHH", 54321, 5119, 16, 0) + b"GAMEPING"
    ip4_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_hdr), 1, 0, 64, 17, 0, saddr_v4, daddr_v4)
    lx_ev = parse_ethernet_ip_frame(eth_vlan + ip4_hdr + udp_hdr, {"192.168.1.42"})
    assert lx_ev is not None and lx_ev.protocol == "UDP" and lx_ev.direction == "out"
    assert lx_ev.remote_ip == "104.160.131.3" and lx_ev.remote_port == 5119 and lx_ev.local_port == 54321

    # 7. Linux AF_PACKET Ethernet + IPv6 UDP QUIC Packet (global IPv6 host matching!)
    eth_v6 = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x86DD)
    udp6_hdr = struct.pack("!HHHH", 61001, 443, 16, 0) + b"QUICDATA"
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(udp6_hdr), 17, 64, saddr_v6, daddr_v6)
    lx_v6 = parse_ethernet_ip_frame(eth_v6 + ip6_hdr + udp6_hdr, {"2402:ad80:20:11::1234"})
    assert lx_v6 is not None and lx_v6.protocol == "UDP" and lx_v6.direction == "out"
    assert lx_v6.remote_ip == "2606:4700::6810:202f" and lx_v6.remote_port == 443

    # 8. Linux RFC 1035 DNS Wire Response with compression pointer (0xC00C)
    dns_wire = (
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + b"\x07youtube\x03com\x00" + struct.pack("!HH", 1, 1)
        + b"\xc0\x0c" + struct.pack("!HHIH4s", 1, 1, 300, 4, ipaddress.IPv4Address("142.250.185.142").packed)
    )
    wire_res = parse_dns_wire_response(dns_wire)
    assert wire_res is not None and wire_res[0] == "youtube.com" and "142.250.185.142" in wire_res[1]

    # 9. NativeKernelCapture state tracking + per-PID byte isolation [P2-2] + prune [P2-1] + setcap helper
    cap = NativeKernelCapture()
    now_ts = time.time()
    cap._record_event(ev, now_ts)
    # Second distinct PID talking to the EXACT SAME (remote_ip, remote_port, protocol)
    ev_other_pid = parse_windows_etw_network_event(
        42, struct.pack("<II", 7777, 950) + daddr_v4 + saddr_v4 + struct.pack("!HH", 5119, 54999)
    )
    assert ev_other_pid is not None
    cap._record_event(ev_other_pid, now_ts)

    peers = cap.get_active_udp_peers()
    assert any(p == (54321, "104.160.131.3", 5119, 4321) for p in peers)
    st_p1 = cap.get_byte_stats("104.160.131.3", 5119, "UDP", pids=(4321,))
    st_p2 = cap.get_byte_stats("104.160.131.3", 5119, "UDP", pids=(7777,))
    st_p3 = cap.get_byte_stats("104.160.131.3", 5119, "UDP", pids=(9999,))
    assert st_p1 is not None and st_p1.bytes_sent == 188, f"PID 4321 contaminated: {st_p1}"
    assert st_p2 is not None and st_p2.bytes_sent == 950, f"PID 7777 contaminated: {st_p2}"
    assert st_p3 is None, f"Unrelated PID 9999 leaked bytes: {st_p3}"
    cap.prune(now_ts + 4000.0, ttl_sec=1800.0)
    assert cap.get_byte_stats("104.160.131.3", 5119, "UDP") is None, "Prune failed to evict expired byte stats"
    assert "setcap cap_net_raw" in get_linux_setcap_command()
    print("  PASS: Windows ETW (IPv4/IPv6/DNS), Linux AF_PACKET, per-PID isolation & cache pruning verified!")


async def test_security_and_sqlite_regressions() -> None:
    print("\n[TEST 5d] Security Hardening (Traversal/CORS/Host/WS-Origin/Traceroute) & SQLite Cascade...")
    import tempfile
    from starlette.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect
    from backend.api.server import app as fastapi_app

    # 1. ASGI HTTP security checks (path traversal, CORS, TrustedHost, traceroute input validation)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=fastapi_app),
        base_url="http://127.0.0.1:8765",
    ) as client:
        # [P0-1] Arbitrary local file read via backslash / slash traversal MUST be blocked
        for bad_path in (
            "/..%5c..%5cbackend%5cconfig.py",
            "/..%2f..%2fbackend%5cconfig.py",
            "/..%5c..%5cdata%5csettings.json",
            "/api/does-not-exist",
        ):
            r = await client.get(bad_path)
            body = r.text
            assert "DEFAULT_SETTINGS" not in body and "SETTINGS_PATH" not in body and "poll_interval_ms" not in body, (
                f"Path traversal leaked local file on {bad_path}!"
            )

        # [P0-2] Cross-origin browser request must NOT receive Access-Control-Allow-Origin
        evil_cors = await client.get("/api/flows", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in {k.lower() for k in evil_cors.headers.keys()}, (
            f"CORS reflected untrusted origin: {evil_cors.headers}"
        )
        # Local origin IS allowed
        good_cors = await client.get("/api/flows", headers={"Origin": "http://127.0.0.1:8765"})
        assert good_cors.headers.get("access-control-allow-origin") == "http://127.0.0.1:8765"

        # [P0-2] DNS rebinding Host header rejection
        bad_host = await client.get("/api/flows", headers={"Host": "evil.example"})
        assert bad_host.status_code == 400, f"Expected 400 for untrusted Host, got {bad_host.status_code}"

        # [P0-4] Traceroute CLI injection / CIDR / loopback rejection
        for bad_ip in ("-f", "--sport", "192.168.1.0/24", "127.0.0.1", "::1", "0.0.0.0", "google.com"):
            tr_resp = await client.post("/api/traceroute", json={"target_ip": bad_ip})
            assert tr_resp.status_code in (400, 422), (
                f"Invalid traceroute target {bad_ip!r} should return 400/422, got {tr_resp.status_code}"
            )

    # [P0-2] WebSocket Origin enforcement via Starlette TestClient
    with TestClient(fastapi_app, base_url="http://127.0.0.1:8765") as tc:
        evil_rejected = False
        try:
            with tc.websocket_connect("/ws/live", headers={"origin": "https://evil.example"}) as ws:
                ws.receive_text()
        except (WebSocketDisconnect, Exception):
            evil_rejected = True
        assert evil_rejected, "WebSocket accepted untrusted cross-origin handshake!"

        with tc.websocket_connect("/ws/live", headers={"origin": "http://127.0.0.1:8765"}) as ws:
            msg = ws.receive_json()
            assert msg.get("type") == "init_state"

    # [P2-3 & P2-5] SQLite home_country persistence + atomic cascade deletion of snapshots AND traceroutes
    with tempfile.TemporaryDirectory() as tmpd:
        tmp_db = NetScopeDatabase(Path(tmpd) / "test_netscope.db")
        await tmp_db.initialize()
        try:
            home = HomeLocation(city="Mianwali", country="Pakistan", country_code="PK", lat=32.5839, lng=71.5370)
            sess = await tmp_db.create_session("Cascade Test", home=home)
            loaded = await tmp_db.get_session(sess.id)
            assert loaded is not None and loaded.home_country == "Pakistan" and loaded.home_country_code == "PK"

            sample_flow = ConnectionFlow(
                flow_id="Test|TCP|1.1.1.1:443",
                app_name="TestApp",
                process_name="test.exe",
                remote_ip="1.1.1.1",
                remote_port=443,
            )
            await tmp_db.append_snapshot(sess.id, [sample_flow])
            tr = TracerouteResult(id="tr-test-1", target_ip="1.1.1.1", started_at=time.time(), status="completed")
            await tmp_db.save_traceroute(tr, session_id=sess.id)

            assert await tmp_db.delete_session(sess.id) is True
            assert tmp_db._conn is not None
            snap_cnt = (await (await tmp_db._conn.execute("SELECT COUNT(*) FROM snapshots WHERE session_id = ?", (sess.id,))).fetchone())[0]
            tr_cnt = (await (await tmp_db._conn.execute("SELECT COUNT(*) FROM traceroutes WHERE session_id = ?", (sess.id,))).fetchone())[0]
            assert snap_cnt == 0 and tr_cnt == 0, f"Orphaned rows left after delete_session: snapshots={snap_cnt}, traceroutes={tr_cnt}"
        finally:
            await tmp_db.close()

    print("  PASS: Path traversal, CORS, TrustedHost, WS Origin, traceroute validation & SQLite cascade verified!")


async def test_geocoding_and_live_api(check_live: bool) -> None:
    print("\n[TEST 5] Worldwide Geocoding & Reverse Geocoding...")
    hits = await geocode_search("Mianwali")
    assert len(hits) >= 1 and any("Mianwali" in h["city"] for h in hits), f"Mianwali search failed: {hits}"
    hits_dubai = await geocode_search("Dubai")
    assert len(hits_dubai) >= 1 and hits_dubai[0]["country_code"] == "AE", f"Dubai search failed: {hits_dubai}"
    hits_empty = await geocode_search("")
    assert len(hits_empty) >= 1, "Empty search should return default suggestions"

    rev = await reverse_geocode(25.2048, 55.2708)
    assert rev["country_code"] == "AE", f"Reverse geocode Dubai failed: {rev}"
    print("  PASS: Worldwide city search & reverse geocoding verified!")

    if not check_live:
        return

    print("\n[TEST 6] Live FastAPI Endpoints (/api/cable-routes, /api/satellites, /api/geocode, /api/settings)...")
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8765", timeout=15.0) as client:
        st = (await client.get("/api/status")).json()
        assert st["satellites_loaded"] and st["satellite_count"] >= 80
        assert st["cables_loaded"] and st["cable_count"] > 100
        assert isinstance(st.get("udp_sockets_hidden"), int) and st["udp_sockets_hidden"] >= 0
        assert "native_capture_active" in st and "capture_engine" in st and "can_elevate" in st

        # Verify retry-pcap endpoint responds cleanly and accurately reflects Npcap status
        retry = (await client.post("/api/capture/retry-pcap")).json()
        assert "scapy_active" in retry and "message" in retry and isinstance(retry.get("udp_sockets_hidden"), int)

        # Verify flows payload includes service_name field
        flows_resp = (await client.get("/api/flows")).json()
        assert "flows" in flows_resp
        for f in flows_resp["flows"]:
            assert "service_name" in f, f"Flow missing service_name field: {f.get('flow_id')}"

        sats = (await client.get("/api/satellites")).json()
        assert sats["count"] >= 80

        cr = (
            await client.post(
                "/api/cable-routes",
                json={
                    "home_lat": 32.58,
                    "home_lng": 71.54,
                    "home_country": "Pakistan",
                    "targets": [
                        {"key": "fra", "lat": 50.11, "lng": 8.68, "country": "Germany"},
                        {"key": "dxb", "lat": 25.20, "lng": 55.27, "country": "United Arab Emirates"},
                    ],
                },
            )
        ).json()
        assert cr["routes"]["fra"]["route_type"] == "subsea"
        assert cr["routes"]["dxb"]["route_type"] == "subsea"

        sr = (
            await client.post(
                "/api/satellite-routes",
                json={
                    "home_lat": 32.58,
                    "home_lng": 71.54,
                    "home_country": "Pakistan",
                    "targets": [{"key": "fra", "lat": 50.11, "lng": 8.68, "country": "Germany"}],
                },
            )
        ).json()
        assert sr["routes"]["fra"]["route_type"] == "satellite"
        assert len(sr["routes"]["fra"]["satellites"]) >= 1

        geo = (await client.get("/api/geocode/search", params={"q": "Tokyo"})).json()
        assert len(geo["results"]) >= 1 and geo["results"][0]["country_code"] == "JP"

        bad_rev = await client.get("/api/geocode/reverse", params={"lat": 999, "lng": 0})
        assert bad_rev.status_code == 400, f"Invalid coords should return 400, got {bad_rev.status_code}"

        # Save original home, test detect & restore cleanly
        orig_home = st["home"]
        det = (await client.post("/api/settings/home/detect")).json()
        assert det["auto_detect"] is True and det["country_code"] != ""
        # Verify updating custom home works too
        custom = (
            await client.post(
                "/api/settings/home",
                json={
                    "city": "Dubai",
                    "country": "United Arab Emirates",
                    "country_code": "AE",
                    "lat": 25.2048,
                    "lng": 55.2708,
                    "auto_detect": False,
                    "detected_method": "map_pick",
                },
            )
        ).json()
        assert custom["city"] == "Dubai" and custom["country_code"] == "AE"
        # Restore user's original home setting cleanly
        await client.post(
            "/api/settings/home",
            json={
                "city": orig_home["city"],
                "country": orig_home["country"],
                "country_code": orig_home["country_code"],
                "lat": orig_home["lat"],
                "lng": orig_home["lng"],
                "auto_detect": orig_home["auto_detect"],
                "detected_method": orig_home.get("detected_method", "ip_auto"),
            },
        )
    print("  PASS: All live REST API endpoints verified!")


def main() -> int:
    check_live = "--live" in sys.argv
    test_submarine_cable_router()
    test_anycast_rdns_and_physics()
    test_traceroute_hop_enrichment()
    test_satellites()
    test_focus_services_udp_and_ipv6_sniffer()
    test_cross_platform_native_kernel_capture()
    asyncio.run(test_security_and_sqlite_regressions())
    asyncio.run(test_geocoding_and_live_api(check_live=check_live))
    print("\nALL AUTOMATED TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
