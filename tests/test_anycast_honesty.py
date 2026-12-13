"""Mini-tests for honest Anycast, IXP, verified-hop priority, and zero scalar-RTT roulette."""

from __future__ import annotations

from backend.enrichment.anycast import resolve_intelligent_location
from backend.enrichment.cable_router import SubmarineCableRouter
from backend.models import HomeLocation

HOME_PK = HomeLocation(
    city="Mianwali",
    country="Pakistan",
    country_code="PK",
    lat=32.5839,
    lng=71.5370,
    auto_detect=True,
    cf_colo="KHI",
)


def test_verified_edge_pop_works_even_when_physical_coords_none():
    """Tier 0 verified CDN edge header MUST NOT be discarded just because physical_coords is None."""
    home_pinned = HOME_PK.model_copy(update={"auto_detect": False})
    raw = {"city": "San Jose", "country": "United States", "country_code": "US", "lat": 37.33, "lng": -121.89, "asn": 13335, "org": "Cloudflare"}
    res = resolve_intelligent_location(
        "104.16.55.40",
        raw,
        home_pinned,
        rtt_ms=132.0,
        physical_coords=None,
        verified_edge_pop=("SIN", "CF-RAY header (SIN)"),
    )
    assert res["geo_confidence"] == "verified_edge"
    assert res["country_code"] == "SG" and "Singapore" in res["city"]


def test_verified_hop_outranks_anycast_pop_guessing():
    """Tier 2 verified penultimate router MUST beat speculative Anycast nearest_pop guessing!"""
    raw = {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.38, "lng": -122.08, "asn": 15169, "org": "Google LLC"}
    hop_geo = {
        "city": "Frankfurt",
        "country": "Germany",
        "country_code": "DE",
        "lat": 50.1109,
        "lng": 8.6821,
        "source": "transit router DE-CIX",
    }
    res = resolve_intelligent_location(
        "8.8.8.8",
        raw,
        HOME_PK,
        rtt_ms=160.0,
        verified_hop_geo=hop_geo,
        access_baseline_ms=40.0,
    )
    assert res["geo_confidence"] == "verified_hop"
    assert res["country_code"] == "DE" and "Frankfurt" in res["city"]


def test_ambiguous_intercontinental_rtt_never_teleports_to_johannesburg():
    """
    A 158 ms Google DNS / GCP flow from Pakistan sits on an ambiguous multi-continent circle
    (Europe, Hong Kong, South Africa all match). Without rDNS/IXP/Edge proof, it MUST report
    `rtt_mismatch` honestly instead of hallucinating Johannesburg or Madrid!
    """
    router = SubmarineCableRouter()
    fiber_fn = lambda tlat, tlng, tc: router.compute_route(HOME_PK.lat, HOME_PK.lng, HOME_PK.country, tlat, tlng, tc).get("fiber_km")
    raw = {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.386, "lng": -122.084, "asn": 15169, "org": "Google LLC"}

    for ip in ("8.8.8.8", "34.120.108.227"):
        res = resolve_intelligent_location(
            ip,
            raw,
            HOME_PK,
            rtt_ms=158.0,
            claimed_fiber_rtt_ms=215.0,
            fiber_km_fn=fiber_fn,
            access_baseline_ms=40.0,
        )
        assert res["geo_confidence"] == "rtt_mismatch", f"{ip} hallucinated: {res}"
        assert res["country_code"] not in ("ZA", "ES", "HK"), f"{ip} teleported across continents: {res}"
        assert "fiber limit" in res["geo_note"].lower()


def test_unknown_asn_never_uses_cloudflare_pops_fallback():
    """Unknown non-Anycast ASNs violating speed-of-light must report `rtt_mismatch`, NEVER guess CLOUDFLARE_POPS."""
    raw = {"city": "Toronto", "country": "Canada", "country_code": "CA", "lat": 43.65, "lng": -79.38, "asn": 55555, "org": "Custom Hosting Ltd"}
    res = resolve_intelligent_location("203.0.113.99", raw, HOME_PK, rtt_ms=45.0, access_baseline_ms=22.0)
    assert res["geo_confidence"] == "rtt_mismatch"
    assert res["geo_corrected"] is False
    assert res["country_code"] == "CA"


def test_null_coord_anycast_ip_still_resolves_valid_coordinates():
    """An Anycast IP whose raw DB-IP lookup has lat=None, lng=None still resolves cleanly."""
    raw = {"city": "Unknown", "country": "Unknown", "country_code": "XX", "lat": None, "lng": None, "asn": 13335, "org": "Cloudflare"}
    res = resolve_intelligent_location("104.16.1.1", raw, HOME_PK, rtt_ms=52.0, live_cf_colo="KHI")
    assert res["lat"] is not None and res["lng"] is not None
    assert res["country_code"] == "PK" and "Karachi" in res["city"]
