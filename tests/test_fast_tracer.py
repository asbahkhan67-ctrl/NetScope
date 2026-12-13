"""Mini-tests for backend/capture/fast_tracer.py & backend/capture/traceroute.py."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

import pytest

from backend.capture import fast_tracer
from backend.capture.fast_tracer import (
    MIN_WIN32_ICMP_TIMEOUT_MS,
    RawHopProbe,
    effective_win32_timeout_ms,
    run_fast_parallel_trace,
)
from backend.enrichment.anycast import lookup_ixp_location, parse_hostname_location
from backend.models import HomeLocation


class FakeGeoIP:
    """Deterministic offline GeoIP stub for controlled hop-guard tests."""

    def __init__(self, table: dict[str, dict[str, Any]]) -> None:
        self._table = table

    def lookup(self, ip: str) -> dict[str, Any]:
        return dict(
            self._table.get(
                ip,
                {
                    "city": "Unknown",
                    "country": "Unknown",
                    "country_code": "XX",
                    "lat": None,
                    "lng": None,
                    "asn": 0,
                    "org": "",
                },
            )
        )


HOME_PK = HomeLocation(
    city="Mianwali",
    country="Pakistan",
    country_code="PK",
    lat=32.5839,
    lng=71.5370,
    auto_detect=True,
    cf_colo="KHI",
)


def test_win32_timeout_floor_enforced():
    """Enforce >= 1500 ms floor to clear Windows iphlpapi 500 ms timer quantization."""
    assert MIN_WIN32_ICMP_TIMEOUT_MS >= 1500
    assert effective_win32_timeout_ms(500) == MIN_WIN32_ICMP_TIMEOUT_MS
    assert effective_win32_timeout_ms(850) == MIN_WIN32_ICMP_TIMEOUT_MS
    assert effective_win32_timeout_ms(1200) == MIN_WIN32_ICMP_TIMEOUT_MS
    assert effective_win32_timeout_ms(1800) == 1800


def test_rdns_and_ixp_parsers_cover_real_world_transit_routers():
    """Verify GitHub, Inter.link FRA3, and major IXP prefix resolution."""
    assert lookup_ixp_location("80.81.194.97")[:4] == ("DE-CIX Frankfurt", "Frankfurt", "Germany", "DE")
    assert lookup_ixp_location("80.249.208.10")[:4] == ("AMS-IX Amsterdam", "Amsterdam", "Netherlands", "NL")
    assert lookup_ixp_location("195.66.224.20")[:4] == ("LINX London", "London", "United Kingdom", "GB")
    assert lookup_ixp_location("185.1.33.50")[:4] == ("UAE-IX Dubai", "Dubai", "United Arab Emirates", "AE")

    gh = parse_hostname_location("lb-140-82-121-4-fra.github.com")
    assert gh is not None and gh[0] == "FRA" and gh[1] == "Frankfurt" and gh[3] == "DE"

    interlink = parse_hostname_location("r6-fra3-de.as5405.net")
    assert interlink is not None and interlink[0] == "FRA" and interlink[1] == "Frankfurt" and interlink[3] == "DE"


def test_rdns_batch_bounded_by_shared_wall_clock_deadline():
    """5 unresponsive PTR lookups must finish within ONE shared deadline (not 5 x 1.1s sequentially!)."""

    def _slow_rdns(_ip: str, _timeout: float = 0.85) -> str:
        time.sleep(2.0)
        return "too-late.example.com"

    ips = [f"198.51.100.{i}" for i in range(1, 6)]
    with patch.object(fast_tracer, "_cached_rdns", side_effect=_slow_rdns):
        with fast_tracer._HOP_RDNS_LOCK:
            for ip in ips:
                fast_tracer._HOP_RDNS_CACHE.pop(ip, None)
        t0 = time.perf_counter()
        res = fast_tracer._resolve_rdns_batch(ips, deadline_sec=0.35)
        elapsed = time.perf_counter() - t0

    assert elapsed < 0.9, f"Shared rDNS deadline violated (took {elapsed:.2f}s)"
    assert all(res.get(ip) == "" for ip in ips)


def test_inter_hop_rtt_delta_guard_rejects_sofia_detour_and_resolves_github_frankfurt():
    """
    Reproduce exact live trace to 140.82.121.4:
      - Hop 11 80.81.194.97 (DE-CIX Frankfurt) even if DB-IP claims Cologne -> Frankfurt (ixp)
      - Hop 12 r6-fra3-de.as5405.net even if DB-IP claims Berlin -> Frankfurt (rdns)
      - Hop 15 45.153.82.39 (non-cloud AS5405) DB-IP claims Sofia, Bulgaria at 0 ms delta -> unlocated!
      - Hop 18 lb-140-82-121-4-fra.github.com DB-IP claims London -> Frankfurt (rdns)!
    """
    raw_hops = [
        RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=1.0),
        RawHopProbe(ttl=4, ip="10.80.133.13", rtt_ms=41.0),
        RawHopProbe(ttl=7, ip="119.156.25.49", rtt_ms=48.0),
        RawHopProbe(ttl=11, ip="80.81.194.97", rtt_ms=180.0),
        RawHopProbe(ttl=12, ip="94.103.180.90", rtt_ms=181.0),
        RawHopProbe(ttl=15, ip="45.153.82.39", rtt_ms=181.0),
        RawHopProbe(ttl=18, ip="140.82.121.4", rtt_ms=182.0, reached_target=True),
    ]
    fake_geo = FakeGeoIP({
        "119.156.25.49": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 17557, "org": "PTCL"},
        "80.81.194.97": {"city": "Cologne", "country": "Germany", "country_code": "DE", "lat": 50.93, "lng": 6.96, "asn": 6695, "org": "DE-CIX"},
        "94.103.180.90": {"city": "Berlin", "country": "Germany", "country_code": "DE", "lat": 52.52, "lng": 13.40, "asn": 5405, "org": "Inter.link"},
        "45.153.82.39": {"city": "Sofia", "country": "Bulgaria", "country_code": "BG", "lat": 42.6977, "lng": 23.3219, "asn": 5405, "org": "Inter.link"},
        "140.82.121.4": {"city": "London", "country": "United Kingdom", "country_code": "GB", "lat": 51.5074, "lng": -0.1278, "asn": 36459, "org": "GitHub"},
    })
    fake_rdns = {
        "119.156.25.49": "",
        "80.81.194.97": "",
        "94.103.180.90": "r6-fra3-de.as5405.net",
        "45.153.82.39": "",
        "140.82.121.4": "lb-140-82-121-4-fra.github.com",
    }
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=(raw_hops, "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value=fake_rdns),
    ):
        summary = run_fast_parallel_trace("140.82.121.4", fake_geo, HOME_PK, access_baseline_ms=40.0)

    by_ttl = {h.ttl: h for h in summary.full_hops}
    assert summary.trace_status == "full" and summary.reached is True
    assert by_ttl[11].city == "Frankfurt" and by_ttl[11].verified_by == "ixp"
    assert by_ttl[12].city == "Frankfurt" and by_ttl[12].verified_by == "rdns"
    # Sofia MUST be rejected as unlocated (never accepted as Sofia AND never cloned as Frankfurt/Karachi!)
    assert by_ttl[15].verified_by == "unlocated" and by_ttl[15].lat is None and by_ttl[15].city == ""
    assert by_ttl[18].city == "Frankfurt" and by_ttl[18].country_code == "DE"
    assert summary.penultimate_verified_geo is not None
    assert summary.penultimate_verified_geo["city"] == "Frankfurt"
    assert all(ch.city != "Sofia" and ch.city != "Cologne" and ch.city != "Berlin" for ch in summary.city_hops)


def test_cloud_backbone_intermediate_hops_marked_unlocated_not_mountain_view():
    """Anonymous Google backbone routers (AS15169) claiming Mountain View must be marked `unlocated`."""
    raw_hops = [
        RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=0.8),
        RawHopProbe(ttl=6, ip="119.156.25.49", rtt_ms=46.0),
        RawHopProbe(ttl=10, ip="74.125.51.180", rtt_ms=165.0),
        RawHopProbe(ttl=11, ip="209.85.241.195", rtt_ms=162.0),
        RawHopProbe(ttl=13, ip="8.8.8.8", rtt_ms=160.0, reached_target=True),
    ]
    fake_geo = FakeGeoIP({
        "119.156.25.49": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 17557, "org": "PTCL"},
        "74.125.51.180": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.386, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
        "209.85.241.195": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.386, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
        "8.8.8.8": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.386, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
    })
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=(raw_hops, "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={}),
    ):
        summary = run_fast_parallel_trace("8.8.8.8", fake_geo, HOME_PK, access_baseline_ms=40.0)

    by_ttl = {h.ttl: h for h in summary.full_hops}
    assert by_ttl[10].verified_by == "unlocated" and by_ttl[10].lat is None
    assert by_ttl[11].verified_by == "unlocated" and by_ttl[11].lat is None
    assert by_ttl[13].verified_by == "rtt_mismatch"


def test_single_hop_icmp_cpu_punt_spike_is_not_geo_satellite():
    """TTL 10 spiking to 549 ms while TTL 11 drops to 194 ms MUST NOT trigger GEO satellite detection."""
    raw_hops = [
        RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=1.0),
        RawHopProbe(ttl=9, ip="10.253.4.26", rtt_ms=54.0),
        RawHopProbe(ttl=10, ip="74.125.51.180", rtt_ms=549.0),
        RawHopProbe(ttl=11, ip="209.85.241.195", rtt_ms=194.0),
        RawHopProbe(ttl=12, ip="8.8.8.8", rtt_ms=165.0, reached_target=True),
    ]
    fake_geo = FakeGeoIP({
        "74.125.51.180": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.38, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
        "209.85.241.195": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.38, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
        "8.8.8.8": {"city": "Mountain View", "country": "United States", "country_code": "US", "lat": 37.38, "lng": -122.08, "asn": 15169, "org": "Google LLC"},
    })
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=(raw_hops, "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={}),
    ):
        summary = run_fast_parallel_trace("8.8.8.8", fake_geo, HOME_PK)
    assert summary.satellite_detected is False


def test_sustained_geo_satellite_step_is_detected():
    """A genuine sustained >= 480 ms RTT step across ALL subsequent hops IS detected as GEO satellite."""
    raw_hops = [
        RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=1.0),
        RawHopProbe(ttl=2, ip="203.0.113.1", rtt_ms=560.0),
        RawHopProbe(ttl=3, ip="203.0.113.2", rtt_ms=575.0),
        RawHopProbe(ttl=4, ip="203.0.113.10", rtt_ms=585.0, reached_target=True),
    ]
    fake_geo = FakeGeoIP({
        "203.0.113.1": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 64500, "org": "Remote Gateway"},
        "203.0.113.2": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 64500, "org": "Remote Gateway"},
        "203.0.113.10": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 64500, "org": "Remote Host"},
    })
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=(raw_hops, "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={}),
    ):
        summary = run_fast_parallel_trace("203.0.113.10", fake_geo, HOME_PK)
    assert summary.satellite_detected is True


def test_zero_hop_and_private_only_traces_are_blocked_not_verified():
    """Zero responding hops OR private-LAN-only traces MUST have public_hop_count == 0 & trace_status == 'blocked'."""
    fake_geo = FakeGeoIP({})
    # 0 responding hops
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=([RawHopProbe(ttl=i) for i in range(1, 5)], "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={}),
    ):
        s_zero = run_fast_parallel_trace("198.51.100.5", fake_geo, HOME_PK)
    assert s_zero.public_hop_count == 0
    assert s_zero.trace_status == "blocked"
    assert s_zero.penultimate_verified_geo is None

    # Private-LAN-only trace (only 192.168.1.1 responded)
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=([RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=1.0), RawHopProbe(ttl=2)], "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={}),
    ):
        s_priv = run_fast_parallel_trace("198.51.100.5", fake_geo, HOME_PK)
    assert s_priv.public_hop_count == 0
    assert s_priv.trace_status == "blocked"


def test_stalled_trace_never_poisons_penultimate_verified_geo():
    """If a trace stalls at Karachi (`reached=False`), penultimate_verified_geo MUST remain None."""
    raw_hops = [
        RawHopProbe(ttl=1, ip="192.168.1.1", rtt_ms=1.0),
        RawHopProbe(ttl=8, ip="221.120.200.3", rtt_ms=48.0),
        RawHopProbe(ttl=9),
        RawHopProbe(ttl=10),
    ]
    fake_geo = FakeGeoIP({
        "221.120.200.3": {"city": "Karachi", "country": "Pakistan", "country_code": "PK", "lat": 24.86, "lng": 67.00, "asn": 17557, "org": "PTCL"},
    })
    with (
        patch.object(fast_tracer, "_collect_raw_hops", return_value=(raw_hops, "win32_icmp_parallel")),
        patch.object(fast_tracer, "_resolve_rdns_batch", return_value={"221.120.200.3": "static.khi77.pie.net.pk"}),
    ):
        summary = run_fast_parallel_trace("140.82.121.4", fake_geo, HOME_PK)
    assert summary.reached is False
    assert summary.trace_status == "partial"
    assert summary.penultimate_verified_geo is None


def test_linux_traceroute_and_tracepath_parsers():
    tr_lines = [
        "traceroute to 1.1.1.1 (1.1.1.1), 24 hops max",
        " 1  192.168.1.1  1.12 ms  0.95 ms",
        " 2  * *",
        " 3  1.1.1.1  38.4 ms  34.2 ms",
    ]
    hops = fast_tracer._parse_linux_trace_lines(tr_lines, "1.1.1.1")
    assert len(hops) == 3
    assert hops[0].rtt_ms == 1.0 or hops[0].rtt_ms == 0.9 or hops[0].rtt_ms == 0.95 or abs(hops[0].rtt_ms - 1.0) <= 0.1
    assert hops[1].ip == ""
    assert hops[2].reached_target is True and hops[2].rtt_ms == 34.2

    tp_lines = [
        " 1:  192.168.1.1                                           0.842ms",
        " 2:  no reply",
        " 3:  1.1.1.1                                              36.100ms reached",
    ]
    hops2 = fast_tracer._parse_linux_trace_lines(tp_lines, "1.1.1.1")
    assert len(hops2) == 3
    assert hops2[1].ip == ""
    assert hops2[2].ip == "1.1.1.1" and hops2[2].reached_target is True
