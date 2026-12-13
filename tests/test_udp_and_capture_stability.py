"""Mini-tests for ETW DPC PID fix, inbound lport byte preservation, sticky port->PID, self-exclusion, EMA & UDP ring buffer."""

from __future__ import annotations

import os
import time
from unittest.mock import patch

import pytest

from backend.capture.manager import CaptureManager
from backend.capture.native_capture import (
    NativeKernelCapture,
    ParsedKernelEvent,
    sanitize_etw_pid,
)
from backend.capture.psutil_poller import RawSocketSample, get_self_pid_tree
from backend.models import ConnectionFlow, HomeLocation


def test_sanitize_etw_pid_rejects_dpc_sentinels():
    assert sanitize_etw_pid(0, 0xFFFFFFFF) == 0
    assert sanitize_etw_pid(0, 4) == 0
    assert sanitize_etw_pid(4, 0xFFFFFFFF) == 0
    assert sanitize_etw_pid(0xFFFFFFFF, 0) == 0
    assert sanitize_etw_pid(0, 4321) == 4321
    assert sanitize_etw_pid(1234, 4321) == 1234


def test_native_capture_preserves_inbound_dpc_bytes_and_isolates_apps():
    """
    When App A (pid=1001, lport=51000) sends 200B outbound and receives 5000B inbound in DPC (pid=0)
    on the same local port, get_byte_stats MUST return BOTH sent=200 and recv=5000, while still
    keeping App B (pid=2002, lport=52000) on the exact same remote endpoint completely isolated!
    """
    cap = NativeKernelCapture()
    now = time.time()

    # Inbound DPC arrives BEFORE outbound (port not cached yet!) -> recorded only in _byte_stats_by_lport
    cap._record_event(
        ParsedKernelEvent(
            protocol="UDP",
            direction="in",
            remote_ip="162.159.135.234",
            remote_port=443,
            local_port=51000,
            size=5000,
            pid=0,
        ),
        now,
    )
    # Outbound with real pid=1001 on lport=51000
    cap._record_event(
        ParsedKernelEvent(
            protocol="UDP",
            direction="out",
            remote_ip="162.159.135.234",
            remote_port=443,
            local_port=51000,
            size=200,
            pid=1001,
        ),
        now + 0.1,
    )
    # Second inbound DPC (pid=0) on lport=51000 -> inherits pid=1001 via sticky _port_pid_cache!
    cap._record_event(
        ParsedKernelEvent(
            protocol="UDP",
            direction="in",
            remote_ip="162.159.135.234",
            remote_port=443,
            local_port=51000,
            size=3000,
            pid=0,
        ),
        now + 0.2,
    )
    # App B on same remote endpoint (pid=2002, lport=52000)
    cap._record_event(
        ParsedKernelEvent(
            protocol="UDP",
            direction="out",
            remote_ip="162.159.135.234",
            remote_port=443,
            local_port=52000,
            size=777,
            pid=2002,
        ),
        now + 0.2,
    )

    stats_a = cap.get_byte_stats("162.159.135.234", 443, "UDP", pids=(1001,), local_ports=(51000,))
    assert stats_a is not None
    assert stats_a.bytes_sent == 200
    assert stats_a.bytes_recv == 8000, f"Lost DPC inbound bytes! Got {stats_a}"

    stats_b = cap.get_byte_stats("162.159.135.234", 443, "UDP", pids=(2002,), local_ports=(52000,))
    assert stats_b is not None and stats_b.bytes_sent == 777 and stats_b.bytes_recv == 0

    # Unrelated idle App C on same shared remote IP must NOT bleed App A/B bytes!
    stats_c = cap.get_byte_stats("162.159.135.234", 443, "UDP", pids=(3003,), local_ports=(53000,))
    assert stats_c is None

    # Sticky port->PID cache returns 1001 for lport 51000
    assert cap.lookup_port_pid(51000, "UDP") == 1001


def test_self_pid_tree_excluded_from_native_capture():
    """NetScope's own PID and child renderers MUST be excluded from kernel capture."""
    cap = NativeKernelCapture()
    self_pid = os.getpid()
    assert self_pid in get_self_pid_tree()
    cap._record_event(
        ParsedKernelEvent(
            protocol="UDP",
            direction="out",
            remote_ip="1.1.1.1",
            remote_port=443,
            local_port=55555,
            size=1200,
            pid=self_pid,
        ),
        time.time(),
    )
    assert cap.get_active_udp_peers() == []


@pytest.mark.asyncio
async def test_udp_sticky_upgrade_ema_hold_window_and_ring_buffer():
    """
    Verify:
      1. Atomic in-place upgrade from anonymous `UDP Game / Media` to real app (`Riot Client`) with zero duplicate rows.
      2. EMA smoothing decays gently instead of cliff-dropping to 0 on one quiet 500ms tick.
      3. Closed UDP flows hold for 60s (longer than standard expiry) and stay recorded in `udp_recent_events`.
    """
    import asyncio

    mgr = CaptureManager(lazy=True)
    mgr.passive_mode = True
    mgr.home = HomeLocation(city="Mianwali", country="Pakistan", country_code="PK", lat=32.58, lng=71.54, auto_detect=False)
    loop = asyncio.get_running_loop()

    # Seed an anonymous UDP flow that just started
    anon_fid = "UDP Game / Media|UDP|104.16.55.40:443"
    t0 = time.time()
    mgr.flows[anon_fid] = ConnectionFlow(
        flow_id=anon_fid,
        app_name="UDP Game / Media",
        process_name="udp-flow",
        protocol="UDP",
        app_protocol="QUIC",
        remote_ip="104.16.55.40",
        remote_port=443,
        bytes_sent=1000,
        bytes_recv=4000,
        bps_in=8000.0,
        bps_out=2000.0,
        first_seen=t0 - 2.0,
        last_seen=t0 - 0.5,
        last_activity_at=t0 - 0.5,
    )

    # Simulate native_capture reporting a UDP peer with resolved kernel PID 7777 on two local ports
    mgr.native_capture.active = True
    with (
        patch.object(mgr.poller, "poll", return_value=[]),
        patch.object(mgr.poller, "poll_udp_port_map", return_value={}),
        patch.object(mgr.poller, "resolve_pid", return_value=("RiotClientServices.exe", "Riot Client", "")),
        patch.object(mgr.poller, "sample_system_bandwidth", return_value=(0.0, 0.0)),
        patch.object(
            mgr.native_capture,
            "get_active_udp_peers",
            return_value=[(50001, "104.16.55.40", 443, 7777), (50002, "104.16.55.40", 443, 7777)],
        ),
        patch.object(mgr.native_capture, "get_byte_stats", return_value=None),
    ):
        added, updated, expired, _, _ = await mgr._tick_live(t0, expiry_sec=45.0, loop=loop, tick_counter=1)

    real_fid = "Riot Client|UDP|104.16.55.40:443"
    # Anonymous key atomically retired & upgraded in place -> zero duplicate rows!
    assert anon_fid in expired
    assert anon_fid not in mgr.flows
    assert real_fid in mgr.flows
    upgraded = mgr.flows[real_fid]
    # EMA smoothed bps_in decayed smoothly from 8000 -> 5200 (0.65 * 8000) instead of snapping to 0!
    assert 4800.0 <= upgraded.bps_in <= 5600.0

    # Recent UDP ring buffer recorded Riot Client UDP event
    events = mgr.get_udp_recent_events()
    assert any(e["flow_id"] == real_fid and e["app_name"] == "Riot Client" for e in events)

    # When peer stops sending, UDP flow stays alive in hold window at t0+50s (> 45s TCP expiry, < 60s UDP hold!)
    with (
        patch.object(mgr.poller, "poll", return_value=[]),
        patch.object(mgr.poller, "sample_system_bandwidth", return_value=(0.0, 0.0)),
        patch.object(mgr.native_capture, "get_active_udp_peers", return_value=[]),
    ):
        # First quiet tick transitions to CLOSED (is_active=False)
        await mgr._tick_live(t0 + 1.0, expiry_sec=45.0, loop=loop, tick_counter=2)
        assert mgr.flows[real_fid].is_active is False
        # Still held at t0 + 50s (< 60s UDP hold window)
        _, _, exp_50, _, _ = await mgr._tick_live(t0 + 50.0, expiry_sec=45.0, loop=loop, tick_counter=3)
        assert real_fid not in exp_50 and real_fid in mgr.flows
        # Expires cleanly after > 60s, while STILL remaining visible in udp_recent_events ring buffer!
        _, _, exp_65, _, _ = await mgr._tick_live(t0 + 65.0, expiry_sec=45.0, loop=loop, tick_counter=4)
        assert real_fid in exp_65 and real_fid not in mgr.flows
        assert any(e["flow_id"] == real_fid and e["is_active"] is False for e in mgr.get_udp_recent_events())
