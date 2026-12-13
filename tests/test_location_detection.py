"""Mini-tests for cross-platform location detection, Maps link parsing, BSSID filtering & origin lock."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.capture.manager import CaptureManager
from backend.enrichment.geoip import (
    geolocate_via_wifi_bssids,
    is_randomized_mac,
    parse_geoclue_output,
    parse_gpsd_tpv_line,
    parse_iw_scan_output,
    parse_location_string,
    parse_netsh_wifi_output,
    parse_nmcli_wifi_output,
)
from backend.enrichment.phone_gps import PhoneGpsSyncManager
from backend.models import HomeLocation


def test_parse_location_string_variants():
    assert parse_location_string("32.583912, 71.537044")[:2] == (32.58391, 71.53704)
    assert parse_location_string("https://www.google.com/maps/@32.58391,71.53704,17z")[:2] == (32.58391, 71.53704)
    assert parse_location_string("https://maps.google.com/?q=32.58391,71.53704")[:2] == (32.58391, 71.53704)
    assert parse_location_string("https://www.google.com/maps/place/X/data=!3d32.58391!4d71.53704")[:2] == (32.58391, 71.53704)
    assert parse_location_string("geo:32.58391,71.53704")[:2] == (32.58391, 71.53704)

    dms = parse_location_string("""32°35'02.1"N 71°32'13.4"E""")
    assert dms is not None and abs(dms[0] - 32.58392) < 0.001 and abs(dms[1] - 71.53706) < 0.001
    assert parse_location_string("Mianwali Pakistan") is None
    assert parse_location_string("99.5, 200.0") is None


def test_randomized_mac_filter():
    # Locally administered bit (0x02) set -> randomized mobile hotspot MAC -> filtered out
    assert is_randomized_mac("22:f1:01:5f:63:59") is True
    assert is_randomized_mac("da:a1:19:44:22:10") is True
    assert is_randomized_mac("00:00:00:00:00:00") is True
    assert is_randomized_mac("invalid") is True
    # Globally unique OUI (bit 0x02 == 0) -> fixed router AP -> kept
    assert is_randomized_mac("fc:dd:55:88:b2:6b") is False
    assert is_randomized_mac("00:11:22:33:44:55") is False


def test_wifi_and_linux_location_parsers():
    netsh_sample = """
    SSID 1 : Jazz-LTE
        BSSID 1                 : fc:dd:55:88:b2:6b
             Signal             : 92%
             Channel            : 6
    """
    aps = parse_netsh_wifi_output(netsh_sample)
    assert len(aps) == 1 and aps[0]["macAddress"] == "fc:dd:55:88:b2:6b" and aps[0]["channel"] == 6

    nmcli_sample = r"FC\:DD\:55\:88\:B2\:6B:88:2437 MHz" + "\n" + r"00\:11\:22\:33\:44\:55:60:5180 MHz"
    nm_aps = parse_nmcli_wifi_output(nmcli_sample)
    assert len(nm_aps) == 2 and nm_aps[0]["macAddress"] == "fc:dd:55:88:b2:6b"

    iw_sample = "BSS 00:11:22:33:44:55(on wlan0)\n\tsignal: -61.00 dBm\n"
    iw_aps = parse_iw_scan_output(iw_sample)
    assert len(iw_aps) == 1 and iw_aps[0]["signalStrength"] == -61

    tpv = parse_gpsd_tpv_line('{"class":"TPV","mode":3,"lat":32.58391,"lon":71.53704,"epx":4.2,"epy":3.1}')
    assert tpv is not None and tpv["lat"] == 32.58391 and tpv["accuracy_m"] <= 10.0
    assert parse_gpsd_tpv_line('{"class":"TPV","mode":1}') is None

    gc = parse_geoclue_output("Latitude: 32.58391°\nLongitude: 71.53704°\nAccuracy: 45 meters\n")
    assert gc is not None and gc["lat"] == 32.58391 and gc["accuracy_m"] == 45.0


@pytest.mark.asyncio
async def test_wifi_bssid_geolocation_rejects_coarse_and_accepts_precise():
    aps = [
        {"macAddress": "00:11:22:33:44:55", "signalStrength": -52},
        {"macAddress": "00:11:22:33:44:66", "signalStrength": -65},
        {"macAddress": "22:f1:01:5f:63:59", "signalStrength": -40},  # randomized -> stripped
    ]
    mock_resp = MagicMock(status_code=200)
    mock_resp.json.return_value = {"location": {"lat": 32.58391, "lng": 71.53704}, "accuracy": 38.0}

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp) as mock_post:
        fix = await geolocate_via_wifi_bssids(aps)
    assert fix is not None and fix["accuracy_m"] == 38.0 and fix["method"] == "wifi_bssid"
    sent_aps = mock_post.call_args.kwargs["json"]["wifiAccessPoints"]
    assert len(sent_aps) == 2 and all(a["macAddress"] != "22:f1:01:5f:63:59" for a in sent_aps)

    # Coarse > 5000 m response MUST be rejected
    coarse_resp = MagicMock(status_code=200)
    coarse_resp.json.return_value = {"location": {"lat": 31.5, "lng": 74.3}, "accuracy": 180000.0}
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=coarse_resp):
        assert await geolocate_via_wifi_bssids(aps) is None


@pytest.mark.asyncio
async def test_refresh_home_never_overwrites_device_gps_or_phone_gps():
    """Startup & 60s network checks must NEVER overwrite device_gps/os_wifi/wifi_bssid/phone_gps coords."""
    mgr = CaptureManager(lazy=True)
    mgr.home = HomeLocation(
        city="Mianwali",
        country="Pakistan",
        country_code="PK",
        lat=32.58391,
        lng=71.53704,
        auto_detect=True,  # even if legacy saved file had auto_detect=True!
        detected_method="device_gps",
        accuracy_m=12.0,
        location_source="Device GPS",
    )
    with (
        patch("backend.capture.manager.save_settings"),
        patch("backend.capture.manager.probe_cloudflare_edge", new_callable=AsyncMock, return_value={"colo": "KHI", "ip": "203.0.113.5", "warp": "off"}),
        patch("backend.capture.manager.detect_home_location", new_callable=AsyncMock) as mock_ip_det,
    ):
        await mgr._refresh_home_location(force=False)
        mock_ip_det.assert_not_called()
        assert mgr.home.lat == 32.58391 and mgr.home.lng == 71.53704
        assert mgr.home.detected_method == "device_gps"
        assert mgr.home.cf_colo == "KHI"

    # update_home_location MUST update _physical_coords on phone_gps / wifi_bssid
    with patch("backend.capture.manager.save_settings"):
        mgr.update_home_location(
            HomeLocation(
                city="Mianwali",
                country="Pakistan",
                country_code="PK",
                lat=32.59001,
                lng=71.54002,
                auto_detect=False,
                detected_method="phone_gps",
                accuracy_m=6.0,
                location_source="Phone GNSS",
            )
        )
    assert mgr._physical_coords == (32.59001, 71.54002)


def test_phone_gps_sync_one_time_token_and_replay_rejection():
    sync = PhoneGpsSyncManager()
    with (
        patch.object(sync, "_try_adb_reverse", return_value=True),
    ):
        st = sync.start(main_port=8765, ttl_sec=60.0)
    assert st["active"] is True and st["mode"] == "adb_reverse"
    tok = st["url"].split("token=")[1]
    assert sync.verify_token(tok) is True
    assert sync.verify_token("wrong-token") is False

    # Reject out-of-range coordinates
    ok_bad, _ = sync.consume_fix(tok, 120.0, 71.5, 10.0)
    assert ok_bad is False

    # Accept 1 valid fix, then immediately reject replay!
    ok1, _ = sync.consume_fix(tok, 32.58391, 71.53704, 7.5)
    assert ok1 is True
    assert sync.verify_token(tok) is False
    ok_replay, _ = sync.consume_fix(tok, 32.58391, 71.53704, 7.5)
    assert ok_replay is False
    sync.stop()
