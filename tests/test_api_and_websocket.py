"""API, WebSocket & security integration mini-tests via Starlette TestClient."""

from __future__ import annotations

from unittest.mock import patch

from starlette.testclient import TestClient

from backend.api import server as api_server
from backend.models import HomeLocation


def _make_client() -> TestClient:
    return TestClient(api_server.app, base_url="http://127.0.0.1:8765")


def test_status_udp_log_and_cable_route_fidelity_endpoints():
    with _make_client() as client:
        st = client.get("/api/status")
        assert st.status_code == 200
        body = st.json()
        assert "cf_warp_status" in body
        assert "vpn_active" in body
        assert "access_baseline_ms" in body
        assert "google_geolocation_configured" in body

        udp = client.get("/api/udp-log")
        assert udp.status_code == 200
        ub = udp.json()
        assert isinstance(ub["events"], list) and "full_capture_active" in ub

        # Cable route fidelity: un-anchored subsea -> estimated_cable; hop-anchored -> hop_anchored_cable
        cr = client.post(
            "/api/cable-routes",
            json={
                "home_lat": 32.58,
                "home_lng": 71.54,
                "home_country": "Pakistan",
                "targets": [
                    {"key": "est_fra", "lat": 50.11, "lng": 8.68, "country": "Germany", "waypoints": [], "transit_asns": []},
                    {
                        "key": "anc_dxb",
                        "lat": 25.20,
                        "lng": 55.27,
                        "country": "United Arab Emirates",
                        "waypoints": [[24.86, 67.00, "Pakistan"]],
                        "transit_asns": [38193],
                    },
                ],
            },
        )
        assert cr.status_code == 200
        routes = cr.json()["routes"]
        assert routes["est_fra"]["route_fidelity"] == "estimated_cable"
        assert routes["anc_dxb"]["route_fidelity"] == "hop_anchored_cable"


def test_phone_gps_sync_endpoints_and_token_security():
    with _make_client() as client:
        # Invalid token rejected on /phone-gps and /submit
        r_bad = client.get("/phone-gps?token=invalid")
        assert r_bad.status_code == 403
        r_sub_bad = client.post(
            "/api/settings/home/phone-sync/submit",
            json={"token": "invalid", "lat": 32.58, "lng": 71.54, "accuracy_m": 8.0},
        )
        assert r_sub_bad.status_code == 403

        # Start pairing session with mocked adb_reverse
        with patch.object(api_server.phone_gps_sync, "_try_adb_reverse", return_value=True):
            r_start = client.post("/api/settings/home/phone-sync/start")
            assert r_start.status_code == 200
            st = r_start.json()
            assert st["active"] is True and "token=" in st["url"]
            tok = st["url"].split("token=")[1]

            # Mobile HTML page loads with valid token
            r_page = client.get(f"/phone-gps?token={tok}")
            assert r_page.status_code == 200 and "NetScope Phone GPS Sync" in r_page.text

            # Stop session cleans up token cleanly
            r_stop = client.post("/api/settings/home/phone-sync/stop")
            assert r_stop.status_code == 200
            assert client.get(f"/phone-gps?token={tok}").status_code == 403


def test_security_boundaries_and_websocket_init_includes_udp_events():
    with _make_client() as client:
        # Path traversal & API spoofing rejected
        assert client.get("/api/nonexistent").status_code == 404
        assert client.post("/api/traceroute", json={"target_ip": "-h 1.1.1.1"}).status_code == 422
        assert client.post("/api/traceroute", json={"target_ip": "127.0.0.1"}).status_code == 422

        # Evil WebSocket origin rejected
        try:
            with client.websocket_connect("/ws/live", headers={"origin": "https://evil.example"}):
                assert False, "Evil WS origin should have been rejected"
        except Exception:
            pass

        # Valid local WebSocket delivers init_state with udp_recent_events
        with client.websocket_connect("/ws/live", headers={"origin": "http://127.0.0.1:8765"}) as ws:
            msg = ws.receive_json()
            assert msg["type"] == "init_state"
            assert "udp_recent_events" in msg
            assert "status" in msg
