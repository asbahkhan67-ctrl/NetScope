"""Automated end-to-end verification of NetScope backend APIs and WebSocket stream."""

from __future__ import annotations

import asyncio
import json
import sys
import httpx
import websockets

BASE = "http://127.0.0.1:8765"
WS_URL = "ws://127.0.0.1:8765/ws/live"


async def verify() -> int:
    async with httpx.AsyncClient(base_url=BASE, timeout=15.0) as client:
        st = (await client.get("/api/status")).json()
        print("1. /api/status OK -> mode:", st["capture_mode"], "geoip:", st["geoip_city_loaded"], "trackers:", st["tracker_domain_count"], "cables:", st["cable_count"])
        assert st["geoip_city_loaded"], "GeoIP City DB not loaded"
        assert st["cables_loaded"] and st["cable_count"] > 100, "Cables not loaded"

        cables = (await client.get("/api/cables")).json()
        print("2. /api/cables OK -> features:", len(cables["cables"]["features"]))

        sessions = (await client.get("/api/sessions")).json()["sessions"]
        print("3. /api/sessions OK -> count:", len(sessions))
        assert len(sessions) >= 1, "Seeded demo session missing"

        tl = (await client.get(f"/api/sessions/{sessions[0]['id']}/timeline")).json()
        print("4. /api/sessions timeline OK -> frames:", len(tl["frames"]))
        assert len(tl["frames"]) >= 10, "Timeline frames too short"

        async with websockets.connect(WS_URL) as ws:
            init_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert init_msg["type"] == "init_state"
            print("5. /ws/live init_state OK -> initial flows:", len(init_msg["flows"]))

            delta_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            print("6. /ws/live delta OK -> type:", delta_msg["type"])

        # Test recording start + stop
        rec = (await client.post("/api/sessions/start", json={"name": "Automated Test Session"})).json()
        await asyncio.sleep(1.2)
        stopped = (await client.post("/api/sessions/stop")).json()
        print("7. Record & Stop OK -> session:", rec["id"], "stopped:", stopped["stopped"])
        await client.delete(f"/api/sessions/{rec['id']}")

    print("\nALL BACKEND CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(verify()))
