"""FastAPI Application: Live WebSocket Telemetry, Traceroute Streaming, Cables, Privacy & SQLite Replay."""

from __future__ import annotations

import asyncio
import ipaddress
import mimetypes
import os
import re
import sys
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, Optional

# Ensure Windows serves ES module workers (.mjs) with valid JavaScript MIME type
mimetypes.add_type("application/javascript", ".mjs")

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

from backend.capture.manager import CaptureManager
from backend.capture.native_capture import request_elevated_relaunch
from backend.config import DEFAULT_HOST, DEFAULT_PORT, FRONTEND_DIST_DIR, get_platform_name
from backend.enrichment.geoip import geocode_search, reverse_geocode
from backend.enrichment.phone_gps import PhoneGpsSyncManager, build_phone_gps_html
from backend.models import HomeLocation
from backend.storage.database import NetScopeDatabase
from backend.storage.demo_data import seed_demo_replay_session

_LOCAL_ORIGIN_RE = re.compile(
    r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$",
    re.IGNORECASE,
)


class TracerouteRequest(BaseModel):
    target_ip: str
    target_domain: str = ""
    app_name: str = ""
    flow_id: str = ""

    @field_validator("target_ip")
    @classmethod
    def _validate_target_ip(cls, v: str) -> str:
        clean = (v or "").split("%")[0].strip()
        if not clean:
            raise ValueError("target_ip is required")
        try:
            ip = ipaddress.ip_address(clean)
        except ValueError as exc:
            raise ValueError("target_ip must be a single literal IPv4 or IPv6 address") from exc
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise ValueError("target_ip cannot be loopback, multicast, or unspecified")
        return ip.compressed


class PassiveModeRequest(BaseModel):
    enabled: bool


class StartSessionRequest(BaseModel):
    name: str = ""


class DemoToggleRequest(BaseModel):
    enabled: bool


class HomeUpdateRequest(BaseModel):
    city: str
    country: str = "Pakistan"
    country_code: str = "PK"
    lat: float
    lng: float
    auto_detect: bool = False
    detected_method: str = "manual"
    accuracy_m: Optional[float] = None
    location_source: str = ""


class GoogleGeoKeyRequest(BaseModel):
    api_key: str = ""


class PhoneGpsSubmitRequest(BaseModel):
    token: str
    lat: float
    lng: float
    accuracy_m: Optional[float] = None


class CableRouteTarget(BaseModel):
    key: str
    lat: float
    lng: float
    country: str = ""
    waypoints: list[list[Any]] = []
    transit_asns: list[int] = []


class CableRoutesRequest(BaseModel):
    home_lat: float
    home_lng: float
    home_country: str = "Pakistan"
    targets: list[CableRouteTarget]


manager = CaptureManager(lazy=True)
database = NetScopeDatabase()
phone_gps_sync = PhoneGpsSyncManager()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await asyncio.to_thread(manager.ensure_initialized)
    await database.initialize()
    await seed_demo_replay_session(database, manager.home)

    async def _record_hook(session_id: str, flows):
        try:
            await database.append_snapshot(session_id, flows)
        except Exception:
            pass

    manager.set_recorder_hook(_record_hook)
    await manager.start()
    try:
        yield
    finally:
        if manager.recording_session_id:
            await database.finish_session(manager.recording_session_id)
            manager.recording_session_id = None
        await manager.stop()
        phone_gps_sync.stop()
        await database.close()


app = FastAPI(
    title="NetScope — See Your Internet",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"],
)


@app.get("/api/status")
async def get_status():
    return manager.get_status().model_dump()


@app.get("/api/flows")
async def get_flows():
    return {
        "flows": [f.model_dump() for f in manager.flows.values()],
        "home": manager.home.model_dump(),
        "count": len(manager.flows),
    }


@app.get("/api/udp-log")
async def get_udp_log(limit: int = 150):
    """Return the calm, bounded ring buffer of recent UDP bursts/sessions (who sent it & where it went)."""
    events = manager.get_udp_recent_events(limit=limit)
    return {
        "events": events,
        "count": len(events),
        "full_capture_active": manager.full_capture_active,
        "udp_sockets_hidden": 0 if (manager.full_capture_active or manager.demo_mode) else manager.udp_sockets_hidden,
    }


@app.get("/api/privacy")
async def get_privacy():
    return manager.get_privacy_report().model_dump()


@app.get("/api/cables")
async def get_cables():
    return JSONResponse(content=manager.get_cables_payload())


@app.get("/api/ground-stations")
async def get_ground_stations():
    """Return physical ground stations (Submarine CLS, IXPs, and Satellite Teleports)."""
    return JSONResponse(content=manager.ground_stations.get_payload())


@app.post("/api/cable-routes")
async def compute_cable_routes(req: CableRoutesRequest):
    """Compute carrier-ASN-matched, hop-anchored Dijkstra routes over real TeleGeography submarine cables."""
    def _compute() -> dict[str, Any]:
        h_lat = round(req.home_lat, 2)
        h_lng = round(req.home_lng, 2)
        h_country = req.home_country or ""
        routes: dict[str, Any] = {}
        for t in req.targets[:120]:
            wps: list[tuple[float, float, str]] = []
            for wp in (t.waypoints or [])[:6]:
                if isinstance(wp, list) and len(wp) >= 2:
                    try:
                        wps.append((float(wp[0]), float(wp[1]), str(wp[2]) if len(wp) >= 3 else ""))
                    except Exception:
                        continue
            asn_tup = tuple(sorted(set(int(a) for a in (t.transit_asns or []) if a)))
            routes[t.key] = manager.cable_router.compute_hop_anchored_route(
                h_lat,
                h_lng,
                h_country,
                round(t.lat, 2),
                round(t.lng, 2),
                t.country or "",
                waypoints=wps,
                transit_asns=asn_tup,
            )
        return routes

    routes = await asyncio.to_thread(_compute)
    return JSONResponse(content={"routes": routes})


@app.get("/api/satellites")
async def get_satellites(
    home_lat: Optional[float] = None,
    home_lng: Optional[float] = None,
    tracks: bool = True,
):
    """Return real-time propagated orbital positions of Starlink, OneWeb, ISS, GEO comms & GPS satellites."""
    lat = home_lat if home_lat is not None else manager.home.lat
    lng = home_lng if home_lng is not None else manager.home.lng
    snap = await asyncio.to_thread(
        manager.satellite_tracker.snapshot,
        lat,
        lng,
        None,
        tracks,
    )
    return JSONResponse(content=snap)


@app.post("/api/satellite-routes")
async def compute_satellite_routes(req: CableRoutesRequest):
    """Compute live single-constellation LEO satellite optical-ISL relay routes off the event loop."""
    targets = [(t.key, t.lat, t.lng) for t in req.targets[:120]]
    routes = await asyncio.to_thread(
        manager.satellite_tracker.compute_satellite_routes_batch,
        req.home_lat,
        req.home_lng,
        targets,
    )
    return JSONResponse(content={"routes": routes})


@app.post("/api/settings/home")
async def update_home(req: HomeUpdateRequest):
    updated = manager.update_home_location(
        HomeLocation(
            city=req.city,
            country=req.country,
            country_code=req.country_code.upper(),
            lat=req.lat,
            lng=req.lng,
            public_ip=manager.home.public_ip,
            auto_detect=req.auto_detect,
            detected_method=req.detected_method,
            accuracy_m=req.accuracy_m,
            location_source=req.location_source,
        )
    )
    await manager.broadcast({"type": "home_updated", "home": updated.model_dump()})
    await manager.broadcast(manager.get_initial_snapshot())
    return updated.model_dump()


@app.post("/api/settings/home/detect")
async def detect_home():
    """Auto-detect user's real-time origin location, ISP/ASN & Cloudflare edge PoP from their internet connection."""
    updated = await manager.auto_detect_home()
    return updated.model_dump()


@app.post("/api/settings/passive")
async def toggle_passive_mode(req: PassiveModeRequest):
    """Toggle Strict Passive Mode (disables all outbound RTT/rDNS/TLS-cert/auto-trace/edge-PoP probes)."""
    enabled = manager.set_passive_mode(req.enabled)
    await manager.broadcast(manager.get_initial_snapshot())
    return {"passive_mode": enabled, "status": manager.get_status().model_dump()}


@app.post("/api/settings/home/device-location")
async def detect_device_home():
    """Google-Maps-style device location detection via OS GPS/Wi-Fi + active Wi-Fi BSSID + ISP telemetry."""
    return await manager.auto_detect_device_home()


@app.post("/api/settings/home/google-key")
async def set_google_geolocation_key(req: GoogleGeoKeyRequest):
    """Save or clear an optional local-only Google Geolocation API key (stored only in data/settings.json)."""
    configured = manager.set_google_geolocation_api_key(req.api_key)
    await manager.broadcast(manager.get_initial_snapshot())
    return {"configured": configured, "status": manager.get_status().model_dump()}


@app.post("/api/settings/home/open-os-location-settings")
async def open_os_location_settings():
    """Open Windows Location Privacy Settings cleanly when OS Location is disabled/denied."""
    if get_platform_name() != "windows":
        return {"opened": False, "message": "OS settings shortcut is only available on Windows."}
    try:
        os.startfile("ms-settings:privacy-location")  # type: ignore[attr-defined]
        return {"opened": True, "message": "Opened Windows Location Settings."}
    except Exception as exc:
        return {"opened": False, "message": str(exc)}


async def _apply_phone_gps_fix(lat: float, lng: float, accuracy_m: Optional[float]) -> HomeLocation:
    rev = await reverse_geocode(lat, lng)
    updated = manager.update_home_location(
        HomeLocation(
            city=rev.get("city") or manager.home.city,
            country=rev.get("country") or manager.home.country,
            country_code=str(rev.get("country_code") or manager.home.country_code).upper(),
            lat=round(float(lat), 5),
            lng=round(float(lng), 5),
            public_ip=manager.home.public_ip,
            auto_detect=False,
            detected_method="phone_gps",
            accuracy_m=round(float(accuracy_m), 1) if accuracy_m is not None else 10.0,
            location_source="Phone GNSS",
        )
    )
    await manager.broadcast({"type": "home_updated", "home": updated.model_dump()})
    await manager.broadcast(manager.get_initial_snapshot())
    return updated


@app.post("/api/settings/home/phone-sync/start")
async def start_phone_gps_sync():
    """Start a short-lived (120 s) one-time-token Phone GPS Sync pairing session."""
    loop = asyncio.get_running_loop()
    active_port = int(getattr(app.state, "active_port", DEFAULT_PORT))

    def _on_ephemeral_fix(lat: float, lng: float, acc: Optional[float]) -> None:
        asyncio.run_coroutine_threadsafe(_apply_phone_gps_fix(lat, lng, acc), loop)

    res = await loop.run_in_executor(
        None, lambda: phone_gps_sync.start(main_port=active_port, on_fix=_on_ephemeral_fix)
    )
    return res


@app.get("/api/settings/home/phone-sync/status")
async def get_phone_gps_sync_status():
    return phone_gps_sync.status()


@app.post("/api/settings/home/phone-sync/stop")
async def stop_phone_gps_sync():
    phone_gps_sync.stop()
    return {"stopped": True}


@app.get("/phone-gps")
async def serve_phone_gps_page(token: str = ""):
    if not phone_gps_sync.verify_token(token):
        raise HTTPException(status_code=403, detail="Invalid or expired Phone GPS Sync token")
    return HTMLResponse(content=build_phone_gps_html(token))


@app.post("/api/settings/home/phone-sync/submit")
async def submit_phone_gps_fix(req: PhoneGpsSubmitRequest):
    ok, msg = phone_gps_sync.consume_fix(req.token, req.lat, req.lng, req.accuracy_m)
    if not ok:
        raise HTTPException(status_code=403, detail=msg)
    updated = await _apply_phone_gps_fix(req.lat, req.lng, req.accuracy_m)
    return {"ok": True, "city": updated.city, "country": updated.country, "home": updated.model_dump()}


@app.post("/api/capture/retry-pcap")
async def retry_pcap_capture():
    """Re-probe built-in OS kernel capture (Windows ETW / Linux AF_PACKET) and optional Npcap/libpcap live."""
    status = await manager.retry_full_capture()
    payload = status.model_dump()
    if status.native_capture_active:
        eng_label = (
            "Windows Built-in Kernel ETW (Zero Npcap)"
            if status.capture_engine == "windows_etw"
            else "Linux Built-in AF_PACKET Kernel Capture"
        )
        payload["message"] = (
            f"{eng_label} is active! Tracking live IPv4 + IPv6 UDP games, YouTube QUIC (UDP/443), and live DNS."
        )
    elif status.scapy_active:
        payload["message"] = (
            "Optional Npcap/libpcap Packet Capture is active! Tracking live IPv4 + IPv6 UDP game servers, "
            "YouTube QUIC (UDP/443), and TLS SNI domains."
        )
    elif status.platform == "linux":
        payload["message"] = (
            f"Standard non-root mode ({status.udp_sockets_hidden} unconnected UDP sockets). "
            "Click 'Unlock Live UDP' (pkexec) or run the one-line setcap command for permanent non-root capture."
        )
    elif status.pcap_driver_present:
        err = manager.sniffer.error_reason or "check permissions or click Unlock Live UDP"
        payload["message"] = f"Standard mode active ({err}). Click 'Unlock Live UDP' for built-in Windows Kernel ETW."
    else:
        payload["message"] = (
            f"Standard user mode ({status.udp_sockets_hidden} Windows UDP sockets hidden). "
            "Click 'Unlock Live UDP' above to activate built-in Windows Kernel ETW — zero Npcap needed."
        )
    return payload


@app.post("/api/capture/elevate")
async def elevate_capture():
    """
    User-initiated optional OS elevation (Windows UAC / Linux pkexec) to unlock built-in
    zero-driver kernel UDP capture (Windows ETW / Linux AF_PACKET).
    """
    if manager.full_capture_active:
        return {
            "elevated": True,
            "restarting": False,
            "message": "Full live UDP kernel capture is already active!",
            "status": manager.get_status().model_dump(),
        }

    active_host = str(getattr(app.state, "active_host", DEFAULT_HOST))
    active_port = int(getattr(app.state, "active_port", DEFAULT_PORT))
    launch_browser = bool(getattr(app.state, "launch_browser", "--browser" in sys.argv))
    launch_server_only = bool(getattr(app.state, "launch_server_only", "--server-only" in sys.argv))

    launched, msg = await asyncio.get_running_loop().run_in_executor(
        None,
        lambda: request_elevated_relaunch(
            host=active_host,
            port=active_port,
            browser=launch_browser,
            server_only=launch_server_only,
        ),
    )
    if launched:
        async def _graceful_handoff() -> None:
            await asyncio.sleep(0.35)
            try:
                if manager.recording_session_id:
                    sid = manager.recording_session_id
                    manager.recording_session_id = None
                    manager.recording_started_at = None
                    await database.finish_session(sid)
            except Exception:
                pass
            try:
                await manager.stop()
            except Exception:
                pass
            try:
                await database.close()
            except Exception:
                pass
            srv = getattr(app.state, "uvicorn_server", None)
            if srv is not None:
                srv.should_exit = True
                # Fallback guard if pywebview mainloop does not exit cleanly on its own
                threading.Timer(1.5, lambda: os._exit(0)).start()
            else:
                os._exit(0)

        asyncio.create_task(_graceful_handoff())

    return {
        "elevated": launched,
        "restarting": launched,
        "message": msg,
        "status": manager.get_status().model_dump(),
    }


@app.get("/api/geocode/search")
async def api_geocode_search(q: str = "", limit: int = 8):
    results = await geocode_search(q, limit=min(15, max(1, limit)))
    return {"results": results}


@app.get("/api/geocode/reverse")
async def api_geocode_reverse(lat: float, lng: float):
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        raise HTTPException(status_code=400, detail="Invalid coordinates")
    return await reverse_geocode(lat, lng)


@app.post("/api/demo/toggle")
async def toggle_demo(req: DemoToggleRequest):
    enabled = manager.set_demo_mode(req.enabled)
    await manager.broadcast(manager.get_initial_snapshot())
    return {"demo_mode": enabled, "status": manager.get_status().model_dump()}


@app.post("/api/traceroute")
async def trigger_traceroute(req: TracerouteRequest):
    if not req.target_ip:
        raise HTTPException(status_code=400, detail="target_ip is required")

    async def _run_and_persist() -> None:
        trace = await manager.start_traceroute(
            target_ip=req.target_ip,
            target_domain=req.target_domain,
            app_name=req.app_name,
            flow_id=req.flow_id,
        )
        try:
            await database.save_traceroute(trace, session_id=manager.recording_session_id)
        except Exception:
            pass

    asyncio.create_task(_run_and_persist())
    return {"accepted": True, "target_ip": req.target_ip}


@app.get("/api/sessions")
async def list_sessions():
    sessions = await database.list_sessions()
    return {"sessions": [s.model_dump() for s in sessions]}


@app.post("/api/sessions/start")
async def start_recording(req: StartSessionRequest):
    if manager.recording_session_id:
        return {
            "session_id": manager.recording_session_id,
            "already_recording": True,
        }
    label = req.name.strip() or time.strftime("Capture %Y-%m-%d %H:%M:%S")
    sess = await database.create_session(name=label, home=manager.home, is_demo=manager.demo_mode)
    manager.recording_session_id = sess.id
    manager.recording_started_at = sess.started_at
    # Immediately snapshot current state
    if manager.flows:
        await database.append_snapshot(sess.id, list(manager.flows.values()))
    await manager.broadcast(
        {
            "type": "recording_updated",
            "recording_session_id": sess.id,
            "recording_started_at": sess.started_at,
        }
    )
    return sess.model_dump()


@app.post("/api/sessions/stop")
async def stop_recording():
    sid = manager.recording_session_id
    if not sid:
        return {"stopped": False}
    manager.recording_session_id = None
    manager.recording_started_at = None
    finished = await database.finish_session(sid)
    await manager.broadcast(
        {
            "type": "recording_updated",
            "recording_session_id": None,
            "recording_started_at": None,
        }
    )
    return {"stopped": True, "session": finished.model_dump() if finished else None}


@app.get("/api/sessions/{session_id}/timeline")
async def get_session_timeline(session_id: str):
    data = await database.get_session_timeline(session_id)
    if "error" in data:
        raise HTTPException(status_code=404, detail=data["error"])
    return data


@app.delete("/api/sessions/{session_id}")
async def delete_session(session_id: str):
    if manager.recording_session_id == session_id:
        raise HTTPException(status_code=400, detail="Cannot delete an actively recording session")
    deleted = await database.delete_session(session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Session not found")
    return {"deleted": True, "id": session_id}


@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket):
    origin = ws.headers.get("origin")
    if origin and not _LOCAL_ORIGIN_RE.match(origin):
        await ws.close(code=1008)
        return
    await ws.accept()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)

    async def _enqueue(msg: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(msg)
        except asyncio.QueueFull:
            pass

    manager.subscribe(_enqueue)

    async def _sender() -> None:
        # Send complete initial state immediately
        await ws.send_json(manager.get_initial_snapshot())
        while True:
            msg = await queue.get()
            await ws.send_json(msg)

    sender_task = asyncio.create_task(_sender())
    try:
        while True:
            data = await ws.receive_text()
            if data == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        sender_task.cancel()
        manager.unsubscribe(_enqueue)


# Mount built React production frontend when present
if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
    dist_root = FRONTEND_DIST_DIR.resolve()
    assets_dir = dist_root / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if "\x00" in full_path or full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        if full_path:
            try:
                candidate = (dist_root / full_path).resolve()
            except (OSError, ValueError):
                return FileResponse(str(dist_root / "index.html"))
            if candidate.is_relative_to(dist_root) and candidate.is_file():
                return FileResponse(str(candidate))
        return FileResponse(str(dist_root / "index.html"))
