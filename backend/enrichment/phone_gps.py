"""
Optional Short-Lived Phone GPS Sync Helper (Zero Extra Dependencies).
Lets a USB-tethered or LAN-connected smartphone push a real +/-5 m hardware GNSS fix
into NetScope using a one-time 128-bit cryptographic token (120-second TTL, auto-revoked
immediately after receiving one fix).

Transport priority:
  1. `adb reverse tcp:<port> tcp:<port>` -> `http://localhost:<port>/phone-gps?token=...`
     (Android USB debug bridge; `localhost` is a browser Secure Context so GPS works with zero cert warnings!)
  2. Ephemeral isolated local HTTPS server (`openssl` self-signed temp cert on LAN/tether IP)
     serving ONLY `/phone-gps` and `/submit` (strictly isolated from NetScope's 127.0.0.1 FastAPI server).
  3. Graceful guidance for universal 5-second Google Maps Share Link paste when neither `adb` nor `openssl` is installed.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse


def _detect_local_lan_ip() -> str:
    """Detect the PC's primary non-loopback LAN / USB-tether IPv4 address without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def build_phone_gps_html(token: str, submit_path: str = "/api/settings/home/phone-sync/submit") -> str:
    """Minimal, self-contained mobile HTML page that reads hardware GNSS and posts 1 fix back to NetScope."""
    safe_tok = token.replace('"', "").replace("'", "")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>NetScope — Phone GPS Sync</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #030712; color: #e2e8f0;
           margin: 0; padding: 24px; display: flex; min-height: 100vh; align-items: center; justify-content: center; }}
    .card {{ max-width: 400px; width: 100%; background: #0f172a; border: 1px solid #1e293b;
             border-radius: 16px; padding: 22px; box-shadow: 0 20px 50px rgba(0,0,0,.5); }}
    h1 {{ font-size: 18px; margin: 0 0 8px; color: #38bdf8; }}
    p {{ font-size: 13px; color: #94a3b8; line-height: 1.5; margin: 0 0 16px; }}
    button {{ width: 100%; padding: 13px; border-radius: 12px; border: none; font-size: 14px;
              font-weight: 700; background: #10b981; color: #022c22; cursor: pointer; }}
    button:disabled {{ opacity: 0.6; }}
    #status {{ margin-top: 14px; font-size: 13px; padding: 10px 12px; border-radius: 10px;
               background: #020617; border: 1px solid #1e293b; color: #cbd5e1; word-break: break-word; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>NetScope Phone GPS Sync</h1>
    <p>Tap below to share your phone's exact GPS coordinates once with NetScope on your PC. This link expires automatically after one fix.</p>
    <button id="btn" onclick="startFix()">Share Exact GPS Location</button>
    <div id="status">Ready. Waiting for tap...</div>
  </div>
  <script>
    const TOKEN = "{safe_tok}";
    const SUBMIT = "{submit_path}";
    const st = document.getElementById('status');
    const btn = document.getElementById('btn');
    let best = null;
    let watchId = null;

    async function sendFix(pos) {{
      if (watchId !== null) {{ navigator.geolocation.clearWatch(watchId); watchId = null; }}
      st.textContent = `Sending fix (±${{Math.round(pos.coords.accuracy)}} m)...`;
      try {{
        const res = await fetch(SUBMIT, {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            token: TOKEN,
            lat: pos.coords.latitude,
            lng: pos.coords.longitude,
            accuracy_m: pos.coords.accuracy
          }})
        }});
        const data = await res.json();
        if (res.ok && data.ok) {{
          st.style.borderColor = '#10b981';
          st.style.color = '#6ee7b7';
          st.textContent = `Synced to PC! (${{data.city || 'Pinned'}}, ±${{Math.round(pos.coords.accuracy)}} m). You can close this tab.`;
        }} else {{
          st.style.color = '#fda4af';
          st.textContent = data.detail || data.message || 'Sync rejected or token expired.';
          btn.disabled = false;
        }}
      }} catch (e) {{
        st.style.color = '#fda4af';
        st.textContent = 'Could not reach PC: ' + e;
        btn.disabled = false;
      }}
    }}

    function startFix() {{
      if (!navigator.geolocation) {{
        st.textContent = 'Browser geolocation is unavailable on this phone.';
        return;
      }}
      btn.disabled = true;
      st.textContent = 'Acquiring satellite GPS lock (up to 10s)...';
      const timer = setTimeout(() => {{
        if (best) sendFix(best);
        else {{
          if (watchId !== null) navigator.geolocation.clearWatch(watchId);
          st.textContent = 'Timed out waiting for GPS. Make sure phone Location/GPS is turned on.';
          btn.disabled = false;
        }}
      }}, 9000);

      watchId = navigator.geolocation.watchPosition(
        (pos) => {{
          if (!best || pos.coords.accuracy < best.coords.accuracy) best = pos;
          st.textContent = `Refining GPS... ±${{Math.round(pos.coords.accuracy)}} m`;
          if (pos.coords.accuracy <= 25) {{
            clearTimeout(timer);
            sendFix(pos);
          }}
        }},
        (err) => {{
          clearTimeout(timer);
          if (watchId !== null) navigator.geolocation.clearWatch(watchId);
          st.style.color = '#fda4af';
          st.textContent = 'GPS Error: ' + err.message;
          btn.disabled = false;
        }},
        {{ enableHighAccuracy: true, maximumAge: 0, timeout: 10000 }}
      );
    }}
  </script>
</body>
</html>"""


@dataclass
class PhoneSyncSession:
    token: str
    mode: str  # "adb_reverse" | "ephemeral_https" | "manual_link_only"
    url: str
    created_at: float
    expires_at: float
    completed: bool = False
    received_lat: Optional[float] = None
    received_lng: Optional[float] = None
    received_accuracy_m: Optional[float] = None
    message: str = ""


class PhoneGpsSyncManager:
    """Manages a single short-lived Phone GPS Sync pairing session with 1-time token auth."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._session: Optional[PhoneSyncSession] = None
        self._ephemeral_httpd: Optional[http.server.HTTPServer] = None
        self._ephemeral_tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._on_fix_callback: Optional[Callable[[float, float, Optional[float]], None]] = None

    def stop(self) -> None:
        with self._lock:
            httpd = self._ephemeral_httpd
            self._ephemeral_httpd = None
            tmpdir = self._ephemeral_tmpdir
            self._ephemeral_tmpdir = None
            self._session = None
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        if tmpdir is not None:
            try:
                tmpdir.cleanup()
            except Exception:
                pass

    def _try_adb_reverse(self, port: int) -> bool:
        adb = shutil.which("adb")
        if not adb:
            return False
        try:
            dev = subprocess.run([adb, "devices"], capture_output=True, text=True, timeout=3.0)
            lines = [ln.strip() for ln in dev.stdout.splitlines()[1:] if ln.strip() and "\tdevice" in ln]
            if not lines:
                return False
            rev = subprocess.run(
                [adb, "reverse", f"tcp:{port}", f"tcp:{port}"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            return rev.returncode == 0
        except Exception:
            return False

    def _try_ephemeral_https(
        self, token: str, lan_ip: str, on_fix: Optional[Callable[[float, float, Optional[float]], None]]
    ) -> Optional[str]:
        openssl = shutil.which("openssl")
        if not openssl or lan_ip == "127.0.0.1":
            return None
        tmpdir = tempfile.TemporaryDirectory(prefix="netscope_gps_")
        cert_path = Path(tmpdir.name) / "cert.pem"
        key_path = Path(tmpdir.name) / "key.pem"
        try:
            proc = subprocess.run(
                [
                    openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    f"/CN={lan_ip}",
                    "-addext",
                    f"subjectAltName=IP:{lan_ip}",
                ],
                capture_output=True,
                text=True,
                timeout=8.0,
            )
            if proc.returncode != 0 or not cert_path.exists():
                tmpdir.cleanup()
                return None
        except Exception:
            tmpdir.cleanup()
            return None

        mgr = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                tok = (qs.get("token") or [""])[0]
                if parsed.path != "/phone-gps" or not mgr.verify_token(tok):
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"Invalid or expired pairing token.")
                    return
                body = build_phone_gps_html(tok, submit_path="/submit").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                if urlparse(self.path).path != "/submit":
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    length = min(4096, int(self.headers.get("Content-Length", "0")))
                    raw = self.rfile.read(length)
                    payload = json.loads(raw.decode("utf-8"))
                    tok = str(payload.get("token") or "")
                    lat = float(payload["lat"])
                    lng = float(payload["lng"])
                    acc = float(payload["accuracy_m"]) if payload.get("accuracy_m") is not None else None
                    ok, msg = mgr.consume_fix(tok, lat, lng, acc)
                    if ok and on_fix is not None:
                        on_fix(lat, lng, acc)
                    resp_body = json.dumps({"ok": ok, "message": msg}).encode("utf-8")
                    self.send_response(200 if ok else 403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                except Exception:
                    self.send_response(400)
                    self.end_headers()

        try:
            httpd = http.server.HTTPServer(("0.0.0.0", 0), _Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            eph_port = int(httpd.server_address[1])
            with self._lock:
                self._ephemeral_httpd = httpd
                self._ephemeral_tmpdir = tmpdir
            threading.Thread(target=httpd.serve_forever, name="netscope-phone-gps", daemon=True).start()
            # Auto-shutdown timer after 125 s
            threading.Timer(125.0, self.stop).start()
            return f"https://{lan_ip}:{eph_port}/phone-gps?token={token}"
        except Exception:
            tmpdir.cleanup()
            return None

    def start(
        self,
        main_port: int = 8765,
        ttl_sec: float = 120.0,
        on_fix: Optional[Callable[[float, float, Optional[float]], None]] = None,
    ) -> dict[str, Any]:
        self.stop()
        token = secrets.token_urlsafe(18)
        now = time.time()
        self._on_fix_callback = on_fix

        if self._try_adb_reverse(main_port):
            url = f"http://localhost:{main_port}/phone-gps?token={token}"
            sess = PhoneSyncSession(
                token=token,
                mode="adb_reverse",
                url=url,
                created_at=now,
                expires_at=now + ttl_sec,
                message="USB Android device detected via ADB reverse! Open the link on your phone to sync ±5 m GPS.",
            )
            with self._lock:
                self._session = sess
            return self.status()

        lan_ip = _detect_local_lan_ip()
        https_url = self._try_ephemeral_https(token, lan_ip, on_fix)
        if https_url:
            sess = PhoneSyncSession(
                token=token,
                mode="ephemeral_https",
                url=https_url,
                created_at=now,
                expires_at=now + ttl_sec,
                message=(
                    "Isolated 2-minute local HTTPS pairing ready! Open the link on your phone (accept the temporary local cert) "
                    "and tap Share Exact GPS Location."
                ),
            )
            with self._lock:
                self._session = sess
            return self.status()

        # Fallback: direct local guidance for universal 5-second Google Maps link paste
        sess = PhoneSyncSession(
            token=token,
            mode="manual_link_only",
            url="",
            created_at=now,
            expires_at=now + ttl_sec,
            message=(
                "Fastest option on this PC (no ADB or OpenSSL installed): open Google Maps on your phone, "
                "long-press your blue dot -> Share -> Copy link, and paste it into the Search box above!"
            ),
        )
        with self._lock:
            self._session = sess
        return self.status()

    def verify_token(self, token: str) -> bool:
        if not token:
            return False
        now = time.time()
        with self._lock:
            s = self._session
            if s is None or s.completed or now > s.expires_at:
                return False
            return hmac.compare_digest(s.token, token)

    def consume_fix(
        self, token: str, lat: float, lng: float, accuracy_m: Optional[float] = None
    ) -> tuple[bool, str]:
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
            return (False, "Invalid latitude or longitude")
        now = time.time()
        with self._lock:
            s = self._session
            if s is None:
                return (False, "No active phone sync session")
            if s.completed:
                return (False, "Pairing token already used")
            if now > s.expires_at:
                return (False, "Pairing token expired")
            if not hmac.compare_digest(s.token, token):
                return (False, "Invalid pairing token")
            s.completed = True
            s.received_lat = round(float(lat), 5)
            s.received_lng = round(float(lng), 5)
            s.received_accuracy_m = round(float(accuracy_m), 1) if accuracy_m is not None else None
            s.message = f"Phone GPS locked ({s.received_lat}, {s.received_lng})"
            httpd = self._ephemeral_httpd
            self._ephemeral_httpd = None

        if httpd is not None:
            threading.Timer(0.5, lambda: self._shutdown_httpd(httpd)).start()
        return (True, "GPS fix accepted")

    @staticmethod
    def _shutdown_httpd(httpd: http.server.HTTPServer) -> None:
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass

    def status(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            s = self._session
            if s is None:
                return {"active": False, "mode": "", "url": "", "completed": False, "expires_in_sec": 0, "message": ""}
            expired = now > s.expires_at and not s.completed
            return {
                "active": not expired and not s.completed,
                "mode": s.mode,
                "url": "" if expired else s.url,
                "completed": s.completed,
                "expired": expired,
                "expires_in_sec": max(0, int(s.expires_at - now)) if not s.completed else 0,
                "lat": s.received_lat,
                "lng": s.received_lng,
                "accuracy_m": s.received_accuracy_m,
                "message": "Pairing expired." if expired else s.message,
            }
