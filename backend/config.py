"""Configuration and cross-platform path management for NetScope."""

from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path
from typing import Any


def _resolve_roots() -> tuple[Path, Path]:
    """
    Resolve (bundle_root, data_root) cleanly for both normal Python and PyInstaller .exe:
      - bundle_root: where read-only bundled assets (frontend/dist) live
      - data_root: writable project/app directory containing data/
    """
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        meipass = Path(getattr(sys, "_MEIPASS", exe_dir))
        # Search exe_dir, parent, or bundled _MEIPASS for data/
        for cand in (exe_dir, exe_dir.parent, meipass):
            if (cand / "data" / "geoip").exists():
                return meipass, cand
        return meipass, exe_dir
    root = Path(__file__).resolve().parent.parent
    return root, root


BUNDLE_DIR, ROOT_DIR = _resolve_roots()
DATA_DIR = ROOT_DIR / "data"
GEOIP_DIR = DATA_DIR / "geoip"
TRACKERS_DIR = DATA_DIR / "trackers"
CABLES_DIR = DATA_DIR / "cables"
SATELLITES_DIR = DATA_DIR / "satellites"
FRONTEND_DIST_DIR = (
    BUNDLE_DIR / "frontend" / "dist"
    if (BUNDLE_DIR / "frontend" / "dist").exists()
    else ROOT_DIR / "frontend" / "dist"
)
DB_PATH = DATA_DIR / "netscope.db"
SETTINGS_PATH = DATA_DIR / "settings.json"

DEFAULT_HOST = os.environ.get("NETSCOPE_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("NETSCOPE_PORT", "8765"))

DEFAULT_SETTINGS: dict[str, Any] = {
    "home": {
        "city": "Mianwali",
        "country": "Pakistan",
        "country_code": "PK",
        "lat": 32.5839,
        "lng": 71.5370,
        "public_ip": "",
        "auto_detect": True,
        "isp": "",
        "asn": 0,
        "cf_colo": "",
        "is_satellite_isp": False,
        "detected_method": "ip_auto",
    },
    "poll_interval_ms": 500,
    "flow_expiry_seconds": 45,
    "passive_mode": False,
    "google_geolocation_api_key": "",
    "maptiler_key": "",
    "mapbox_token": "",
}


def ensure_data_dirs() -> None:
    for d in (DATA_DIR, GEOIP_DIR, TRACKERS_DIR, CABLES_DIR, SATELLITES_DIR):
        d.mkdir(parents=True, exist_ok=True)


def load_settings() -> dict[str, Any]:
    ensure_data_dirs()
    settings = json.loads(json.dumps(DEFAULT_SETTINGS))
    if SETTINGS_PATH.exists():
        try:
            saved = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                if isinstance(saved.get("home"), dict):
                    settings["home"].update(saved["home"])
                for k in (
                    "poll_interval_ms",
                    "flow_expiry_seconds",
                    "passive_mode",
                    "google_geolocation_api_key",
                    "maptiler_key",
                    "mapbox_token",
                ):
                    if k in saved:
                        settings[k] = saved[k]
        except Exception:
            pass
    return settings


def save_settings(settings: dict[str, Any]) -> None:
    ensure_data_dirs()
    SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")


def get_platform_name() -> str:
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        return "windows"
    if "linux" in sys_name:
        return "linux"
    if "darwin" in sys_name:
        return "macos"
    return sys_name


def is_admin_user() -> bool:
    try:
        if get_platform_name() == "windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def is_pcap_driver_present() -> bool:
    plat = get_platform_name()
    if plat == "windows":
        sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        return (sys32 / "Npcap" / "wpcap.dll").exists() or (sys32 / "wpcap.dll").exists()
    if plat == "linux":
        for candidate in (
            Path("/usr/lib/x86_64-linux-gnu/libpcap.so.0.8"),
            Path("/usr/lib/x86_64-linux-gnu/libpcap.so"),
            Path("/usr/lib64/libpcap.so"),
            Path("/usr/lib/libpcap.so"),
        ):
            if candidate.exists():
                return True
        return True  # Linux typically ships libpcap or raw AF_PACKET sockets
    return False
