"""
Build standalone NetScope.exe for Windows using PyInstaller.
Bundles the Python backend + built React/MapLibre frontend into NetScope.exe,
while reading the writable offline datasets & SQLite DB from the adjacent data/ folder.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_OUT = ROOT / "build_exe_dist"
WORK_DIR = ROOT / "build_exe_work"
ICON_PATH = ROOT / "assets" / "netscope.ico"
FRONTEND_DIST = ROOT / "frontend" / "dist"


def main() -> int:
    if not FRONTEND_DIST.exists():
        print("[ERROR] frontend/dist missing. Run `cd frontend && npm run build` first.")
        return 1

    # 1. Generate custom high-DPI desktop icon
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_icon.py")], check=True)

    # 2. Run PyInstaller (--onefile --windowed)
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "NetScope",
        "--icon",
        str(ICON_PATH),
        "--distpath",
        str(DIST_OUT),
        "--workpath",
        str(WORK_DIR),
        "--specpath",
        str(WORK_DIR),
        "--add-data",
        f"{FRONTEND_DIST};frontend/dist",
        "--collect-all",
        "webview",
        "--collect-all",
        "clr_loader",
        "--collect-all",
        "pythonnet",
        "--collect-submodules",
        "uvicorn",
        "--collect-submodules",
        "websockets",
        "--hidden-import",
        "aiosqlite",
        "--hidden-import",
        "sqlite3",
        "--hidden-import",
        "maxminddb",
        "--hidden-import",
        "geoip2.database",
        "--hidden-import",
        "scapy.all",
        "--hidden-import",
        "psutil",
        str(ROOT / "scripts" / "run_netscope.py"),
    ]
    print("Running PyInstaller...")
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        return proc.returncode

    built_exe = DIST_OUT / "NetScope.exe"
    target_exe = ROOT / "NetScope.exe"
    if built_exe.exists():
        shutil.copy2(built_exe, target_exe)
        size_mb = target_exe.stat().st_size / (1024 * 1024)
        print(f"\n[OK] Built {target_exe} ({size_mb:.1f} MB)")
        # Clean up temporary build folders
        shutil.rmtree(DIST_OUT, ignore_errors=True)
        shutil.rmtree(WORK_DIR, ignore_errors=True)
        return 0

    print("[ERROR] NetScope.exe was not produced.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
