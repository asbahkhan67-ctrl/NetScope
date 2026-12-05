<p align="center">
  <img src="assets/netscope.png" alt="NetScope Icon" width="84" />
</p>

<h1 align="center">NetScope — See Your Internet</h1>

<p align="center">
  A local, privacy-first desktop app for Windows and Linux that maps your live internet connections, real undersea cable paths, ground stations, trackers, and traceroutes on an interactive 3D Earth.
</p>

---

## What It Does
- **Live Day & Night 3D Globe:** Real-time sunlit daylight, twilight line, and NASA Black Marble night lights — plus **Satellite Hybrid**, **Night Earth**, and **Daylight Atlas** views (no map API keys needed).
- **Live Auto Physical Routing:** Detects **Land Fiber**, **Subsea Cables** (735 TeleGeography cables matched to carriers and measured hops), or **Satellite** — plus comparison views for **Subsea**, **LEO Sat (Sim)**, and **Direct Arcs**.
- **Clean Focus Mode & Service Badges:** Defaults to **Main** (Browsers, Games, ChatGPT/Communication, Media) with labels like `ChatGPT`, `YouTube`, `GitHub`, and `League of Legends` so background OS traffic doesn't clutter the map.
- **Zero-Driver Live UDP (Optional):** Launches safely without Admin; click **Unlock Live UDP** inside Settings to use built-in **Windows Kernel ETW** (no Npcap needed) or **Linux `AF_PACKET`** for live UDP games and YouTube QUIC.
- **Trackers, Privacy Score & Replay:** Flags 3,594+ Disconnect.me trackers, grades apps/sites (`A+` to `F`), runs **Click-to-Traceroute**, and records sessions to SQLite for replay.
- **Privacy Controls:** Runs locally on `127.0.0.1` and only inspects connection headers (never passwords, messages, or files). Enable **Strict Passive Mode** in Settings anytime to turn off optional outbound RTT/rDNS/TLS-cert/edge-header probes.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & Capture** | Python 3.10+, FastAPI, WebSockets, `psutil`, Native Windows ETW / Linux `AF_PACKET`, Parallel ICMP/TCP Traceroute |
| **Offline Data & Routing** | DB-IP Lite (`.mmdb`), Disconnect.me Trackers, TeleGeography Cables, CelesTrak Orbits, Dijkstra Subsea Router |
| **Frontend & Desktop** | React 19, TypeScript, Vite, Tailwind CSS, MapLibre GL JS v6, SQLite (WAL), `pywebview`, PyInstaller |

---

## Quick Start

**Prerequisites:** [Python 3.10+](https://www.python.org/downloads/) and [Node.js 18+](https://nodejs.org/)

### One-Command Setup & Run (Recommended)

```powershell
git clone https://github.com/asbahkhan67-ctrl/NetScope.git
cd NetScope
```

- **Windows** (PowerShell, CMD, or double-click):
  ```powershell
  .\start_netscope.bat
  ```
- **Linux**:
  ```bash
  chmod +x start_netscope.sh
  ./start_netscope.sh
  ```

First launch automatically creates `.venv`, downloads offline datasets, builds the UI, and opens NetScope (add `--browser` to open in your web browser).

### Manual Setup

**Windows (PowerShell / CMD — run one line at a time):**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\fetch_assets.py
npm --prefix frontend install
npm --prefix frontend run build
.\.venv\Scripts\python.exe scripts\run_netscope.py
```

**Linux:**
```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/fetch_assets.py
npm --prefix frontend install
npm --prefix frontend run build
.venv/bin/python scripts/run_netscope.py
```

---

## Extras & Credits
- **Build `NetScope.exe` (Windows):** `.\.venv\Scripts\python.exe -m pip install pyinstaller` then `.\.venv\Scripts\python.exe scripts\build_exe.py`
- **Run Tests:** `.\.venv\Scripts\python.exe scripts\test_routing_and_intelligence.py`
- **Linux Non-Root Live UDP (Optional):** `sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"`
- **Data Attribution:** IP Geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0) · TeleGeography · Disconnect.me · CelesTrak · Esri / NASA VIIRS.
