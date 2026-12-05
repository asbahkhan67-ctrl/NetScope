<p align="center">
  <img src="assets/netscope.png" alt="NetScope Icon" width="84" />
</p>

<h1 align="center">NetScope — See Your Internet</h1>

<p align="center">
  A local, privacy-first desktop app for Windows and Linux that shows your computer's live internet connections, real undersea cable paths, ground stations, trackers, and traceroutes on an interactive 3D Earth.
</p>

---

## What It Does
- **Live Day & Night 3D Globe:** Real-time sunlit daylight, golden twilight line, and NASA Black Marble night city lights — plus **Satellite Hybrid**, **Night Earth**, and **Daylight Atlas** layers with zero map API keys.
- **Live Auto Physical Routing:** Detects whether each live connection uses **Land Fiber**, **Subsea Cables** (735 TeleGeography cables matched to carrier networks and measured hops), or **Satellite** — plus comparison views for **Subsea**, **LEO Sat (Sim)** (100+ live CelesTrak satellites), and **Direct Arcs**.
- **Clean Focus Mode & Service Labels:** Defaults to **Main** (Browsers, Games, ChatGPT/Communication, Media) with badges like `ChatGPT`, `YouTube`, `GitHub`, and `League of Legends` so background OS traffic doesn't crowd the globe unless you switch to **Active** or **All**.
- **Zero-Driver Live UDP Capture (Optional):** Starts safely as a normal non-Admin app; includes a 1-click optional **Unlock Live UDP** mode using built-in **Windows Kernel ETW** (no Npcap needed) or **Linux `AF_PACKET`** (or `setcap`) for live UDP games and YouTube QUIC.
- **Trackers, Privacy Score & Replay:** Flags 3,594+ Disconnect.me trackers in red, grades apps and websites (`A+` to `F`), runs **Click-to-Traceroute** hop-by-hop on the globe, and records sessions to SQLite for replay.
- **100% Local & Private:** Reads only connection headers/metadata (IP, port, protocol, DNS/TLS SNI hostname). Never reads private messages, passwords, or files.

---

## Real-World Problems Solved
- **Stale GeoIP & Anycast Misrouting:** Combines live CDN edge PoP headers (`CF-RAY`, `X-Amz-Cf-Pop`, `X-Served-By`, `X-MSEdge-Ref`), multi-sample minimum RTT probes against optical fiber speed-of-light limits, carrier DNS/IATA parsing, and sub-second parallel background hop tracing.
- **Unrealistic Straight-Line Ocean Arcs:** Routes over TeleGeography's welded submarine cable graph using Dijkstra shortest-path anchored to measured transit hops and carrier ASNs.
- **Hidden Domains Under Browser DoH:** Combines live DNS/TLS ClientHello SNI, OS DNS cache, and unprivileged TLS server certificate SAN/CN inspection.
- **Windows UDP Visibility Without Third-Party Drivers:** Built a native metadata-only `Microsoft-Windows-Kernel-Network` + `DNS-Client` ETW engine (and matching pure-Python Linux `AF_PACKET` parser) so users don't have to install Npcap.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & API** | Python 3.10+, FastAPI, Uvicorn, WebSockets, Pydantic |
| **Network Capture & Tracing** | `psutil`, Native Windows ETW / Linux `AF_PACKET`, Optional Scapy, Parallel ICMP/TCP RTT & Traceroute |
| **Offline Data & Routing** | DB-IP Lite City & ASN (`.mmdb`), Disconnect.me Trackers, TeleGeography Submarine Cables, CelesTrak Live Orbits, Custom Dijkstra Subsea Router |
| **Frontend & 3D Globe** | React 19, TypeScript, Vite, Tailwind CSS, MapLibre GL JS v6 (3D Globe + Live Solar Composite) |
| **Storage & Desktop App** | SQLite (WAL mode via `aiosqlite`), `pywebview`, PyInstaller |

---

## Quick Start

**Prerequisites:** [Python 3.10+](https://www.python.org/downloads/) and [Node.js 18+](https://nodejs.org/)

### Option A — One-Command Setup & Run (Recommended)

First clone the repository and enter the folder:

```powershell
git clone https://github.com/asbahkhan67-ctrl/NetScope.git
cd NetScope
```

- **Windows** (PowerShell, CMD, or double-click the file):
  ```powershell
  .\start_netscope.bat
  ```
- **Linux**:
  ```bash
  chmod +x start_netscope.sh
  ./start_netscope.sh
  ```

The launcher automatically creates `.venv`, installs Python packages, downloads offline datasets (`data/`), builds the frontend UI, and opens NetScope. Pass `--browser` to open in your web browser instead of the desktop window.

---

### Option B — Manual Step-by-Step Setup

#### Windows (PowerShell or CMD)

Run one line at a time from inside the `NetScope` folder (do not chain with `&&` in Windows PowerShell 5.1):

```powershell
git clone https://github.com/asbahkhan67-ctrl/NetScope.git
cd NetScope

# 1. Create Python venv, install dependencies & download offline datasets
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\fetch_assets.py

# 2. Install & build the frontend (runs from repo root — no cd needed)
npm --prefix frontend install
npm --prefix frontend run build

# 3. Launch NetScope (add --browser to open in your web browser)
.\.venv\Scripts\python.exe scripts\run_netscope.py
```

#### Linux (bash / zsh)

```bash
git clone https://github.com/asbahkhan67-ctrl/NetScope.git
cd NetScope

# 1. Create Python venv, install dependencies & download offline datasets
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/fetch_assets.py

# 2. Install & build the frontend
npm --prefix frontend install
npm --prefix frontend run build

# 3. Launch NetScope (add --browser to open in your web browser)
.venv/bin/python scripts/run_netscope.py
```

---

## Optional Extras

- **Live UDP Games & YouTube QUIC (No Npcap Needed):** Click the **`UDP`** chip (or Settings gear) inside NetScope and choose **Unlock Live UDP** (uses built-in Windows Kernel ETW or Linux `pkexec`). On Linux, you can also grant permanent non-root capture once:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
  ```
- **Build Standalone Windows `NetScope.exe`:**
  ```powershell
  .\.venv\Scripts\python.exe -m pip install pyinstaller
  .\.venv\Scripts\python.exe scripts\build_exe.py
  ```
- **Run Automated Verification Suite:**
  ```powershell
  .\.venv\Scripts\python.exe scripts\test_routing_and_intelligence.py
  ```
