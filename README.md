<p align="center">
  <img src="assets/netscope.png" alt="NetScope Icon" width="84" />
</p>

<h1 align="center">NetScope — See Your Internet</h1>

<p align="center">
  A local, privacy-first desktop app for Windows and Linux that shows your computer's live internet connections, real undersea cable paths, ground stations, trackers, and traceroutes on an interactive 3D Earth.
</p>

---

## What It Does
- **Zoom Earth-Style 3D Globe:** Smoothly zoom from space down to street level with **Satellite Hybrid**, **Night Earth** (NASA Black Marble city lights), and **Daylight Atlas** views — no map API keys needed.
- **4 Routing Views:** Switch anytime between **Subsea Cables** (735 real TeleGeography undersea cables), **LEO Satellite** (100+ live orbiting satellites including ISS, Starlink, OneWeb, GEO & GPS), **Direct Arcs**, or **Both**.
- **Physical Ground Stations:** Clickable markers for **Submarine Cable Landing Stations (CLS)**, **Internet Exchanges (IXPs)**, and **Satellite Teleports** showing which live apps are passing through each station.
- **Categorized Apps & Hide Filters:** Groups connections cleanly under **Games, Browsers, Communication, Media, Developer, and System**, with per-app and per-category Hide/Show and Solo toggles.
- **Trackers, Privacy Score & Replay:** Flags 3,594+ Disconnect.me trackers in red, grades apps and websites (`A+` to `F`), runs live **Click-to-Traceroute** hop-by-hop on the globe, and records sessions to SQLite for video-style replay.
- **Flexible Origin Location:** Auto-detects your location from your internet connection, lets you search any city worldwide, or right-click anywhere on Earth to set your pin.
- **100% Local & Private:** Reads only basic connection headers (IP, port, protocol, DNS/TLS SNI hostname). Never reads private messages, passwords, or files.

---

## Real-World Problems Solved So Far
- **Stale GeoIP & Anycast Misrouting (e.g., Middle East servers showing Canada/US):** Added real-time TCP + ICMP RTT probes checked against actual submarine fiber speed-of-light limits, carrier DNS/IATA region parsing, Anycast edge mapping, and automatic background penultimate-hop verification for every application.
- **Unrealistic Straight-Line Ocean Arcs:** Built a Dijkstra shortest-path router directly over TeleGeography's submarine cable graph (welded across undersea branching units and the Pacific antimeridian) so traffic routes through real coastal landing stations and ocean cables.
- **Hidden Website Names Under Browser DoH:** Combined passive DNS inspection with zero-decryption **TLS ClientHello SNI** parsing and OS DNS cache / reverse-DNS fallbacks.
- **Cluttered Connections & Local Router Noise:** Added automatic app categorization (including game install-path detection), Hide/Show visibility controls, and RFC 6598 CGNAT + local IPv6 `/64` Wi-Fi router filtering.
- **API-Gated Maps & Smooth Delivery:** Replaced watermarked map layers with free NASA VIIRS Black Marble + Esri imagery, fixed MapLibre v6 WebGL worker loading, and added a one-command standalone Windows `.exe` builder.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & API** | Python 3.12, FastAPI, Uvicorn, WebSockets, Pydantic |
| **Network Capture & Tracing** | `psutil`, Scapy (Npcap / libpcap), OS DNS Cache, Dual TCP/ICMP RTT & Streaming Traceroute |
| **Offline Data & Routing** | DB-IP Lite City & ASN (`.mmdb`), Disconnect.me Tracker List, TeleGeography Submarine Cables, CelesTrak Live Orbits, Custom Dijkstra Subsea Graph |
| **Frontend & 3D Globe** | React 19, TypeScript, Vite, Tailwind CSS, MapLibre GL JS v6 (3D Globe Projection) |
| **Storage & Desktop App** | SQLite (WAL mode via `aiosqlite`), `pywebview`, PyInstaller |

---

## Quick Start

```bash
# 1. Install Python dependencies & download offline datasets (GeoIP, Trackers, Cables)
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt      # Linux: .venv/bin/python
.venv/Scripts/python scripts/fetch_assets.py

# 2. Build the frontend
cd frontend && npm install && npm run build && cd ..

# 3. Run NetScope (native desktop window, or add --browser)
.venv/Scripts/python scripts/run_netscope.py
```

- **Build Standalone Windows `.exe`:** Run `.venv\Scripts\python.exe scripts\build_exe.py` to generate `NetScope.exe`.
- **Optional Full Packet Capture:** NetScope works out of the box in Standard Mode. To enable live Scapy DNS/TLS-SNI sniffing and unconnected UDP game match-server capture on Windows, install free [Npcap](https://npcap.com/#download) with *WinPcap API-compatible Mode* checked.
