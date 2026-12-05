#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x ".venv/bin/python" ]; then
  echo "[1/3] Creating Python virtual environment..."
  python3 -m venv .venv
fi

if [ ! -f ".venv/.deps_ok" ]; then
  echo "[1/3] Installing Python dependencies..."
  .venv/bin/python -m pip install -r requirements.txt
  touch ".venv/.deps_ok"
fi

if [ ! -f "data/geoip/dbip-city-lite.mmdb" ] \
  || [ ! -f "data/geoip/dbip-asn-lite.mmdb" ] \
  || [ ! -f "data/trackers/disconnect_services.json" ] \
  || [ ! -f "data/cables/cables.geojson" ] \
  || [ ! -f "data/cables/landing_points.geojson" ]; then
  echo "[2/3] Downloading offline GeoIP, Tracker, and Submarine Cable datasets..."
  .venv/bin/python scripts/fetch_assets.py
fi

if [ ! -f "frontend/dist/index.html" ]; then
  echo "[3/3] Building frontend UI..."
  if [ -f "frontend/package-lock.json" ]; then
    npm --prefix frontend ci || npm --prefix frontend install
  else
    npm --prefix frontend install
  fi
  npm --prefix frontend run build
fi

exec .venv/bin/python scripts/run_netscope.py "$@"
