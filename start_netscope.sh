#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x ".venv/bin/python" ]; then
  echo "[1/3] Creating Python virtual environment..."
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.txt
fi

if [ ! -f "data/geoip/dbip-city-lite.mmdb" ]; then
  echo "[2/3] Downloading offline GeoIP, Tracker, and Submarine Cable datasets..."
  .venv/bin/python scripts/fetch_assets.py
fi

if [ ! -f "frontend/dist/index.html" ]; then
  echo "[3/3] Building frontend UI..."
  npm --prefix frontend install
  npm --prefix frontend run build
fi

exec .venv/bin/python scripts/run_netscope.py "$@"
