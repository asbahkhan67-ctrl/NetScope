"""
NetScope Offline Asset Bootstrapper
Downloads free, zero-API-key datasets into local data/ directory:
  1. DB-IP Lite City MMDB (CC BY 4.0)
  2. DB-IP Lite ASN MMDB (CC BY 4.0)
  3. Disconnect.me Tracker Protection services.json (GPL-3.0)
  4. TeleGeography Submarine Cable GeoJSON & Landing Points (Public Data)
"""

from __future__ import annotations

import gzip
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Optional

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
GEOIP_DIR = DATA_DIR / "geoip"
TRACKERS_DIR = DATA_DIR / "trackers"
CABLES_DIR = DATA_DIR / "cables"

HEADERS = {
    "User-Agent": "NetScope/1.0 (Educational Network Visualizer; +https://localhost)"
}


def ensure_dirs() -> None:
    for d in (GEOIP_DIR, TRACKERS_DIR, CABLES_DIR):
        d.mkdir(parents=True, exist_ok=True)


def download_file(client: httpx.Client, url: str, dest: Path, gunzip: bool = False) -> bool:
    print(f"  -> Downloading {url}")
    try:
        with client.stream("GET", url, follow_redirects=True, timeout=90.0) as resp:
            if resp.status_code != 200:
                print(f"     [WARN] HTTP {resp.status_code} for {url}")
                return False
            tmp = dest.with_suffix(dest.suffix + ".tmp")
            if gunzip:
                gz_tmp = dest.with_suffix(dest.suffix + ".gz.tmp")
                with open(gz_tmp, "wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        f.write(chunk)
                with gzip.open(gz_tmp, "rb") as gz_in, open(tmp, "wb") as out:
                    shutil.copyfileobj(gz_in, out)
                gz_tmp.unlink(missing_ok=True)
            else:
                with open(tmp, "wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        f.write(chunk)
            tmp.replace(dest)
            size_mb = dest.stat().st_size / (1024 * 1024)
            print(f"     [OK] Saved {dest.relative_to(ROOT_DIR)} ({size_mb:.2f} MB)")
            return True
    except Exception as exc:
        print(f"     [ERROR] Failed {url}: {exc}")
        return False


def discover_dbip_url(client: httpx.Client, page_url: str, pattern: str) -> Optional[str]:
    try:
        resp = client.get(page_url, follow_redirects=True, timeout=30.0)
        if resp.status_code == 200:
            match = re.search(pattern, resp.text)
            if match:
                return match.group(0)
    except Exception as exc:
        print(f"  [WARN] Could not scrape {page_url}: {exc}")
    return None


def fetch_dbip(client: httpx.Client, force: bool = False) -> None:
    print("\n[1/3] Offline GeoIP Databases (DB-IP Lite City + ASN)")
    city_dest = GEOIP_DIR / "dbip-city-lite.mmdb"
    asn_dest = GEOIP_DIR / "dbip-asn-lite.mmdb"

    if force or not city_dest.exists() or city_dest.stat().st_size < 1_000_000:
        url = discover_dbip_url(
            client,
            "https://db-ip.com/db/download/ip-to-city-lite",
            r"https://download\.db-ip\.com/free/dbip-city-lite-\d{4}-\d{2}\.mmdb\.gz",
        )
        if url:
            download_file(client, url, city_dest, gunzip=True)
        else:
            print("  [WARN] Could not discover DB-IP City Lite URL automatically.")
    else:
        print(f"  [SKIP] {city_dest.name} already present.")

    if force or not asn_dest.exists() or asn_dest.stat().st_size < 500_000:
        url = discover_dbip_url(
            client,
            "https://db-ip.com/db/download/ip-to-asn-lite",
            r"https://download\.db-ip\.com/free/dbip-asn-lite-\d{4}-\d{2}\.mmdb\.gz",
        )
        if url:
            download_file(client, url, asn_dest, gunzip=True)
        else:
            print("  [WARN] Could not discover DB-IP ASN Lite URL automatically.")
    else:
        print(f"  [SKIP] {asn_dest.name} already present.")


def fetch_trackers(client: httpx.Client, force: bool = False) -> None:
    print("\n[2/3] Tracker Blocklist (Disconnect.me)")
    dest = TRACKERS_DIR / "disconnect_services.json"
    if not force and dest.exists() and dest.stat().st_size > 10_000:
        print(f"  [SKIP] {dest.name} already present.")
        return

    urls = [
        "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json",
        "https://raw.githubusercontent.com/mozilla-services/shavar-prod-lists/master/disconnect-blacklist.json",
    ]
    for url in urls:
        if download_file(client, url, dest):
            try:
                data = json.loads(dest.read_text(encoding="utf-8"))
                cats = list(data.get("categories", {}).keys())
                print(f"     Verified Disconnect categories: {', '.join(cats)}")
                return
            except Exception as exc:
                print(f"     [WARN] Invalid JSON from {url}: {exc}")


def fetch_cables(client: httpx.Client, force: bool = False) -> None:
    print("\n[3/3] Undersea Submarine Cable Map (TeleGeography)")
    targets = [
        (
            "https://www.submarinecablemap.com/api/v3/cable/cable-geo.json",
            CABLES_DIR / "cables.geojson",
        ),
        (
            "https://www.submarinecablemap.com/api/v3/landing-point/landing-point-geo.json",
            CABLES_DIR / "landing_points.geojson",
        ),
        (
            "https://www.submarinecablemap.com/api/v3/cable/all.json",
            CABLES_DIR / "cables_meta.json",
        ),
    ]
    for url, dest in targets:
        if not force and dest.exists() and dest.stat().st_size > 5_000:
            print(f"  [SKIP] {dest.name} already present.")
            continue
        download_file(client, url, dest)


def main() -> int:
    force = "--force" in sys.argv
    ensure_dirs()
    print("=== NetScope Offline Asset Bootstrapper ===")
    with httpx.Client(headers=HEADERS) as client:
        fetch_dbip(client, force=force)
        fetch_trackers(client, force=force)
        fetch_cables(client, force=force)
    print("\n=== Asset Bootstrap Complete ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
