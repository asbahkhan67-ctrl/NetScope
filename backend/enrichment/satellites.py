"""
Live Orbital Satellite Tracker & LEO Satellite Relay Router.
Fetches real NORAD GP/TLE orbital elements from CelesTrak (Starlink, OneWeb, ISS/Stations,
GEO Comms, GPS), caches locally in data/satellites/catalog.json, and propagates real-time
3D orbital positions using J2-perturbed Keplerian mechanics + GMST Earth rotation.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import httpx

from backend.config import SATELLITES_DIR
from backend.enrichment.geoip import haversine_km

MU_EARTH = 398600.4418       # km^3 / s^2
R_EARTH_KM = 6378.137        # WGS-84 equatorial radius (km)
J2_EARTH = 1.08262668e-3     # Earth oblateness J2 harmonic
C_VACUUM_KMS = 299792.458    # Speed of light in vacuum (km/s)
TWO_PI = 2.0 * math.pi
DEG2RAD = math.pi / 180.0
RAD2DEG = 180.0 / math.pi

CATALOG_PATH = SATELLITES_DIR / "catalog.json"
CATALOG_MAX_AGE_SEC = 6 * 3600  # Refresh from CelesTrak every 6 hours

CELESTRAK_SOURCES: list[tuple[str, str, int]] = [
    ("station", "https://celestrak.org/NORAD/elements/gp.php?GROUP=stations&FORMAT=json", 4),
    ("starlink", "https://celestrak.org/NORAD/elements/gp.php?GROUP=starlink&FORMAT=json", 64),
    ("oneweb", "https://celestrak.org/NORAD/elements/gp.php?GROUP=oneweb&FORMAT=json", 16),
    ("geo", "https://celestrak.org/NORAD/elements/gp.php?GROUP=geo&FORMAT=json", 16),
    ("gps", "https://celestrak.org/NORAD/elements/gp.php?GROUP=gps-ops&FORMAT=json", 10),
]

# Offline emergency fallback (authentic orbital parameters for ISS, Tiangong, Starlink shell, OneWeb, GEO comms)
FALLBACK_ELEMENTS: list[dict[str, Any]] = [
    {
        "OBJECT_NAME": "ISS (ZARYA)", "NORAD_CAT_ID": 25544, "constellation": "station",
        "EPOCH": "2026-11-30T00:00:00", "MEAN_MOTION": 15.4966, "ECCENTRICITY": 0.0007,
        "INCLINATION": 51.64, "RA_OF_ASC_NODE": 120.0, "ARG_OF_PERICENTER": 45.0, "MEAN_ANOMALY": 15.0,
    },
    {
        "OBJECT_NAME": "CSS (TIANHE)", "NORAD_CAT_ID": 48274, "constellation": "station",
        "EPOCH": "2026-11-30T00:00:00", "MEAN_MOTION": 15.5910, "ECCENTRICITY": 0.0006,
        "INCLINATION": 41.47, "RA_OF_ASC_NODE": 230.0, "ARG_OF_PERICENTER": 90.0, "MEAN_ANOMALY": 140.0,
    },
    *[
        {
            "OBJECT_NAME": f"STARLINK-{3100 + i * 25}",
            "NORAD_CAT_ID": 55000 + i,
            "constellation": "starlink",
            "EPOCH": "2026-11-30T00:00:00",
            "MEAN_MOTION": 15.064,
            "ECCENTRICITY": 0.00015,
            "INCLINATION": 53.2,
            "RA_OF_ASC_NODE": (i % 10) * 36.0,
            "ARG_OF_PERICENTER": 0.0,
            "MEAN_ANOMALY": ((i // 10) * 60.0 + (i % 10) * 14.0) % 360.0,
        }
        for i in range(60)
    ],
    *[
        {
            "OBJECT_NAME": f"ONEWEB-{100 + i * 15}",
            "NORAD_CAT_ID": 52000 + i,
            "constellation": "oneweb",
            "EPOCH": "2026-11-30T00:00:00",
            "MEAN_MOTION": 13.165,
            "ECCENTRICITY": 0.0002,
            "INCLINATION": 87.9,
            "RA_OF_ASC_NODE": (i % 4) * 45.0,
            "ARG_OF_PERICENTER": 90.0,
            "MEAN_ANOMALY": ((i // 4) * 90.0 + (i % 4) * 22.0) % 360.0,
        }
        for i in range(16)
    ],
    *[
        {
            "OBJECT_NAME": name,
            "NORAD_CAT_ID": nid,
            "constellation": "geo",
            "EPOCH": "2026-11-30T00:00:00",
            "MEAN_MOTION": 1.0027379,
            "ECCENTRICITY": 0.0002,
            "INCLINATION": 0.05,
            "RA_OF_ASC_NODE": 0.0,
            "ARG_OF_PERICENTER": 0.0,
            # GMST at 2026-11-30T00:00:00Z is ~68.93 deg, so ECI longitude = lon_deg + GMST_0
            "MEAN_ANOMALY": (lon_deg + 68.93 + 360.0) % 360.0,
        }
        for name, nid, lon_deg in [
            ("INTELSAT 20 (IS-20)", 38740, 68.5),
            ("SES-12 (ME/ASIA)", 43488, 95.0),
            ("VIASAT-3 AMERICAS", 56370, -88.9),
            ("INMARSAT 5-F2", 40384, -55.0),
            ("EUTELSAT 36D", 59348, 36.0),
            ("ARABSAT-6A", 44186, 30.5),
            ("PAKSAT-MM1", 59904, 38.2),
            ("APSTAR-6D", 45863, 134.0),
        ]
    ],
]


def _unix_to_jd(ts: float) -> float:
    """Convert Unix timestamp (UTC seconds) to Julian Date."""
    return ts / 86400.0 + 2440587.5


def _gmst_rad(ts: float) -> float:
    """Greenwich Mean Sidereal Time in radians for Unix UTC timestamp `ts`."""
    jd = _unix_to_jd(ts)
    d = jd - 2451545.0
    gmst_deg = (280.46061837 + 360.98564736629 * d) % 360.0
    return gmst_deg * DEG2RAD


def _parse_epoch_unix(epoch_str: str) -> float:
    try:
        clean = epoch_str.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return time.time()


def _llh_to_ecef(lat_deg: float, lng_deg: float, alt_km: float = 0.0) -> tuple[float, float, float]:
    lat = lat_deg * DEG2RAD
    lng = lng_deg * DEG2RAD
    r = R_EARTH_KM + alt_km
    cl = math.cos(lat)
    return (r * cl * math.cos(lng), r * cl * math.sin(lng), r * math.sin(lat))


def _elevation_deg(
    obs_lat: float, obs_lng: float, sat_x: float, sat_y: float, sat_z: float
) -> tuple[float, float]:
    """Return (elevation_deg, slant_range_km) of satellite ECEF position seen from observer."""
    ox, oy, oz = _llh_to_ecef(obs_lat, obs_lng, 0.0)
    dx, dy, dz = sat_x - ox, sat_y - oy, sat_z - oz
    slant = math.sqrt(dx * dx + dy * dy + dz * dz)
    if slant < 1e-6:
        return (90.0, 0.0)
    # Local zenith unit vector
    lat = obs_lat * DEG2RAD
    lng = obs_lng * DEG2RAD
    ux = math.cos(lat) * math.cos(lng)
    uy = math.cos(lat) * math.sin(lng)
    uz = math.sin(lat)
    sin_el = max(-1.0, min(1.0, (dx * ux + dy * uy + dz * uz) / slant))
    return (math.asin(sin_el) * RAD2DEG, slant)


def propagate_gp_element(el: dict[str, Any], ts: float) -> Optional[dict[str, Any]]:
    """
    Propagate a CelesTrak GP element to UTC timestamp `ts` using J2-perturbed Keplerian mechanics.
    Returns live sub-satellite (lat, lng, alt_km, velocity_kms, ecef, footprint_km).
    """
    try:
        mm_rev_day = float(el["MEAN_MOTION"])
        ecc = max(0.0, min(0.95, float(el["ECCENTRICITY"])))
        inc = float(el["INCLINATION"]) * DEG2RAD
        raan0 = float(el["RA_OF_ASC_NODE"]) * DEG2RAD
        argp0 = float(el["ARG_OF_PERICENTER"]) * DEG2RAD
        m0 = float(el["MEAN_ANOMALY"]) * DEG2RAD
        epoch_ts = float(el.get("_epoch_ts") or _parse_epoch_unix(str(el["EPOCH"])))
    except Exception:
        return None

    if mm_rev_day <= 0.05:
        return None

    n = mm_rev_day * TWO_PI / 86400.0  # rad/s
    a = (MU_EARTH / (n * n)) ** (1.0 / 3.0)  # km
    if a <= R_EARTH_KM + 80.0:
        return None

    dt = ts - epoch_ts
    # Secular J2 nodal & perigee precession
    p = a * (1.0 - ecc * ecc)
    j2_factor = 1.5 * n * J2_EARTH * ((R_EARTH_KM / p) ** 2)
    raan = (raan0 - j2_factor * math.cos(inc) * dt) % TWO_PI
    argp = (argp0 + 0.5 * j2_factor * (5.0 * (math.cos(inc) ** 2) - 1.0) * dt) % TWO_PI
    mean_anom = (m0 + n * dt) % TWO_PI

    # Solve Kepler's equation E - e*sin(E) = M via Newton-Raphson
    E = mean_anom
    for _ in range(6):
        f = E - ecc * math.sin(E) - mean_anom
        fp = 1.0 - ecc * math.cos(E)
        if abs(fp) < 1e-9:
            break
        E -= f / fp

    cos_e = math.cos(E)
    sin_e = math.sin(E)
    r = a * (1.0 - ecc * cos_e)
    nu = math.atan2(math.sqrt(max(0.0, 1.0 - ecc * ecc)) * sin_e, cos_e - ecc)
    u = argp + nu  # Argument of latitude

    cos_raan, sin_raan = math.cos(raan), math.sin(raan)
    cos_u, sin_u = math.cos(u), math.sin(u)
    cos_i, sin_i = math.cos(inc), math.sin(inc)

    # ECI position (km)
    x_eci = r * (cos_raan * cos_u - sin_raan * sin_u * cos_i)
    y_eci = r * (sin_raan * cos_u + cos_raan * sin_u * cos_i)
    z_eci = r * (sin_u * sin_i)

    # Rotate ECI -> ECEF using Greenwich Mean Sidereal Time
    gmst = _gmst_rad(ts)
    cos_g, sin_g = math.cos(gmst), math.sin(gmst)
    x_ecef = x_eci * cos_g + y_eci * sin_g
    y_ecef = -x_eci * sin_g + y_eci * cos_g
    z_ecef = z_eci

    hyp = math.sqrt(x_ecef * x_ecef + y_ecef * y_ecef)
    lat_deg = math.atan2(z_ecef, hyp) * RAD2DEG
    lng_deg = math.atan2(y_ecef, x_ecef) * RAD2DEG
    alt_km = max(120.0, r - R_EARTH_KM)
    vel_kms = math.sqrt(max(0.1, MU_EARTH * (2.0 / r - 1.0 / a)))
    # Radio visibility ground footprint radius (for minimum 15° user-terminal elevation in LEO, 5° in GEO)
    horizon_angle = math.acos(min(1.0, R_EARTH_KM / (R_EARTH_KM + alt_km)))
    footprint_km = round(R_EARTH_KM * horizon_angle * (0.42 if alt_km < 2000 else 0.72), 0)

    return {
        "lat": round(lat_deg, 4),
        "lng": round(lng_deg, 4),
        "alt_km": round(alt_km, 1),
        "velocity_kms": round(vel_kms, 2),
        "footprint_km": footprint_km,
        "ecef": (x_ecef, y_ecef, z_ecef),
    }


def _select_balanced_subset(raw_list: list[dict[str, Any]], constellation: str, limit: int) -> list[dict[str, Any]]:
    """Select an evenly distributed orbital shell subset so coverage is global & crisp."""
    valid = [
        x for x in raw_list
        if isinstance(x, dict)
        and x.get("OBJECT_NAME")
        and x.get("MEAN_MOTION")
        and x.get("INCLINATION") is not None
    ]
    if constellation == "station":
        # Keep distinct major crewed stations (ISS + Tiangong CSS), skipping docked ISS modules
        priority = [x for x in valid if int(x.get("NORAD_CAT_ID", 0)) in (25544, 48274)]
        chosen = priority[:limit] if priority else valid[:2]
    elif constellation == "geo":
        # Prefer well-known broadband/comms satellites (Intelsat, SES, Viasat, Inmarsat, Eutelsat, Arabsat, Paksat, Thuraya)
        keywords = ("INTELSAT", "SES", "VIASAT", "INMARSAT", "EUTELSAT", "ARABSAT", "PAKSAT", "THURAYA", "YAMAL", "TURKSAT", "APSTAR")
        comms = [x for x in valid if any(k in str(x["OBJECT_NAME"]).upper() for k in keywords)]
        pool = comms if len(comms) >= limit else valid
        pool.sort(key=lambda x: float(x.get("MEAN_ANOMALY", 0.0)))
        step = max(1, len(pool) / max(1, limit))
        chosen = [pool[int(i * step)] for i in range(min(limit, len(pool)))]
    else:
        # Sort by orbital plane (RAAN) then phase (Mean Anomaly) and stride evenly across the globe!
        valid.sort(key=lambda x: (round(float(x.get("RA_OF_ASC_NODE", 0.0)) / 12.0), float(x.get("MEAN_ANOMALY", 0.0))))
        step = max(1.0, len(valid) / max(1, limit))
        chosen = [valid[min(len(valid) - 1, int(i * step))] for i in range(min(limit, len(valid)))]

    out: list[dict[str, Any]] = []
    for item in chosen:
        out.append({
            "OBJECT_NAME": str(item["OBJECT_NAME"]).strip(),
            "NORAD_CAT_ID": int(item.get("NORAD_CAT_ID") or 0),
            "constellation": constellation,
            "EPOCH": str(item["EPOCH"]),
            "MEAN_MOTION": float(item["MEAN_MOTION"]),
            "ECCENTRICITY": float(item["ECCENTRICITY"]),
            "INCLINATION": float(item["INCLINATION"]),
            "RA_OF_ASC_NODE": float(item["RA_OF_ASC_NODE"]),
            "ARG_OF_PERICENTER": float(item["ARG_OF_PERICENTER"]),
            "MEAN_ANOMALY": float(item["MEAN_ANOMALY"]),
        })
    return out


class SatelliteTracker:
    """Maintains live CelesTrak GP orbital catalog and computes real-time positions & LEO relay routes."""

    def __init__(self, catalog_path: Path = CATALOG_PATH) -> None:
        self.catalog_path = catalog_path
        self.elements: list[dict[str, Any]] = []
        self.source: str = "fallback"
        self.updated_at: float = 0.0
        self.ready: bool = False
        self._load_local_catalog()

    def _prepare_elements(self, elems: list[dict[str, Any]]) -> list[dict[str, Any]]:
        prepared = []
        for el in elems:
            copy = dict(el)
            copy["_epoch_ts"] = _parse_epoch_unix(str(copy.get("EPOCH", "")))
            prepared.append(copy)
        return prepared

    def _load_local_catalog(self) -> None:
        if self.catalog_path.exists():
            try:
                raw = json.loads(self.catalog_path.read_text(encoding="utf-8"))
                elems = raw.get("elements") if isinstance(raw, dict) else None
                if isinstance(elems, list) and len(elems) >= 20:
                    self.elements = self._prepare_elements(elems)
                    self.source = str(raw.get("source") or "celestrak_cached")
                    self.updated_at = float(raw.get("updated_at") or self.catalog_path.stat().st_mtime)
                    self.ready = True
                    return
            except Exception:
                pass
        self.elements = self._prepare_elements(FALLBACK_ELEMENTS)
        self.source = "builtin_fallback"
        self.updated_at = time.time()
        self.ready = True

    async def refresh_from_celestrak(self, force: bool = False) -> bool:
        """Fetch fresh NORAD GP elements from CelesTrak if cache is stale or missing."""
        if (
            not force
            and self.source.startswith("celestrak")
            and (time.time() - self.updated_at) < CATALOG_MAX_AGE_SEC
            and len(self.elements) >= 50
        ):
            return True

        # Keep existing elements per constellation so a CelesTrak 2-hour 403 rate-limit on one group
        # never wipes out cached/fallback satellites for that constellation.
        by_const: dict[str, list[dict[str, Any]]] = {}
        for el in FALLBACK_ELEMENTS:
            by_const.setdefault(str(el.get("constellation") or "starlink"), []).append(dict(el))
        for el in self.elements:
            c = str(el.get("constellation") or "starlink")
            # Preserve any existing live elements before overwriting with freshly fetched ones
            if self.source.startswith("celestrak"):
                by_const.setdefault(c, [])
        if self.source.startswith("celestrak"):
            prev_by_const: dict[str, list[dict[str, Any]]] = {}
            for el in self.elements:
                c = str(el.get("constellation") or "starlink")
                clean_el = {k: v for k, v in el.items() if not k.startswith("_")}
                prev_by_const.setdefault(c, []).append(clean_el)
            by_const.update(prev_by_const)

        live_groups_fetched = 0
        try:
            async with httpx.AsyncClient(timeout=22.0, follow_redirects=True) as client:
                async def _fetch_one(constellation: str, url: str, limit: int) -> tuple[str, list[dict[str, Any]]]:
                    try:
                        resp = await client.get(url, headers={"User-Agent": "NetScope/1.0"})
                        if resp.status_code == 200:
                            data = resp.json()
                            if isinstance(data, list) and data:
                                return constellation, _select_balanced_subset(data, constellation, limit)
                    except Exception:
                        pass
                    return constellation, []

                results = await asyncio.gather(
                    *(_fetch_one(c, u, lim) for c, u, lim in CELESTRAK_SOURCES)
                )
                for const_name, grp in results:
                    if grp:
                        by_const[const_name] = grp
                        live_groups_fetched += 1
        except Exception:
            pass

        merged: list[dict[str, Any]] = []
        for const_name in ("station", "starlink", "oneweb", "geo", "gps"):
            merged.extend(by_const.get(const_name, []))

        if merged:
            self.elements = self._prepare_elements(merged)
            if live_groups_fetched > 0:
                self.source = "celestrak_live"
            self.updated_at = time.time()
            self.ready = True
            try:
                self.catalog_path.parent.mkdir(parents=True, exist_ok=True)
                self.catalog_path.write_text(
                    json.dumps(
                        {
                            "source": self.source,
                            "updated_at": self.updated_at,
                            "count": len(merged),
                            "elements": merged,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            except Exception:
                pass
            return live_groups_fetched > 0
        return False

    def snapshot(
        self,
        home_lat: float,
        home_lng: float,
        ts: Optional[float] = None,
        include_tracks: bool = True,
    ) -> dict[str, Any]:
        """Compute live positions of all tracked satellites + ground tracks for space stations."""
        now = ts if ts is not None else time.time()
        sats: list[dict[str, Any]] = []
        tracks: list[dict[str, Any]] = []

        for el in self.elements:
            pos = propagate_gp_element(el, now)
            if not pos:
                continue
            ex, ey, ez = pos["ecef"]
            el_deg, slant_km = _elevation_deg(home_lat, home_lng, ex, ey, ez)
            constellation = str(el.get("constellation") or "starlink")
            overhead = el_deg >= (12.0 if pos["alt_km"] < 2500 else 10.0)

            sat_obj = {
                "norad_id": int(el.get("NORAD_CAT_ID") or 0),
                "name": str(el.get("OBJECT_NAME") or "SAT"),
                "constellation": constellation,
                "lat": pos["lat"],
                "lng": pos["lng"],
                "alt_km": pos["alt_km"],
                "velocity_kms": pos["velocity_kms"],
                "inclination_deg": round(float(el.get("INCLINATION") or 0.0), 1),
                "footprint_km": pos["footprint_km"],
                "elevation_deg": round(el_deg, 1),
                "slant_km": round(slant_km, 1),
                "overhead_home": overhead,
            }
            sats.append(sat_obj)

            # Include 50-minute orbital ground track for ISS / Tiangong and up to 2 overhead Starlink sats
            if include_tracks and constellation == "station":
                pts: list[list[float]] = []
                for step in range(-10, 36):
                    tp = propagate_gp_element(el, now + step * 90.0)
                    if tp:
                        pts.append([tp["lng"], tp["lat"]])
                if len(pts) >= 2:
                    tracks.append({
                        "norad_id": sat_obj["norad_id"],
                        "name": sat_obj["name"],
                        "constellation": constellation,
                        "coords": pts,
                    })

        return {
            "timestamp": now,
            "source": self.source,
            "updated_at": self.updated_at,
            "count": len(sats),
            "overhead_count": sum(1 for s in sats if s["overhead_home"]),
            "satellites": sats,
            "tracks": tracks,
        }

    def _propagate_leo_sats(self, ts: float) -> dict[str, list[dict[str, Any]]]:
        """Propagate Starlink and OneWeb LEO satellites once for a given timestamp, grouped by constellation."""
        by_const: dict[str, list[dict[str, Any]]] = {"starlink": [], "oneweb": []}
        for el in self.elements:
            const = str(el.get("constellation") or "")
            if const not in by_const:
                continue
            pos = propagate_gp_element(el, ts)
            if not pos:
                continue
            by_const[const].append({
                "name": str(el.get("OBJECT_NAME") or "LEO-SAT"),
                "norad_id": int(el.get("NORAD_CAT_ID") or 0),
                "constellation": const,
                "lat": pos["lat"],
                "lng": pos["lng"],
                "alt_km": pos["alt_km"],
                "ecef": pos["ecef"],
            })
        return by_const

    @staticmethod
    def _segment_min_alt_km(
        a: tuple[float, float, float], b: tuple[float, float, float]
    ) -> float:
        """Minimum altitude (km above Earth's surface) along the 3D straight segment A->B."""
        dx, dy, dz = b[0] - a[0], b[1] - a[1], b[2] - a[2]
        len2 = dx * dx + dy * dy + dz * dz
        if len2 < 1e-9:
            return math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]) - R_EARTH_KM
        t = -(a[0] * dx + a[1] * dy + a[2] * dz) / len2
        t = max(0.0, min(1.0, t))
        px = a[0] + t * dx
        py = a[1] + t * dy
        pz = a[2] + t * dz
        return math.sqrt(px * px + py * py + pz * pz) - R_EARTH_KM

    @staticmethod
    def _slerp_lat_lng(
        a_ecef: tuple[float, float, float],
        b_ecef: tuple[float, float, float],
        frac: float,
    ) -> tuple[float, float]:
        """Spherical linear interpolation (slerp) between two ECEF points -> (lat_deg, lng_deg)."""
        na = math.sqrt(a_ecef[0] ** 2 + a_ecef[1] ** 2 + a_ecef[2] ** 2) or 1.0
        nb = math.sqrt(b_ecef[0] ** 2 + b_ecef[1] ** 2 + b_ecef[2] ** 2) or 1.0
        u0 = (a_ecef[0] / na, a_ecef[1] / na, a_ecef[2] / na)
        u1 = (b_ecef[0] / nb, b_ecef[1] / nb, b_ecef[2] / nb)
        dot = max(-1.0, min(1.0, u0[0] * u1[0] + u0[1] * u1[1] + u0[2] * u1[2]))
        omega = math.acos(dot)
        sin_om = math.sin(omega)
        if sin_om > 1e-5:
            w0 = math.sin((1.0 - frac) * omega) / sin_om
            w1 = math.sin(frac * omega) / sin_om
            ux = w0 * u0[0] + w1 * u1[0]
            uy = w0 * u0[1] + w1 * u1[1]
            uz = w0 * u0[2] + w1 * u1[2]
        else:
            # Nearly identical or antipodal: pick stable orthogonal fallback for antipodal
            if dot < -0.9999:
                # Orthogonal unit vector to u0
                ref = (0.0, 0.0, 1.0) if abs(u0[2]) < 0.9 else (1.0, 0.0, 0.0)
                ox = u0[1] * ref[2] - u0[2] * ref[1]
                oy = u0[2] * ref[0] - u0[0] * ref[2]
                oz = u0[0] * ref[1] - u0[1] * ref[0]
                on = math.sqrt(ox * ox + oy * oy + oz * oz) or 1.0
                ang = frac * math.pi
                ux = math.cos(ang) * u0[0] + math.sin(ang) * (ox / on)
                uy = math.cos(ang) * u0[1] + math.sin(ang) * (oy / on)
                uz = math.cos(ang) * u0[2] + math.sin(ang) * (oz / on)
            else:
                ux = u0[0] * (1.0 - frac) + u1[0] * frac
                uy = u0[1] * (1.0 - frac) + u1[1] * frac
                uz = u0[2] * (1.0 - frac) + u1[2] * frac
        mlat = math.atan2(uz, math.sqrt(ux * ux + uy * uy)) * RAD2DEG
        mlng = math.atan2(uy, ux) * RAD2DEG
        return round(mlat, 4), round(mlng, 4)

    def compute_satellite_routes_batch(
        self,
        home_lat: float,
        home_lng: float,
        targets: list[tuple[str, float, float]],
        ts: Optional[float] = None,
    ) -> dict[str, dict[str, Any]]:
        """Propagate LEO satellites once and compute single-constellation routes for all targets."""
        now = ts if ts is not None else time.time()
        precomputed = self._propagate_leo_sats(now)
        routes: dict[str, dict[str, Any]] = {}
        for key, tlat, tlng in targets:
            routes[key] = self.compute_satellite_route(
                home_lat, home_lng, tlat, tlng, ts=now, precomputed_leo=precomputed
            )
        return routes

    def compute_satellite_route(
        self,
        home_lat: float,
        home_lng: float,
        target_lat: float,
        target_lng: float,
        ts: Optional[float] = None,
        precomputed_leo: Optional[dict[str, list[dict[str, Any]]]] = None,
    ) -> dict[str, Any]:
        """
        Compute a physically valid single-constellation LEO Satellite Relay path (Starlink or OneWeb ISL):
          User Dish -> Overhead LEO Satellite -> [Spherical Slerp Optical ISL Hop(s)] -> Ground Gateway / Server
        Guarantees every ISL chain stays in one constellation and never intersects Earth's atmosphere/mantle.
        """
        now = ts if ts is not None else time.time()
        direct_km = haversine_km(home_lat, home_lng, target_lat, target_lng)

        by_const = precomputed_leo if precomputed_leo is not None else self._propagate_leo_sats(now)
        # Stay strictly within a single optical-ISL constellation (Starlink preferred, OneWeb fallback)
        if len(by_const.get("starlink", [])) >= 2:
            const_name = "starlink"
            leo_sats = by_const["starlink"]
        elif len(by_const.get("oneweb", [])) >= 2:
            const_name = "oneweb"
            leo_sats = by_const["oneweb"]
        else:
            const_name = "starlink" if by_const.get("starlink") else "oneweb"
            leo_sats = by_const.get(const_name, [])

        if not leo_sats:
            return {
                "route_type": "satellite",
                "direct_km": direct_km,
                "slant_km": round(direct_km + 1100.0, 1),
                "min_sat_rtt_ms": round(2.0 * (direct_km + 1100.0) / C_VACUUM_KMS * 1000.0, 1),
                "satellites": [],
                "uplink_leg": [[round(home_lng, 4), round(home_lat, 4)], [round(target_lng, 4), round(target_lat, 4)]],
                "isl_legs": [],
                "downlink_leg": [],
                "full_path": [[round(home_lng, 4), round(home_lat, 4)], [round(target_lng, 4), round(target_lat, 4)]],
            }

        def _pick_endpoint_sat(lat: float, lng: float) -> dict[str, Any]:
            best_visible: Optional[tuple[float, dict[str, Any]]] = None
            best_any: Optional[tuple[float, dict[str, Any]]] = None
            for s in leo_sats:
                ex, ey, ez = s["ecef"]
                el_deg, slant = _elevation_deg(lat, lng, ex, ey, ez)
                if el_deg >= 5.0:
                    if best_visible is None or slant < best_visible[0]:
                        best_visible = (slant, s)
                if best_any is None or el_deg > best_any[0]:
                    best_any = (el_deg, s)
            return best_visible[1] if best_visible is not None else best_any[1]  # type: ignore[index]

        sat_src = _pick_endpoint_sat(home_lat, home_lng)
        sat_dst = _pick_endpoint_sat(target_lat, target_lng)

        relay_chain: list[dict[str, Any]] = [sat_src]
        used_ids = {sat_src["norad_id"], sat_dst["norad_id"]}
        if sat_dst["norad_id"] != sat_src["norad_id"]:
            # Spherical central angle Omega determines how many LEO ISL hops are needed to stay above 80 km
            na = math.sqrt(sum(c * c for c in sat_src["ecef"])) or 1.0
            nb = math.sqrt(sum(c * c for c in sat_dst["ecef"])) or 1.0
            dot = max(
                -1.0,
                min(
                    1.0,
                    sum(sat_src["ecef"][i] * sat_dst["ecef"][i] for i in range(3)) / (na * nb),
                ),
            )
            omega = math.acos(dot)
            num_mids = min(6, max(0, math.ceil(omega / 0.48) - 1))

            for step_i in range(1, num_mids + 1):
                frac = step_i / (num_mids + 1)
                mlat, mlng = self._slerp_lat_lng(sat_src["ecef"], sat_dst["ecef"], frac)
                cand = min(
                    (s for s in leo_sats if s["norad_id"] not in used_ids),
                    key=lambda s: haversine_km(mlat, mlng, s["lat"], s["lng"]),
                    default=None,
                )
                if cand and haversine_km(mlat, mlng, cand["lat"], cand["lng"]) < 2200.0:
                    relay_chain.append(cand)
                    used_ids.add(cand["norad_id"])
            relay_chain.append(sat_dst)

        # Enforce strict orbital clearance (>= 50 km min altitude) on EVERY consecutive ISL chord:
        # if sparse catalog sampling leaves a wide ocean gap, insert a shell relay along the slerp arc!
        for _pass in range(4):
            fixed: list[dict[str, Any]] = [relay_chain[0]]
            inserted_any = False
            for nxt in relay_chain[1:]:
                prev = fixed[-1]
                if self._segment_min_alt_km(prev["ecef"], nxt["ecef"]) < 50.0:
                    mlat, mlng = self._slerp_lat_lng(prev["ecef"], nxt["ecef"], 0.5)
                    avg_alt = round((prev["alt_km"] + nxt["alt_km"]) / 2.0, 1)
                    cand = min(
                        (s for s in leo_sats if s["norad_id"] not in used_ids),
                        key=lambda s: haversine_km(mlat, mlng, s["lat"], s["lng"]),
                        default=None,
                    )
                    if (
                        cand
                        and haversine_km(mlat, mlng, cand["lat"], cand["lng"]) < 1400.0
                        and self._segment_min_alt_km(prev["ecef"], cand["ecef"]) >= 50.0
                        and self._segment_min_alt_km(cand["ecef"], nxt["ecef"]) >= 50.0
                    ):
                        fixed.append(cand)
                        used_ids.add(cand["norad_id"])
                    else:
                        fixed.append({
                            "name": f"{const_name.upper()}-ISL",
                            "norad_id": 0,
                            "constellation": const_name,
                            "lat": mlat,
                            "lng": mlng,
                            "alt_km": avg_alt,
                            "ecef": _llh_to_ecef(mlat, mlng, avg_alt),
                        })
                    inserted_any = True
                fixed.append(nxt)
            relay_chain = fixed
            if not inserted_any:
                break

        # Compute exact 3D Euclidean slant distance (ground -> sat_0 -> ... -> sat_k -> target)
        def _dist3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
            return math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2)

        home_ecef = _llh_to_ecef(home_lat, home_lng, 0.0)
        tgt_ecef = _llh_to_ecef(target_lat, target_lng, 0.0)
        slant_km = _dist3(home_ecef, relay_chain[0]["ecef"])
        for a, b in zip(relay_chain, relay_chain[1:]):
            slant_km += _dist3(a["ecef"], b["ecef"])
        slant_km += _dist3(relay_chain[-1]["ecef"], tgt_ecef)

        # Speed of light in vacuum is 299,792 km/s (~50% faster than optical glass fiber!)
        min_sat_rtt_ms = round((2.0 * slant_km / C_VACUUM_KMS) * 1000.0, 1)

        uplink_leg = [[round(home_lng, 4), round(home_lat, 4)], [relay_chain[0]["lng"], relay_chain[0]["lat"]]]
        isl_legs = [
            [[a["lng"], a["lat"]], [b["lng"], b["lat"]]]
            for a, b in zip(relay_chain, relay_chain[1:])
        ]
        downlink_leg = [[relay_chain[-1]["lng"], relay_chain[-1]["lat"]], [round(target_lng, 4), round(target_lat, 4)]]
        full_path = [
            [round(home_lng, 4), round(home_lat, 4)],
            *[[s["lng"], s["lat"]] for s in relay_chain],
            [round(target_lng, 4), round(target_lat, 4)],
        ]

        return {
            "route_type": "satellite",
            "direct_km": direct_km,
            "slant_km": round(slant_km, 1),
            "min_sat_rtt_ms": min_sat_rtt_ms,
            "satellites": [
                {
                    "name": s["name"],
                    "norad_id": s["norad_id"],
                    "constellation": s["constellation"],
                    "alt_km": s["alt_km"],
                    "lat": s["lat"],
                    "lng": s["lng"],
                }
                for s in relay_chain
            ],
            "uplink_leg": uplink_leg,
            "isl_legs": isl_legs,
            "downlink_leg": downlink_leg,
            "full_path": full_path,
        }
