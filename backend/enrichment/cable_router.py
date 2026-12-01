"""
Physical Submarine Cable Graph Router (Dijkstra over real TeleGeography GeoJSON).
Welds mid-ocean Branching Units (T-junctions), filters disconnected freshwater lake stubs,
and computes realistic undersea optical fiber paths from any origin city on Earth through
coastal landing stations and real ocean-floor cable polylines to any destination server.
"""

from __future__ import annotations

import heapq
import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.config import CABLES_DIR
from backend.enrichment.geoip import haversine_km

# Grid resolution for welding cable endpoints & antimeridian (+/-180 deg) splits
CELL_DEG = 0.25
GX_MOD = int(round(360.0 / CELL_DEG))


def _simplify_coords(coords: list[list[float]], max_pts: int = 85) -> list[list[float]]:
    """Keep route geometry crisp while bounding vertex count for 60 FPS GPU animation."""
    n = len(coords)
    if n <= max_pts:
        return [[round(p[0], 4), round(p[1], 4)] for p in coords]
    step = (n - 1) / (max_pts - 1)
    out: list[list[float]] = []
    for i in range(max_pts - 1):
        p = coords[int(round(i * step))]
        out.append([round(p[0], 4), round(p[1], 4)])
    out.append([round(coords[-1][0], 4), round(coords[-1][1], 4)])
    return out


def _split_cable_at_branching_units(
    lines: list[list[list[float]]], tol_km: float = 32.0
) -> list[list[list[float]]]:
    """
    TeleGeography cable geometries encode subsea Branching Units (BUs) as T-junctions
    where a coastal branch LineString terminates at an INTERIOR vertex of a main trunk
    LineString (e.g., Karachi stubs on SeaMeWe-4/5/6, IMEWE, AAE-1, 2Africa).
    Split every trunk at those interior vertices so Dijkstra can traverse real BUs!
    """
    endpoints: list[list[float]] = []
    for ln in lines:
        if len(ln) >= 2:
            endpoints.append(ln[0])
            endpoints.append(ln[-1])

    out_lines: list[list[list[float]]] = []
    for ln in lines:
        if len(ln) < 2:
            continue
        split_indices = [0]
        for i in range(1, len(ln) - 1):
            pt = ln[i]
            for ep in endpoints:
                if abs(ep[1] - pt[1]) < 0.35 and abs(ep[0] - pt[0]) < 0.45:
                    if haversine_km(pt[1], pt[0], ep[1], ep[0]) <= tol_km:
                        split_indices.append(i)
                        break
        split_indices.append(len(ln) - 1)

        dedup = [split_indices[0]]
        for idx in split_indices[1:]:
            if idx > dedup[-1]:
                dedup.append(idx)

        for a, b in zip(dedup, dedup[1:]):
            seg = ln[a : b + 1]
            if len(seg) >= 2:
                out_lines.append(seg)
    return out_lines


class SubmarineCableRouter:
    """Builds a routable global subsea graph from TeleGeography cables.geojson + landing_points.geojson."""

    def __init__(self, cables_dir: Path = CABLES_DIR) -> None:
        self.cables_dir = cables_dir
        self.nodes: list[tuple[float, float, str]] = []  # (lat, lng, label)
        self._grid: dict[tuple[int, int], list[int]] = defaultdict(list)
        self.adj: dict[int, list[tuple[int, float, str, str, list[list[float]]]]] = defaultdict(list)
        self.landing_nodes: list[int] = []
        self.ready = False
        self._build_graph()

    def _get_or_add_node(self, lat: float, lng: float, label: str = "", snap_km: float = 24.0) -> int:
        gx = int(round((lng + 180.0) / CELL_DEG)) % GX_MOD
        gy = int(round((lat + 90.0) / CELL_DEG))
        best_idx = -1
        best_dist = snap_km

        for dx in (-1, 0, 1):
            ngx = (gx + dx) % GX_MOD
            for dy in (-1, 0, 1):
                for idx in self._grid.get((ngx, gy + dy), ()):
                    nlat, nlng, _ = self.nodes[idx]
                    d = haversine_km(lat, lng, nlat, nlng)
                    if d < best_dist:
                        best_dist = d
                        best_idx = idx

        if best_idx >= 0:
            if label and not self.nodes[best_idx][2]:
                self.nodes[best_idx] = (self.nodes[best_idx][0], self.nodes[best_idx][1], label)
            return best_idx

        idx = len(self.nodes)
        self.nodes.append((lat, lng, label))
        self._grid[(gx, gy)].append(idx)
        return idx

    def _build_graph(self) -> None:
        cables_path = self.cables_dir / "cables.geojson"
        lp_path = self.cables_dir / "landing_points.geojson"
        if not cables_path.exists() or not lp_path.exists():
            return

        try:
            cables_geo = json.loads(cables_path.read_text(encoding="utf-8"))
            lp_geo = json.loads(lp_path.read_text(encoding="utf-8"))
        except Exception:
            return

        # 1. Seed all coastal landing stations first
        lp_set: set[int] = set()
        for feat in lp_geo.get("features", []):
            geom = feat.get("geometry") or {}
            coords = geom.get("coordinates")
            if not coords or len(coords) < 2:
                continue
            lng, lat = float(coords[0]), float(coords[1])
            name = str((feat.get("properties") or {}).get("name") or "")
            idx = self._get_or_add_node(lat, lng, label=name, snap_km=16.0)
            lp_set.add(idx)

        # 2. Group multi-feature cables by name (e.g., 2Africa & SeaMeWe-5 split across features),
        #    split trunks at Branching Units, and add bidirectional subsea edges
        by_cable: dict[str, list[list[list[float]]]] = defaultdict(list)
        for feat in cables_geo.get("features", []):
            props = feat.get("properties") or {}
            cname = str(props.get("name") or props.get("id") or "Submarine Cable")
            geom = feat.get("geometry") or {}
            gtype = geom.get("type")
            lines = geom.get("coordinates") or []
            if gtype == "LineString":
                lines = [lines]
            for line in lines:
                if not isinstance(line, list) or len(line) < 2:
                    continue
                clean_line = [[float(p[0]), float(p[1])] for p in line if len(p) >= 2]
                if len(clean_line) >= 2:
                    by_cable[cname].append(clean_line)

        for cname, raw_lines in by_cable.items():
            welded_lines = _split_cable_at_branching_units(raw_lines, tol_km=32.0)
            for clean_line in welded_lines:
                u = self._get_or_add_node(clean_line[0][1], clean_line[0][0], snap_km=28.0)
                v = self._get_or_add_node(clean_line[-1][1], clean_line[-1][0], snap_km=28.0)
                if u == v:
                    continue
                seg_km = 0.0
                for i in range(len(clean_line) - 1):
                    seg_km += haversine_km(
                        clean_line[i][1], clean_line[i][0], clean_line[i + 1][1], clean_line[i + 1][0]
                    )
                cost = max(5.0, seg_km)
                self.adj[u].append((v, cost, "subsea", cname, clean_line))
                self.adj[v].append((u, cost, "subsea", cname, list(reversed(clean_line))))

        # 3. Connect nearby coastal landing stations via realistic short terrestrial cross-connects
        #    (<=240 km: Suez <-> Alexandria across Egypt, Fujairah <-> Dubai, Marseille <-> Toulon/Genoa)
        #    Tight 240 km limit prevents freshwater lake cables (Lake Constance, Lake Ontario) from hijacking ocean routes.
        all_lps = sorted(idx for idx in lp_set if idx in self.adj)
        for i, u in enumerate(all_lps):
            lat1, lng1, _ = self.nodes[u]
            for v in all_lps[i + 1 :]:
                lat2, lng2, _ = self.nodes[v]
                if abs(lat1 - lat2) > 2.5:
                    continue
                d = haversine_km(lat1, lng1, lat2, lng2)
                if 1.0 < d <= 240.0:
                    w = d * 1.5
                    self.adj[u].append((v, w, "terrestrial", "Terrestrial Backhaul", [[lng1, lat1], [lng2, lat2]]))
                    self.adj[v].append((u, w, "terrestrial", "Terrestrial Backhaul", [[lng2, lat2], [lng1, lat1]]))

        # 4. Keep ONLY landing stations in the main global connected subsea network!
        #    Eliminates disconnected local river/lake stubs (Toronto Lake Ontario, St. Lawrence, Lake Constance).
        visited: set[int] = set()
        main_comp: set[int] = set()
        for n in range(len(self.nodes)):
            if n in visited or n not in self.adj:
                continue
            stack = [n]
            comp: set[int] = set()
            while stack:
                u = stack.pop()
                if u in visited:
                    continue
                visited.add(u)
                comp.add(u)
                for v, *_ in self.adj[u]:
                    if v not in visited:
                        stack.append(v)
            if len(comp) > len(main_comp):
                main_comp = comp

        self.landing_nodes = [idx for idx in all_lps if idx in main_comp]
        self.ready = len(self.landing_nodes) > 100

    def _nearest_gateways(
        self, lat: float, lng: float, country: str, is_source: bool = False
    ) -> list[tuple[float, float, int]]:
        c_low = (country or "").strip().lower()
        domestic: list[tuple[float, float, int]] = []
        all_scored: list[tuple[float, float, int]] = []

        for idx in self.landing_nodes:
            nlat, nlng, label = self.nodes[idx]
            d = haversine_km(lat, lng, nlat, nlng)
            same_country = bool(c_low and c_low != "unknown" and c_low in label.lower())
            if same_country:
                domestic.append((d, d * 1.4, idx))
            w_mult = 1.4 if same_country else (2.8 if is_source else 2.2)
            all_scored.append((d, d * w_mult, idx))

        domestic.sort(key=lambda x: x[0])
        all_scored.sort(key=lambda x: x[0])

        # Coastal cities or countries with domestic stations within 320 km (Dubai, Bahrain, Mumbai,
        # London, Dublin, Paris, Ashburn, Sydney, Tokyo, Singapore) stay on their own domestic gateways
        # rather than jumping across water from a neighboring country — while keeping major domestic
        # hubs up to 950 km away (e.g., Marseille for Paris!) so Mediterranean/Atlantic trunks are reachable.
        if domestic and domestic[0][0] <= 320.0:
            close_dom = [x for x in domestic if x[0] <= 950.0][:18]
            if close_dom:
                return close_dom

        # Origin cities in coastal countries (e.g., Mianwali/Islamabad/Lahore -> Karachi) exit via
        # domestic gateways first while retaining nearest international fallback if landlocked.
        if is_source and domestic and domestic[0][0] <= 1800.0:
            seen = {y[2] for y in domestic[:6]}
            return domestic[:6] + [x for x in all_scored[:6] if x[2] not in seen]

        # Truly inland/landlocked hubs (e.g., Frankfurt, Zurich, Riyadh, Montreal, Toronto) evaluate
        # all regional coastal hubs within 1050 km so Mediterranean/Atlantic gateways are always found.
        within = [x for x in all_scored if x[0] <= 1050.0]
        if len(within) >= 8:
            return within
        return all_scored[:30]

    @lru_cache(maxsize=4096)
    def compute_route(
        self,
        home_lat: float,
        home_lng: float,
        home_country: str,
        target_lat: float,
        target_lng: float,
        target_country: str,
    ) -> dict[str, Any]:
        direct_km = haversine_km(home_lat, home_lng, target_lat, target_lng)
        fallback = {
            "route_type": "terrestrial",
            "direct_km": direct_km,
            "fiber_km": round(direct_km * 1.18, 1),
            "min_fiber_rtt_ms": round((direct_km * 1.18) / 100.0, 1),
            "cables": [],
            "landing_stations": [],
            "terrestrial_legs": [[[round(home_lng, 4), round(home_lat, 4)], [round(target_lng, 4), round(target_lat, 4)]]],
            "subsea_coords": [],
            "full_path": [[round(home_lng, 4), round(home_lat, 4)], [round(target_lng, 4), round(target_lat, 4)]],
        }

        if not self.ready or direct_km < 120.0:
            return fallback

        same_country = bool(
            home_country
            and target_country
            and home_country.strip().lower() == target_country.strip().lower()
            and home_country.strip().lower() != "unknown"
        )
        # Domestic overland links stay on national terrestrial fiber (e.g. Mianwali <-> Karachi/Lahore/Islamabad)
        if same_country and direct_km < 1400.0:
            return fallback
        # Very short cross-border links (< 200 km) stay terrestrial unless sea-separated
        if direct_km < 200.0:
            return fallback

        src_cands = self._nearest_gateways(home_lat, home_lng, home_country, is_source=True)
        dst_cands = self._nearest_gateways(target_lat, target_lng, target_country, is_source=False)
        if not src_cands or not dst_cands:
            return fallback

        src_set = {idx for _, _, idx in src_cands}
        # Avoid trivial 0-subsea shortcut through a source gateway unless target sits right on that gateway
        dst_weights = {
            idx: w for d, w, idx in dst_cands if not (idx in src_set and d > 250.0)
        }
        if not dst_weights:
            return fallback

        dist_map: dict[int, float] = {}
        prev: dict[int, tuple[int, str, str, list[list[float]]]] = {}
        pq: list[tuple[float, int]] = []

        for _, w, s_idx in src_cands:
            if w < dist_map.get(s_idx, 1e18):
                dist_map[s_idx] = w
                heapq.heappush(pq, (w, s_idx))

        best_end: int | None = None
        best_cost = 1e18

        while pq:
            cost, u = heapq.heappop(pq)
            if cost > best_cost:
                break
            if cost > dist_map.get(u, 1e18):
                continue
            if u in dst_weights:
                total = cost + dst_weights[u]
                if total < best_cost:
                    best_cost = total
                    best_end = u
            prev_cname = prev[u][2] if u in prev else None
            for v, w, kind, cname, pts in self.adj.get(u, ()):
                # Mild penalty for hopping between different cables keeps routes on a real continuous trunk
                switch_pen = 0.0 if (prev_cname is None or prev_cname == cname) else 150.0
                nc = cost + w + switch_pen
                if nc < dist_map.get(v, 1e18):
                    dist_map[v] = nc
                    prev[v] = (u, kind, cname, pts)
                    heapq.heappush(pq, (nc, v))

        if best_end is None:
            return fallback

        # Reconstruct path edges in forward order
        edge_seq: list[tuple[str, str, list[list[float]]]] = []
        station_labels: list[str] = []
        cur = best_end
        while cur in prev:
            u, kind, cname, pts = prev[cur]
            edge_seq.append((kind, cname, pts))
            if self.nodes[cur][2]:
                station_labels.append(self.nodes[cur][2])
            cur = u
        start_node = cur
        if self.nodes[start_node][2]:
            station_labels.append(self.nodes[start_node][2])

        edge_seq.reverse()
        station_labels.reverse()

        cables_used: list[str] = []
        for kind, cname, _ in edge_seq:
            if kind == "subsea" and (not cables_used or cables_used[-1] != cname):
                cables_used.append(cname)

        if not cables_used:
            return fallback

        dedup_stations: list[str] = []
        for s in station_labels:
            if not dedup_stations or dedup_stations[-1] != s:
                dedup_stations.append(s)

        # Preserve BOTH origin gateway and final destination gateway even when path has many intermediate stops
        if len(dedup_stations) > 10:
            dedup_stations = dedup_stations[:5] + dedup_stations[-5:]

        start_lat, start_lng, _ = self.nodes[start_node]
        end_lat, end_lng, _ = self.nodes[best_end]

        ingress_leg = [[round(home_lng, 4), round(home_lat, 4)], [round(start_lng, 4), round(start_lat, 4)]]
        egress_leg = [[round(end_lng, 4), round(end_lat, 4)], [round(target_lng, 4), round(target_lat, 4)]]

        terrestrial_legs: list[list[list[float]]] = []
        if haversine_km(home_lat, home_lng, start_lat, start_lng) > 8.0:
            terrestrial_legs.append(ingress_leg)
        if haversine_km(end_lat, end_lng, target_lat, target_lng) > 8.0:
            terrestrial_legs.append(egress_leg)

        subsea_polylines: list[list[list[float]]] = []
        full_raw: list[list[float]] = [ingress_leg[0], ingress_leg[1]]

        physical_km = haversine_km(home_lat, home_lng, start_lat, start_lng)
        for kind, _cname, pts in edge_seq:
            if kind == "subsea":
                subsea_polylines.append(_simplify_coords(pts, max_pts=28))
            else:
                terrestrial_legs.append(_simplify_coords(pts, max_pts=10))
            for i in range(len(pts) - 1):
                physical_km += haversine_km(pts[i][1], pts[i][0], pts[i + 1][1], pts[i + 1][0])
            for pt in pts:
                if not full_raw or (abs(full_raw[-1][0] - pt[0]) > 1e-4 or abs(full_raw[-1][1] - pt[1]) > 1e-4):
                    full_raw.append(pt)
        physical_km += haversine_km(end_lat, end_lng, target_lat, target_lng)
        full_raw.append(egress_leg[1])

        # Sanity check: for short inland/same-continent trips where detouring to sea is excessive
        # (e.g. two landlocked European/Asian neighbors), stay on terrestrial fiber backbone —
        # except Pakistan <-> India where international peering routes subsea via Karachi <-> Mumbai.
        hc_low = (home_country or "").strip().lower()
        tc_low = (target_country or "").strip().lower()
        pk_in_pair = {hc_low, tc_low} == {"pakistan", "india"}
        if not pk_in_pair:
            if direct_km < 600.0 and physical_km > direct_km * 2.4:
                return fallback
            if direct_km < 1200.0 and physical_km > direct_km * 3.2:
                return fallback

        # Speed of light in silica optical fiber is ~200,000 km/s => round-trip floor = km / 100 ms
        min_rtt_ms = round(physical_km / 100.0, 1)

        return {
            "route_type": "subsea",
            "direct_km": direct_km,
            "fiber_km": round(physical_km, 1),
            "min_fiber_rtt_ms": min_rtt_ms,
            "cables": cables_used[:8],
            "landing_stations": dedup_stations,
            "terrestrial_legs": terrestrial_legs,
            "subsea_coords": subsea_polylines,
            "full_path": _simplify_coords(full_raw, max_pts=96),
        }
