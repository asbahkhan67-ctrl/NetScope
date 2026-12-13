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

# Real-world Submarine Cable Consortium Ownership / Operator Mapping by Carrier ASN.
# When live parallel traceroute hops traverse a carrier ASN, Dijkstra strongly prefers
# the real submarine cables operated by that carrier!
CARRIER_ASN_CABLES: dict[int, tuple[str, tuple[str, ...]]] = {
    38193: ("Transworld Associates", ("tw1", "transworld", "seamewe-5", "sea-me-we 5", "2africa", "seamewe-6", "sea-me-we 6")),
    17557: ("PTCL / PIE Pakistan", ("seamewe-4", "sea-me-we 4", "imewe", "aae-1", "seamewe-3", "sea-me-we 3", "peace", "2africa")),
    132199: ("Cybernet Pakistan", ("peace",)),
    8966: ("Etisalat / e& UAE", ("tw1", "imewe", "seamewe-4", "sea-me-we 4", "seamewe-5", "sea-me-we 5", "2africa", "flag", "falcon")),
    15802: ("du Telecom UAE", ("aae-1", "eig", "falcon", "seamewe-5", "sea-me-we 5")),
    8529: ("Omantel", ("tw1", "eig", "aae-1", "blue", "2africa", "seamewe-5", "sea-me-we 5")),
    28885: ("Omantel", ("tw1", "eig", "aae-1", "blue", "2africa", "seamewe-5", "sea-me-we 5")),
    6453: ("Tata Communications", ("tgn", "seamewe-4", "sea-me-we 4", "imewe")),
    9498: ("Bharti Airtel", ("i2i", "imewe", "seamewe-4", "sea-me-we 4", "eig", "2africa", "seamewe-6", "sea-me-we 6")),
    15169: ("Google Fiber/Subsea", ("blue", "raman", "equiano", "grace hopper", "dunant", "curie", "echo", "havfrue", "indigo", "faster", "unity")),
    8075: ("Microsoft Subsea", ("marea", "aec-1", "aec-2", "jupiter", "amitie", "hibernia")),
    32934: ("Meta Subsea", ("2africa", "marea", "amitie", "bifrost", "echo", "havfrue", "apg")),
    6762: ("Sparkle / Seabone", ("bluemed", "blue", "seamewe-5", "sea-me-we 5", "imewe", "mednautilus")),
    3491: ("PCCW Global", ("aae-1", "peace", "flag", "fea", "reach", "apg")),
    2914: ("NTT Communications", ("jupiter", "pc-1", "ase", "apg", "asia submarine")),
    1299: ("Arelion / Telia", ("apollo", "dunant", "grace hopper", "yellow", "ac-2", "havfrue")),
    3356: ("Lumen / Level3", ("apollo", "yellow", "ac-2", "atlantic crossing", "south american crossing")),
    7473: ("Singtel", ("seamewe-5", "sea-me-we 5", "seamewe-6", "sea-me-we 6", "sjc", "indigo", "i2i")),
    4134: ("China Telecom", ("peace", "aae-1", "seamewe-5", "sea-me-we 5", "apg", "ncp")),
    4809: ("China Telecom CN2", ("peace", "aae-1", "seamewe-5", "sea-me-we 5", "apg", "ncp")),
    4837: ("China Unicom", ("peace", "aae-1", "seamewe-5", "sea-me-we 5", "apg", "ncp")),
    5511: ("Orange Marine", ("seamewe-5", "sea-me-we 5", "imewe", "dunant", "amitie", "2africa", "peace")),
    1273: ("Vodafone Carrier", ("2africa", "eig", "apollo", "havfrue", "seamewe")),
}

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

    @staticmethod
    def _preferred_cable_tokens(transit_asns: tuple[int, ...]) -> tuple[list[str], dict[str, str]]:
        """Return (cable_tokens, token->carrier_label) for measured transit carrier ASNs."""
        tokens: list[str] = []
        tok_owner: dict[str, str] = {}
        for asn in transit_asns:
            entry = CARRIER_ASN_CABLES.get(int(asn))
            if not entry:
                continue
            owner_name, c_toks = entry
            label = f"{owner_name} (AS{asn})"
            for t in c_toks:
                if t not in tok_owner:
                    tokens.append(t)
                    tok_owner[t] = label
        return tokens, tok_owner

    @lru_cache(maxsize=4096)
    def compute_route(
        self,
        home_lat: float,
        home_lng: float,
        home_country: str,
        target_lat: float,
        target_lng: float,
        target_country: str,
        transit_asns: tuple[int, ...] = (),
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
            "carrier_matched": False,
            "matched_carriers": [],
            "hop_anchored": False,
            "route_fidelity": "direct_geoip",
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

        pref_tokens, tok_owner = self._preferred_cable_tokens(transit_asns)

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
                eff_w = w
                if kind == "subsea" and pref_tokens:
                    cn_low = cname.lower()
                    if any(tok in cn_low for tok in pref_tokens):
                        # Measured transit carrier owns/operates this real submarine cable!
                        eff_w = w * 0.68
                # Mild penalty for hopping between different cables keeps routes on a real continuous trunk
                switch_pen = 0.0 if (prev_cname is None or prev_cname == cname) else 150.0
                nc = cost + eff_w + switch_pen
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

        matched_carriers: list[str] = []
        if pref_tokens:
            for cname in cables_used:
                cn_low = cname.lower()
                for tok in pref_tokens:
                    if tok in cn_low:
                        owner = tok_owner[tok]
                        if owner not in matched_carriers:
                            matched_carriers.append(owner)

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
            "carrier_matched": bool(matched_carriers),
            "matched_carriers": matched_carriers[:4],
            "hop_anchored": False,
            "route_fidelity": "estimated_cable",
        }

    def compute_hop_anchored_route(
        self,
        home_lat: float,
        home_lng: float,
        home_country: str,
        target_lat: float,
        target_lng: float,
        target_country: str,
        waypoints: list[tuple[float, float, str]] | None = None,
        transit_asns: tuple[int, ...] = (),
    ) -> dict[str, Any]:
        """
        Stitch real measured intermediate transit cities (`waypoints`) leg-by-leg with
        carrier-ASN-matched submarine cables so the plotted path follows every measured router city!
        """
        asn_key = tuple(sorted(set(int(a) for a in transit_asns if a)))
        if not waypoints:
            return self.compute_route(
                round(home_lat, 2),
                round(home_lng, 2),
                home_country,
                round(target_lat, 2),
                round(target_lng, 2),
                target_country,
                asn_key,
            )

        # Keep clean monotonic intermediate stops (skip waypoints that backtrack wildly or sit on endpoints)
        direct_total = haversine_km(home_lat, home_lng, target_lat, target_lng)
        clean_wps: list[tuple[float, float, str]] = []
        cur_lat, cur_lng = home_lat, home_lng
        for wlat, wlng, wcountry in waypoints:
            if haversine_km(cur_lat, cur_lng, wlat, wlng) < 55.0:
                continue
            if haversine_km(wlat, wlng, target_lat, target_lng) < 55.0:
                continue
            # Reject extreme reverse detours (> 1.85x total route span + 1800 km)
            via_dist = haversine_km(home_lat, home_lng, wlat, wlng) + haversine_km(wlat, wlng, target_lat, target_lng)
            if direct_total > 400.0 and via_dist > max(direct_total * 1.85 + 1800.0, 4500.0):
                continue
            clean_wps.append((round(float(wlat), 2), round(float(wlng), 2), str(wcountry or "")))
            cur_lat, cur_lng = wlat, wlng
            if len(clean_wps) >= 5:
                break

        if not clean_wps:
            return self.compute_route(
                round(home_lat, 2),
                round(home_lng, 2),
                home_country,
                round(target_lat, 2),
                round(target_lng, 2),
                target_country,
                asn_key,
            )

        chain = (
            [(round(home_lat, 2), round(home_lng, 2), home_country)]
            + clean_wps
            + [(round(target_lat, 2), round(target_lng, 2), target_country)]
        )

        all_cables: list[str] = []
        all_stations: list[str] = []
        all_terr: list[list[list[float]]] = []
        all_subsea: list[list[list[float]]] = []
        all_full: list[list[float]] = []
        all_carriers: list[str] = []
        total_fiber = 0.0
        any_subsea = False

        for (lat1, lng1, c1), (lat2, lng2, c2) in zip(chain, chain[1:]):
            seg = self.compute_route(lat1, lng1, c1, lat2, lng2, c2, asn_key)
            if seg["route_type"] == "subsea":
                any_subsea = True
            total_fiber += float(seg.get("fiber_km") or 0.0)
            for c in seg.get("cables") or []:
                if not all_cables or all_cables[-1] != c:
                    all_cables.append(c)
            for st in seg.get("landing_stations") or []:
                if not all_stations or all_stations[-1] != st:
                    all_stations.append(st)
            for mc in seg.get("matched_carriers") or []:
                if mc not in all_carriers:
                    all_carriers.append(mc)
            all_terr.extend(seg.get("terrestrial_legs") or [])
            all_subsea.extend(seg.get("subsea_coords") or [])
            for pt in seg.get("full_path") or []:
                if not all_full or abs(all_full[-1][0] - pt[0]) > 1e-4 or abs(all_full[-1][1] - pt[1]) > 1e-4:
                    all_full.append(pt)

        return {
            "route_type": "subsea" if any_subsea else "terrestrial",
            "direct_km": direct_total,
            "fiber_km": round(total_fiber, 1),
            "min_fiber_rtt_ms": round(total_fiber / 100.0, 1),
            "cables": all_cables[:8],
            "landing_stations": all_stations[:10],
            "terrestrial_legs": all_terr,
            "subsea_coords": all_subsea,
            "full_path": _simplify_coords(all_full, max_pts=110),
            "carrier_matched": bool(all_carriers),
            "matched_carriers": all_carriers[:4],
            "hop_anchored": True,
            "route_fidelity": "hop_anchored_cable" if any_subsea else "measured_hops",
        }
