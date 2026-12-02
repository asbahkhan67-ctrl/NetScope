"""
Realistic Classroom & Offline Demo Traffic Simulator + Seed Replay Session Generator.
Allows demonstrating NetScope's full 3D arcs, tracker detection, submarine cable alignment,
streaming traceroute, and SQLite timeline replay even in an offline classroom environment.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
import uuid
from typing import Awaitable, Callable, Optional

from backend.capture.psutil_poller import (
    classify_app_category,
    infer_connection_role,
    infer_service_name,
)
from backend.enrichment.geoip import haversine_km
from backend.models import ConnectionFlow, HomeLocation, TracerouteHop, TracerouteResult

DEMO_ENDPOINTS = [
    # (app, proc, domain, ip, port, proto, app_proto, cat, trk_grp, trk_own, city, country, cc, lat, lng, asn, org, enc, cnames)
    ("Microsoft Edge", "msedge.exe", "chatgpt.com", "104.18.32.47", 443, "TCP", "HTTPS / TLS", "normal", "", "", "Dubai (Cloudflare Edge)", "United Arab Emirates", "AE", 25.2048, 55.2708, 13335, "OpenAI / Cloudflare", True, []),
    ("League of Legends", "League of Legends.exe", "me1-game.riotgames.com", "104.160.131.3", 5119, "UDP", "Game UDP (Riot/LoL)", "normal", "", "", "Manama (Riot Server)", "Bahrain", "BH", 26.2285, 50.5860, 6507, "Riot Games, Inc.", True, []),
    ("Microsoft Edge", "msedge.exe", "youtube.com", "142.250.185.142", 443, "UDP", "QUIC / HTTP3", "normal", "", "", "Frankfurt", "Germany", "DE", 50.1109, 8.6821, 15169, "Google LLC", True, []),
    ("Microsoft Edge", "msedge.exe", "rr4---sn-4g5e6nze.googlevideo.com", "173.194.186.10", 443, "UDP", "QUIC / HTTP3", "cdn", "", "", "Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708, 15169, "Google Global Cache", True, ["youtube.com"]),
    ("Google Chrome", "chrome.exe", "doubleclick.net", "142.250.184.226", 443, "TCP", "HTTPS / TLS", "tracker", "Advertising", "Google", "Dublin", "Ireland", "IE", 53.3498, -6.2603, 15169, "Google LLC", True, ["pagead2.googlesyndication.com"]),
    ("Google Chrome", "chrome.exe", "googlesyndication.com", "216.58.212.162", 443, "TCP", "HTTPS / TLS", "tracker", "Advertising", "Google", "Ashburn", "United States", "US", 39.0438, -77.4874, 15169, "Google LLC", True, []),
    ("Google Chrome", "chrome.exe", "google-analytics.com", "172.217.16.238", 443, "TCP", "HTTPS / TLS", "tracker", "Analytics", "Google", "Amsterdam", "Netherlands", "NL", 52.3676, 4.9041, 15169, "Google LLC", True, []),
    ("Google Chrome", "chrome.exe", "github.com", "140.82.121.4", 443, "TCP", "HTTPS / TLS", "normal", "", "", "Frankfurt", "Germany", "DE", 50.1109, 8.6821, 36459, "GitHub, Inc.", True, []),
    ("Google Chrome", "chrome.exe", "cdn.cloudflare.net", "104.16.132.229", 443, "TCP", "HTTPS / TLS", "cdn", "", "", "Singapore", "Singapore", "SG", 1.3521, 103.8198, 13335, "Cloudflare, Inc.", True, []),
    ("Google Chrome", "chrome.exe", "connect.facebook.net", "157.240.221.35", 443, "TCP", "HTTPS / TLS", "tracker", "Social", "Meta", "London", "United Kingdom", "GB", 51.5074, -0.1278, 32934, "Meta Platforms, Inc.", True, []),
    ("Google Chrome", "chrome.exe", "criteo.com", "178.250.0.145", 443, "TCP", "HTTPS / TLS", "tracker", "Advertising", "Criteo", "Paris", "France", "FR", 48.8566, 2.3522, 44788, "Criteo SA", True, ["gum.criteo.com"]),
    ("Google Chrome", "chrome.exe", "hotjar.com", "52.210.114.23", 443, "TCP", "HTTPS / TLS", "tracker", "Fingerprinting", "Hotjar", "Dublin", "Ireland", "IE", 53.3498, -6.2603, 16509, "Amazon AWS", True, []),
    ("Discord", "Discord.exe", "gateway.discord.gg", "162.159.135.234", 443, "TCP", "HTTPS / TLS", "cdn", "", "", "Singapore", "Singapore", "SG", 1.3521, 103.8198, 13335, "Cloudflare, Inc.", True, []),
    ("Discord", "Discord.exe", "rotterdam-voice.discord.media", "66.22.238.41", 50012, "UDP", "Voice / Media UDP", "normal", "", "", "Rotterdam", "Netherlands", "NL", 51.9244, 4.4777, 49544, "i3D.net", True, []),
    ("Spotify", "Spotify.exe", "ap-gew4.spotify.com", "35.186.224.47", 4070, "TCP", "TLS", "normal", "", "", "Stockholm", "Sweden", "SE", 59.3293, 18.0686, 15169, "Google Cloud", True, []),
    ("Spotify", "Spotify.exe", "audio-ak-spotify-com.akamaized.net", "23.201.102.40", 443, "TCP", "HTTPS / TLS", "cdn", "", "", "Mumbai", "India", "IN", 19.0760, 72.8777, 20940, "Akamai Technologies", True, []),
    ("WhatsApp", "WhatsApp.exe", "g.whatsapp.net", "157.240.192.54", 443, "TCP", "HTTPS / TLS", "normal", "", "", "Marseille", "France", "FR", 43.2965, 5.3698, 32934, "Meta Platforms, Inc.", True, []),
    ("VS Code", "Code.exe", "api.github.com", "140.82.114.6", 443, "TCP", "HTTPS / TLS", "normal", "", "", "Ashburn", "United States", "US", 39.0438, -77.4874, 36459, "GitHub, Inc.", True, []),
    ("VS Code", "Code.exe", "events.data.microsoft.com", "20.189.173.15", 443, "TCP", "HTTPS / TLS", "tracker", "Analytics", "Microsoft Telemetry", "Tokyo", "Japan", "JP", 35.6762, 139.6503, 8075, "Microsoft Corporation", True, []),
    ("Steam", "steam.exe", "cdn.akamai.steamstatic.com", "23.45.211.90", 443, "TCP", "HTTPS / TLS", "cdn", "", "", "Hong Kong", "Hong Kong", "HK", 22.3193, 114.1694, 20940, "Akamai Technologies", True, []),
    ("Windows System", "svchost.exe", "time.windows.com", "20.101.57.9", 123, "UDP", "NTP", "normal", "", "", "San Jose", "United States", "US", 37.3382, -121.8863, 8075, "Microsoft Corporation", False, []),
]


class DemoTrafficSimulator:
    """Produces realistic, living network telemetry for Demo & Replay presentations."""

    def __init__(self) -> None:
        self._step_num = 0
        self._bytes_acc: dict[str, list[int]] = {}
        self._first_seen: dict[str, float] = {}

    def reset(self) -> None:
        self._step_num = 0
        self._bytes_acc.clear()
        self._first_seen.clear()

    def step(
        self, now: float, home: HomeLocation
    ) -> tuple[list[ConnectionFlow], float, float]:
        self._step_num += 1
        flows: list[ConnectionFlow] = []
        total_bps_in = 0.0
        total_bps_out = 0.0

        # Wave-based activation so arcs organically bloom and pulse over time
        visible_count = min(len(DEMO_ENDPOINTS), 8 + (self._step_num // 2))
        for idx, ep in enumerate(DEMO_ENDPOINTS[:visible_count]):
            (
                app, proc, dom, ip, port, proto, app_proto, cat,
                trk_grp, trk_own, city, country, cc, lat, lng, asn, org, enc, cnames,
            ) = ep
            fid = f"{app}|{proto}|{ip}:{port}"
            if fid not in self._first_seen:
                self._first_seen[fid] = now
                self._bytes_acc[fid] = [random.randint(2400, 18000), random.randint(12000, 140000)]

            wave = 0.5 + 0.5 * math.sin(self._step_num * 0.4 + idx * 1.1)
            base_in = 420_000 if "googlevideo" in dom or "youtube" in dom else (
                120_000 if cat == "cdn" else (18_000 if cat == "tracker" else 65_000)
            )
            base_out = 48_000 if "voice" in dom or "whatsapp" in dom else (
                9_500 if cat == "tracker" else 16_000
            )
            bps_in = round(base_in * (0.3 + wave * 0.9), 1)
            bps_out = round(base_out * (0.3 + (1.0 - wave) * 0.8), 1)

            self._bytes_acc[fid][0] += int(bps_out * 0.5)
            self._bytes_acc[fid][1] += int(bps_in * 0.5)
            total_bps_in += bps_in
            total_bps_out += bps_out

            dist_km = haversine_km(home.lat, home.lng, lat, lng)
            app_cat = classify_app_category(app, proc, f"C:\\Program Files\\{app}\\{proc}")
            role = infer_connection_role(app_cat, cat, proto, port, app_proto, dom, app)
            svc_name = infer_service_name(
                domain=dom, cname_chain=cnames, org_name=org, app_name=app
            )
            est_rtt = round(max(18.0, 22.0 + dist_km / 65.0), 1)
            flows.append(
                ConnectionFlow(
                    flow_id=fid,
                    app_name=app,
                    app_category=app_cat,  # type: ignore[arg-type]
                    connection_role=role,
                    service_name=svc_name,
                    process_name=proc,
                    exe_path=f"C:\\Program Files\\{app}\\{proc}",
                    pid=1040 + idx * 137,
                    protocol=proto,
                    app_protocol=app_proto,
                    local_ip="192.168.1.42",
                    local_port=51000 + idx * 43,
                    remote_ip=ip,
                    remote_port=port,
                    status="ESTABLISHED",
                    domain=dom,
                    cname_chain=cnames,
                    domain_source="tls_sni" if idx % 2 == 0 else "dns",
                    category=cat,  # type: ignore[arg-type]
                    tracker_group=trk_grp,
                    tracker_owner=trk_own,
                    country=country,
                    country_code=cc,
                    city=city,
                    lat=lat,
                    lng=lng,
                    distance_km=dist_km,
                    asn=asn,
                    org_name=org,
                    bytes_sent=self._bytes_acc[fid][0],
                    bytes_recv=self._bytes_acc[fid][1],
                    bps_out=bps_out,
                    bps_in=bps_in,
                    packets_sent=max(1, self._bytes_acc[fid][0] // 740),
                    packets_recv=max(1, self._bytes_acc[fid][1] // 1280),
                    first_seen=self._first_seen[fid],
                    last_seen=now,
                    is_active=True,
                    is_encrypted=enc,
                    rtt_ms=est_rtt,
                    geo_confidence="verified_rdns" if idx % 3 == 0 else "geoip",
                )
            )

        return flows, total_bps_in, total_bps_out

    async def run_demo_traceroute(
        self,
        target_ip: str,
        target_domain: str,
        app_name: str,
        flow_id: str,
        home: HomeLocation,
        on_update: Callable[[TracerouteResult, Optional[TracerouteHop]], Awaitable[None]],
    ) -> TracerouteResult:
        """Animate a realistic multi-continent submarine-cable traceroute from Pakistan."""
        trace = TracerouteResult(
            id=f"tr-demo-{uuid.uuid4().hex[:8]}",
            target_ip=target_ip,
            target_domain=target_domain,
            app_name=app_name,
            flow_id=flow_id,
            started_at=time.time(),
            status="running",
            engine="demo_icmp",
            hops=[],
        )
        await on_update(trace, None)

        # Look up target coordinates from demo catalog
        tgt_city, tgt_country, tgt_cc, tgt_lat, tgt_lng, tgt_asn, tgt_org = (
            "Frankfurt", "Germany", "DE", 50.1109, 8.6821, 15169, "Google LLC"
        )
        for ep in DEMO_ENDPOINTS:
            if ep[3] == target_ip:
                tgt_city, tgt_country, tgt_cc, tgt_lat, tgt_lng, tgt_asn, tgt_org = (
                    ep[10], ep[11], ep[12], ep[13], ep[14], ep[15], ep[16]
                )
                break

        going_east = tgt_lng > 95.0
        waypoints = [
            (1, "192.168.1.1", "Local Gateway Router", 1.8, 0, "Home LAN", home.city, home.country, home.country_code, home.lat, home.lng, True),
            (2, "10.84.0.1", "isp-agg-mianwali.ptcl.net.pk", 9.4, 17557, "Pakistan Telecom (PTCL)", "Islamabad", "Pakistan", "PK", 33.6844, 73.0479, False),
            (3, "182.176.12.45", "core-lhr-02.pie.net.pk", 19.2, 17557, "Pakistan Internet Exchange", "Lahore", "Pakistan", "PK", 31.5204, 74.3587, False),
            (4, "202.125.134.9", "khi-subsea-gw.tw1.com", 32.6, 38193, "Transworld Associates (TW1)", "Karachi", "Pakistan", "PK", 24.8607, 67.0011, False),
        ]
        if going_east:
            waypoints.extend([
                (5, "180.87.12.88", "bom-ix-edge.tatacommunications.com", 56.4, 6453, "TATA Communications", "Mumbai", "India", "IN", 19.0760, 72.8777, False),
                (6, "203.208.152.14", "sin-sea-me-we5.singtel.com", 94.8, 7473, "Singtel Global Transit", "Singapore", "Singapore", "SG", 1.3521, 103.8198, False),
            ])
        else:
            waypoints.extend([
                (5, "195.229.3.112", "fujairah-peering.etisalat.ae", 54.1, 8966, "Emirates Telecom (Etisalat)", "Fujairah", "United Arab Emirates", "AE", 25.1288, 56.3265, False),
                (6, "", "", None, 0, "", "", "", "", None, None, False),  # Realistic silent core router
                (7, "195.22.205.61", "mrs-seamewe5-pop.sparkle.it", 118.4, 6762, "Telecom Italia Sparkle", "Marseille", "France", "FR", 43.2965, 5.3698, False),
                (8, "80.81.192.108", "de-cix-fra-core.telia.net", 136.2, 1299, "Arelion (DE-CIX Frankfurt)", "Frankfurt", "Germany", "DE", 50.1109, 8.6821, False),
            ])

        last_ttl = waypoints[-1][0] + 1
        final_rtt = round((waypoints[-1][3] or 130.0) + (28.0 if tgt_lng < -20 else 11.4), 1)
        waypoints.append(
            (last_ttl, target_ip, target_domain or tgt_org, final_rtt, tgt_asn, tgt_org, tgt_city, tgt_country, tgt_cc, tgt_lat, tgt_lng, False)
        )

        prev_lat, prev_lng, prev_rtt = home.lat, home.lng, 0.0
        for wp in waypoints:
            await asyncio.sleep(0.32)
            ttl, ip, host, rtt, asn, org, city, country, cc, lat, lng, is_priv = wp
            if not ip:
                hop = TracerouteHop(ttl=ttl, is_timeout=True)
            else:
                dist = haversine_km(prev_lat, prev_lng, lat, lng) if (lat is not None and lng is not None) else None
                delta = round(max(0.0, rtt - prev_rtt), 1) if rtt is not None else None
                hop = TracerouteHop(
                    ttl=ttl,
                    ip=ip,
                    hostname=host,
                    rtt_ms=rtt,
                    asn=asn,
                    org_name=org,
                    city=city,
                    country=country,
                    country_code=cc,
                    lat=lat,
                    lng=lng,
                    is_timeout=False,
                    is_private=is_priv,
                    latency_delta_ms=delta,
                    distance_km=dist,
                )
                if lat is not None and lng is not None:
                    prev_lat, prev_lng = lat, lng
                if rtt is not None:
                    prev_rtt = rtt

            trace.hops.append(hop)
            await on_update(trace, hop)

        trace.status = "completed"
        trace.completed_at = time.time()
        await on_update(trace, None)
        return trace


async def seed_demo_replay_session(db, home: HomeLocation) -> None:
    """Create a rich 24-frame pre-recorded sample session in SQLite on first run."""
    if await db.has_demo_session():
        return

    sim = DemoTrafficSimulator()
    base_ts = time.time() - 90.0
    sess = await db.create_session(
        name="Sample Demo — Chrome, Discord, Spotify & Trackers",
        home=home,
        is_demo=True,
        started_at=base_ts,
    )
    for i in range(24):
        ts = base_ts + i * 2.5
        flows, _, _ = sim.step(ts, home)
        await db.append_snapshot(sess.id, flows, timestamp=ts)
    await db.finish_session(sess.id)
