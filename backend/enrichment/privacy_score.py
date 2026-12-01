"""Transparent Website & Application Privacy Scoring Engine (A+ to F, 0-100)."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from backend.models import (
    AppPrivacySummary,
    ConnectionFlow,
    PrivacyReport,
    SitePrivacySummary,
)

SEVERITY_WEIGHTS: dict[str, float] = {
    "Fingerprinting": 1.6,
    "Cryptomining": 2.0,
    "Advertising": 1.3,
    "Analytics": 0.9,
    "Social": 1.0,
}


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 72:
        return "B"
    if score >= 62:
        return "C+"
    if score >= 52:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _root_site(domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    if not d:
        return ""
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    # Preserve common two-part TLDs like co.uk, com.pk
    if parts[-2] in {"co", "com", "org", "net", "edu", "gov"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def compute_privacy_report(flows: Iterable[ConnectionFlow]) -> PrivacyReport:
    flow_list = list(flows)
    if not flow_list:
        return PrivacyReport()

    total = len(flow_list)
    normal_total = sum(1 for f in flow_list if f.category == "normal")
    cdn_total = sum(1 for f in flow_list if f.category == "cdn")
    tracker_total = sum(1 for f in flow_list if f.category == "tracker")
    unencrypted_total = sum(
        1 for f in flow_list if not f.is_encrypted and f.remote_port not in (53, 123)
    )

    # Group per app
    by_app: dict[str, list[ConnectionFlow]] = defaultdict(list)
    for f in flow_list:
        by_app[f.app_name].append(f)

    app_summaries: list[AppPrivacySummary] = []
    for app_name, app_flows in by_app.items():
        active_cnt = sum(1 for f in app_flows if f.is_active)
        norm_cnt = sum(1 for f in app_flows if f.category == "normal")
        cdn_cnt = sum(1 for f in app_flows if f.category == "cdn")
        trk_flows = [f for f in app_flows if f.category == "tracker"]
        trk_cnt = len(trk_flows)
        unenc_cnt = sum(
            1 for f in app_flows if not f.is_encrypted and f.remote_port not in (53, 123)
        )

        trk_cats: dict[str, int] = defaultdict(int)
        weighted_hits = 0.0
        unique_trk_domains: set[str] = set()
        for tf in trk_flows:
            grp = tf.tracker_group or "Advertising"
            trk_cats[grp] += 1
            weighted_hits += SEVERITY_WEIGHTS.get(grp, 1.0)
            unique_trk_domains.add(tf.domain or tf.remote_ip)

        ratio_penalty = min(50.0, (weighted_hits / max(1, len(app_flows))) * 75.0)
        volume_penalty = min(35.0, len(unique_trk_domains) * 4.5)
        unenc_penalty = min(15.0, unenc_cnt * 4.0)
        score = max(5, min(100, int(round(100.0 - ratio_penalty - volume_penalty - unenc_penalty))))

        unique_domains = sorted({f.domain for f in app_flows if f.domain})
        countries = sorted({f.country for f in app_flows if f.country and f.country != "Unknown"})

        app_summaries.append(
            AppPrivacySummary(
                app_name=app_name,
                process_name=app_flows[0].process_name,
                exe_path=app_flows[0].exe_path,
                active_flows=active_cnt,
                total_flows=len(app_flows),
                unique_domains=unique_domains[:30],
                countries=countries,
                normal_count=norm_cnt,
                cdn_count=cdn_cnt,
                tracker_count=trk_cnt,
                tracker_categories=dict(trk_cats),
                unencrypted_count=unenc_cnt,
                bytes_sent=sum(f.bytes_sent for f in app_flows),
                bytes_recv=sum(f.bytes_recv for f in app_flows),
                privacy_score=score,
                privacy_grade=score_to_grade(score),
            )
        )

    app_summaries.sort(key=lambda a: (a.active_flows, a.tracker_count, a.total_flows), reverse=True)

    # Group per root website / service
    by_site: dict[str, list[ConnectionFlow]] = defaultdict(list)
    for f in flow_list:
        site = _root_site(f.domain) if f.domain else (f.org_name or f.remote_ip)
        by_site[site].append(f)

    # Correlate tracker domains seen on the same app within 15 seconds of a normal website
    app_tracker_windows: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for f in flow_list:
        if f.category == "tracker":
            app_tracker_windows[f.app_name].append((f.last_seen, f.domain or f.remote_ip))

    site_summaries: list[SitePrivacySummary] = []
    for site, s_flows in by_site.items():
        cat = "tracker" if any(f.category == "tracker" for f in s_flows) else (
            "cdn" if all(f.category == "cdn" for f in s_flows) else "normal"
        )
        apps = sorted({f.app_name for f in s_flows})
        countries = sorted({f.country for f in s_flows if f.country and f.country != "Unknown"})
        enc_ratio = sum(1 for f in s_flows if f.is_encrypted) / max(1, len(s_flows))

        correlated_trackers: set[str] = set()
        if cat == "tracker":
            for f in s_flows:
                correlated_trackers.add(f.domain or f.remote_ip)
            site_score = max(12, 42 - len(correlated_trackers) * 8)
        else:
            for f in s_flows:
                for ts, tdom in app_tracker_windows.get(f.app_name, []):
                    if abs(ts - f.last_seen) <= 15.0:
                        correlated_trackers.add(tdom)
            site_score = max(
                15,
                min(
                    100,
                    int(round(100 - len(correlated_trackers) * 7 - (1.0 - enc_ratio) * 18)),
                ),
            )

        site_summaries.append(
            SitePrivacySummary(
                site=site,
                category=cat,
                tracker_count=len(correlated_trackers),
                tracker_domains=sorted(correlated_trackers)[:12],
                apps=apps,
                countries=countries,
                encrypted_ratio=round(enc_ratio, 2),
                privacy_score=site_score,
                privacy_grade=score_to_grade(site_score),
            )
        )

    site_summaries.sort(key=lambda s: (s.category == "tracker", s.tracker_count, -s.privacy_score), reverse=True)

    # Overall session score
    unique_all_trackers = {f.domain or f.remote_ip for f in flow_list if f.category == "tracker"}
    overall_ratio_pen = min(45.0, (tracker_total / max(1, total)) * 85.0)
    overall_vol_pen = min(35.0, len(unique_all_trackers) * 3.0)
    overall_unenc_pen = min(15.0, unencrypted_total * 2.5)
    overall_score = max(5, min(100, int(round(100.0 - overall_ratio_pen - overall_vol_pen - overall_unenc_pen))))

    return PrivacyReport(
        overall_score=overall_score,
        overall_grade=score_to_grade(overall_score),
        total_flows=total,
        normal_flows=normal_total,
        cdn_flows=cdn_total,
        tracker_flows=tracker_total,
        unencrypted_flows=unencrypted_total,
        apps=app_summaries[:40],
        sites=site_summaries[:50],
    )
