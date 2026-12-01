"""Domain & ASN Classification Engine: Normal, CDN, or Tracker (Disconnect.me)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from backend.config import TRACKERS_DIR
from backend.models import CategoryType

# Categories from Disconnect.me considered trackers/ads/telemetry
TRACKER_CATEGORIES = {
    "Advertising",
    "Analytics",
    "Fingerprinting",
    "FingerprintingInvasive",
    "FingerprintingGeneral",
    "Cryptomining",
    "Social",
}

# Always-available core tracker rules (augments Disconnect.me JSON)
BUILTIN_TRACKERS: dict[str, tuple[str, str]] = {
    "doubleclick.net": ("Advertising", "Google"),
    "googlesyndication.com": ("Advertising", "Google"),
    "googleadservices.com": ("Advertising", "Google"),
    "google-analytics.com": ("Analytics", "Google"),
    "googletagmanager.com": ("Analytics", "Google"),
    "adservice.google.com": ("Advertising", "Google"),
    "pagead2.googlesyndication.com": ("Advertising", "Google"),
    "scorecardresearch.com": ("Analytics", "comScore"),
    "taboola.com": ("Advertising", "Taboola"),
    "outbrain.com": ("Advertising", "Outbrain"),
    "criteo.com": ("Advertising", "Criteo"),
    "criteo.net": ("Advertising", "Criteo"),
    "adnxs.com": ("Advertising", "Xandr"),
    "adsrvr.org": ("Advertising", "The Trade Desk"),
    "pubmatic.com": ("Advertising", "PubMatic"),
    "rubiconproject.com": ("Advertising", "Magnite"),
    "openx.net": ("Advertising", "OpenX"),
    "amazon-adsystem.com": ("Advertising", "Amazon"),
    "hotjar.com": ("Analytics", "Hotjar"),
    "mixpanel.com": ("Analytics", "Mixpanel"),
    "segment.io": ("Analytics", "Twilio Segment"),
    "segment.com": ("Analytics", "Twilio Segment"),
    "amplitude.com": ("Analytics", "Amplitude"),
    "clarity.ms": ("Analytics", "Microsoft"),
    "events.data.microsoft.com": ("Analytics", "Microsoft Telemetry"),
    "vortex.data.microsoft.com": ("Analytics", "Microsoft Telemetry"),
    "telemetry.microsoft.com": ("Analytics", "Microsoft Telemetry"),
    "omtrdc.net": ("Analytics", "Adobe"),
    "demdex.net": ("Advertising", "Adobe Audience"),
    "connect.facebook.net": ("Social", "Meta"),
    "pixel.facebook.com": ("Advertising", "Meta"),
    "analytics.tiktok.com": ("Analytics", "ByteDance"),
    "ads.tiktok.com": ("Advertising", "ByteDance"),
    "sentry.io": ("Analytics", "Sentry"),
    "appsflyer.com": ("Analytics", "AppsFlyer"),
    "adjust.com": ("Analytics", "Adjust"),
    "branch.io": ("Analytics", "Branch"),
    "quantserve.com": ("Advertising", "Quantcast"),
    "newrelic.com": ("Analytics", "New Relic"),
    "nr-data.net": ("Analytics", "New Relic"),
    "datadoghq.com": ("Analytics", "Datadog"),
    "hs-analytics.net": ("Analytics", "HubSpot"),
    "hsadspixel.net": ("Advertising", "HubSpot"),
    "hs-scripts.com": ("Analytics", "HubSpot"),
    "hscollectedforms.net": ("Analytics", "HubSpot"),
    "bing.com": ("Normal", ""),
    "bat.bing.com": ("Advertising", "Microsoft Ads"),
}

# Known CDN domain suffixes
CDN_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "cloudfront.net",
    "akamaihd.net",
    "akamaiedge.net",
    "akamaitechnologies.com",
    "akamai.net",
    "edgesuite.net",
    "edgekey.net",
    "fastly.net",
    "fastlylb.net",
    "cloudflare.net",
    "cloudflare.com",
    "cloudflare-dns.com",
    "cdn.cloudflare.net",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "gstatic.com",
    "ggpht.com",
    "ytimg.com",
    "googlevideo.com",
    "fbcdn.net",
    "cdninstagram.com",
    "twimg.com",
    "azureedge.net",
    "msecnd.net",
    "trafficmanager.net",
    "edgecastcdn.net",
    "b-cdn.net",
    "stackpathcdn.com",
    "llnwd.net",
    "veracdn.com",
    "nflxvideo.net",
    "nflximg.net",
    "scdn.co",
    "spotifycdn.com",
    "discord.gg",
    "discordapp.net",
    "githubusercontent.com",
    "githubassets.com",
    "vercel-dns.com",
    "netlify.app",
    "alicdn.com",
    "hwcdn.net",
)

# Pure CDN/Edge Autonomous System keywords & ASNs
CDN_ASNS: set[int] = {
    13335,  # Cloudflare
    20940,  # Akamai
    16625,  # Akamai
    54113,  # Fastly
    15133,  # Edgio / Edgecast
    22822,  # Limelight / Edgio
    33438,  # StackPath / Highwinds
    209242, # Cloudflare London
}

CDN_ORG_KEYWORDS: tuple[str, ...] = (
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "edgecast",
    "limelight",
    "edgio",
    "bunnyway",
    "stackpath",
    "incapsula",
    "imperva",
    "cdn77",
)


@dataclass(frozen=True)
class ClassificationResult:
    category: CategoryType
    tracker_group: str = ""
    tracker_owner: str = ""


class TrafficClassifier:
    """Fast suffix-matching classifier powered by Disconnect.me + CDN intelligence."""

    def __init__(self, trackers_dir: Path = TRACKERS_DIR) -> None:
        self.trackers_dir = trackers_dir
        self._tracker_map: dict[str, tuple[str, str]] = {}
        self.loaded_from_file = False
        self._load()

    def _load(self) -> None:
        # Seed built-in trackers first
        for dom, (grp, owner) in BUILTIN_TRACKERS.items():
            if grp != "Normal":
                self._tracker_map[dom.lower()] = (grp, owner)

        json_path = self.trackers_dir / "disconnect_services.json"
        if json_path.exists():
            try:
                raw = json.loads(json_path.read_text(encoding="utf-8"))
                categories = raw.get("categories", {})
                for cat_name, entities in categories.items():
                    if cat_name not in TRACKER_CATEGORIES:
                        continue
                    norm_cat = "Fingerprinting" if "Fingerprinting" in cat_name else cat_name
                    for entity_obj in entities:
                        if not isinstance(entity_obj, dict):
                            continue
                        for owner_name, url_map in entity_obj.items():
                            if not isinstance(url_map, dict):
                                continue
                            for _site_url, domains in url_map.items():
                                if isinstance(domains, list):
                                    for d in domains:
                                        if isinstance(d, str) and "." in d:
                                            clean = d.strip().lower().lstrip(".")
                                            # Don't over-flag top-level google.com / youtube.com / github.com
                                            if clean in {
                                                "google.com", "youtube.com", "gmail.com",
                                                "microsoft.com", "apple.com", "amazon.com",
                                                "facebook.com", "instagram.com", "whatsapp.com",
                                                "whatsapp.net", "twitter.com", "x.com",
                                                "linkedin.com", "reddit.com", "discord.com",
                                                "spotify.com", "github.com", "cloudflare.com",
                                            }:
                                                continue
                                            self._tracker_map.setdefault(clean, (norm_cat, owner_name))
                self.loaded_from_file = True
            except Exception:
                pass

    @property
    def domain_count(self) -> int:
        return len(self._tracker_map)

    def _match_tracker_domain(self, domain: str) -> tuple[str, str] | None:
        d = domain.strip().lower().rstrip(".")
        if not d:
            return None
        parts = d.split(".")
        # Walk from full domain up to eTLD+1 (e.g. a.b.doubleclick.net -> b.doubleclick.net -> doubleclick.net)
        for i in range(max(0, len(parts) - 1)):
            candidate = ".".join(parts[i:])
            hit = self._tracker_map.get(candidate)
            if hit:
                return hit
        return None

    def _is_cdn_domain(self, domain: str) -> bool:
        d = domain.strip().lower().rstrip(".")
        if not d:
            return False
        if d.startswith(("cdn.", "cdn-", "static.", "edge.", "assets.", "media.")):
            return True
        for suffix in CDN_DOMAIN_SUFFIXES:
            if d == suffix or d.endswith("." + suffix):
                return True
        return False

    def classify(
        self,
        domain: str = "",
        cname_chain: list[str] | None = None,
        asn: int = 0,
        org_name: str = "",
    ) -> ClassificationResult:
        candidates = []
        if domain:
            candidates.append(domain)
        if cname_chain:
            candidates.extend(cname_chain)

        # 1. Tracker check (highest priority — catches CNAME cloaking too!)
        for dom in candidates:
            hit = self._match_tracker_domain(dom)
            if hit:
                return ClassificationResult(
                    category="tracker",
                    tracker_group=hit[0],
                    tracker_owner=hit[1],
                )

        # 2. CDN check (by domain or CDN ASN/Org)
        for dom in candidates:
            if self._is_cdn_domain(dom):
                return ClassificationResult(category="cdn")

        if asn in CDN_ASNS:
            return ClassificationResult(category="cdn")

        org_lower = (org_name or "").lower()
        if org_lower and any(kw in org_lower for kw in CDN_ORG_KEYWORDS):
            return ClassificationResult(category="cdn")

        # 3. Normal website / service
        return ClassificationResult(category="normal")
