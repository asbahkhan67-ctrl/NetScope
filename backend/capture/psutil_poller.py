"""Cross-platform OSI Layer 3-4 socket & process poller powered by psutil."""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass
from typing import Optional

import psutil

_VPN_ADAPTER_TOKENS: tuple[str, ...] = (
    "cloudflarewarp",
    "cloudflare warp",
    "wireguard",
    "wintun",
    "tailscale",
    "openvpn",
    "nordlynx",
    "proton",
    "mullvad",
    "zerotier",
    "tun0",
    "tun1",
    "utun",
    "wg0",
    "wg1",
    "ppp0",
    "vpn",
)

_SELF_PID_CACHE: tuple[set[int], float] = ({os.getpid()}, 0.0)


def get_self_pid_tree(force: bool = False) -> set[int]:
    """
    Return NetScope's own PID plus all live descendant child PIDs (e.g., pywebview WebView2
    `msedgewebview2.exe` / Linux WebKit renderers) so NetScope never self-tracks its own
    map-tile downloads or probes. Cached for 3 seconds.
    """
    global _SELF_PID_CACHE
    now = time.time()
    cached_pids, cached_ts = _SELF_PID_CACHE
    if not force and (now - cached_ts) < 3.0:
        return cached_pids
    self_pid = os.getpid()
    pids: set[int] = {self_pid}
    try:
        proc = psutil.Process(self_pid)
        for child in proc.children(recursive=True):
            if child.pid > 0:
                pids.add(int(child.pid))
    except Exception:
        pass
    _SELF_PID_CACHE = (pids, now)
    return pids


def detect_vpn_interface() -> tuple[bool, str]:
    """Detect whether an active VPN / WARP / WireGuard / TUN network adapter is currently up."""
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface, st in stats.items():
            if not st.isup:
                continue
            low = iface.lower()
            if any(tok in low for tok in _VPN_ADAPTER_TOKENS):
                # Require at least one non-link-local IPv4 or IPv6 address on the VPN interface
                if_addrs = addrs.get(iface) or []
                has_ip = any(
                    a.family in (socket.AF_INET, socket.AF_INET6)
                    and a.address
                    and not a.address.startswith(("127.", "::1", "fe80:"))
                    for a in if_addrs
                )
                if has_ip:
                    return (True, iface)
    except Exception:
        pass
    return (False, "")

FRIENDLY_APP_NAMES: dict[str, str] = {
    "chrome": "Google Chrome",
    "msedge": "Microsoft Edge",
    "firefox": "Mozilla Firefox",
    "brave": "Brave Browser",
    "opera": "Opera",
    "vivaldi": "Vivaldi",
    "discord": "Discord",
    "spotify": "Spotify",
    "whatsapp": "WhatsApp",
    "telegram": "Telegram",
    "slack": "Slack",
    "teams": "Microsoft Teams",
    "ms-teams": "Microsoft Teams",
    "zoom": "Zoom",
    "chatgpt": "ChatGPT",
    "openai": "ChatGPT",
    "claude": "Claude",
    "perplexity": "Perplexity",
    "notion": "Notion",
    "figma": "Figma",
    "rustdesk": "RustDesk",
    "code": "VS Code",
    "cursor": "Cursor",
    "antigravity": "Antigravity",
    "language_server_windows_x64": "Antigravity AI",
    "language_server": "Language Server",
    "msmpeng": "Windows Defender",
    "mpdefendercoreservice": "Windows Defender",
    "lockapp": "Windows Lock Screen",
    "widgets": "Windows Widgets",
    "widgetservice": "Windows Widgets",
    "phoneexperiencehost": "Phone Link",
    "msedgewebview2": "Edge WebView (System)",
    "mousocoreworker": "Windows Update",
    "usoclient": "Windows Update",
    "tiworker": "Windows Update",
    "trustedinstaller": "Windows Update",
    "backgroundtaskhost": "Windows Background",
    "runtimebroker": "Windows System",
    "smartscreen": "Windows Security",
    "warp-svc": "Cloudflare WARP",
    "cloudflare warp": "Cloudflare WARP",
    "python": "Python",
    "python3": "Python",
    "node": "Node.js",
    "svchost": "Windows System",
    "system": "OS Kernel",
    "searchhost": "Windows Search",
    "onedrive": "OneDrive",
    "dropbox": "Dropbox",
    "steam": "Steam",
    "steamwebhelper": "Steam",
    "epicgameslauncher": "Epic Games",
    "league of legends": "League of Legends",
    "leagueclient": "League of Legends",
    "leagueclientux": "League of Legends",
    "leagueclientuxrender": "League of Legends",
    "riotclientservices": "Riot Client",
    "riotclientux": "Riot Client",
    "valorant": "VALORANT",
    "valorant-win64-shipping": "VALORANT",
    "cs2": "Counter-Strike 2",
    "fortniteclient-win64-shipping": "Fortnite",
    "tslgame": "PUBG",
    "r5apex": "Apex Legends",
    "cod": "Call of Duty",
    "robloxplayerbeta": "Roblox",
    "javaw": "Minecraft / Java",
    "battle.net": "Battle.net",
    "eadesktop": "EA App",
    "rok": "Rise of Kingdoms",
    "riseofkingdoms": "Rise of Kingdoms",
    "rise of kingdoms": "Rise of Kingdoms",
    "mass": "Rise of Kingdoms",
    "lilithlauncher": "Rise of Kingdoms",
    "hd-player": "BlueStacks",
    "bluestacks": "BlueStacks",
    "dnplayer": "LDPlayer",
    "androidemulator": "GameLoop",
    "genshinimpact": "Genshin Impact",
    "dota2": "Dota 2",
    "overwatch": "Overwatch 2",
    "rocketleague": "Rocket League",
    "curl": "cURL",
    "wget": "Wget",
    "git": "Git",
    "ssh": "OpenSSH",
    "docker": "Docker",
    "com.docker.backend": "Docker",
    "qbittorrent": "qBittorrent",
    "vlc": "VLC Media Player",
    "obs64": "OBS Studio",
}

PORT_PROTOCOL_MAP: dict[tuple[int, str], tuple[str, bool]] = {
    (443, "TCP"): ("HTTPS / TLS", True),
    (443, "UDP"): ("QUIC / HTTP3", True),
    (80, "TCP"): ("HTTP", False),
    (8080, "TCP"): ("HTTP-Alt", False),
    (8443, "TCP"): ("HTTPS-Alt", True),
    (53, "UDP"): ("DNS", False),
    (53, "TCP"): ("DNS-TCP", False),
    (853, "TCP"): ("DNS-over-TLS", True),
    (22, "TCP"): ("SSH", True),
    (21, "TCP"): ("FTP", False),
    (25, "TCP"): ("SMTP", False),
    (465, "TCP"): ("SMTPS", True),
    (587, "TCP"): ("SMTP-TLS", True),
    (993, "TCP"): ("IMAPS", True),
    (995, "TCP"): ("POP3S", True),
    (123, "UDP"): ("NTP", False),
    (3478, "UDP"): ("STUN / WebRTC", True),
    (3479, "UDP"): ("STUN / WebRTC", True),
    (19302, "UDP"): ("WebRTC", True),
    (5222, "TCP"): ("XMPP / Chat", True),
    (5228, "TCP"): ("Google Push", True),
    (5223, "TCP"): ("Apple Push", True),
    (6697, "TCP"): ("IRC-TLS", True),
    (1194, "UDP"): ("OpenVPN", True),
    (51820, "UDP"): ("WireGuard", True),
    (3389, "TCP"): ("RDP", True),
}


@dataclass
class RawSocketSample:
    flow_id: str
    pid: int
    process_name: str
    app_name: str
    app_category: str
    exe_path: str
    protocol: str
    app_protocol: str
    is_encrypted: bool
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    pids: tuple[int, ...] = ()
    local_ports: tuple[int, ...] = ()


BROWSER_APPS = {
    "google chrome", "microsoft edge", "mozilla firefox", "brave browser",
    "opera", "vivaldi", "arc", "chromium", "safari", "tor browser", "zen",
}
GAME_APPS = {
    "league of legends", "riot client", "valorant", "rise of kingdoms",
    "steam", "epic games", "counter-strike 2", "fortnite", "pubg",
    "apex legends", "call of duty", "roblox", "minecraft / java",
    "battle.net", "ea app", "dota 2", "genshin impact", "overwatch 2",
    "rocket league", "bluestacks", "ldplayer", "gameloop", "udp game / media",
}
GAME_PATH_HINTS = (
    "\\steam\\", "/steam/", "steamapps", "\\riot games\\", "\\epic games\\",
    "\\rise of kingdoms\\", "\\lilith", "\\ubisoft\\", "\\ea games\\",
    "\\electronic arts\\", "\\battle.net\\", "\\xboxgames\\", "\\gog galaxy\\",
    "\\bluestacks", "\\gameloop", "\\ldplayer", "\\games\\", "/games/",
)
COMM_APPS = {
    "discord", "whatsapp", "telegram", "slack", "microsoft teams", "zoom",
    "skype", "signal", "viber", "messenger", "chatgpt", "claude", "perplexity",
}
MEDIA_APPS = {
    "spotify", "vlc media player", "obs studio", "itunes", "netflix",
    "twitch", "qbittorrent", "stremio",
}
DEV_APPS = {
    "vs code", "cursor", "antigravity", "antigravity ai", "language server",
    "python", "node.js", "git", "openssh", "docker", "curl", "wget",
    "postman", "powershell", "pwsh", "windows terminal", "jetbrains",
    "pycharm", "intellij", "webstorm", "goland", "android studio",
}
SYSTEM_APPS = {
    "windows system", "os kernel", "windows defender", "windows search",
    "windows lock screen", "windows widgets", "windows update",
    "windows background", "windows security", "phone link",
    "edge webview (system)", "onedrive", "dropbox", "cloudflare warp",
    "system process", "system", "searchhost", "msedgewebview2", "svchost",
    "wuauclt", "tiworker", "backgroundtaskhost", "runtimebroker",
    "smartscreen", "nvcontainer", "razer", "armourycrate", "icue",
    "lockapp", "mpdefendercoreservice",
}


def classify_app_category(app_name: str, process_name: str = "", exe_path: str = "") -> str:
    """Universally classify any desktop process into Games, Browsers, Communication, Media, Developer, System, or Other."""
    app_low = (app_name or "").strip().lower()
    proc_low = (process_name or "").strip().lower().removesuffix(".exe")
    path_low = (exe_path or "").strip().lower()

    if app_low in BROWSER_APPS or any(k in proc_low for k in ("chrome", "msedge", "firefox", "brave", "opera", "vivaldi")):
        if "webview" in proc_low or "webview" in app_low:
            return "System"
        return "Browsers"
    if app_low in GAME_APPS or any(h in path_low for h in GAME_PATH_HINTS):
        return "Games"
    if any(k in proc_low for k in ("league", "riot", "valorant", "rok", "lilith", "unreal", "unityplayer", "easyanticheat", "vanguard", "vgtray")):
        return "Games"
    if app_low in COMM_APPS or any(k in proc_low for k in ("discord", "whatsapp", "telegram", "zoom", "teams", "slack", "chatgpt", "claude")):
        return "Communication"
    if app_low in MEDIA_APPS or any(k in proc_low for k in ("spotify", "vlc", "obs", "torrent")):
        return "Media"
    if app_low in DEV_APPS or any(k in proc_low for k in ("code", "cursor", "antigravity", "language_server", "python", "node", "git", "docker", "ssh", "java", "cargo", "rustc", "go")):
        return "Developer"
    if (
        app_low in SYSTEM_APPS
        or "\\windows\\system32" in path_low
        or "\\windows\\syswow64" in path_low
        or "\\windows\\systemapps\\" in path_low
        or "\\windowsapps\\" in path_low
        or "\\programdata\\microsoft\\windows defender" in path_low
        or proc_low in ("svchost", "system", "lsass", "services", "spoolsv", "msmpeng", "mpdefendercoreservice", "lockapp", "warp-svc", "openvpn", "wireguard")
    ):
        return "System"
    return "Other"


_SERVICE_DOMAIN_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"), "ChatGPT"),
    (("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com"), "YouTube"),
    (("claude.ai", "anthropic.com"), "Claude AI"),
    (("gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"), "Google Gemini"),
    (("github.com", "githubusercontent.com", "githubassets.com"), "GitHub"),
    (("leagueoflegends.com", "riotgames.com", "riotcdn.net"), "League of Legends"),
    (("lilith.com", "lilithgames.com", "lilithcdn.com"), "Rise of Kingdoms"),
    (("whatsapp.com", "whatsapp.net"), "WhatsApp"),
    (("instagram.com", "cdninstagram.com"), "Instagram"),
    (("facebook.com", "fbcdn.net"), "Facebook"),
    (("discord.com", "discordapp.com", "discordapp.net", "discord.gg"), "Discord"),
    (("netflix.com", "nflxvideo.net", "nflximg.net", "netflix.net"), "Netflix"),
    (("spotify.com", "scdn.co", "spotifycdn.com"), "Spotify"),
    (("wikipedia.org", "wikimedia.org"), "Wikipedia"),
    (("reddit.com", "redd.it", "redditmedia.com"), "Reddit"),
    (("tiktok.com", "tiktokcdn.com", "tiktokv.com"), "TikTok"),
    (("twitch.tv", "ttvnw.net"), "Twitch"),
    (("steampowered.com", "steamstatic.com", "steamcommunity.com"), "Steam"),
    (("twitter.com", "x.com", "twimg.com"), "X / Twitter"),
    (("linkedin.com", "licdn.com"), "LinkedIn"),
    (("zoom.us",), "Zoom"),
    (("telegram.org", "t.me"), "Telegram"),
    (("bbc.com", "bbc.co.uk"), "BBC"),
    (("yandex.ru",), "Yandex"),
    (("baidu.com",), "Baidu"),
    (("apple.com", "icloud.com", "mzstatic.com"), "Apple"),
    (("amazon.com", "amazonaws.com", "cloudfront.net"), "Amazon / AWS"),
    (("outlook.com", "live.com", "office.com", "office365.com", "microsoft.com", "bing.com", "msn.com", "windows.com", "azureedge.net"), "Microsoft"),
    (("google.com", "googleapis.com", "gstatic.com", "1e100.net", "googleusercontent.com"), "Google"),
    (("cloudflare.com", "cloudflareclient.com", "cloudflare.net"), "Cloudflare"),
)


def infer_service_name(
    domain: str = "",
    cname_chain: list[str] | None = None,
    org_name: str = "",
    app_name: str = "",
) -> str:
    """Return a clean human-readable service name (e.g. 'ChatGPT', 'YouTube', 'GitHub') for a connection."""
    candidates: list[str] = []
    if domain:
        candidates.append(domain.lower().strip("."))
    if cname_chain:
        candidates.extend(c.lower().strip(".") for c in cname_chain if c)

    for cand in candidates:
        for suffixes, label in _SERVICE_DOMAIN_RULES:
            for suf in suffixes:
                if cand == suf or cand.endswith("." + suf):
                    return label

    org_low = (org_name or "").lower()
    if "openai" in org_low:
        return "ChatGPT"
    if "anthropic" in org_low:
        return "Claude AI"
    if "riot games" in org_low:
        return "Riot Games"
    if "valve" in org_low:
        return "Steam"
    if "netflix" in org_low:
        return "Netflix"
    if "facebook" in org_low or "meta platforms" in org_low:
        return "Meta"
    if "google" in org_low:
        return "Google"
    if "microsoft" in org_low:
        return "Microsoft"
    if "amazon" in org_low:
        return "Amazon / AWS"
    if "cloudflare" in org_low:
        return "Cloudflare"
    if "fastly" in org_low:
        return "Fastly CDN"
    if "akamai" in org_low:
        return "Akamai CDN"
    if "apple" in org_low:
        return "Apple"

    if domain:
        parts = domain.lower().strip(".").split(".")
        if len(parts) >= 2:
            root = parts[-2]
            if len(root) > 2:
                return root.title()
    return ""


def infer_connection_role(
    app_category: str,
    traffic_category: str,
    protocol: str,
    remote_port: int,
    app_protocol: str,
    domain: str = "",
    app_name: str = "",
) -> str:
    """Return a clear plain-English purpose label for any network connection."""
    dom_low = (domain or "").lower()
    app_low = (app_name or "").lower()

    if traffic_category == "tracker":
        return "Ad / Telemetry Tracker"
    if remote_port in (53, 853) or "dns" in app_protocol.lower():
        return "DNS Lookup"
    if remote_port == 123:
        return "Clock Sync (NTP)"
    if "warp" in app_low or remote_port in (1194, 51820, 2408):
        return "VPN / Encrypted Tunnel"
    if app_category == "Games":
        if protocol == "UDP" and remote_port != 443:
            return "Live Game Match (UDP)"
        if any(k in dom_low for k in ("auth", "login", "account", "entitlement", "clientconfig", "store", "patch", "update")):
            return "Game Auth / Lobby"
        if traffic_category == "cdn":
            return "Game Patch / CDN"
        if remote_port not in (80, 443):
            return "Game Server (TCP)"
        return "Game Lobby / API"
    if app_category == "Communication":
        if protocol == "UDP" and remote_port != 443:
            return "Voice / Video Call"
        return "Messaging / Chat"
    if app_category == "Media":
        return "Audio / Video Stream"
    if app_category == "System":
        if any(k in dom_low for k in ("update", "windowsupdate", "defender", "smartscreen")):
            return "OS Update / Security"
        return "OS Background Service"
    if traffic_category == "cdn":
        return "CDN / Media Delivery"
    if app_category == "Developer":
        return "API / Dev Tooling"
    if app_category == "Browsers":
        return "Web Browsing (HTTPS)" if remote_port == 443 else "Web Connection"
    return f"{app_protocol} Traffic"


def normalize_app_name(process_name: str) -> str:
    if not process_name:
        return "System"
    base = process_name.strip()
    if base.lower().endswith(".exe"):
        base = base[:-4]
    low = base.lower()
    if low in FRIENDLY_APP_NAMES:
        return FRIENDLY_APP_NAMES[low]
    if "chrome" in low:
        return "Google Chrome"
    if "msedge" in low:
        return "Microsoft Edge"
    if "firefox" in low:
        return "Mozilla Firefox"
    if "discord" in low:
        return "Discord"
    if "spotify" in low:
        return "Spotify"
    if "whatsapp" in low:
        return "WhatsApp"
    if "telegram" in low:
        return "Telegram"
    if "code" == low or "vscode" in low:
        return "VS Code"
    return base.replace("_", " ").replace("-", " ").title()


def infer_app_protocol(port: int, l4_proto: str) -> tuple[str, bool]:
    hit = PORT_PROTOCOL_MAP.get((port, l4_proto))
    if hit:
        return hit
    if l4_proto == "UDP" and 5000 <= port <= 5500:
        return ("Game UDP (Riot/LoL)", True)
    if l4_proto == "UDP" and 7000 <= port <= 8500:
        return ("Game UDP (Match)", True)
    if l4_proto == "UDP" and 27000 <= port <= 27200:
        return ("Game UDP (Valve/SDR)", True)
    if l4_proto == "UDP" and 50000 <= port <= 65535:
        return ("Voice / Media UDP", True)
    if port in (443, 8443, 9443):
        return ("TLS", True)
    if l4_proto == "TCP":
        return (f"TCP/{port}", port >= 443)
    return (f"UDP/{port}", True)


class PsutilPoller:
    """Polls active TCP/UDP sockets and maps PIDs to desktop applications."""

    def __init__(self) -> None:
        self._proc_cache: dict[int, tuple[str, str, str, float]] = {}
        self._pid_io_prev: dict[int, tuple[int, float]] = {}
        self._last_net_io = None
        self._last_io_time = 0.0
        self.last_system_bps_in = 0.0
        self.last_system_bps_out = 0.0
        self.last_io_inaccessible_pids: set[int] = set()

    def _resolve_process(self, pid: Optional[int]) -> tuple[str, str, str]:
        if not pid or pid <= 0:
            return ("System", "OS Kernel", "")

        now = time.time()
        cached = self._proc_cache.get(pid)
        if cached and (now - cached[3]) < 15.0:
            return cached[0], cached[1], cached[2]

        try:
            proc = psutil.Process(pid)
            pname = proc.name() or f"pid-{pid}"
            try:
                exe = proc.exe() or ""
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe = ""
            app = normalize_app_name(pname)
            self._proc_cache[pid] = (pname, app, exe, now)
            return pname, app, exe
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return (f"pid-{pid}", "System Process", "")

    def sample_system_bandwidth(self) -> tuple[float, float]:
        """Return (bps_in, bps_out) across host network interfaces."""
        now = time.time()
        try:
            io = psutil.net_io_counters()
            if self._last_net_io is not None and (now - self._last_io_time) > 0.05:
                dt = now - self._last_io_time
                din = max(0, io.bytes_recv - self._last_net_io.bytes_recv)
                dout = max(0, io.bytes_sent - self._last_net_io.bytes_sent)
                self.last_system_bps_in = din / dt
                self.last_system_bps_out = dout / dt
            self._last_net_io = io
            self._last_io_time = now
        except Exception:
            pass
        return self.last_system_bps_in, self.last_system_bps_out

    def sample_pid_io_deltas(self, pids: set[int]) -> dict[int, int]:
        """
        Return per-PID live OS I/O byte deltas (unprivileged on Windows & Linux) so Standard Mode
        attributes network throughput only to processes actually performing I/O rather than idle sockets.
        """
        now = time.time()
        deltas: dict[int, int] = {}
        inaccessible: set[int] = set()
        if len(self._pid_io_prev) > 512:
            cutoff = now - 30.0
            self._pid_io_prev = {k: v for k, v in self._pid_io_prev.items() if v[1] >= cutoff}

        for pid in pids:
            if pid <= 0:
                continue
            try:
                io = psutil.Process(pid).io_counters()
                total = int(
                    getattr(io, "read_bytes", 0)
                    + getattr(io, "write_bytes", 0)
                    + getattr(io, "other_bytes", 0)
                )
                prev = self._pid_io_prev.get(pid)
                self._pid_io_prev[pid] = (total, now)
                if prev is not None and (now - prev[1]) <= 5.0:
                    deltas[pid] = max(0, total - prev[0])
                else:
                    deltas[pid] = 0
            except (psutil.AccessDenied, PermissionError):
                deltas[pid] = 0
                inaccessible.add(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess, AttributeError, OSError):
                deltas[pid] = 0
        self.last_io_inaccessible_pids = inaccessible
        return deltas

    def resolve_pid(self, pid: int) -> tuple[str, str, str]:
        """Public helper to resolve a PID into (process_name, friendly_app_name, exe_path)."""
        return self._resolve_process(pid)

    def poll_udp_port_map(self) -> dict[int, tuple[int, str, str, str]]:
        """Map local bound UDP ports (even unconnected game sockets!) to (pid, process_name, app_name, exe_path)."""
        port_map: dict[int, tuple[int, str, str, str]] = {}
        try:
            conns = psutil.net_connections(kind="udp")
        except Exception:
            return port_map
        self_pids = get_self_pid_tree()
        for c in conns:
            if not c.laddr or not c.laddr.port:
                continue
            pid = int(c.pid or 0)
            if pid <= 0 or pid in self_pids:
                continue
            pname, app_name, exe_path = self._resolve_process(pid)
            port_map[c.laddr.port] = (pid, pname, app_name, exe_path)
        return port_map

    def poll_udp_hidden_count(self) -> int:
        """
        Count active non-loopback local UDP sockets whose remote endpoint is hidden by Windows'
        `GetExtendedUdpTable` API when Npcap is not active.
        """
        count = 0
        self_pids = get_self_pid_tree()
        try:
            conns = psutil.net_connections(kind="udp")
        except Exception:
            return 0
        for c in conns:
            if c.raddr:
                continue
            pid = int(c.pid or 0)
            if pid in self_pids:
                continue
            lip = (c.laddr.ip if c.laddr else "").split("%")[0].strip()
            lport = c.laddr.port if c.laddr else 0
            if lip in ("127.0.0.1", "::1") or lport in (137, 138, 1900, 5353, 5355):
                continue
            count += 1
        return count

    def poll(self) -> list[RawSocketSample]:
        """Collect all active TCP/UDP sockets that have a remote endpoint."""
        samples: list[RawSocketSample] = []
        by_flow_id: dict[str, RawSocketSample] = {}
        pids_by_flow: dict[str, set[int]] = {}
        lports_by_flow: dict[str, set[int]] = {}

        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            # Fallback on restricted environments: iterate user-accessible processes
            conns = []
            for proc in psutil.process_iter(["pid"]):
                try:
                    for c in proc.net_connections(kind="inet"):
                        conns.append(c)
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                    continue
        except Exception:
            return samples

        # Clean stale proc cache entries periodically
        if len(self._proc_cache) > 512:
            cutoff = time.time() - 60.0
            self._proc_cache = {k: v for k, v in self._proc_cache.items() if v[3] >= cutoff}

        self_pids = get_self_pid_tree()
        for c in conns:
            if not c.raddr:
                continue
            remote_ip = c.raddr.ip
            remote_port = c.raddr.port
            if not remote_ip:
                continue

            # Normalize IPv4-mapped IPv6 addresses like ::ffff:142.250.1.1
            if remote_ip.startswith("::ffff:"):
                remote_ip = remote_ip[7:]

            local_ip = c.laddr.ip if c.laddr else ""
            local_port = c.laddr.port if c.laddr else 0
            if local_ip.startswith("::ffff:"):
                local_ip = local_ip[7:]

            l4_proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            raw_status = str(c.status or "")
            if l4_proto == "UDP" and raw_status in ("", "NONE"):
                status = "ACTIVE"
            else:
                status = raw_status or "UNKNOWN"
            pid = int(c.pid or 0)
            if pid in self_pids:
                continue
            if status in ("LISTEN", "CLOSE") or (status == "TIME_WAIT" and pid == 0):
                continue

            pname, app_name, exe_path = self._resolve_process(pid)
            app_cat = classify_app_category(app_name, pname, exe_path)
            app_proto, is_enc = infer_app_protocol(remote_port, l4_proto)

            # Group multiple ephemeral local sockets from the same app to the same (remote_ip, remote_port, proto),
            # accumulating all PIDs and local ports for accurate per-process byte attribution!
            flow_id = f"{app_name}|{l4_proto}|{remote_ip}:{remote_port}"
            if flow_id in by_flow_id:
                if pid > 0:
                    pids_by_flow[flow_id].add(pid)
                if local_port > 0:
                    lports_by_flow[flow_id].add(local_port)
                continue

            pids_by_flow[flow_id] = {pid} if pid > 0 else set()
            lports_by_flow[flow_id] = {local_port} if local_port > 0 else set()
            sample = RawSocketSample(
                flow_id=flow_id,
                pid=pid,
                process_name=pname,
                app_name=app_name,
                app_category=app_cat,
                exe_path=exe_path,
                protocol=l4_proto,
                app_protocol=app_proto,
                is_encrypted=is_enc,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=status,
            )
            by_flow_id[flow_id] = sample
            samples.append(sample)

        for sample in samples:
            sample.pids = tuple(sorted(pids_by_flow.get(sample.flow_id, ())))
            sample.local_ports = tuple(sorted(lports_by_flow.get(sample.flow_id, ())))

        return samples
