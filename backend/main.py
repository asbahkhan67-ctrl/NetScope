"""
NetScope Desktop Application Entrypoint.
Runs the embedded FastAPI local server and opens:
  - Default: Native cross-platform desktop window via pywebview (Windows WebView2 / Linux WebKit)
  - --browser: Launches in the user's default web browser
  - --server-only: Headless server mode (for Vite dev server or remote debugging)

Fully compatible with PyInstaller windowed (--noconsole) executables.
"""

from __future__ import annotations

import argparse
import io
import socket
import sys
import threading
import time
import webbrowser

import httpx
import uvicorn

from backend.api.server import app as fastapi_app
from backend.config import DEFAULT_HOST, DEFAULT_PORT


def _ensure_safe_stdio() -> None:
    """Prevent crashes in windowed PyInstaller (--noconsole) builds where stdout/stderr are None."""
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()


def _wait_for_port_release(host: str, port: int, timeout: float = 5.0) -> bool:
    """Wait up to `timeout` seconds for a restarting parent process to release `host:port`."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return True
            except OSError:
                time.sleep(0.15)
    return False


def _find_available_port(host: str, preferred_port: int, wait_first: bool = False) -> int:
    if wait_first and _wait_for_port_release(host, preferred_port, timeout=5.0):
        return preferred_port
    for port in (preferred_port, *range(preferred_port + 1, preferred_port + 20)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return port
            except OSError:
                continue
    return preferred_port


def wait_for_server(url: str, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = httpx.get(f"{url}/api/status", timeout=1.0)
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def main() -> int:
    _ensure_safe_stdio()

    parser = argparse.ArgumentParser(description="NetScope — See Your Internet")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default 8765)")
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Open in default web browser instead of native desktop window",
    )
    parser.add_argument(
        "--server-only",
        action="store_true",
        help="Run only the FastAPI backend server",
    )
    parser.add_argument(
        "--wait-port",
        action="store_true",
        help="Wait briefly for the preferred port to be released by an elevating parent instance",
    )
    args = parser.parse_args()

    is_frozen = getattr(sys, "frozen", False)
    log_cfg = None if is_frozen else uvicorn.config.LOGGING_CONFIG

    if args.server_only:
        port = _find_available_port(args.host, args.port, wait_first=args.wait_port) if args.wait_port else args.port
        url = f"http://{args.host}:{port}"
        fastapi_app.state.active_host = args.host
        fastapi_app.state.active_port = port
        fastapi_app.state.launch_browser = False
        fastapi_app.state.launch_server_only = True
        server_config = uvicorn.Config(
            fastapi_app,
            host=args.host,
            port=port,
            log_level="info",
            log_config=log_cfg,
        )
        server = uvicorn.Server(server_config)
        fastapi_app.state.uvicorn_server = server
        print(f"NetScope Backend running at {url}")
        server.run()
        return 0

    port = _find_available_port(args.host, args.port, wait_first=args.wait_port)
    url = f"http://{args.host}:{port}"

    server_config = uvicorn.Config(
        fastapi_app,
        host=args.host,
        port=port,
        log_level="warning",
        log_config=log_cfg,
    )
    server = uvicorn.Server(server_config)
    fastapi_app.state.active_host = args.host
    fastapi_app.state.active_port = port
    fastapi_app.state.uvicorn_server = server
    fastapi_app.state.launch_browser = bool(args.browser)
    fastapi_app.state.launch_server_only = False
    server_thread = threading.Thread(target=server.run, name="netscope-uvicorn", daemon=True)
    server_thread.start()

    if not wait_for_server(url):
        print(f"[ERROR] NetScope backend failed to start at {url}", file=sys.stderr)
        return 1

    if args.browser:
        print(f"NetScope running at {url} — opening browser...")
        webbrowser.open(url)
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            server.should_exit = True
        return 0

    try:
        import webview

        print(f"Launching NetScope Desktop Window ({url})...")
        win = webview.create_window(
            title="NetScope — See Your Internet",
            url=url,
            width=1440,
            height=900,
            min_size=(1024, 680),
            background_color="#030712",
            text_select=True,
        )

        def _configure_webview2_permissions() -> None:
            """Grant loopback Geolocation permission inside Windows pywebview WebView2 (NetScope.exe)."""
            try:
                from webview.platforms import edgechromium  # type: ignore

                for inst in getattr(edgechromium.EdgeChrome, "instances", []) or []:
                    wv = getattr(inst, "webview", None)
                    core = getattr(wv, "CoreWebView2", None) if wv is not None else None
                    if core is None:
                        continue

                    def _on_perm(_sender, args) -> None:
                        try:
                            uri = str(getattr(args, "Uri", "") or "")
                            kind = str(getattr(args, "PermissionKind", "") or "")
                            if (
                                uri.startswith(("http://127.0.0.1", "http://localhost"))
                                and "geolocation" in kind.lower()
                            ):
                                from Microsoft.Web.WebView2.Core import CoreWebView2PermissionState  # type: ignore

                                args.State = CoreWebView2PermissionState.Allow
                        except Exception:
                            pass

                    core.PermissionRequested += _on_perm
            except Exception:
                pass

        try:
            win.events.loaded += _configure_webview2_permissions
        except Exception:
            pass

        webview.start(debug=False)
    except Exception as exc:
        print(f"[WARN] Native desktop window unavailable ({exc}); opening in browser instead.")
        webbrowser.open(url)
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
    finally:
        server.should_exit = True

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
