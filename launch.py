"""Desktop & Browser Launcher for NetKit (source & PyInstaller --onefile --noconsole safe)."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser

import flask.cli

from netkit.app import create_app


def _ensure_streams() -> None:
    """Guard against None stdout/stderr in PyInstaller --noconsole mode."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _find_free_port(preferred: int = 5050) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])


def _wait_for_server(url: str, timeout: float = 10.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with opener.open(f"{url}/api/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def _app_profile_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    profile = os.path.join(base, "NetKit", "AppProfile")
    os.makedirs(profile, exist_ok=True)
    return profile


def _launch_app_window(url: str) -> subprocess.Popen[bytes] | None:
    """Open Edge/Chrome in standalone --app window mode with its own profile so closing it exits cleanly."""
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
    ]
    profile_dir = _app_profile_dir()
    for exe in candidates:
        if exe and os.path.exists(exe):
            try:
                return subprocess.Popen(
                    [
                        exe,
                        f"--app={url}",
                        f"--user-data-dir={profile_dir}",
                        "--window-size=1240,820",
                        "--no-first-run",
                        "--no-default-browser-check",
                    ]
                )
            except Exception:
                continue
    return None


def main() -> None:
    _ensure_streams()
    flask.cli.show_server_banner = lambda *args, **kwargs: None
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    parser = argparse.ArgumentParser(description="Launch NetKit — All-in-One Network Toolkit")
    parser.add_argument("--port", type=int, default=5050, help="Preferred localhost port (default: 5050)")
    parser.add_argument("--no-browser", action="store_true", help="Start server without opening a window/browser")
    parser.add_argument("--browser", action="store_true", help="Open in default web browser instead of desktop window")
    args = parser.parse_args()

    port = _find_free_port(args.port)
    url = f"http://127.0.0.1:{port}"
    app = create_app()

    server_thread = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=port, threaded=True, use_reloader=False),
        daemon=True,
    )
    server_thread.start()

    if not _wait_for_server(url):
        print("Failed to start NetKit server.")
        return

    print(f"NetKit running at {url}")

    if not args.no_browser:
        if not args.browser:
            try:
                import webview  # type: ignore

                webview.create_window("NetKit — Network Toolkit", url, width=1240, height=820, min_size=(900, 620))
                webview.start()
                return
            except ImportError:
                pass

            proc = _launch_app_window(url)
            if proc is not None:
                t0 = time.monotonic()
                try:
                    proc.wait()
                except KeyboardInterrupt:
                    return
                if time.monotonic() - t0 >= 2.0:
                    return
            else:
                webbrowser.open(url)
        else:
            webbrowser.open(url)

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down NetKit.")


if __name__ == "__main__":
    main()
