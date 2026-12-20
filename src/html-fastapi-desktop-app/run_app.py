"""Desktop application launcher: runs FastAPI locally on 127.0.0.1 and opens a native desktop window."""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser


def _ensure_safe_stdio() -> None:
    """In PyInstaller windowed builds (console=False), sys.stdout/stderr are None.
    Redirect them to os.devnull so libraries like uvicorn/logging never fail on isatty()."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _find_free_port(preferred: int = 8765) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_server(url: str, timeout: float = 15.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with opener.open(f"{url}/api/system/info", timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def _launch_app_mode_browser(url: str) -> bool:
    """Fallback desktop-style window using Edge or Chrome --app mode (no address bar)."""
    candidates = [
        shutil.which("msedge"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        shutil.which("chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for exe in candidates:
        if exe and os.path.exists(exe):
            try:
                subprocess.Popen([exe, f"--app={url}", "--window-size=1360,860"])
                return True
            except Exception:
                continue
    return False


def main() -> None:
    _ensure_safe_stdio()

    parser = argparse.ArgumentParser(description="Windows Server Security Audit & Remediation Agent")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Bind port (default auto-pick from 8765)")
    parser.add_argument("--web-only", action="store_true", help="Run local FastAPI server without native pywebview window")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser/window (for server/CI mode)")
    parser.add_argument("--emulator", action="store_true", help="Force Safe PowerShell Emulator Mode (no host PS commands)")
    args = parser.parse_args()

    if args.emulator:
        os.environ["WSS_AGENT_EMULATOR"] = "1"

    from app.main import create_app
    import uvicorn

    port = args.port or _find_free_port(8765)
    url = f"http://{args.host}:{port}"
    fastapi_app = create_app()

    config = uvicorn.Config(
        fastapi_app,
        host=args.host,
        port=port,
        log_config=None,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    if not _wait_for_server(url):
        print(f"[ERROR] FastAPI backend failed to start on {url}", file=sys.stderr)
        sys.exit(1)

    if args.no_browser:
        print(f"Windows Server Security Audit Agent running at {url}", flush=True)
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            server.should_exit = True
        return

    if not args.web_only:
        try:
            import webview  # type: ignore

            webview.create_window(
                title="Windows Server Security Audit & Remediation Agent",
                url=url,
                width=1380,
                height=880,
                min_size=(1024, 680),
                text_select=True,
            )
            webview.start()
            server.should_exit = True
            return
        except Exception as exc:
            print(f"[INFO] Native WebView2 window unavailable ({exc}); launching desktop app-mode browser.")

    if not _launch_app_mode_browser(url):
        webbrowser.open(url)

    print(f"Windows Server Security Audit Agent is running at {url} (Press Ctrl+C to quit)")
    try:
        while server_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        server.should_exit = True


if __name__ == "__main__":
    main()
