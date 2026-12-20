"""Portable path management for source runs and PyInstaller frozen executables."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller executable."""
    return getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")


def get_bundle_root() -> Path:
    """Return the root directory containing embedded read-only assets (web UI, bundled scripts)."""
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent


def get_app_home() -> Path:
    """Return the writable base directory next to the executable (or override via env var)."""
    env_override = os.environ.get("WSS_AGENT_DATA_DIR")
    if env_override:
        return Path(env_override).resolve()
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_web_dir() -> Path:
    return get_bundle_root() / "app" / "web"


def get_bundled_scripts_dir() -> Path:
    return get_bundle_root() / "app" / "bundled_scripts"


class AppPaths:
    """Resolved persistent directories for settings, SQLite DB, plain-text logs, scripts, and reports."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = (base_dir or get_app_home()).resolve()
        self.data_dir = self.base_dir / "data"
        self.logs_dir = self.data_dir / "logs"
        self.scripts_dir = self.data_dir / "scripts"
        self.static_scripts_dir = self.scripts_dir / "static_audit"
        self.ai_scripts_dir = self.scripts_dir / "ai_generated"
        self.reports_dir = self.data_dir / "audit_reports"
        self.settings_file = self.data_dir / "settings.json"
        self.db_file = self.data_dir / "agent_sessions.db"

    def ensure_dirs(self) -> "AppPaths":
        for d in (
            self.data_dir,
            self.logs_dir,
            self.scripts_dir,
            self.static_scripts_dir,
            self.ai_scripts_dir,
            self.reports_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        self._sync_bundled_static_scripts()
        return self

    def _sync_bundled_static_scripts(self) -> None:
        """Ensure bundled read-only IIS audit scripts are available inside data/scripts/static_audit."""
        candidates = [
            get_bundled_scripts_dir(),
            # Fallback to repository-level audit-scripts/ folder during dev runs
            Path(__file__).resolve().parents[3] / "audit-scripts",
        ]
        for src_dir in candidates:
            if not src_dir.exists():
                continue
            for ps1 in src_dir.glob("*.ps1"):
                dest = self.static_scripts_dir / ps1.name
                if not dest.exists():
                    try:
                        shutil.copy2(ps1, dest)
                    except OSError:
                        pass

    def session_log_dir(self, session_id: str) -> Path:
        path = self.logs_dir / session_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def session_script_dir(self, session_id: str) -> Path:
        path = self.ai_scripts_dir / session_id
        path.mkdir(parents=True, exist_ok=True)
        return path
