"""SQLite persistence layer for reboot-safe audit sessions, AI history, steps, and static audits."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SessionDatabase:
    """Thread-safe SQLite store with WAL mode and immediate commit after every write."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    initial_prompt TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    powershell_version TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    plan_json TEXT NOT NULL DEFAULT '[]',
                    pause_reason TEXT NOT NULL DEFAULT '',
                    final_summary TEXT NOT NULL DEFAULT '',
                    emulator_mode INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    raw_json TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS steps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    step_number INTEGER NOT NULL,
                    execution_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    description TEXT NOT NULL,
                    access_mode TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    requires_pause INTEGER NOT NULL DEFAULT 0,
                    pause_reason TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    stdout TEXT NOT NULL DEFAULT '',
                    stderr TEXT NOT NULL DEFAULT '',
                    exit_code INTEGER,
                    script_path TEXT NOT NULL DEFAULT '',
                    analysis TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS static_audit_runs (
                    id TEXT PRIMARY KEY,
                    script_id TEXT NOT NULL,
                    script_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    current_stage TEXT NOT NULL DEFAULT '',
                    total_stages INTEGER NOT NULL DEFAULT 7,
                    completed_stages INTEGER NOT NULL DEFAULT 0,
                    output_dir TEXT NOT NULL,
                    report_path TEXT NOT NULL DEFAULT '',
                    file_size_bytes INTEGER NOT NULL DEFAULT 0,
                    exit_code INTEGER,
                    error_message TEXT NOT NULL DEFAULT '',
                    log_tail TEXT NOT NULL DEFAULT '',
                    emulator_mode INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                );
                """
            )

    # --- Sessions ---

    def create_session(
        self,
        session_id: str,
        title: str,
        initial_prompt: str,
        provider: str,
        model: str,
        powershell_version: str,
        execution_mode: str,
        emulator_mode: bool,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (
                    id, title, initial_prompt, provider, model, powershell_version,
                    execution_mode, status, plan_json, pause_reason, final_summary,
                    emulator_mode, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', '[]', '', '', ?, ?, ?)
                """,
                (
                    session_id,
                    title,
                    initial_prompt,
                    provider,
                    model,
                    powershell_version,
                    execution_mode,
                    int(emulator_mode),
                    now,
                    now,
                ),
            )
        return self.get_session(session_id) or {}

    def update_session(
        self,
        session_id: str,
        *,
        status: str | None = None,
        plan: list[str] | None = None,
        pause_reason: str | None = None,
        final_summary: str | None = None,
    ) -> None:
        fields: list[str] = ["updated_at = ?"]
        values: list[Any] = [utc_now_iso()]
        if status is not None:
            fields.append("status = ?")
            values.append(status)
        if plan is not None:
            fields.append("plan_json = ?")
            values.append(json.dumps(plan))
        if pause_reason is not None:
            fields.append("pause_reason = ?")
            values.append(pause_reason)
        if final_summary is not None:
            fields.append("final_summary = ?")
            values.append(final_summary)
        values.append(session_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE sessions SET {', '.join(fields)} WHERE id = ?", values)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                return None
            return self._row_to_session(row)

    def get_latest_session(self) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT 1").fetchone()
            return self._row_to_session(row) if row else None

    def list_sessions(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_session(r) for r in rows]

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["plan"] = json.loads(d.pop("plan_json", "[]"))
        except Exception:
            d["plan"] = []
        d["emulator_mode"] = bool(d.get("emulator_mode", 0))
        return d

    # --- Messages ---

    def add_message(self, session_id: str, role: str, content: str, raw_json: str = "") -> int:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO messages (session_id, role, content, raw_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, role, content, raw_json, now),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cur.lastrowid)

    def get_messages(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, session_id, role, content, raw_json, created_at FROM messages WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Steps ---

    def add_step(
        self,
        session_id: str,
        step_number: int,
        execution_type: str,
        payload: str,
        description: str,
        access_mode: str,
        criticality: str,
        requires_pause: bool,
        pause_reason: str,
        status: str,
        analysis: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO steps (
                    session_id, step_number, execution_type, payload, description,
                    access_mode, criticality, requires_pause, pause_reason,
                    status, analysis, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    step_number,
                    execution_type,
                    payload,
                    description,
                    access_mode,
                    criticality,
                    int(requires_pause),
                    pause_reason,
                    status,
                    analysis,
                    now,
                    now,
                ),
            )
            step_id = int(cur.lastrowid)
        return self.get_step(step_id) or {}

    def update_step(
        self,
        step_id: int,
        *,
        status: str | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        exit_code: int | None = None,
        script_path: str | None = None,
    ) -> dict[str, Any] | None:
        fields: list[str] = ["updated_at = ?"]
        values: list[Any] = [utc_now_iso()]
        if status is not None:
            fields.append("status = ?")
            values.append(status)
        if stdout is not None:
            fields.append("stdout = ?")
            values.append(stdout)
        if stderr is not None:
            fields.append("stderr = ?")
            values.append(stderr)
        if exit_code is not None:
            fields.append("exit_code = ?")
            values.append(exit_code)
        if script_path is not None:
            fields.append("script_path = ?")
            values.append(script_path)
        values.append(step_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE steps SET {', '.join(fields)} WHERE id = ?", values)
        return self.get_step(step_id)

    def get_step(self, step_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM steps WHERE id = ?", (step_id,)).fetchone()
            return self._row_to_step(row) if row else None

    def get_steps(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM steps WHERE session_id = ? ORDER BY step_number ASC, id ASC",
                (session_id,),
            ).fetchall()
            return [self._row_to_step(r) for r in rows]

    @staticmethod
    def _row_to_step(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["requires_pause"] = bool(d.get("requires_pause", 0))
        return d

    # --- Static Audit Runs ---

    def create_static_run(
        self,
        run_id: str,
        script_id: str,
        script_name: str,
        total_stages: int,
        output_dir: str,
        emulator_mode: bool,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO static_audit_runs (
                    id, script_id, script_name, status, progress_pct, current_stage,
                    total_stages, completed_stages, output_dir, emulator_mode, started_at
                ) VALUES (?, ?, ?, 'running', 0, 'Initializing PowerShell audit script...', ?, 0, ?, ?, ?)
                """,
                (run_id, script_id, script_name, total_stages, output_dir, int(emulator_mode), now),
            )
        return self.get_static_run(run_id) or {}

    def update_static_run(
        self,
        run_id: str,
        *,
        status: str | None = None,
        progress_pct: int | None = None,
        current_stage: str | None = None,
        completed_stages: int | None = None,
        report_path: str | None = None,
        file_size_bytes: int | None = None,
        exit_code: int | None = None,
        error_message: str | None = None,
        log_tail: str | None = None,
        completed_at: str | None = None,
    ) -> dict[str, Any] | None:
        fields: list[str] = []
        values: list[Any] = []
        mapping = {
            "status": status,
            "progress_pct": progress_pct,
            "current_stage": current_stage,
            "completed_stages": completed_stages,
            "report_path": report_path,
            "file_size_bytes": file_size_bytes,
            "exit_code": exit_code,
            "error_message": error_message,
            "log_tail": log_tail,
            "completed_at": completed_at,
        }
        for col, val in mapping.items():
            if val is not None:
                fields.append(f"{col} = ?")
                values.append(val)
        if not fields:
            return self.get_static_run(run_id)
        values.append(run_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE static_audit_runs SET {', '.join(fields)} WHERE id = ?", values)
        return self.get_static_run(run_id)

    def get_static_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM static_audit_runs WHERE id = ?", (run_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["emulator_mode"] = bool(d.get("emulator_mode", 0))
            return d

    def list_static_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM static_audit_runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["emulator_mode"] = bool(d.get("emulator_mode", 0))
                out.append(d)
            return out
