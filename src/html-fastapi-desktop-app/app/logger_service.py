"""Plain-text (.txt) persistent audit trail logger per SRD Section 2.7."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .paths import AppPaths


def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class AuditLogger:
    """Writes incremental human-readable .txt audit logs for every session."""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    def _append(self, file_path: Path, text: str) -> None:
        file_path.parent.mkdir(parents=True, exist_ok=True)
        with file_path.open("a", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()

    def log_command(
        self,
        session_id: str,
        step_number: int,
        execution_type: str,
        access_mode: str,
        criticality: str,
        description: str,
        payload: str,
        script_path: str = "",
        mode_tag: str = "LIVE",
    ) -> Path:
        log_file = self.paths.session_log_dir(session_id) / "01_commands.txt"
        block = (
            f"{'=' * 88}\n"
            f"[{_ts()}] STEP #{step_number} ({mode_tag}) | Type: {execution_type} | "
            f"Access: {access_mode} | Criticality: {criticality}\n"
            f"Description: {description}\n"
        )
        if script_path:
            block += f"Script File: {script_path}\n"
        block += f"--- PowerShell Payload ---\n{payload.rstrip()}\n\n"
        self._append(log_file, block)
        return log_file

    def log_output(
        self,
        session_id: str,
        step_number: int,
        exit_code: int,
        stdout: str,
        stderr: str,
    ) -> Path:
        log_file = self.paths.session_log_dir(session_id) / "02_output_errors.txt"
        block = (
            f"{'=' * 88}\n"
            f"[{_ts()}] STEP #{step_number} RESULT | Exit Code: {exit_code}\n"
            f"--- STDOUT ---\n{stdout.rstrip() if stdout.strip() else '(empty)'}\n"
            f"--- STDERR ---\n{stderr.rstrip() if stderr.strip() else '(no errors)'}\n\n"
        )
        self._append(log_file, block)
        return log_file

    def log_ai_interaction(
        self,
        session_id: str,
        provider: str,
        model: str,
        direction: str,
        content: Any,
    ) -> Path:
        log_file = self.paths.session_log_dir(session_id) / "03_ai_interactions.txt"
        if isinstance(content, (dict, list)):
            formatted = json.dumps(content, indent=2, ensure_ascii=False)
        else:
            formatted = str(content)
        block = (
            f"{'=' * 88}\n"
            f"[{_ts()}] {direction.upper()} | Provider: {provider} | Model: {model}\n"
            f"{formatted.rstrip()}\n\n"
        )
        self._append(log_file, block)
        return log_file

    def list_session_log_files(self, session_id: str) -> list[dict[str, Any]]:
        sdir = self.paths.session_log_dir(session_id)
        files = []
        for p in sorted(sdir.glob("*.txt")):
            files.append(
                {
                    "name": p.name,
                    "size_bytes": p.stat().st_size,
                    "path": str(p),
                }
            )
        return files
