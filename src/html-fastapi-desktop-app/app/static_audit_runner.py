"""Background runner for the standalone Read-Only IIS Audit PowerShell scripts (No AI Key Required).

Tracks live section progress (`[+] Running:` / `[+] Deep Scan:`), updates SQLite + SSE progress bar,
and enables one-click `.txt` report download upon completion.
"""

from __future__ import annotations

import asyncio
import platform
import re
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from .agent_orchestrator import EventBus
from .database import SessionDatabase, utc_now_iso
from .paths import AppPaths
from .powershell_engine import PowerShellEngine
from .schemas import StaticAuditStartRequest
from .settings_store import SettingsStore

STATIC_SCRIPTS_CATALOG: dict[str, dict[str, Any]] = {
    "level1_triage": {
        "id": "level1_triage",
        "filename": "IIS-Audit-Level1-Triage.ps1",
        "title": "Level 1 — Fast Security Audit & Triage",
        "runtime_estimate": "~1–3 minutes",
        "total_stages": 7,
        "report_prefix": "Level1-Audit",
        "description": (
            "100% read-only baseline check: OS/patch posture, System.Web.dll, IIS site & log discovery, "
            "NemesIIS (CVE-2026-142748 / CVE-2026-105519) fast sweep, w3wp children, listening ports, "
            "persistence quick check, local admins, Defender, and Firewall profiles."
        ),
        "stages": [
            "1. OS, .NET FRAMEWORK & PATCH BASELINE",
            "2. IIS SERVICES, SITES, APP POOLS & WEBROOT DISCOVERY",
            "3. CVE-2026-142748 (NemesIIS) & CVE-2026-105519 FAST INDICATOR SWEEP",
            "4. ACTIVE PROCESSES & W3WP CHILD-PROCESS CHECK",
            "5. NETWORK CONNECTIONS & LISTENING PORTS",
            "6. PERSISTENCE QUICK CHECK",
            "7. LOCAL ACCOUNTS, ADMIN GROUPS, DEFENDER & FIREWALL",
        ],
    },
    "level2_deep": {
        "id": "level2_deep",
        "filename": "IIS-Audit-Level2-DeepSearch.ps1",
        "title": "Level 2 — Deep Forensic Search",
        "runtime_estimate": "~5–15 minutes",
        "total_stages": 6,
        "report_prefix": "Level2-DeepAudit",
        "description": (
            "100% read-only deep forensic sweep: Authenticode signatures of IIS native modules, "
            "web.config custom handlers (machineKey redacted), web-shell pattern scan, SHA-256 hashes, "
            "Alternate Data Streams, full IIS/HTTPERR aggregation, Event Log forensics, and stealth persistence."
        ),
        "stages": [
            "1. DEEP IIS NATIVE/MANAGED MODULES, HANDLERS & CONFIG AUDIT",
            "2. DEEP WEB-SHELL CODE PATTERN HUNT & RECENT BINARY SHA-256 HASHES",
            "3. DEEP IIS & HTTPERR LOG THREAT HUNTING",
            "4. UNSIGNED / SUSPICIOUS BINARIES IN HIGH-RISK STAGING LOCATIONS",
            "5. DEEP WINDOWS EVENT LOG FORENSICS",
            "6. STEALTH PERSISTENCE, WMI, REGISTRY HIJACKS, BITS, HOSTS & FIREWALL",
        ],
    },
}

_SECTION_RE = re.compile(r"\[\+\]\s*(?:Running|Deep Scan):\s*(\d+)\.\s*(.+)", re.IGNORECASE)
_REPORT_RE = re.compile(r"Report saved to:\s*(.+)", re.IGNORECASE)


class StaticAuditRunner:
    """Executes bundled read-only .ps1 audit scripts with live progress tracking and download readiness."""

    def __init__(
        self,
        *,
        paths: AppPaths,
        db: SessionDatabase,
        settings_store: SettingsStore,
        events: EventBus,
    ) -> None:
        self.paths = paths
        self.db = db
        self.settings_store = settings_store
        self.events = events
        self._active_procs: dict[str, asyncio.subprocess.Process] = {}
        self._active_tasks: dict[str, asyncio.Task[None]] = {}

    def list_catalog(self) -> list[dict[str, Any]]:
        items = []
        for meta in STATIC_SCRIPTS_CATALOG.values():
            script_path = self.paths.static_scripts_dir / meta["filename"]
            items.append(
                {
                    **meta,
                    "script_path": str(script_path),
                    "available": script_path.exists(),
                }
            )
        return items

    async def start_run(self, req: StaticAuditStartRequest) -> dict[str, Any]:
        meta = STATIC_SCRIPTS_CATALOG.get(req.script_id)
        if not meta:
            raise ValueError(f"Unknown static audit script_id: {req.script_id}")

        script_path = self.paths.static_scripts_dir / meta["filename"]
        if not script_path.exists():
            raise FileNotFoundError(f"Bundled audit script not found at {script_path}")

        settings = self.settings_store.get()
        output_dir_str = (req.output_dir or settings.static_audit_output_dir or str(self.paths.reports_dir)).strip()
        output_dir = Path(output_dir_str).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)

        run_id = f"audit_{uuid.uuid4().hex[:10]}"
        run_row = self.db.create_static_run(
            run_id=run_id,
            script_id=meta["id"],
            script_name=meta["filename"],
            total_stages=meta["total_stages"],
            output_dir=str(output_dir),
            emulator_mode=settings.emulator_mode,
        )
        await self.events.publish("static_audit_updated", run_row)

        task = asyncio.create_task(
            self._execute_run(
                run_id=run_id,
                meta=meta,
                script_path=script_path,
                output_dir=output_dir,
                req=req,
                emulator_mode=settings.emulator_mode,
                ps_version=settings.powershell_version,
            )
        )
        self._active_tasks[run_id] = task
        return run_row

    async def cancel_run(self, run_id: str) -> dict[str, Any]:
        proc = self._active_procs.pop(run_id, None)
        if proc and proc.returncode is None:
            proc.kill()
        task = self._active_tasks.pop(run_id, None)
        if task and not task.done():
            task.cancel()
        updated = self.db.update_static_run(
            run_id,
            status="cancelled",
            current_stage="Cancelled by administrator.",
            completed_at=utc_now_iso(),
        )
        if updated:
            await self.events.publish("static_audit_updated", updated)
        return updated or {}

    async def _execute_run(
        self,
        *,
        run_id: str,
        meta: dict[str, Any],
        script_path: Path,
        output_dir: Path,
        req: StaticAuditStartRequest,
        emulator_mode: bool,
        ps_version: str,
    ) -> None:
        try:
            if emulator_mode:
                await self._run_emulated_audit(run_id, meta, output_dir, req)
                return

            ps_bin = PowerShellEngine.resolve_powershell_binary(ps_version)
            cmd = [
                ps_bin,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-OutputDir",
                str(output_dir),
                "-SinceDate",
                req.since_date,
                "-LookbackDays",
                str(req.lookback_days),
            ]
            if meta["id"] == "level2_deep":
                cmd.extend(["-MaxEventsPerLog", str(req.max_events_per_log)])

            creation_flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=creation_flags,
            )
            self._active_procs[run_id] = proc

            total_stages = int(meta["total_stages"])
            completed_stages = 0
            report_path_str = ""
            log_lines: list[str] = []

            async def _read_stream(stream: asyncio.StreamReader | None, prefix: str = "") -> None:
                nonlocal completed_stages, report_path_str
                if stream is None:
                    return
                while True:
                    raw = await stream.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line:
                        continue
                    log_lines.append(f"{prefix}{line}")
                    if len(log_lines) > 120:
                        log_lines[:] = log_lines[-120:]

                    sec_match = _SECTION_RE.search(line)
                    if sec_match:
                        stage_num = int(sec_match.group(1))
                        stage_title = f"{stage_num}. {sec_match.group(2).strip()}"
                        completed_stages = max(completed_stages, stage_num - 1)
                        pct = min(95, int(((stage_num - 0.5) / total_stages) * 100))
                        updated = self.db.update_static_run(
                            run_id,
                            progress_pct=pct,
                            current_stage=stage_title,
                            completed_stages=completed_stages,
                            log_tail="\n".join(log_lines[-30:]),
                        )
                        if updated:
                            await self.events.publish("static_audit_updated", updated)

                    rep_match = _REPORT_RE.search(line)
                    if rep_match:
                        report_path_str = rep_match.group(1).strip()

            await asyncio.gather(
                _read_stream(proc.stdout),
                _read_stream(proc.stderr, prefix="[STDERR] "),
                proc.wait(),
            )
            self._active_procs.pop(run_id, None)
            exit_code = int(proc.returncode or 0)

            # Fallback discovery if stdout didn't emit the exact path line
            if not report_path_str:
                candidates = sorted(
                    output_dir.glob(f"{meta['report_prefix']}_*.txt"),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
                if candidates:
                    report_path_str = str(candidates[0])

            report_file = Path(report_path_str) if report_path_str else None
            if report_file and report_file.exists():
                size = report_file.stat().st_size
                updated = self.db.update_static_run(
                    run_id,
                    status="completed",
                    progress_pct=100,
                    current_stage="Audit complete — report ready for download.",
                    completed_stages=total_stages,
                    report_path=str(report_file),
                    file_size_bytes=size,
                    exit_code=exit_code,
                    log_tail="\n".join(log_lines[-30:]),
                    completed_at=utc_now_iso(),
                )
            else:
                updated = self.db.update_static_run(
                    run_id,
                    status="failed",
                    current_stage="Script exited without producing a report file.",
                    exit_code=exit_code,
                    error_message="Output .txt report was not found after script execution.",
                    log_tail="\n".join(log_lines[-30:]),
                    completed_at=utc_now_iso(),
                )
            if updated:
                await self.events.publish("static_audit_updated", updated)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            updated = self.db.update_static_run(
                run_id,
                status="failed",
                current_stage="Execution failed.",
                error_message=str(exc),
                completed_at=utc_now_iso(),
            )
            if updated:
                await self.events.publish("static_audit_updated", updated)
        finally:
            self._active_tasks.pop(run_id, None)
            self._active_procs.pop(run_id, None)

    async def _run_emulated_audit(
        self,
        run_id: str,
        meta: dict[str, Any],
        output_dir: Path,
        req: StaticAuditStartRequest,
    ) -> None:
        """Safe emulated run (zero PowerShell invocation on host) producing a realistic UTF-8 report."""
        stages: list[str] = meta["stages"]
        total = len(stages)
        log_lines: list[str] = [f"[EMULATOR] Starting simulated read-only audit: {meta['filename']}"]
        report_sections: list[str] = [
            "#" * 95,
            f"WINDOWS SERVER IIS / .NET - {meta['title'].upper()} (EMULATED SAFE TEST REPORT)",
            "#" * 95,
            f"Host Name        : {platform.node() or 'WIN-SRV-2022-LAB'} (EMULATED)",
            f"Generated At     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Script           : {meta['filename']}",
            f"Parameters       : SinceDate={req.since_date}, LookbackDays={req.lookback_days}",
            "Execution Mode   : Safe Emulator / Sandbox (NO host PowerShell executed)",
            "",
        ]

        for idx, stage in enumerate(stages, start=1):
            await asyncio.sleep(0.18)
            log_lines.append(f"[+] Running: {stage}")
            pct = min(96, int((idx / total) * 95))
            updated = self.db.update_static_run(
                run_id,
                progress_pct=pct,
                current_stage=stage,
                completed_stages=idx,
                log_tail="\n".join(log_lines),
            )
            if updated:
                await self.events.publish("static_audit_updated", updated)

            report_sections.extend(
                [
                    "=" * 95,
                    f"SECTION: {stage}  |  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                    "=" * 95,
                    f"[EMULATED] Simulated read-only findings for {stage}:",
                    "  - Status: Clean baseline (0 critical indicators in safe emulator).",
                    "",
                ]
            )

        host = platform.node() or "WIN-SRV-2022"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = output_dir / f"{meta['report_prefix']}_{host}_{ts}.txt"
        report_sections.extend(
            [
                "#" * 95,
                f"END OF REPORT  |  Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "#" * 95,
            ]
        )
        report_file.write_text("\n".join(report_sections) + "\n", encoding="utf-8")
        log_lines.append(f"[DONE] Report saved to: {report_file}")

        updated = self.db.update_static_run(
            run_id,
            status="completed",
            progress_pct=100,
            current_stage="Audit complete — report ready for download.",
            completed_stages=total,
            report_path=str(report_file),
            file_size_bytes=report_file.stat().st_size,
            exit_code=0,
            log_tail="\n".join(log_lines),
            completed_at=utc_now_iso(),
        )
        if updated:
            await self.events.publish("static_audit_updated", updated)
