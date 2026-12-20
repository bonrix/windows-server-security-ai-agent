"""FastAPI backend serving the embedded HTML desktop GUI, AI agent APIs, SSE stream, and Static Audit runner."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .agent_orchestrator import AgentOrchestrator, EventBus
from .ai_providers import AIProviderClient, PROVIDER_MODELS
from .database import SessionDatabase
from .logger_service import AuditLogger
from .paths import AppPaths, get_web_dir
from .powershell_engine import PowerShellEngine
from .schemas import (
    SettingsUpdateRequest,
    StartAuditRequest,
    StaticAuditStartRequest,
    StepDecisionRequest,
)
from .settings_store import SettingsStore


def create_app(base_dir: Path | None = None) -> FastAPI:
    paths = AppPaths(base_dir=base_dir).ensure_dirs()
    settings_store = SettingsStore(paths.settings_file)
    db = SessionDatabase(paths.db_file)
    logger = AuditLogger(paths)
    ps_engine = PowerShellEngine(paths)
    ai_client = AIProviderClient()
    events = EventBus()
    orchestrator = AgentOrchestrator(
        db=db,
        settings_store=settings_store,
        logger=logger,
        ps_engine=ps_engine,
        ai_client=ai_client,
        events=events,
    )
    from .static_audit_runner import StaticAuditRunner

    static_runner = StaticAuditRunner(
        paths=paths,
        db=db,
        settings_store=settings_store,
        events=events,
    )

    app = FastAPI(
        title="Windows Server Security Audit & Remediation Agent",
        version=__version__,
    )
    app.state.paths = paths
    app.state.settings_store = settings_store
    app.state.db = db
    app.state.logger = logger
    app.state.orchestrator = orchestrator
    app.state.static_runner = static_runner
    app.state.events = events

    web_dir = get_web_dir()
    if web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

    # --- Embedded HTML Desktop UI ---

    @app.get("/", response_class=HTMLResponse)
    async def serve_index() -> HTMLResponse:
        index_path = web_dir / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=500, detail="Embedded UI index.html not found.")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    # --- Health & System Metadata ---

    @app.get("/api/system/info")
    async def get_system_info() -> dict[str, Any]:
        settings = settings_store.get()
        latest = db.get_latest_session()
        return {
            "version": __version__,
            "host": PowerShellEngine.detect_host_summary(),
            "emulator_mode": settings.emulator_mode,
            "paths": {
                "data_dir": str(paths.data_dir),
                "logs_dir": str(paths.logs_dir),
                "scripts_dir": str(paths.scripts_dir),
                "reports_dir": str(paths.reports_dir),
            },
            "has_previous_session": latest is not None,
            "latest_session_id": latest["id"] if latest else None,
        }

    # --- Settings & Providers (SRD 2.1, 2.4, 2.5) ---

    @app.get("/api/settings")
    async def get_settings() -> dict[str, Any]:
        return {
            "settings": settings_store.get_public_dict(),
            "provider_models": PROVIDER_MODELS,
        }

    @app.put("/api/settings")
    async def update_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
        settings_store.update(req)
        public = settings_store.get_public_dict()
        await events.publish("settings_updated", public)
        return {"settings": public, "provider_models": PROVIDER_MODELS}

    @app.get("/api/providers/models")
    async def refresh_models() -> dict[str, Any]:
        models = await ai_client.fetch_available_models(settings_store.get())
        return {"provider": settings_store.get().provider.value, "models": models}

    # --- Sessions & Agentic Workflow (SRD 2.2, 2.5, 2.6) ---

    @app.get("/api/sessions")
    async def list_sessions() -> dict[str, Any]:
        return {"sessions": db.list_sessions(limit=40)}

    @app.get("/api/sessions/latest")
    async def get_latest_session() -> dict[str, Any]:
        latest = db.get_latest_session()
        if not latest:
            return {"session": None}
        return {"session": orchestrator.get_session_snapshot(latest["id"])}

    @app.get("/api/sessions/{session_id}")
    async def get_session(session_id: str) -> dict[str, Any]:
        snap = orchestrator.get_session_snapshot(session_id)
        if not snap:
            raise HTTPException(status_code=404, detail="Session not found.")
        return {"session": snap}

    @app.post("/api/sessions/start")
    async def start_audit(req: StartAuditRequest) -> dict[str, Any]:
        try:
            snap = await orchestrator.start_or_continue_audit(req.prompt, session_id=req.session_id)
            return {"session": snap}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/sessions/{session_id}/steps/{step_id}/decision")
    async def step_decision(session_id: str, step_id: int, req: StepDecisionRequest) -> dict[str, Any]:
        try:
            snap = await orchestrator.handle_step_decision(session_id, step_id, req.action, req.note)
            return {"session": snap}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/sessions/{session_id}/resume")
    async def resume_session(session_id: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        note = (body or {}).get("note", "")
        try:
            snap = await orchestrator.resume_session(session_id, note=note)
            return {"session": snap}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/sessions/{session_id}/pause")
    async def pause_session(session_id: str) -> dict[str, Any]:
        snap = await orchestrator.pause_session(session_id)
        return {"session": snap}

    @app.post("/api/sessions/{session_id}/stop")
    async def stop_session(session_id: str) -> dict[str, Any]:
        snap = await orchestrator.stop_session(session_id)
        return {"session": snap}

    # --- Logs & Utilities (SRD 2.7 & 3.2B) ---

    @app.get("/api/sessions/{session_id}/logs/{filename}")
    async def download_session_log(session_id: str, filename: str) -> FileResponse:
        safe_name = Path(filename).name
        target = paths.session_log_dir(session_id) / safe_name
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail="Log file not found.")
        return FileResponse(path=str(target), filename=f"{session_id}_{safe_name}", media_type="text/plain")

    @app.post("/api/utilities/open-folder")
    async def open_local_folder(body: dict[str, str] | None = None) -> dict[str, Any]:
        kind = (body or {}).get("kind", "logs")
        folder_map = {
            "logs": paths.logs_dir,
            "reports": paths.reports_dir,
            "scripts": paths.scripts_dir,
            "data": paths.data_dir,
        }
        target = folder_map.get(kind, paths.logs_dir)
        target.mkdir(parents=True, exist_ok=True)
        opened = False
        if sys.platform == "win32" and not os.environ.get("WSS_AGENT_HEADLESS_TEST"):
            try:
                os.startfile(str(target))  # type: ignore[attr-defined]
                opened = True
            except Exception:
                try:
                    subprocess.Popen(["explorer", str(target)])
                    opened = True
                except Exception:
                    pass
        return {"path": str(target), "opened": opened}

    # --- Static Read-Only Audit Scripts (No AI Key Needed) ---

    @app.get("/api/static-audits/scripts")
    async def get_static_scripts() -> dict[str, Any]:
        return {
            "scripts": static_runner.list_catalog(),
            "default_output_dir": settings_store.get().static_audit_output_dir or str(paths.reports_dir),
        }

    @app.get("/api/static-audits/runs")
    async def list_static_runs() -> dict[str, Any]:
        return {"runs": db.list_static_runs(limit=30)}

    @app.get("/api/static-audits/runs/{run_id}")
    async def get_static_run(run_id: str) -> dict[str, Any]:
        run = db.get_static_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Static audit run not found.")
        return {"run": run}

    @app.post("/api/static-audits/run")
    async def start_static_audit(req: StaticAuditStartRequest) -> dict[str, Any]:
        try:
            run = await static_runner.start_run(req)
            return {"run": run}
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/static-audits/runs/{run_id}/cancel")
    async def cancel_static_audit(run_id: str) -> dict[str, Any]:
        run = await static_runner.cancel_run(run_id)
        return {"run": run}

    @app.get("/api/static-audits/runs/{run_id}/download")
    async def download_static_report(run_id: str) -> FileResponse:
        run = db.get_static_run(run_id)
        if not run or not run.get("report_path"):
            raise HTTPException(status_code=404, detail="Audit report not available yet.")
        report = Path(run["report_path"])
        if not report.exists():
            raise HTTPException(status_code=404, detail="Audit report file no longer exists on disk.")
        return FileResponse(
            path=str(report),
            filename=report.name,
            media_type="text/plain; charset=utf-8",
        )

    @app.get("/api/static-audits/runs/{run_id}/preview")
    async def preview_static_report(run_id: str, max_chars: int = 30000) -> dict[str, Any]:
        run = db.get_static_run(run_id)
        if not run or not run.get("report_path"):
            raise HTTPException(status_code=404, detail="Audit report not available yet.")
        report = Path(run["report_path"])
        if not report.exists():
            raise HTTPException(status_code=404, detail="Audit report file not found.")
        content = report.read_text(encoding="utf-8", errors="replace")
        truncated = len(content) > max_chars
        return {
            "filename": report.name,
            "size_bytes": report.stat().st_size,
            "truncated": truncated,
            "content": content[:max_chars],
        }

    # --- Server-Sent Events (SSE) Live Stream ---

    @app.get("/api/events")
    async def stream_events(request: Request) -> StreamingResponse:
        queue = events.subscribe()

        async def _generator():
            try:
                yield "event: connected\ndata: {}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        evt = await asyncio.wait_for(queue.get(), timeout=20.0)
                        payload = json.dumps(evt["data"], default=str)
                        yield f"event: {evt['event']}\ndata: {payload}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                events.unsubscribe(queue)

        return StreamingResponse(_generator(), media_type="text/event-stream")

    return app

