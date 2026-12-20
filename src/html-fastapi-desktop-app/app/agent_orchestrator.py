"""Agentic Audit & Remediation Orchestrator (SRD Sections 2.2, 2.5, 2.6, 2.7)."""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

from .ai_providers import AIProviderClient
from .database import SessionDatabase
from .logger_service import AuditLogger
from .powershell_engine import PowerShellEngine
from .schemas import (
    AIAgentResponse,
    AccessMode,
    AppSettings,
    ApprovalPolicy,
    Criticality,
    ExecutionType,
    SessionStatus,
    StepStatus,
)
from .settings_store import SettingsStore


class EventBus:
    """In-memory Server-Sent Events (SSE) broadcaster for live desktop UI updates."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=250)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    async def publish(self, event_type: str, data: dict[str, Any]) -> None:
        evt = {"event": event_type, "data": data}
        for q in list(self._subscribers):
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(evt)
                except Exception:
                    pass


class AgentOrchestrator:
    """Drives the multi-turn AI -> Policy Gate -> PowerShell -> Feedback -> Persistence loop."""

    def __init__(
        self,
        *,
        db: SessionDatabase,
        settings_store: SettingsStore,
        logger: AuditLogger,
        ps_engine: PowerShellEngine,
        ai_client: AIProviderClient,
        events: EventBus,
    ) -> None:
        self.db = db
        self.settings_store = settings_store
        self.logger = logger
        self.ps_engine = ps_engine
        self.ai_client = ai_client
        self.events = events
        self._running_tasks: dict[str, asyncio.Task[None]] = {}
        self._stop_flags: set[str] = set()

    def should_auto_execute(self, settings: AppSettings, access_mode: AccessMode, criticality: Criticality) -> bool:
        """Evaluate SRD Section 2.5 permission & criticality matrix."""
        if settings.auto_approve_all:
            return True
        if access_mode == AccessMode.READ_ONLY:
            return settings.read_only_auto_run
        # Write / Editable actions
        if criticality == Criticality.LOW:
            return settings.write_low_approval == ApprovalPolicy.AUTO
        if criticality == Criticality.MEDIUM:
            return settings.write_medium_approval == ApprovalPolicy.AUTO
        return settings.write_critical_approval == ApprovalPolicy.AUTO

    async def start_or_continue_audit(self, prompt: str, session_id: str | None = None) -> dict[str, Any]:
        settings = self.settings_store.get()
        if session_id:
            session = self.db.get_session(session_id)
            if not session:
                raise ValueError(f"Session '{session_id}' not found.")
            self.db.update_session(session_id, status=SessionStatus.ACTIVE.value, pause_reason="")
        else:
            session_id = f"sess_{uuid.uuid4().hex[:10]}"
            title = prompt.strip().splitlines()[0][:72]
            session = self.db.create_session(
                session_id=session_id,
                title=title,
                initial_prompt=prompt,
                provider=settings.provider.value,
                model=settings.model,
                powershell_version=settings.powershell_version,
                execution_mode=settings.execution_mode.value,
                emulator_mode=settings.emulator_mode,
            )

        self._stop_flags.discard(session_id)
        self.db.add_message(session_id, "user", prompt)
        self.logger.log_ai_interaction(
            session_id, settings.provider.value, settings.model, "user_prompt", prompt
        )
        await self.events.publish("session_updated", self.get_session_snapshot(session_id))
        self._schedule_turn(session_id)
        return self.get_session_snapshot(session_id)

    def _schedule_turn(self, session_id: str) -> None:
        existing = self._running_tasks.get(session_id)
        if existing and not existing.done():
            return
        task = asyncio.create_task(self._run_until_gate(session_id))
        self._running_tasks[session_id] = task

    async def _run_until_gate(self, session_id: str) -> None:
        """Advance AI turns automatically until manual approval, required pause, stop, or completion."""
        try:
            max_consecutive_turns = 25
            for _ in range(max_consecutive_turns):
                if session_id in self._stop_flags:
                    self.db.update_session(session_id, status=SessionStatus.STOPPED.value)
                    await self.events.publish("session_updated", self.get_session_snapshot(session_id))
                    return

                settings = self.settings_store.get()
                messages = self.db.get_messages(session_id)
                steps = self.db.get_steps(session_id)
                convo = [{"role": m["role"], "content": m["content"]} for m in messages]

                self.db.update_session(session_id, status=SessionStatus.ACTIVE.value)
                await self.events.publish(
                    "terminal_line",
                    {
                        "session_id": session_id,
                        "stream": "info",
                        "line": f"Querying {settings.provider.value} ({settings.model}) [PowerShell {settings.powershell_version}]...",
                    },
                )

                ai_resp, raw_text = await self.ai_client.generate_next_step(settings, convo, len(steps))
                self.db.add_message(session_id, "assistant", raw_text, raw_json=raw_text)
                self.logger.log_ai_interaction(
                    session_id, settings.provider.value, settings.model, "ai_response", raw_text
                )

                if ai_resp.plan:
                    self.db.update_session(session_id, plan=ai_resp.plan)

                if ai_resp.is_complete or ai_resp.step is None:
                    self.db.update_session(
                        session_id,
                        status=SessionStatus.COMPLETED.value,
                        final_summary=ai_resp.final_summary or ai_resp.analysis or "Audit completed.",
                        pause_reason="",
                    )
                    await self.events.publish("session_updated", self.get_session_snapshot(session_id))
                    return

                step_spec = ai_resp.step
                step_number = len(steps) + 1
                auto_ok = self.should_auto_execute(settings, step_spec.access_mode, step_spec.criticality)
                initial_status = StepStatus.APPROVED.value if auto_ok else StepStatus.PENDING_APPROVAL.value

                step_row = self.db.add_step(
                    session_id=session_id,
                    step_number=step_number,
                    execution_type=step_spec.execution_type.value,
                    payload=step_spec.payload,
                    description=step_spec.description,
                    access_mode=step_spec.access_mode.value,
                    criticality=step_spec.criticality.value,
                    requires_pause=step_spec.requires_pause,
                    pause_reason=step_spec.pause_reason,
                    status=initial_status,
                    analysis=ai_resp.analysis,
                )

                if not auto_ok:
                    self.db.update_session(session_id, status=SessionStatus.WAITING_APPROVAL.value)
                    await self.events.publish("session_updated", self.get_session_snapshot(session_id))
                    return

                # Execute approved step immediately
                paused = await self._execute_step_and_record(session_id, step_row, settings)
                if paused:
                    return
        except Exception as exc:
            self.db.update_session(session_id, status=SessionStatus.ERROR.value)
            await self.events.publish(
                "terminal_line",
                {"session_id": session_id, "stream": "stderr", "line": f"[AGENT ERROR] {exc}"},
            )
            await self.events.publish("session_updated", self.get_session_snapshot(session_id))

    async def _execute_step_and_record(
        self, session_id: str, step_row: dict[str, Any], settings: AppSettings
    ) -> bool:
        """Run a single PowerShell step, log stdout/stderr, feed output back to AI history.

        Returns True if the session should pause here (e.g., requires_pause or stop flag).
        """
        step_id = int(step_row["id"])
        step_number = int(step_row["step_number"])
        self.db.update_step(step_id, status=StepStatus.RUNNING.value)
        await self.events.publish("session_updated", self.get_session_snapshot(session_id))

        async def _on_line(stream: str, line: str) -> None:
            await self.events.publish(
                "terminal_line",
                {
                    "session_id": session_id,
                    "step_id": step_id,
                    "step_number": step_number,
                    "stream": stream,
                    "line": line,
                },
            )

        exec_type = ExecutionType(step_row["execution_type"])
        mode_tag = "EMULATOR" if settings.emulator_mode else f"PS-{settings.powershell_version}"
        await _on_line("info", f"PS> Executing Step #{step_number} [{step_row['access_mode']} | {step_row['criticality']}] ({mode_tag})")

        result = await self.ps_engine.execute(
            session_id=session_id,
            step_number=step_number,
            execution_type=exec_type,
            payload=step_row["payload"],
            powershell_version=settings.powershell_version,
            emulator_mode=settings.emulator_mode,
            on_output=_on_line,
        )

        self.logger.log_command(
            session_id=session_id,
            step_number=step_number,
            execution_type=exec_type.value,
            access_mode=step_row["access_mode"],
            criticality=step_row["criticality"],
            description=step_row["description"],
            payload=step_row["payload"],
            script_path=result.script_path,
            mode_tag=mode_tag,
        )
        self.logger.log_output(
            session_id=session_id,
            step_number=step_number,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
        )

        final_step_status = (
            StepStatus.PAUSED.value
            if step_row["requires_pause"]
            else (StepStatus.COMPLETED.value if result.exit_code == 0 else StepStatus.FAILED.value)
        )
        self.db.update_step(
            step_id,
            status=final_step_status,
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            script_path=result.script_path,
        )

        feedback_payload = json.dumps(
            {
                "step_number": step_number,
                "exit_code": result.exit_code,
                "stdout": result.stdout[:12000],
                "stderr": result.stderr[:4000],
                "emulated": result.emulated,
            },
            indent=2,
        )
        self.db.add_message(
            session_id,
            "user",
            f"Execution result for Step #{step_number}:\n{feedback_payload}",
        )

        # SRD Section 2.6: Action-Required Pause (e.g., VM snapshot / server reboot)
        if step_row["requires_pause"]:
            reason = step_row["pause_reason"] or "Manual intervention required (snapshot / reboot). Click Resume when ready."
            self.db.update_session(
                session_id,
                status=SessionStatus.PAUSED_ACTION_REQUIRED.value,
                pause_reason=reason,
            )
            await self.events.publish("session_updated", self.get_session_snapshot(session_id))
            return True

        await self.events.publish("session_updated", self.get_session_snapshot(session_id))
        return False

    async def handle_step_decision(self, session_id: str, step_id: int, action: str, note: str = "") -> dict[str, Any]:
        step = self.db.get_step(step_id)
        if not step or step["session_id"] != session_id:
            raise ValueError("Step not found in this session.")
        if step["status"] != StepStatus.PENDING_APPROVAL.value:
            raise ValueError(f"Step #{step['step_number']} is not awaiting approval (status={step['status']}).")

        if action == "stop":
            self._stop_flags.add(session_id)
            self.db.update_step(step_id, status=StepStatus.SKIPPED.value)
            self.db.update_session(session_id, status=SessionStatus.STOPPED.value)
            await self.events.publish("session_updated", self.get_session_snapshot(session_id))
            return self.get_session_snapshot(session_id)

        if action == "skip":
            self.db.update_step(step_id, status=StepStatus.SKIPPED.value)
            msg = f"Administrator SKIPPED Step #{step['step_number']} ({step['description']})."
            if note:
                msg += f" Admin note: {note}"
            self.db.add_message(session_id, "user", msg)
            self.db.update_session(session_id, status=SessionStatus.ACTIVE.value)
            await self.events.publish("session_updated", self.get_session_snapshot(session_id))
            self._schedule_turn(session_id)
            return self.get_session_snapshot(session_id)

        if action == "approve":
            self._stop_flags.discard(session_id)
            settings = self.settings_store.get()
            self.db.update_step(step_id, status=StepStatus.APPROVED.value)
            self.db.update_session(session_id, status=SessionStatus.ACTIVE.value)

            async def _run_and_continue() -> None:
                paused = await self._execute_step_and_record(session_id, step, settings)
                if not paused and session_id not in self._stop_flags:
                    await self._run_until_gate(session_id)

            self._running_tasks[session_id] = asyncio.create_task(_run_and_continue())
            return self.get_session_snapshot(session_id)

        raise ValueError(f"Unknown decision action: {action}")

    async def resume_session(self, session_id: str, note: str = "") -> dict[str, Any]:
        """SRD Section 2.6: Seamless post-reboot or post-pause session resume."""
        session = self.db.get_session(session_id)
        if not session:
            raise ValueError(f"Session '{session_id}' not found.")

        self._stop_flags.discard(session_id)
        steps = self.db.get_steps(session_id)

        # If a step was awaiting manual approval before restart, restore waiting state
        pending = [s for s in steps if s["status"] == StepStatus.PENDING_APPROVAL.value]
        if pending:
            self.db.update_session(session_id, status=SessionStatus.WAITING_APPROVAL.value, pause_reason="")
            await self.events.publish("session_updated", self.get_session_snapshot(session_id))
            return self.get_session_snapshot(session_id)

        # Mark paused step complete & notify AI that manual prerequisite/reboot is done
        for s in steps:
            if s["status"] == StepStatus.PAUSED.value:
                self.db.update_step(s["id"], status=StepStatus.COMPLETED.value)

        resume_msg = (
            note.strip()
            or "Administrator completed the required manual action (snapshot / server restart) and resumed the session. Please continue the audit & remediation plan."
        )
        self.db.add_message(session_id, "user", resume_msg)
        self.db.update_session(session_id, status=SessionStatus.RESUMED.value, pause_reason="")
        await self.events.publish("session_updated", self.get_session_snapshot(session_id))
        self._schedule_turn(session_id)
        return self.get_session_snapshot(session_id)

    async def pause_session(self, session_id: str, reason: str = "Paused by administrator.") -> dict[str, Any]:
        self._stop_flags.add(session_id)
        self.db.update_session(
            session_id,
            status=SessionStatus.PAUSED_ACTION_REQUIRED.value,
            pause_reason=reason,
        )
        await self.events.publish("session_updated", self.get_session_snapshot(session_id))
        return self.get_session_snapshot(session_id)

    async def stop_session(self, session_id: str) -> dict[str, Any]:
        self._stop_flags.add(session_id)
        task = self._running_tasks.get(session_id)
        if task and not task.done():
            task.cancel()
        self.db.update_session(session_id, status=SessionStatus.STOPPED.value, pause_reason="")
        await self.events.publish("session_updated", self.get_session_snapshot(session_id))
        return self.get_session_snapshot(session_id)

    def get_session_snapshot(self, session_id: str) -> dict[str, Any]:
        session = self.db.get_session(session_id)
        if not session:
            return {}
        steps = self.db.get_steps(session_id)
        log_files = self.logger.list_session_log_files(session_id)
        return {
            **session,
            "steps": steps,
            "log_files": log_files,
        }
