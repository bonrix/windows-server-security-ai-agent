"""Persistence, post-reboot session reload, and JSON protocol validation tests (SRD 2.3 & 2.6)."""

from __future__ import annotations

import os
import time
from pathlib import Path

from fastapi.testclient import TestClient

os.environ["WSS_AGENT_EMULATOR"] = "1"
os.environ["WSS_AGENT_HEADLESS_TEST"] = "1"

from app.ai_providers import build_system_prompt, extract_json_object
from app.main import create_app
from app.schemas import AIAgentResponse, AccessMode, AppSettings, Criticality, ExecutionMode


def test_srd_json_protocol_normalization() -> None:
    raw = """```json
    {
      "plan": ["Inspect ports", "Disable SMBv1"],
      "analysis": "Checking SMB",
      "is_complete": false,
      "step": {
        "execution_type": "script",
        "payload": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
        "description": "Disables SMBv1",
        "access_mode": "Write",
        "criticality": "Critical",
        "requires_pause": true,
        "pause_reason": "Restart server now"
      }
    }
    ```"""
    parsed = AIAgentResponse.model_validate(extract_json_object(raw))
    assert parsed.step is not None
    assert parsed.step.access_mode == AccessMode.WRITE
    assert parsed.step.criticality == Criticality.HIGH_CRITICAL
    assert parsed.step.requires_pause is True
    assert parsed.step.pause_reason == "Restart server now"


def test_powershell_version_injected_into_system_prompt() -> None:
    s = AppSettings(powershell_version="5.1", execution_mode=ExecutionMode.SCRIPT)
    prompt = build_system_prompt(s)
    assert "Windows PowerShell version 5.1" in prompt
    assert "Script Mode (.ps1)" in prompt


def test_post_reboot_session_persistence_across_app_restart(tmp_path: Path) -> None:
    """Simulates server reboot by shutting down app instance #1 and booting fresh instance #2 on same data dir."""
    app1 = create_app(base_dir=tmp_path)
    with TestClient(app1) as c1:
        c1.put("/api/settings", json={"emulator_mode": True, "auto_approve_all": True})
        start = c1.post("/api/sessions/start", json={"prompt": "Audit and harden SMBv1"})
        session_id = start.json()["session"]["id"]

        # Wait until Step 4 triggers Action-Required Pause (simulating pending reboot)
        deadline = time.time() + 8.0
        while time.time() < deadline:
            st = c1.get(f"/api/sessions/{session_id}").json()["session"]["status"]
            if st == "paused_action_required":
                break
            time.sleep(0.08)
        assert st == "paused_action_required"

    # --- Simulate Windows Server Reboot: spin up brand new FastAPI instance pointing to same SQLite/JSON folder ---
    app2 = create_app(base_dir=tmp_path)
    with TestClient(app2) as c2:
        latest = c2.get("/api/sessions/latest").json()["session"]
        assert latest is not None
        assert latest["id"] == session_id
        assert latest["status"] == "paused_action_required"
        assert len(latest["steps"]) == 4

        # Administrator clicks Resume after reboot
        res = c2.post(f"/api/sessions/{session_id}/resume", json={"note": "Reboot completed."})
        assert res.status_code == 200

        deadline = time.time() + 8.0
        final_status = ""
        while time.time() < deadline:
            snap = c2.get(f"/api/sessions/{session_id}").json()["session"]
            final_status = snap["status"]
            if final_status == "completed":
                break
            time.sleep(0.08)
        assert final_status == "completed"
