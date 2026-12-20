"""End-to-end functional tests running strictly in Safe Emulator Mode (NO host PowerShell execution)."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["WSS_AGENT_EMULATOR"] = "1"
os.environ["WSS_AGENT_HEADLESS_TEST"] = "1"

from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(base_dir=tmp_path)
    with TestClient(app) as tc:
        # Guarantee emulator mode is explicitly enabled for every test
        res = tc.put("/api/settings", json={"emulator_mode": True, "provider": "demo_simulator"})
        assert res.status_code == 200
        assert res.json()["settings"]["emulator_mode"] is True
        yield tc


def _wait_session_status(client: TestClient, session_id: str, expected: set[str], timeout: float = 8.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        r = client.get(f"/api/sessions/{session_id}")
        assert r.status_code == 200
        last = r.json()["session"]
        if last["status"] in expected:
            return last
        time.sleep(0.08)
    raise AssertionError(f"Session {session_id} stayed in status={last.get('status')} (expected one of {expected})")


def test_embedded_ui_and_system_info(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert "Windows Server Security Audit Agent" in r.text
    assert "Static Audit Scripts (No AI Key)" in r.text

    info = client.get("/api/system/info").json()
    assert info["emulator_mode"] is True
    assert "data_dir" in info["paths"]


def test_settings_defaults_and_secret_masking(client: TestClient) -> None:
    data = client.get("/api/settings").json()
    s = data["settings"]
    assert s["powershell_version"] == "5.1"
    assert s["thinking_enabled"] is True  # SRD 2.1: ON by default
    assert s["read_only_auto_run"] is True
    assert s["write_critical_approval"] == "manual"

    # Update API key and ensure response masks it and never leaks plaintext
    upd = client.put(
        "/api/settings",
        json={
            "openai_api_key": "sk-test-1234567890abcdef",
            "powershell_version": "7.4",
            "execution_mode": "script",
        },
    )
    assert upd.status_code == 200
    pub = upd.json()["settings"]
    assert pub["openai_api_key"] == ""
    assert pub["openai_api_key_set"] is True
    assert "1234567890" not in pub["openai_api_key_masked"]
    assert pub["powershell_version"] == "7.4"
    assert pub["execution_mode"] == "script"


def test_full_agentic_workflow_approval_pause_and_resume(client: TestClient) -> None:
    # Start audit with Read-Only auto-run = True, Medium & Critical Write = Manual
    start = client.post(
        "/api/sessions/start",
        json={"prompt": "Perform a full security audit of this Windows Server"},
    )
    assert start.status_code == 200
    session_id = start.json()["session"]["id"]

    # Steps 1 & 2 are Read-Only (auto-executed in Safe Emulator); Step 3 is Medium Write -> waits for manual approval
    snap = _wait_session_status(client, session_id, {"waiting_approval"})
    assert len(snap["plan"]) == 4
    assert len(snap["steps"]) == 3
    assert snap["steps"][0]["status"] == "completed"
    assert snap["steps"][1]["status"] == "completed"
    assert snap["steps"][2]["access_mode"] == "Write / Editable"
    assert snap["steps"][2]["criticality"] == "Medium"
    assert snap["steps"][2]["status"] == "pending_approval"

    # Approve Step 3 (Medium Write) -> executes, then queues Step 4 (High / Critical Write) waiting for approval
    step3_id = snap["steps"][2]["id"]
    dec3 = client.post(f"/api/sessions/{session_id}/steps/{step3_id}/decision", json={"action": "approve"})
    assert dec3.status_code == 200

    snap = _wait_session_status(client, session_id, {"waiting_approval"})
    assert len(snap["steps"]) == 4
    assert snap["steps"][2]["status"] == "completed"
    assert snap["steps"][3]["criticality"] == "High / Critical"
    assert snap["steps"][3]["requires_pause"] is True
    assert snap["steps"][3]["status"] == "pending_approval"

    # Approve Step 4 -> executes and enters paused_action_required (VM snapshot / server reboot)
    step4_id = snap["steps"][3]["id"]
    dec4 = client.post(f"/api/sessions/{session_id}/steps/{step4_id}/decision", json={"action": "approve"})
    assert dec4.status_code == 200

    snap = _wait_session_status(client, session_id, {"paused_action_required"})
    assert "snapshot" in snap["pause_reason"].lower() or "restart" in snap["pause_reason"].lower()

    # Resume after simulated server restart -> finishes audit cleanly
    res = client.post(f"/api/sessions/{session_id}/resume", json={"note": "Server rebooted cleanly."})
    assert res.status_code == 200

    final_snap = _wait_session_status(client, session_id, {"completed"})
    assert "Audit & Remediation Complete" in final_snap["final_summary"]

    # Verify plain-text .txt audit trail files were generated (SRD 2.7)
    log_names = {f["name"] for f in final_snap["log_files"]}
    assert {"01_commands.txt", "02_output_errors.txt", "03_ai_interactions.txt"}.issubset(log_names)

    cmd_log = client.get(f"/api/sessions/{session_id}/logs/01_commands.txt")
    assert cmd_log.status_code == 200
    assert "EMULATOR" in cmd_log.text


def test_script_mode_generates_ps1_files(client: TestClient) -> None:
    client.put(
        "/api/settings",
        json={"execution_mode": "script", "auto_approve_all": True, "emulator_mode": True},
    )
    start = client.post("/api/sessions/start", json={"prompt": "Audit in script mode"})
    session_id = start.json()["session"]["id"]

    snap = _wait_session_status(client, session_id, {"paused_action_required"})
    assert snap["steps"][0]["execution_type"] == "ps1_script"
    script_path = Path(snap["steps"][0]["script_path"])
    assert script_path.exists()
    assert script_path.suffix == ".ps1"


def test_static_audit_scripts_run_progress_and_download(client: TestClient) -> None:
    cat = client.get("/api/static-audits/scripts").json()
    ids = {s["id"] for s in cat["scripts"]}
    assert ids == {"level1_triage", "level2_deep"}
    assert all(s["available"] for s in cat["scripts"])

    # Trigger Level 1 static audit in Safe Emulator Mode
    run_res = client.post(
        "/api/static-audits/run",
        json={"script_id": "level1_triage", "since_date": "2026-12-01", "lookback_days": 30},
    )
    assert run_res.status_code == 200
    run_id = run_res.json()["run"]["id"]

    # Poll until completed (takes ~1.4s in emulator)
    deadline = time.time() + 10.0
    run_data = {}
    while time.time() < deadline:
        r = client.get(f"/api/static-audits/runs/{run_id}").json()["run"]
        run_data = r
        if r["status"] == "completed":
            break
        time.sleep(0.12)

    assert run_data["status"] == "completed"
    assert run_data["progress_pct"] == 100
    assert run_data["completed_stages"] == 7
    assert run_data["file_size_bytes"] > 200

    # Preview & download the output .txt report
    prev = client.get(f"/api/static-audits/runs/{run_id}/preview")
    assert prev.status_code == 200
    assert "LEVEL 1" in prev.json()["content"]

    dl = client.get(f"/api/static-audits/runs/{run_id}/download")
    assert dl.status_code == 200
    assert "END OF REPORT" in dl.text
