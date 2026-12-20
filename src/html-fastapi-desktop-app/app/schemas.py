"""Strict Pydantic schemas implementing SRD Section 2.1 - 2.7."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


class ProviderType(str, Enum):
    OPENAI_INFERENCE = "openai_inference"
    OPENAI_WEBSOCKET = "openai_websocket"
    CLAUDE = "claude"
    GEMINI = "gemini"
    DEMO_SIMULATOR = "demo_simulator"


class ThinkingLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ExecutionMode(str, Enum):
    COMMAND = "command"
    SCRIPT = "script"


class ApprovalPolicy(str, Enum):
    MANUAL = "manual"
    AUTO = "auto"


class AccessMode(str, Enum):
    READ_ONLY = "Read-Only"
    WRITE = "Write / Editable"


class Criticality(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH_CRITICAL = "High / Critical"


class ExecutionType(str, Enum):
    INLINE_COMMAND = "inline_command"
    COMMAND_BATCH = "command_batch"
    PS1_SCRIPT = "ps1_script"


class StepStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    PAUSED = "paused"


class SessionStatus(str, Enum):
    IDLE = "idle"
    ACTIVE = "active"
    WAITING_APPROVAL = "waiting_approval"
    PAUSED_ACTION_REQUIRED = "paused_action_required"
    RESUMED = "resumed"
    COMPLETED = "completed"
    STOPPED = "stopped"
    ERROR = "error"


# --- Structured AI -> Agent JSON Protocol (SRD Section 2.3) ---

class AIStepPayload(BaseModel):
    """Exact structured step returned by the AI model."""

    execution_type: ExecutionType = Field(
        default=ExecutionType.INLINE_COMMAND,
        description="inline_command, command_batch, or ps1_script",
    )
    payload: str = Field(
        default="",
        description="Exact PowerShell command(s) or .ps1 script content to execute",
    )
    description: str = Field(
        default="",
        description="Human-readable explanation of what the command does and why",
    )
    access_mode: AccessMode = Field(
        default=AccessMode.READ_ONLY,
        description="Read-Only or Write / Editable",
    )
    criticality: Criticality = Field(
        default=Criticality.LOW,
        description="Low, Medium, or High / Critical",
    )
    requires_pause: bool = Field(
        default=False,
        description="True when execution must pause for manual intervention (snapshot/reboot)",
    )
    pause_reason: str = Field(
        default="",
        description="Highlighted user instruction explaining why the agent paused",
    )

    @field_validator("access_mode", mode="before")
    @classmethod
    def normalize_access_mode(cls, v: Any) -> str:
        if isinstance(v, AccessMode):
            return v.value
        text = str(v or "").strip().lower()
        if "write" in text or "edit" in text or "modify" in text:
            return AccessMode.WRITE.value
        return AccessMode.READ_ONLY.value

    @field_validator("criticality", mode="before")
    @classmethod
    def normalize_criticality(cls, v: Any) -> str:
        if isinstance(v, Criticality):
            return v.value
        text = str(v or "").strip().lower()
        if "high" in text or "crit" in text:
            return Criticality.HIGH_CRITICAL.value
        if "med" in text:
            return Criticality.MEDIUM.value
        return Criticality.LOW.value

    @field_validator("execution_type", mode="before")
    @classmethod
    def normalize_execution_type(cls, v: Any) -> str:
        if isinstance(v, ExecutionType):
            return v.value
        text = str(v or "").strip().lower()
        if "script" in text or "ps1" in text:
            return ExecutionType.PS1_SCRIPT.value
        if "batch" in text:
            return ExecutionType.COMMAND_BATCH.value
        return ExecutionType.INLINE_COMMAND.value


class AIAgentResponse(BaseModel):
    """Top-level JSON envelope returned by the AI provider on every turn."""

    plan: list[str] = Field(
        default_factory=list,
        description="Step-by-step Audit & Remediation Plan (typically populated on initial turn)",
    )
    analysis: str = Field(
        default="",
        description="Concise technical analysis of prior findings and next action",
    )
    is_complete: bool = Field(
        default=False,
        description="True when the audit/remediation goal is finished and no more commands are needed",
    )
    final_summary: str = Field(
        default="",
        description="Final executive summary when is_complete is true",
    )
    step: AIStepPayload | None = Field(
        default=None,
        description="Next PowerShell step to execute when is_complete is false",
    )


# --- Application Settings (SRD Section 2.1, 2.4, 2.5, 3.2) ---

class AppSettings(BaseModel):
    provider: ProviderType = ProviderType.DEMO_SIMULATOR
    model: str = "demo-security-auditor-v1"
    thinking_enabled: bool = True  # SRD 2.1: ON by default
    thinking_level: ThinkingLevel = ThinkingLevel.MEDIUM
    openai_api_key: str = ""
    claude_api_key: str = ""
    gemini_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_ws_url: str = "wss://api.openai.com/v1/realtime"
    powershell_version: str = "5.1"  # SRD 2.4: baseline PowerShell 5.1 default
    execution_mode: ExecutionMode = ExecutionMode.COMMAND
    read_only_auto_run: bool = True
    write_low_approval: ApprovalPolicy = ApprovalPolicy.MANUAL
    write_medium_approval: ApprovalPolicy = ApprovalPolicy.MANUAL
    write_critical_approval: ApprovalPolicy = ApprovalPolicy.MANUAL
    auto_approve_all: bool = False
    emulator_mode: bool = False  # True = Safe PowerShell Simulator (never runs host commands)
    static_audit_output_dir: str = ""  # Empty -> defaults to data/audit_reports


class SettingsUpdateRequest(BaseModel):
    provider: ProviderType | None = None
    model: str | None = None
    thinking_enabled: bool | None = None
    thinking_level: ThinkingLevel | None = None
    openai_api_key: str | None = None
    claude_api_key: str | None = None
    gemini_api_key: str | None = None
    openai_base_url: str | None = None
    openai_ws_url: str | None = None
    powershell_version: str | None = None
    execution_mode: ExecutionMode | None = None
    read_only_auto_run: bool | None = None
    write_low_approval: ApprovalPolicy | None = None
    write_medium_approval: ApprovalPolicy | None = None
    write_critical_approval: ApprovalPolicy | None = None
    auto_approve_all: bool | None = None
    emulator_mode: bool | None = None
    static_audit_output_dir: str | None = None


class StartAuditRequest(BaseModel):
    prompt: str = Field(..., min_length=2, max_length=8000)
    session_id: str | None = None


class StepDecisionRequest(BaseModel):
    action: Literal["approve", "skip", "stop"]
    note: str = ""


class StaticAuditStartRequest(BaseModel):
    script_id: Literal["level1_triage", "level2_deep"]
    output_dir: str = ""
    since_date: str = "2026-12-01"
    lookback_days: int = Field(default=30, ge=1, le=365)
    max_events_per_log: int = Field(default=300, ge=50, le=5000)
