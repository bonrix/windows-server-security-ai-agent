"""Multi-provider AI connector (SRD Section 2.1 & 2.3):
- OpenAI / ChatGPT Inference API (REST)
- OpenAI / ChatGPT WebSocket API (persistent session)
- Anthropic Claude API
- Google Gemini API
- Built-in Demo / Simulator AI (for safe offline workflow validation with no API key)
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from .schemas import (
    AIAgentResponse,
    AIStepPayload,
    AccessMode,
    AppSettings,
    Criticality,
    ExecutionMode,
    ExecutionType,
    ProviderType,
)

# Curated default model catalogs per provider (SRD 2.1 Dynamic Model Selection)
PROVIDER_MODELS: dict[str, list[dict[str, str]]] = {
    ProviderType.OPENAI_INFERENCE.value: [
        {"id": "gpt-5", "label": "GPT-5 (Reasoning)"},
        {"id": "gpt-4.1", "label": "GPT-4.1"},
        {"id": "o3", "label": "o3 (Deep Reasoning)"},
        {"id": "o4-mini", "label": "o4-mini (Fast Reasoning)"},
        {"id": "gpt-4o", "label": "GPT-4o"},
    ],
    ProviderType.OPENAI_WEBSOCKET.value: [
        {"id": "gpt-4o-realtime-preview", "label": "GPT-4o Realtime (WebSocket)"},
        {"id": "gpt-4o-mini-realtime-preview", "label": "GPT-4o Mini Realtime (WebSocket)"},
        {"id": "gpt-5", "label": "GPT-5 (Persistent Session)"},
    ],
    ProviderType.CLAUDE.value: [
        {"id": "claude-sonnet-4-20250514", "label": "Claude Sonnet 4 (Extended Thinking)"},
        {"id": "claude-opus-4-20250514", "label": "Claude Opus 4 (Deep Security Analysis)"},
        {"id": "claude-3-7-sonnet-20250219", "label": "Claude 3.7 Sonnet"},
        {"id": "claude-3-5-haiku-20241022", "label": "Claude 3.5 Haiku"},
    ],
    ProviderType.GEMINI.value: [
        {"id": "gemini-2.5-pro", "label": "Gemini 2.5 Pro (Thinking)"},
        {"id": "gemini-2.5-flash", "label": "Gemini 2.5 Flash (Thinking)"},
        {"id": "gemini-2.0-flash", "label": "Gemini 2.0 Flash"},
    ],
    ProviderType.DEMO_SIMULATOR.value: [
        {"id": "demo-security-auditor-v1", "label": "Built-In Security Audit Simulator (No API Key)"},
    ],
}


def build_system_prompt(settings: AppSettings) -> str:
    """Injects PowerShell version & execution mode into the AI System Prompt (SRD 2.4)."""
    mode_hint = (
        "Script Mode (.ps1): Prefer bundling 4-6 related PowerShell checks into a single cohesive .ps1 script "
        'with execution_type = "ps1_script".'
        if settings.execution_mode == ExecutionMode.SCRIPT
        else "Command Mode: Emit concise single commands or small 2-4 line batches "
        'with execution_type = "inline_command" or "command_batch".'
    )
    return f"""You are an expert Windows Server Cybersecurity Audit & Malicious Code Removal AI Agent.

TARGET EXECUTION ENVIRONMENT (STRICT RULES):
- Target OS: Windows Server 2016, 2019, or 2022.
- Execution Shell: EXCLUSIVELY Windows PowerShell version {settings.powershell_version}. NEVER generate cmd.exe syntax or Linux commands. Ensure 100% syntax compatibility with PowerShell {settings.powershell_version}.
- {mode_hint}
- Follow a safe multi-stage workflow:
  1) First turn: return a concise step-by-step `plan` array AND start with Read-Only diagnostic commands.
  2) Analyze tool outputs thoroughly before proposing any Write / Editable remediation commands.
  3) Always accurately classify `access_mode` ("Read-Only" vs "Write / Editable") and `criticality` ("Low", "Medium", or "High / Critical").
  4) Whenever a remediation requires a VM snapshot, backup, or Windows Server reboot, set `"requires_pause": true` and provide a clear `"pause_reason"`.

OUTPUT FORMAT (STRICT JSON ONLY — NO MARKDOWN FENCES OR EXTRA PROSE):
{{
  "plan": ["Step 1...", "Step 2..."],
  "analysis": "Brief technical reasoning about current state.",
  "is_complete": false,
  "final_summary": "",
  "step": {{
    "execution_type": "inline_command | command_batch | ps1_script",
    "payload": "Exact PowerShell {settings.powershell_version} command or .ps1 script content",
    "description": "Plain-English explanation of what this step does and why",
    "access_mode": "Read-Only | Write / Editable",
    "criticality": "Low | Medium | High / Critical",
    "requires_pause": false,
    "pause_reason": ""
  }}
}}
When all audit and remediation goals are satisfied, set `"is_complete": true`, `"step": null`, and populate `"final_summary"`."""


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Robustly extract the structured JSON object from LLM text (handles markdown code fences)."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            raise ValueError(f"AI response did not contain valid JSON: {raw_text[:240]}")
        return json.loads(match.group(0))


class AIProviderClient:
    """Dispatches structured JSON turns to OpenAI (REST/WebSocket), Claude, Gemini, or Demo Simulator."""

    async def generate_next_step(
        self,
        settings: AppSettings,
        conversation: list[dict[str, str]],
        step_count: int,
    ) -> tuple[AIAgentResponse, str]:
        """Return (parsed AIAgentResponse, raw_response_text)."""
        provider = settings.provider
        if provider == ProviderType.DEMO_SIMULATOR:
            resp = self._demo_simulator_turn(settings, conversation, step_count)
            raw = resp.model_dump_json(indent=2)
            return resp, raw

        system_prompt = build_system_prompt(settings)

        if provider == ProviderType.OPENAI_INFERENCE:
            raw = await self._call_openai_inference(settings, system_prompt, conversation)
        elif provider == ProviderType.OPENAI_WEBSOCKET:
            raw = await self._call_openai_websocket(settings, system_prompt, conversation)
        elif provider == ProviderType.CLAUDE:
            raw = await self._call_claude(settings, system_prompt, conversation)
        elif provider == ProviderType.GEMINI:
            raw = await self._call_gemini(settings, system_prompt, conversation)
        else:
            raise ValueError(f"Unsupported AI provider: {provider}")

        data = extract_json_object(raw)
        parsed = AIAgentResponse.model_validate(data)
        return parsed, raw

    async def fetch_available_models(self, settings: AppSettings) -> list[dict[str, str]]:
        """Return dynamically fetched models when API key is configured, falling back to curated catalog."""
        fallback = list(PROVIDER_MODELS.get(settings.provider.value, []))
        try:
            if settings.provider in (ProviderType.OPENAI_INFERENCE, ProviderType.OPENAI_WEBSOCKET) and settings.openai_api_key:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    r = await client.get(
                        f"{settings.openai_base_url.rstrip('/')}/models",
                        headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                    )
                    if r.status_code == 200:
                        ids = sorted(
                            {
                                m["id"]
                                for m in r.json().get("data", [])
                                if any(k in m["id"] for k in ("gpt", "o1", "o3", "o4"))
                            }
                        )
                        if ids:
                            return [{"id": mid, "label": mid} for mid in ids[:40]]
            elif settings.provider == ProviderType.GEMINI and settings.gemini_api_key:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    r = await client.get(
                        "https://generativelanguage.googleapis.com/v1beta/models",
                        params={"key": settings.gemini_api_key},
                    )
                    if r.status_code == 200:
                        models = []
                        for m in r.json().get("models", []):
                            name = m.get("name", "").replace("models/", "")
                            if "gemini" in name and "generateContent" in m.get("supportedGenerationMethods", []):
                                models.append({"id": name, "label": m.get("displayName", name)})
                        if models:
                            return models[:30]
            elif settings.provider == ProviderType.CLAUDE and settings.claude_api_key:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    r = await client.get(
                        "https://api.anthropic.com/v1/models",
                        headers={
                            "x-api-key": settings.claude_api_key,
                            "anthropic-version": "2023-06-01",
                        },
                    )
                    if r.status_code == 200:
                        models = [
                            {"id": m["id"], "label": m.get("display_name", m["id"])}
                            for m in r.json().get("data", [])
                        ]
                        if models:
                            return models[:30]
        except Exception:
            pass
        return fallback

    # --- OpenAI Inference (REST) ---

    async def _call_openai_inference(
        self, settings: AppSettings, system_prompt: str, conversation: list[dict[str, str]]
    ) -> str:
        if not settings.openai_api_key:
            raise ValueError("OpenAI API key is not configured. Open Settings to enter your key or switch to Built-In Simulator.")

        messages = [{"role": "system", "content": system_prompt}] + [
            {"role": m["role"], "content": m["content"]} for m in conversation
        ]
        body: dict[str, Any] = {
            "model": settings.model or "gpt-4.1",
            "messages": messages,
            "response_format": {"type": "json_object"},
        }
        # Reasoning effort for reasoning-capable models when Thinking Level is ON
        if settings.thinking_enabled and any(
            settings.model.startswith(p) for p in ("o1", "o3", "o4", "gpt-5")
        ):
            body["reasoning_effort"] = settings.thinking_level.value

        async with httpx.AsyncClient(timeout=90.0) as client:
            resp = await client.post(
                f"{settings.openai_base_url.rstrip('/')}/chat/completions",
                headers={
                    "Authorization": f"Bearer {settings.openai_api_key}",
                    "Content-Type": "application/json",
                },
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]

    # --- OpenAI WebSocket API (SRD 2.1 Persistent WebSocket support) ---

    async def _call_openai_websocket(
        self, settings: AppSettings, system_prompt: str, conversation: list[dict[str, str]]
    ) -> str:
        if not settings.openai_api_key:
            raise ValueError("OpenAI API key is not configured for WebSocket mode.")
        import websockets  # Lazy import so module stays lightweight

        model = settings.model or "gpt-4o-realtime-preview"
        ws_url = f"{settings.openai_ws_url.rstrip('/')}?model={model}"
        headers = {
            "Authorization": f"Bearer {settings.openai_api_key}",
            "OpenAI-Beta": "realtime=v1",
        }
        try:
            async with websockets.connect(ws_url, additional_headers=headers, open_timeout=20) as ws:
                await ws.send(
                    json.dumps(
                        {
                            "type": "session.update",
                            "session": {
                                "modalities": ["text"],
                                "instructions": system_prompt,
                            },
                        }
                    )
                )
                for msg in conversation:
                    role = "user" if msg["role"] != "assistant" else "assistant"
                    await ws.send(
                        json.dumps(
                            {
                                "type": "conversation.item.create",
                                "item": {
                                    "type": "message",
                                    "role": role,
                                    "content": [{"type": "input_text", "text": msg["content"]}],
                                },
                            }
                        )
                    )
                await ws.send(json.dumps({"type": "response.create", "response": {"modalities": ["text"]}}))
                chunks: list[str] = []
                async for raw_evt in ws:
                    evt = json.loads(raw_evt)
                    etype = evt.get("type", "")
                    if etype == "response.text.delta":
                        chunks.append(evt.get("delta", ""))
                    elif etype == "response.done":
                        break
                    elif etype == "error":
                        raise RuntimeError(evt.get("error", {}).get("message", "WebSocket API error"))
                if chunks:
                    return "".join(chunks)
                raise RuntimeError("OpenAI WebSocket returned an empty response.")
        except Exception:
            # Graceful fallback to OpenAI Inference REST API if model/account doesn't expose realtime WS
            return await self._call_openai_inference(settings, system_prompt, conversation)

    # --- Anthropic Claude API ---

    async def _call_claude(
        self, settings: AppSettings, system_prompt: str, conversation: list[dict[str, str]]
    ) -> str:
        if not settings.claude_api_key:
            raise ValueError("Anthropic Claude API key is not configured.")

        budget_map = {"low": 2048, "medium": 6000, "high": 12000}
        body: dict[str, Any] = {
            "model": settings.model or "claude-sonnet-4-20250514",
            "max_tokens": 16000 if settings.thinking_enabled else 4096,
            "system": system_prompt,
            "messages": [
                {"role": "assistant" if m["role"] == "assistant" else "user", "content": m["content"]}
                for m in conversation
            ],
        }
        if settings.thinking_enabled:
            body["thinking"] = {
                "type": "enabled",
                "budget_tokens": budget_map.get(settings.thinking_level.value, 6000),
            }

        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": settings.claude_api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
            text_parts = [
                blk.get("text", "") for blk in data.get("content", []) if blk.get("type") == "text"
            ]
            return "\n".join(text_parts).strip()

    # --- Google Gemini API ---

    async def _call_gemini(
        self, settings: AppSettings, system_prompt: str, conversation: list[dict[str, str]]
    ) -> str:
        if not settings.gemini_api_key:
            raise ValueError("Google Gemini API key is not configured.")

        model = settings.model or "gemini-2.5-pro"
        contents = [
            {
                "role": "model" if m["role"] == "assistant" else "user",
                "parts": [{"text": m["content"]}],
            }
            for m in conversation
        ]
        budget_map = {"low": 1024, "medium": 4096, "high": 8192}
        gen_cfg: dict[str, Any] = {"responseMimeType": "application/json"}
        if settings.thinking_enabled and "2.5" in model:
            gen_cfg["thinkingConfig"] = {"thinkingBudget": budget_map.get(settings.thinking_level.value, 4096)}
        elif not settings.thinking_enabled and "2.5" in model:
            gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}

        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": gen_cfg,
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(url, params={"key": settings.gemini_api_key}, json=body)
            resp.raise_for_status()
            data = resp.json()
            parts = data["candidates"][0]["content"]["parts"]
            text_parts = [p.get("text", "") for p in parts if "text" in p and not p.get("thought")]
            return "\n".join(text_parts).strip()

    # --- Built-In Demo / Simulator AI (Full Multi-Stage SRD Walkthrough) ---

    @staticmethod
    def _demo_simulator_turn(
        settings: AppSettings, conversation: list[dict[str, str]], step_count: int
    ) -> AIAgentResponse:
        """Deterministic 4-step workflow showcasing Plan -> Read-Only -> Medium Write -> Critical Write + Pause -> Complete."""
        exec_type = (
            ExecutionType.PS1_SCRIPT
            if settings.execution_mode == ExecutionMode.SCRIPT
            else ExecutionType.INLINE_COMMAND
        )

        plan = [
            "Step 1 (Read-Only): Collect Windows Server OS baseline, latest KBs, and listening TCP ports.",
            "Step 2 (Read-Only): Inspect Microsoft Defender posture, exclusions, and SMBv1 feature state.",
            "Step 3 (Write / Medium): Remove suspicious Defender exclusion path discovered during triage.",
            "Step 4 (Write / High-Critical + Pause): Disable legacy SMBv1 protocol and pause for VM snapshot & reboot.",
        ]

        if step_count == 0:
            payload = (
                "# Consolidated PowerShell 5.1 Read-Only Audit Script\n"
                "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime\n"
                "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5\n"
                "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess"
                if exec_type == ExecutionType.PS1_SCRIPT
                else "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess"
            )
            return AIAgentResponse(
                plan=plan,
                analysis="Generated a 4-step Windows Server audit & remediation plan. Starting with non-destructive Read-Only diagnostics.",
                is_complete=False,
                step=AIStepPayload(
                    execution_type=exec_type,
                    payload=payload,
                    description="Inspects active listening TCP ports and baseline system posture (Read-Only).",
                    access_mode=AccessMode.READ_ONLY,
                    criticality=Criticality.LOW,
                    requires_pause=False,
                ),
            )

        if step_count == 1:
            return AIAgentResponse(
                plan=plan,
                analysis="Listening ports reviewed (IIS 80/443, RDP 3389, SMB 445). Next checking Defender exclusions and SMBv1 status.",
                is_complete=False,
                step=AIStepPayload(
                    execution_type=exec_type,
                    payload="Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureVersion; Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
                    description="Checks Microsoft Defender status/exclusions and whether legacy SMBv1 is enabled (Read-Only).",
                    access_mode=AccessMode.READ_ONLY,
                    criticality=Criticality.LOW,
                    requires_pause=False,
                ),
            )

        if step_count == 2:
            return AIAgentResponse(
                plan=plan,
                analysis="Detected an unauthorized Defender exclusion (`C:\\inetpub\\temp\\suspicious_cache`) and active legacy SMBv1. Proposing Medium-risk cleanup first.",
                is_complete=False,
                step=AIStepPayload(
                    execution_type=exec_type,
                    payload="Remove-MpPreference -ExclusionPath 'C:\\inetpub\\temp\\suspicious_cache'",
                    description="Removes suspicious Microsoft Defender exclusion path so web temp directories are actively scanned.",
                    access_mode=AccessMode.WRITE,
                    criticality=Criticality.MEDIUM,
                    requires_pause=False,
                ),
            )

        if step_count == 3:
            return AIAgentResponse(
                plan=plan,
                analysis="Defender exclusion handled. Next step disables SMBv1 (High / Critical) and requires a VM snapshot & server restart.",
                is_complete=False,
                step=AIStepPayload(
                    execution_type=exec_type,
                    payload="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
                    description="Disables vulnerable legacy SMBv1 protocol. May disrupt legacy SMBv1-only file shares and requires a server reboot.",
                    access_mode=AccessMode.WRITE,
                    criticality=Criticality.HIGH_CRITICAL,
                    requires_pause=True,
                    pause_reason="Action Required: Take a VM snapshot and restart the Windows Server after SMBv1 is disabled, then click Resume.",
                ),
            )

        return AIAgentResponse(
            plan=plan,
            analysis="All planned diagnostic and remediation steps have completed and been recorded to the plain-text audit trail.",
            is_complete=True,
            final_summary=(
                "Audit & Remediation Complete: Verified listening TCP ports, inspected Defender & SMBv1 posture, "
                "remediated suspicious Defender exclusion, and disabled legacy SMBv1 with post-reboot persistence verified. "
                "Full plain-text logs are saved in the session log folder."
            ),
            step=None,
        )
