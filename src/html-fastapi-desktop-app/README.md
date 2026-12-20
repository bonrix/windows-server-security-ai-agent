# Windows Server Security Audit & Remediation Agent (FastAPI + Embedded HTML Desktop App)

> [!CAUTION]
> **FIRST-STAGE ALPHA TESTING — DO NOT RUN ON PRODUCTION SERVERS**  
> This source code and executable (`WinServerSecurityAgent.exe`) are in the **first stage of Alpha testing** and represent the **first untested release** of the code and executable. **Do NOT run this on any production Windows Server.** It is recommended **only on a trial / lab Windows Server**, and **only after a full VM/system SNAPSHOT has already been taken** and all restore/rollback procedures and precautions have been set and verified beforehand.

Standalone Windows desktop/server application implementing **Architecture Option A** from the Software Requirements Document (SRD): a **Python FastAPI** backend with an **embedded HTML/CSS/JavaScript frontend**, wrapped in a native Windows desktop window (`pywebview` with automatic Edge/Chrome `--app` fallback) and compiled into a single portable `.exe` (`WinServerSecurityAgent.exe`).

> **License:** Released into the public domain under [The Unlicense](../../LICENSE) — free to copy, clone, modify, distribute, sell, or rebrand with no attribution required.

## Application Screenshot

![Windows Server Security Audit & Remediation Agent — Desktop App Main Window](screenshots/desktop-app-main-window.png)

---

## Features Implemented

### 1. AI Audit & Remediation Agent (SRD Sections 2 & 3)
- **Multi-Provider AI Support:**
  - **OpenAI / ChatGPT** — standard Inference REST API and WebSocket API
  - **Anthropic Claude API** — with Extended Thinking budget support
  - **Google Gemini API** — with Thinking Config support
  - **Built-In Security Audit Simulator** — offline demo mode for testing approval gates and pause/resume workflows without an API key
- **Dynamic Model Selection & Thinking Level Control:** Thinking Level defaults to **ON** (Low / Medium / High).
- **Strict Structured JSON Protocol:** Parses `execution_type`, `payload`, `description`, `access_mode`, `criticality`, `requires_pause`, and `pause_reason`.
- **PowerShell-Only Execution Engine:** Exclusively invokes Windows PowerShell (`powershell.exe` 5.1 baseline by default, or `pwsh.exe` 7.x), injecting the chosen version into the AI system prompt. Supports **Command Mode** and **Script Mode (`.ps1`)**.
- **Granular Governance & Safety Matrix:** Independent Read-Only auto-run checkbox, Manual vs. Auto approval toggles for **Low**, **Medium**, and **High / Critical** write operations, plus global **Auto-Approve All** and **Safe Emulator Mode**.
- **Reboot-Safe Session Persistence (SQLite):** Commits every step and AI message immediately to `data/agent_sessions.db`. Supports **Action-Required Pause** banners (VM snapshot / server reboot) and one-click **Resume Last Session**.
- **Plain-Text Audit Trail (`.txt`):** Automatically writes `01_commands.txt`, `02_output_errors.txt`, and `03_ai_interactions.txt` per session inside `data/logs/<session_id>/`.

### 2. Static Read-Only Audit Scripts GUI (No AI API Key Needed)
- Bundles both 100% read-only PowerShell 5.1 scripts inside the executable:
  - `IIS-Audit-Level1-Triage.ps1` (7 stages, ~1–3 min)
  - `IIS-Audit-Level2-DeepSearch.ps1` (6 stages, ~5–15 min)
- One-click execution right inside the GUI with configurable `Output Folder`, `Since Date`, `Lookback Days`, and `Max Events`.
- Real-time section progress bar, elapsed timer, live output log, and automatic unlock of the **Download Output File (.txt)** and **Preview Report** buttons once complete.

---

## Portable Runtime Folder Structure

When `WinServerSecurityAgent.exe` runs on a Windows Server (or from source), it automatically creates and maintains a clean `data/` directory beside the executable:

```text
<AppDirectory>/
├── WinServerSecurityAgent.exe
└── data/
    ├── settings.json                 # Provider config & policies (API keys encrypted via Windows DPAPI)
    ├── agent_sessions.db             # SQLite WAL database (reboot-safe sessions, chat history, steps, static runs)
    ├── logs/
    │   └── <session_id>/
    │       ├── 01_commands.txt       # Executed PowerShell commands & .ps1 scripts
    │       ├── 02_output_errors.txt  # Captured stdout / stderr & exit codes
    │       └── 03_ai_interactions.txt# Full AI request/response JSON audit trail
    ├── scripts/
    │   ├── static_audit/             # Bundled IIS-Audit-Level1-Triage.ps1 & IIS-Audit-Level2-DeepSearch.ps1
    │   └── ai_generated/             # Script-Mode (.ps1) files generated per session
    └── audit_reports/                # Generated Level1 / Level2 UTF-8 .txt audit reports
```

---

## Running From Source (Development)

```powershell
cd src\html-fastapi-desktop-app
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt -r requirements-dev.txt

# Launch Desktop App (Safe Emulator Mode — never touches host PowerShell)
.\.venv\Scripts\python.exe run_app.py --emulator

# Launch Desktop App (Live Local Windows PowerShell — for target Windows Server)
.\.venv\Scripts\python.exe run_app.py
```

### CLI Options
- `--emulator` — Enables Safe PowerShell Emulator Mode (dry-run sandbox; no host PowerShell commands run)
- `--web-only` — Launches Edge/Chrome `--app` window or browser instead of WebView2
- `--no-browser` — Runs the FastAPI local server only and prints the `http://127.0.0.1:<port>` URL
- `--port <N>` — Bind a specific localhost port (default auto-selects starting at `8765`)

---

## Running Safe Automated Tests (No Host PowerShell Executed)

```powershell
cd src\html-fastapi-desktop-app
.\.venv\Scripts\pytest.exe -v
```

All automated tests run strictly with `WSS_AGENT_EMULATOR=1` so zero mutating PowerShell commands are executed on your workstation.

---

## Building the Standalone Windows `.exe`

```powershell
cd src\html-fastapi-desktop-app
.\build_exe.ps1
```

Output executable: `src\html-fastapi-desktop-app\dist\WinServerSecurityAgent.exe`
