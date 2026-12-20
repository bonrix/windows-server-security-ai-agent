# Windows Server Security AI Agent

> [!CAUTION]
> **FIRST-STAGE ALPHA TESTING — DO NOT RUN ON PRODUCTION SERVERS**  
> The source code and executable in this repository are in the **first stage of Alpha testing** and represent the **first untested release** of the code and executable. **Do NOT run this on any production Windows Server.** It is recommended **only on a trial / lab Windows Server**, and **only after a full VM/system SNAPSHOT has already been taken** and all restore/rollback procedures and precautions have been set and verified beforehand.

**AI Security Audit, Patch & Monitor Agent** — Architecture blueprints, software requirements, executive presentations, and visual infographics for designing and building an automated Windows Server security audit, patching, and remediation agent.

> **Live Project Website:** [https://bonrix.github.io/windows-server-security-ai-agent/](https://bonrix.github.io/windows-server-security-ai-agent/)  
> **Status:** Conceptual Stage — once the Alpha version completes real Windows Server testing, source code will be published in `src/` under **The Unlicense** (public domain).

![Product Overview Poster](infographics/Product%20Overview%20Poster%20-%20AI-Security-Audit-Patch-Monitor-Agent.png)

## Introduction

**Software Requirements Document (SRD) — Windows Server Security Audit & Remediation Agent**  
*AI-Security-Audit-Patch-Monitor-Agent • Conceptual & Functional Specification*

### 1. Executive Summary & System Overview

#### 1.1 Problem Statement
System administrators maintaining **Windows Server 2016, 2019, and 2022** currently face a repetitive, error-prone manual workflow when auditing servers, fixing security issues, removing malicious code, or applying updates. Administrators must repeatedly copy commands from AI tools (such as ChatGPT), paste them into the server, copy the terminal output back to the AI, and repeat the cycle until remediation is complete.

#### 1.2 Proposed Solution
Build an AI-powered **Windows Server Security Audit & Malicious Code Removal Agent** installed directly on the target Windows Server as a standalone executable (`.exe`). Driven by a natural-language prompt, the agent communicates autonomously with an AI model using a structured JSON protocol to generate an audit plan, gather system diagnostics via PowerShell, display real-time progress and risk levels in a GUI, and apply approved remediations while maintaining full logs and session persistence across server reboots.

#### 1.3 Target Environment & Technology Stack Options
The system is designed to run directly on the target server with flexible implementation choices depending on deployment preference:

| Component | Specification / Supported Options |
| --- | --- |
| **Target Operating Systems** | Windows Server 2016, Windows Server 2019, Windows Server 2022 |
| **Execution Shell** | Exclusively Windows PowerShell (baseline PowerShell 5.1, with selectable support for newer versions) |
| **Deployment Format** | Installable Windows executable (`.exe`) running locally on the target server |
| **Architecture Option A (Web-Hosted Local UI)** | HTML frontend paired with a Python (FastAPI) or Node.js backend |
| **Architecture Option B (Native Desktop)** | C# Windows desktop application |

## Project Structure

```text
windows-server-security-ai-agent/
├── src/                  # Source code and implementation (placeholder for agent code)
├── audit-scripts/        # Standalone read-only PowerShell audit scripts (no AI key needed)
├── docs/                 # Requirements and architecture evaluation documents (PDF)
├── presentations/        # Executive overview and visual slideshow decks (PDF)
├── infographics/         # Product poster, workflow, and architecture diagrams (PNG)
├── website/              # Multi-page HTML/CSS/JS project website (GitHub Pages)
├── .github/workflows/    # GitHub Actions deployment workflow for GitHub Pages
├── .gitignore            # Git ignore rules
├── LICENSE               # The Unlicense (Public Domain)
└── README.md             # Project overview and navigation
```

## Static Audit Scripts — Without AI (`audit-scripts/`)

Don't have an AI inference API key yet? Use these **standalone, 100% read-only Windows PowerShell 5.1 audit scripts** to collect complete security audit logs locally on **Windows Server 2016, 2019, and 2022** — no WinRM/remoting required. They never stop services, delete files, or modify IIS/registry settings, and each run saves all findings into **one single UTF-8 `.txt` report**.

- **Level 1 Triage Script:** [IIS-Audit-Level1-Triage.ps1](audit-scripts/IIS-Audit-Level1-Triage.ps1) · [Direct Download](https://raw.githubusercontent.com/bonrix/windows-server-security-ai-agent/main/audit-scripts/IIS-Audit-Level1-Triage.ps1)
- **Level 2 Deep Search Script:** [IIS-Audit-Level2-DeepSearch.ps1](audit-scripts/IIS-Audit-Level2-DeepSearch.ps1) · [Direct Download](https://raw.githubusercontent.com/bonrix/windows-server-security-ai-agent/main/audit-scripts/IIS-Audit-Level2-DeepSearch.ps1)

### What Each Script Audits

| Script | Typical Runtime | Output File | Checks Included |
| --- | --- | --- | --- |
| **`IIS-Audit-Level1-Triage.ps1`** *(Run First)* | ~1–3 min | `C:\SecurityAudit\Level1-Audit_<HOST>_<TIMESTAMP>.txt` | • OS version, uptime, .NET Framework release, latest 25 KBs, and `System.Web.dll` file version/timestamp<br>• Auto-discovers all IIS sites, AppPools, physical webroots, and log directories<br>• Fast IIS log sweep for NemesIIS (`CVE-2026-142748` / `CVE-2026-105519`) patterns (`aspnet_webadmin`, `WinSxS`, `(X(A))`, `#If P=`)<br>• Recently modified/created `.aspx`/`.ashx`/`.dll`/`.exe`/`.config` files, Temp/Public `.b64` staging files, and Temporary ASP.NET Files<br>• Running `w3wp.exe` processes + any spawned child processes & active LOLBins (`cmd`, `powershell`, `vbc`, `certutil`, etc.)<br>• Listening TCP ports & active external outbound connections<br>• Non-Microsoft scheduled tasks, non-System32 services, Registry Run keys, local Admin/RDP group members, Defender status/exclusions/detections, and Firewall profiles |
| **`IIS-Audit-Level2-DeepSearch.ps1`** *(Next Iteration)* | ~5–15 min | `C:\SecurityAudit\Level2-DeepAudit_<HOST>_<TIMESTAMP>.txt` | • Authenticode signature verification of every IIS Global Native Module (catches backdoor IIS DLLs)<br>• Site `web.config` custom modules, HTTP handlers, cookieless config, and `<machineKey>` presence (secret key values are intentionally redacted)<br>• Source-code pattern hunt for web shells (`Process.Start`, `Assembly.Load`, `FromBase64String`, `VirtualAlloc`, `#If P=`, `eval(Request...)`) across all webroots<br>• SHA-256 hashes & digital signatures of recently modified webroot binaries and unsigned binaries in Temp, Public, ProgramData, PerfLogs<br>• Alternate Data Streams (ADS) check across webroots and Temp folders<br>• Full IIS + HTTPERR log threat hunt with Top External IPs and Top Targeted URIs aggregation<br>• Deep Event Log forensics: Security (`4688` w3wp children, `4720–4756` account/admin changes, `4698/4702` tasks, `1102` audit clear, `4625` brute-force summary, `4624` RDP), System (`7045` new services), PowerShell (`4104` script blocks), Defender (`1116/1117/5001/5007`), TaskScheduler (`106/140`), and Sysmon (`1/3/11` if present)<br>• Stealth persistence: WMI Permanent Event Subscriptions, IFEO Debugger hijacks, Winlogon/AppInit/LSA packages, PowerShell profiles, hosts file, BITS jobs, SMB shares, active RDP sessions, and custom Allow firewall rules |

### How to Run (No Remoting Needed)

1. Copy `IIS-Audit-Level1-Triage.ps1` to the target Windows Server (for example, `C:\SecurityAudit\`).
2. Open **Windows PowerShell (Run as Administrator)** on the server and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\SecurityAudit\IIS-Audit-Level1-Triage.ps1
   ```
   *(Optional custom date or folder: add `-OutputDir "D:\Audit" -SinceDate "2026-11-15" -LookbackDays 45`)*
3. Copy the generated single `.txt` file (`Level1-Audit_<HOST>_<TIMESTAMP>.txt`) to your clean local desktop and open it in ChatGPT Codex (or Claude / Gemini) with a prompt like:
   > *"Analyze Level1-Audit_\<HOST\>_\<TIMESTAMP\>.txt for signs of CVE-2026-142748 (NemesIIS), CVE-2026-105519, web shells, suspicious processes, persistence, or missing December 2026 patches. List confirmed issues, suspicious items needing deeper verification, and exact remediation commands."*
4. For the second iteration — especially if Level 1 flags suspicious log hits, unfamiliar files, or unusual processes — run `IIS-Audit-Level2-DeepSearch.ps1` the same way:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\SecurityAudit\IIS-Audit-Level2-DeepSearch.ps1
   ```
   Then feed `Level2-DeepAudit_<HOST>_<TIMESTAMP>.txt` to your desktop AI tool to cross-check file SHA-256 hashes, attacker IPs, Event Log timelines, and stealth persistence before executing any cleanup commands.

> **Privacy tip:** Before uploading either `.txt` report to any cloud AI model, do a quick visual scan of the output file if your server hosts sensitive internal URLs or customer hostnames you want masked.

## Documentation (`docs/`)

| Document | Description |
| --- | --- |
| [Software Requirements Document](docs/Software%20Requirements%20Document%20-%20Windows%20Server%20Security%20Audit%20%26%20Remediation%20Agent.pdf) | Functional and non-functional requirements for the Windows Server Security Audit & Remediation Agent |
| [Architecture Evaluation & Comparison](docs/Architecture%20Evaluation%20%26%20Comparison%20-%20Windows%20Server%20Security%20Audit%20%26%20Remediation%20Agent.pdf) | Technical evaluation and trade-off comparison across candidate agent architectures |

## Presentations (`presentations/`)

| Presentation | Description |
| --- | --- |
| [CTO Executive Overview Presentation](presentations/CTO%20Executive%20Overview%20Presentation%20-%20AI-Security-Audit-Patch-Monitor-Agent1.pdf) | High-level executive briefing for technical leadership |
| [Visual Slideshow Overview](presentations/Visual%20Slideshow%20Overview%20-%20AI-Security-Audit-Patch-Monitor-Agent.pdf) | Visual walkthrough slideshow covering the agent concept and workflows |

## Infographics (`infographics/`)

| Visual | Preview |
| --- | --- |
| [Product Overview Poster](infographics/Product%20Overview%20Poster%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | High-level product summary poster |
| [Architecture & Workflow Infographic](infographics/Architecture%20%26%20Workflow%20Infographic%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | End-to-end architecture and workflow overview |
| [Architecture 1 — Native On-Server Executable](infographics/Architecture%201%20-%20Native%20On-Server%20Executable%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | Native executable running directly on the Windows Server |
| [Architecture 2 — Remote AI Coding Agent](infographics/Architecture%202%20-%20Remote%20AI%20Coding%20Agent%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | Remote AI coding agent architecture |
| [Architecture 2.1 — Specialized Multi-Server Security Console](infographics/Architecture%202.1%20-%20Specialized%20Multi-Server%20Security%20Console%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | Multi-server centralized security console architecture |
| [Architecture 3 — Cloud Browser + Localhost Admin Bridge](infographics/Architecture%203%20-%20Cloud%20Browser%20%2B%20Localhost%20Admin%20Bridge%20-%20AI-Security-Audit-Patch-Monitor-Agent.png) | Cloud browser paired with a localhost admin bridge |

### Architecture & Workflow Overview

![Architecture & Workflow Infographic](infographics/Architecture%20%26%20Workflow%20Infographic%20-%20AI-Security-Audit-Patch-Monitor-Agent.png)

## Source Code (`src/`)

The [`src/`](src/README.md) directory is set up to hold the agent implementation, scripts, and tests as development progresses.

## License

Released into the **public domain** under [The Unlicense](LICENSE).

Anyone is free to copy, clone, modify, publish, use, sell, or distribute this project for any purpose — commercial or non-commercial — under any name, with **no attribution required**.
