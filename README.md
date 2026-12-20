# Windows Server Security AI Agent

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
├── docs/                 # Requirements and architecture evaluation documents (PDF)
├── presentations/        # Executive overview and visual slideshow decks (PDF)
├── infographics/         # Product poster, workflow, and architecture diagrams (PNG)
├── website/              # Multi-page HTML/CSS/JS project website (GitHub Pages)
├── .github/workflows/    # GitHub Actions deployment workflow for GitHub Pages
├── .gitignore            # Git ignore rules
├── LICENSE               # The Unlicense (Public Domain)
└── README.md             # Project overview and navigation
```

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
