# Windows Server Security AI Agent

**AI Security Audit, Patch & Monitor Agent** — Architecture blueprints, software requirements, executive presentations, and visual infographics for designing and building an automated Windows Server security audit, patching, and remediation agent.

> **Live Project Website:** [https://bonrix.github.io/windows-server-security-ai-agent/](https://bonrix.github.io/windows-server-security-ai-agent/)  
> **Status:** Conceptual Stage — once the Alpha version completes real Windows Server testing, source code will be published in `src/` under **The Unlicense** (public domain).

![Product Overview Poster](infographics/Product%20Overview%20Poster%20-%20AI-Security-Audit-Patch-Monitor-Agent.png)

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
