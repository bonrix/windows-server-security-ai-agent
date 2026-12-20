# Source Code (`src/`)

> [!CAUTION]
> **FIRST-STAGE ALPHA TESTING — DO NOT RUN ON PRODUCTION SERVERS**  
> The source code and executable here are in the **first stage of Alpha testing** and represent the **first untested release** of the code and executable. **Do NOT run this on any production Windows Server.** It is recommended **only on a trial / lab Windows Server**, and **only after a full VM/system SNAPSHOT has already been taken** and all restore/rollback procedures and precautions have been set and verified beforehand.

This folder contains the implementation source code for the **Windows Server Security Audit, Patch & Monitor AI Agent**.

## Available Implementations

- **[`html-fastapi-desktop-app/`](html-fastapi-desktop-app/README.md)** — Architecture Option A prototype: Python **FastAPI** backend + embedded **HTML/CSS/JS** desktop GUI (`pywebview` / Edge app window), SQLite reboot-safe session persistence, Windows DPAPI encrypted JSON settings, plain-text `.txt` audit logs, bundled one-click **Static Read-Only Audit Scripts** (`IIS-Audit-Level1-Triage.ps1` & `IIS-Audit-Level2-DeepSearch.ps1`), and PyInstaller `.exe` packaging.

![Desktop Application Preview](html-fastapi-desktop-app/screenshots/desktop-app-main-window.png)

## License

All source code is released into the public domain under [The Unlicense](../LICENSE) — free to copy, clone, modify, distribute, sell, or rebrand with **no attribution required**.
