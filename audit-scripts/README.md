# Static Audit Scripts (No AI API Key Required)

Standalone, **100% read-only** Windows PowerShell 5.1 audit scripts for **Windows Server 2016, 2019, and 2022**. Use these scripts to collect complete local security audit logs when you **do not have an AI inference API key** to run the autonomous agent — then optionally inspect the generated `.txt` report locally or paste/upload it into your preferred desktop AI tool.

- **No WinRM / remoting required** — run locally on the target server.
- **100% read-only** — never stop services, delete files, or modify IIS/registry settings.
- **Single UTF-8 `.txt` report** saved per run under `C:\SecurityAudit\`.

## Available Downloads

| Script | Typical Runtime | Output File | Download |
| --- | --- | --- | --- |
| **`IIS-Audit-Level1-Triage.ps1`** *(Run First)* | ~1–3 min | `C:\SecurityAudit\Level1-Audit_<HOST>_<TIMESTAMP>.txt` | [Download](https://raw.githubusercontent.com/bonrix/windows-server-security-ai-agent/main/audit-scripts/IIS-Audit-Level1-Triage.ps1) |
| **`IIS-Audit-Level2-DeepSearch.ps1`** *(Next Iteration)* | ~5–15 min | `C:\SecurityAudit\Level2-DeepAudit_<HOST>_<TIMESTAMP>.txt` | [Download](https://raw.githubusercontent.com/bonrix/windows-server-security-ai-agent/main/audit-scripts/IIS-Audit-Level2-DeepSearch.ps1) |

## Quick Start

1. Copy the script to `C:\SecurityAudit\` on the target Windows Server.
2. Open **Windows PowerShell (Run as Administrator)** and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\SecurityAudit\IIS-Audit-Level1-Triage.ps1
   ```
   *(Optional: add `-OutputDir "D:\Audit" -SinceDate "2026-11-15" -LookbackDays 45`.)*
3. If Level 1 flags suspicious hits, unfamiliar files, or unusual processes, run Level 2:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\SecurityAudit\IIS-Audit-Level2-DeepSearch.ps1
   ```
4. Copy the generated `.txt` file to a clean desktop and analyze it manually or with ChatGPT, Claude, or Gemini (after scanning for any sensitive internal URLs or customer hostnames you want masked).

Released into the public domain under [The Unlicense](../LICENSE).
