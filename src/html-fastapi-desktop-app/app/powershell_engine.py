"""PowerShell-only execution engine (SRD Section 2.4) plus Safe Emulator/Sandbox transport."""

from __future__ import annotations

import asyncio
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable

from .paths import AppPaths
from .schemas import ExecutionType

OutputCallback = Callable[[str, str], Awaitable[None]]  # (stream: "stdout"|"stderr", line: str)


@dataclass
class PowerShellResult:
    exit_code: int
    stdout: str
    stderr: str
    script_path: str = ""
    emulated: bool = False


class PowerShellEngine:
    """Strictly executes via Windows PowerShell (5.1 or 7.x) — never CMD or alternate shells.

    When `emulator_mode=True`, simulates Windows Server 2022 PowerShell responses safely in-memory
    without spawning powershell.exe on the host machine.
    """

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    @staticmethod
    def resolve_powershell_binary(version: str) -> str:
        """Select powershell.exe (5.1) or pwsh.exe (7.x) strictly."""
        if version.startswith("7"):
            pwsh = shutil.which("pwsh") or shutil.which("pwsh.exe")
            if pwsh:
                return pwsh
        win_ps = shutil.which("powershell.exe") or shutil.which("powershell")
        if win_ps:
            return win_ps
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        return str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")

    @staticmethod
    def detect_host_summary() -> dict[str, str]:
        """Collect basic host metadata via Python stdlib (no PowerShell invocation)."""
        return {
            "hostname": platform.node() or "LOCALHOST",
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "architecture": platform.machine(),
            "powershell_51_available": str(bool(shutil.which("powershell.exe") or shutil.which("powershell"))),
            "powershell_7_available": str(bool(shutil.which("pwsh") or shutil.which("pwsh.exe"))),
        }

    async def execute(
        self,
        *,
        session_id: str,
        step_number: int,
        execution_type: ExecutionType,
        payload: str,
        powershell_version: str = "5.1",
        emulator_mode: bool = False,
        on_output: OutputCallback | None = None,
        timeout_seconds: int = 300,
    ) -> PowerShellResult:
        script_path_str = ""
        if execution_type == ExecutionType.PS1_SCRIPT:
            script_dir = self.paths.session_script_dir(session_id)
            script_file = script_dir / f"step_{step_number:03d}.ps1"
            script_file.write_text(payload, encoding="utf-8")
            script_path_str = str(script_file)

        if emulator_mode:
            return await self._execute_emulated(
                payload=payload,
                execution_type=execution_type,
                script_path=script_path_str,
                on_output=on_output,
            )

        return await self._execute_live_powershell(
            payload=payload,
            execution_type=execution_type,
            script_path=script_path_str,
            powershell_version=powershell_version,
            on_output=on_output,
            timeout_seconds=timeout_seconds,
        )

    async def _execute_emulated(
        self,
        *,
        payload: str,
        execution_type: ExecutionType,
        script_path: str,
        on_output: OutputCallback | None = None,
    ) -> PowerShellResult:
        """Safe in-memory Windows Server 2022 PowerShell simulator (zero host execution)."""
        low = payload.lower()
        lines: list[str]
        if "get-nettcpconnection" in low or "port" in low:
            lines = [
                "[EMULATOR: WIN-SRV-2022-LAB] Executing simulated PowerShell 5.1 diagnostic...",
                "LocalAddress  LocalPort  State   OwningProcess  ProcessName",
                "------------  ---------  -----   -------------  -----------",
                "0.0.0.0       80         Listen  4              System (IIS HTTP.sys)",
                "0.0.0.0       443        Listen  4              System (IIS HTTPS)",
                "0.0.0.0       3389       Listen  1124           TermService (RDP)",
                "0.0.0.0       445        Listen  4              System (SMB)",
                "127.0.0.1     5985       Listen  4              WinRM (Localhost)",
            ]
        elif "smb1" in low or "get-windowsoptionalfeature" in low or "disable-windowsoptionalfeature" in low:
            if "disable-" in low or "set-smbserverconfiguration" in low:
                lines = [
                    "[EMULATOR: WIN-SRV-2022-LAB] Applying simulated SMBv1 remediation...",
                    "Path          : ",
                    "Online        : True",
                    "RestartNeeded : True",
                    "Status        : SMB1Protocol feature marked Disabled (Reboot Required).",
                ]
            else:
                lines = [
                    "[EMULATOR: WIN-SRV-2022-LAB] Inspecting SMBv1 feature state...",
                    "FeatureName : SMB1Protocol",
                    "State       : Enabled  [WARNING: Legacy protocol active]",
                ]
        elif "get-mpcomputerstatus" in low or "defender" in low:
            lines = [
                "[EMULATOR: WIN-SRV-2022-LAB] Querying Microsoft Defender posture...",
                "AMServiceEnabled          : True",
                "AntivirusEnabled          : True",
                "RealTimeProtectionEnabled : True",
                "BehaviorMonitorEnabled    : True",
                "AntivirusSignatureVersion : 1.421.1204.0",
                "ExclusionPath             : {C:\\inetpub\\temp\\suspicious_cache}",
            ]
        elif "get-website" in low or "iis" in low or "w3wp" in low:
            lines = [
                "[EMULATOR: WIN-SRV-2022-LAB] Enumerating IIS websites & AppPools...",
                "Name               ID   State    PhysicalPath              Bindings",
                "----               --   -----    ------------              --------",
                "Default Web Site   1    Started  C:\\inetpub\\wwwroot        http *:80:, https *:443:",
                "PortalAPI          2    Started  D:\\WebApps\\PortalAPI      https *:8443:",
            ]
        elif "get-hotfix" in low or "win32_operatingsystem" in low:
            lines = [
                "[EMULATOR: WIN-SRV-2022-LAB] Collecting OS & Patch baseline...",
                "OSCaption      : Microsoft Windows Server 2022 Standard",
                "Version        : 10.0.20348",
                "Latest HotFix  : KB5046616 (Installed 2026-11-12)",
                "UptimeDays     : 27.4",
            ]
        elif "remove-mppreference" in low or "firewall" in low:
            lines = [
                "[EMULATOR: WIN-SRV-2022-LAB] Applying simulated security hardening action...",
                "Operation completed cleanly in Safe Emulator Mode (no host state altered).",
            ]
        else:
            lines = [
                f"[EMULATOR: WIN-SRV-2022-LAB] Simulated PowerShell ({execution_type.value}) execution:",
                f"Command preview: {payload.strip().splitlines()[0][:120]}",
                "Result: OK (0 errors, simulated sandbox output — no host PowerShell executed).",
            ]

        collected: list[str] = []
        for line in lines:
            await asyncio.sleep(0.05)
            collected.append(line)
            if on_output:
                await on_output("stdout", line)

        return PowerShellResult(
            exit_code=0,
            stdout="\n".join(collected),
            stderr="",
            script_path=script_path,
            emulated=True,
        )

    async def _execute_live_powershell(
        self,
        *,
        payload: str,
        execution_type: ExecutionType,
        script_path: str,
        powershell_version: str,
        on_output: OutputCallback | None,
        timeout_seconds: int,
    ) -> PowerShellResult:
        ps_bin = self.resolve_powershell_binary(powershell_version)
        if execution_type == ExecutionType.PS1_SCRIPT and script_path:
            args = [
                ps_bin,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script_path,
            ]
        else:
            # Wrap command/batch with UTF-8 output encoding so characters never garble
            wrapped = (
                "$OutputEncoding = [System.Text.Encoding]::UTF8; "
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "$ErrorActionPreference = 'Continue';\n"
                f"{payload}"
            )
            args = [
                ps_bin,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                wrapped,
            ]

        creation_flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=creation_flags,
        )

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        async def _pump(stream: asyncio.StreamReader | None, name: str, sink: list[str]) -> None:
            if stream is None:
                return
            while True:
                raw = await stream.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                sink.append(text)
                if on_output:
                    await on_output(name, text)

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _pump(proc.stdout, "stdout", stdout_lines),
                    _pump(proc.stderr, "stderr", stderr_lines),
                    proc.wait(),
                ),
                timeout=timeout_seconds,
            )
            exit_code = int(proc.returncode or 0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            msg = f"PowerShell execution timed out after {timeout_seconds} seconds."
            stderr_lines.append(msg)
            if on_output:
                await on_output("stderr", msg)
            exit_code = -1

        return PowerShellResult(
            exit_code=exit_code,
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            script_path=script_path,
            emulated=False,
        )
