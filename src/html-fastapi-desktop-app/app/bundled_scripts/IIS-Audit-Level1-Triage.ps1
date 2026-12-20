<#
.SYNOPSIS
    Level 1 Read-Only Security Audit & Triage Script for Windows Server (2016 / 2019 / 2022) IIS & .NET Servers.
.DESCRIPTION
    Runs locally with NO WinRM/Remoting required. Strictly READ-ONLY (does not modify, stop, or delete anything).
    Collects OS/patch status, System.Web.dll version, IIS sites/app pools, CVE-2026-142748 (NemesIIS) & CVE-2026-105519
    indicators, active processes/w3wp children, network connections, persistence quick checks, accounts, and Defender status.
    Saves all output into a single clean UTF-8 text file ready for offline analysis or AI triage (Codex / Claude / Gemini).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\IIS-Audit-Level1-Triage.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\IIS-Audit-Level1-Triage.ps1 -OutputDir "D:\AuditReports" -SinceDate "2026-11-15" -LookbackDays 45
#>

[CmdletBinding()]
param(
    [string]$OutputDir = "C:\SecurityAudit",
    [string]$SinceDate = "2026-12-01",
    [int]$LookbackDays = 30
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$hostName   = $env:COMPUTERNAME
$timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$reportFile = Join-Path -Path $OutputDir -ChildPath ("Level1-Audit_{0}_{1}.txt" -f $hostName, $timestamp)
$utf8NoBom  = New-Object System.Text.UTF8Encoding($false)

try {
    $sinceDt = [datetime]::Parse($SinceDate)
} catch {
    $sinceDt = (Get-Date).AddDays(-$LookbackDays)
}
$lookbackDt = (Get-Date).AddDays(-$LookbackDays)

function Write-Report {
    param([string]$Text = "")
    [System.IO.File]::AppendAllText($reportFile, ($Text + [Environment]::NewLine), $utf8NoBom)
}

function Write-Section {
    param([string]$Title)
    $bar = "=" * 95
    Write-Host "[+] Running: $Title" -ForegroundColor Cyan
    Write-Report ""
    Write-Report $bar
    Write-Report ("SECTION: {0}  |  Time: {1}" -f $Title, (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    Write-Report $bar
}

function Invoke-AuditBlock {
    param(
        [string]$Label,
        [scriptblock]$ScriptBlock
    )
    Write-Report ("--- {0} ---" -f $Label)
    try {
        $result = & $ScriptBlock 2>&1
        if ($null -eq $result -or ($result -is [array] -and $result.Count -eq 0)) {
            Write-Report "(No entries / zero hits found)"
        } else {
            $formatted = ($result | Out-String -Width 300).TrimEnd()
            if ([string]::IsNullOrWhiteSpace($formatted)) {
                Write-Report "(No entries / zero hits found)"
            } else {
                Write-Report $formatted
            }
        }
    } catch {
        Write-Report ("[ERROR in '{0}']: {1}" -f $Label, $_.Exception.Message)
    }
    Write-Report ""
}

# Check Administrator elevation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# Header
Write-Report ("#" * 95)
Write-Report "WINDOWS SERVER IIS / .NET - LEVEL 1 SECURITY AUDIT REPORT (READ-ONLY)"
Write-Report ("#" * 95)
Write-Report ("Host Name        : {0}" -f $hostName)
Write-Report ("Generated At     : {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"))
Write-Report ("Executed As      : {0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
Write-Report ("Admin Elevated   : {0}" -f $isAdmin)
Write-Report ("File Lookback    : Since {0} (Log Lookback: {1} days)" -f $sinceDt.ToString("yyyy-MM-dd"), $LookbackDays)
Write-Report ("Output Report    : {0}" -f $reportFile)
if (-not $isAdmin) {
    Write-Report "[WARNING] Script is NOT running as Administrator. Some IIS, Defender, and security details may be incomplete."
    Write-Warning "Not running as Administrator! Re-run in an elevated PowerShell prompt for full results."
}

# ==============================================================================
# 1. OS, .NET FRAMEWORK & PATCH BASELINE
# ==============================================================================
Write-Section "1. OS, .NET FRAMEWORK & PATCH BASELINE"

Invoke-AuditBlock "Operating System & Uptime" {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    [PSCustomObject]@{
        ComputerName   = $cs.Name
        Domain         = $cs.Domain
        PartOfDomain   = $cs.PartOfDomain
        OSCaption      = $os.Caption
        Version        = $os.Version
        BuildNumber    = $os.BuildNumber
        LastBootUpTime = $os.LastBootUpTime
        UptimeDays     = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2)
    } | Format-List
}

Invoke-AuditBlock "Installed .NET Framework 4.x Release Info" {
    $ndpPath = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"
    if (Test-Path $ndpPath) {
        $p = Get-ItemProperty -Path $ndpPath
        $verMap = switch ($p.Release) {
            { $_ -ge 533320 } { "4.8.1 or later"; break }
            { $_ -ge 528040 } { "4.8"; break }
            { $_ -ge 461808 } { "4.7.2"; break }
            { $_ -ge 461308 } { "4.7.1"; break }
            { $_ -ge 460798 } { "4.7"; break }
            { $_ -ge 394802 } { "4.6.2"; break }
            default           { "4.6.1 or earlier" }
        }
        [PSCustomObject]@{
            Version      = $p.Version
            ReleaseKey   = $p.Release
            DetectedName = $verMap
        } | Format-List
    } else {
        "Registry key not found: $ndpPath"
    }
}

Invoke-AuditBlock "System.Web.dll Binary Versions (Verify Dec 2026 Patch & Full Reboot)" {
    $dllPaths = @(
        "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
        "C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
    )
    $rows = foreach ($p in $dllPaths) {
        if (Test-Path $p) {
            $item = Get-Item $p
            [PSCustomObject]@{
                Path           = $item.FullName
                FileVersion    = $item.VersionInfo.FileVersion
                ProductVersion = $item.VersionInfo.ProductVersion
                LastWriteTime  = $item.LastWriteTime
                SizeBytes      = $item.Length
            }
        }
    }
    if ($rows) { $rows | Format-Table -AutoSize }
}

Invoke-AuditBlock "Latest 25 Installed Windows HotFixes / KBs" {
    Get-HotFix |
        Sort-Object -Property InstalledOn -Descending -ErrorAction SilentlyContinue |
        Select-Object -First 25 HotFixID, Description, InstalledOn, InstalledBy |
        Format-Table -AutoSize
}

# ==============================================================================
# 2. IIS SERVICES, SITES, APP POOLS & WEBROOT DISCOVERY
# ==============================================================================
Write-Section "2. IIS SERVICES, SITES, APP POOLS & WEBROOT DISCOVERY"

$webRoots = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
$logDirs  = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

if (Test-Path "C:\inetpub\wwwroot") { [void]$webRoots.Add("C:\inetpub\wwwroot") }
if (Test-Path "C:\inetpub\logs\LogFiles") { [void]$logDirs.Add("C:\inetpub\logs\LogFiles") }

Invoke-AuditBlock "IIS Core Services Status" {
    Get-Service -Name W3SVC, WAS, IISADMIN, NetTcpActivator -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Status, StartType |
        Format-Table -AutoSize
}

Invoke-AuditBlock "IIS Websites & Physical Paths" {
    $loaded = $false
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $loaded = $true
    } catch {
        $loaded = $false
    }

    if ($loaded) {
        $sites = Get-Website
        foreach ($s in $sites) {
            if ($s.physicalPath) {
                $phys = [Environment]::ExpandEnvironmentVariables($s.physicalPath)
                if ($phys -and (Test-Path $phys)) { [void]$webRoots.Add($phys) }
            }
            if ($s.logFile -and $s.logFile.directory) {
                $ld = [Environment]::ExpandEnvironmentVariables($s.logFile.directory)
                if ($ld -and (Test-Path $ld)) { [void]$logDirs.Add($ld) }
            }
        }
        $sites | Select-Object ID, Name, State, PhysicalPath, @{
            Name = "Bindings"
            Expression = {
                if ($_.Bindings -and $_.Bindings.Collection) {
                    ($_.Bindings.Collection | ForEach-Object { "$($_.protocol):$($_.bindingInformation)" }) -join "; "
                } else { "" }
            }
        } | Format-Table -AutoSize
    } else {
        $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) {
            & $appcmd list site
            & $appcmd list vdir
        } else {
            "WebAdministration module and appcmd.exe not found (IIS may not be installed)."
        }
    }
}

Invoke-AuditBlock "IIS Application Pools" {
    if (Get-Module WebAdministration) {
        Get-ChildItem IIS:\AppPools | Select-Object Name, State, managedRuntimeVersion, managedPipelineMode,
            @{ Name = "IdentityType"; Expression = { $_.processModel.identityType } },
            @{ Name = "UserName"; Expression = { $_.processModel.userName } } |
            Format-Table -AutoSize
    } else {
        $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) { & $appcmd list apppool } else { "IIS AppPool query unavailable." }
    }
}

Invoke-AuditBlock "Discovered Webroots & IIS Log Directories to Scan" {
    Write-Output "Webroots:"
    $webRoots | Sort-Object | ForEach-Object { "  - $_" }
    Write-Output "Log Directories:"
    $logDirs  | Sort-Object | ForEach-Object { "  - $_" }
}

# ==============================================================================
# 3. CVE-2026-142748 (NemesIIS) & CVE-2026-105519 FAST INDICATOR SWEEP
# ==============================================================================
Write-Section "3. CVE-2026-142748 (NemesIIS) & CVE-2026-105519 FAST INDICATOR SWEEP"

Invoke-AuditBlock "IIS Log Fast Hunt (Last $LookbackDays Days - Max 200 Hits; Full Scan in Level 2)" {
    $pattern = "aspnet_webadmin|WinSxS|\(X\(A\)\)|#If P=|cmd\.exe|powershell|certutil|whoami"
    $hits = @()
    foreach ($ld in $logDirs) {
        $logFiles = Get-ChildItem -Path $ld -Filter "*.log" -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $lookbackDt } |
            Sort-Object LastWriteTime -Descending

        foreach ($lf in $logFiles) {
            if ($hits.Count -ge 200) { break }
            $logHits = Select-String -Path $lf.FullName -Pattern $pattern -ErrorAction SilentlyContinue
            if ($logHits) {
                foreach ($m in $logHits) {
                    if ($m.Line.StartsWith("#")) { continue }
                    $hits += [PSCustomObject]@{
                        File       = $lf.FullName
                        LineNumber = $m.LineNumber
                        Line       = if ($m.Line.Length -gt 240) { $m.Line.Substring(0, 240) + "..." } else { $m.Line }
                    }
                    if ($hits.Count -ge 200) { break }
                }
            }
        }
    }
    if ($hits.Count -gt 0) {
        Write-Output ("Total hits shown: {0} (capped at 200 in Level 1)" -f $hits.Count)
        $hits | Format-Table -AutoSize -Wrap
    }
}

Invoke-AuditBlock "Recently Created/Modified Web & Executable Files in Webroots (Since $($sinceDt.ToString('yyyy-MM-dd')))" {
    $exts = @("*.aspx","*.ashx","*.asmx","*.ascx","*.cshtml","*.vbhtml","*.dll","*.exe","*.ps1","*.bat","*.cmd","*.vbs","*.config")
    $found = @()
    foreach ($wr in $webRoots) {
        $found += Get-ChildItem -Path $wr -Include $exts -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $sinceDt -or $_.CreationTime -ge $sinceDt } |
            Select-Object FullName, Length, CreationTime, LastWriteTime
    }
    if ($found.Count -gt 0) {
        $found | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | Format-Table -AutoSize
    }
}

Invoke-AuditBlock "Suspicious Staging Files in Temp & Public Folders (*.b64, *.exe, *.dll, *.ps1, *.bat, *.vbs, *.zip)" {
    $tempDirs = @("C:\Windows\Temp", $env:TEMP, "C:\Users\Public", "C:\Temp") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    $stageExts = @("*.b64","*.exe","*.dll","*.ps1","*.bat","*.cmd","*.vbs","*.hta","*.zip","*.7z")
    $found = @()
    foreach ($td in $tempDirs) {
        $found += Get-ChildItem -Path $td -Include $stageExts -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $sinceDt -or $_.Extension -ieq ".b64" } |
            Select-Object FullName, Length, CreationTime, LastWriteTime
    }
    if ($found.Count -gt 0) {
        $found | Sort-Object LastWriteTime -Descending | Select-Object -First 150 | Format-Table -AutoSize
    }
}

Invoke-AuditBlock "Recent Temporary ASP.NET Files (Since $($sinceDt.ToString('yyyy-MM-dd')))" {
    $aspDirs = @(
        "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
        "C:\Windows\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
    ) | Where-Object { Test-Path $_ }

    $found = @()
    foreach ($ad in $aspDirs) {
        $found += Get-ChildItem -Path $ad -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $sinceDt -and ($_.Name -like "App_Web_*" -or $_.Extension -in ".dll",".compiled",".cs",".vb",".out") } |
            Select-Object FullName, Length, CreationTime, LastWriteTime
    }
    if ($found.Count -gt 0) {
        $found | Sort-Object LastWriteTime -Descending | Select-Object -First 100 | Format-Table -AutoSize
    }
}

# ==============================================================================
# 4. ACTIVE PROCESSES & W3WP CHILD-PROCESS CHECK
# ==============================================================================
Write-Section "4. ACTIVE PROCESSES & W3WP CHILD-PROCESS CHECK"

$allProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue

Invoke-AuditBlock "CRITICAL CHECK: Running w3wp.exe & Any Direct Child Processes" {
    $w3wps = $allProcs | Where-Object { $_.Name -ieq "w3wp.exe" }
    if ($w3wps) {
        Write-Output "Active w3wp.exe workers:"
        $w3wps | Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine | Format-Table -AutoSize -Wrap

        $w3wpIds = $w3wps | ForEach-Object { $_.ProcessId }
        $children = $allProcs | Where-Object { $w3wpIds -contains $_.ParentProcessId }
        Write-Output "Child processes spawned by w3wp.exe:"
        if ($children) {
            $children | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine | Format-Table -AutoSize -Wrap
        } else {
            "(None currently running)"
        }
    } else {
        "No w3wp.exe process currently running."
    }
}

Invoke-AuditBlock "Suspicious Running Interpreters / LOLBins (powershell, cmd, vbc, csc, certutil, mshta, rundll32, wscript, cscript, bitsadmin)" {
    $watchNames = @("powershell.exe","pwsh.exe","cmd.exe","vbc.exe","csc.exe","certutil.exe","mshta.exe","rundll32.exe","wscript.exe","cscript.exe","bitsadmin.exe","expand.exe","whoami.exe","schtasks.exe","curl.exe")
    $procMap = @{}
    foreach ($p in $allProcs) { $procMap[$p.ProcessId] = $p.Name }

    $allProcs | Where-Object { $_.Name -and ($watchNames -contains $_.Name.ToLower()) } |
        Select-Object ProcessId, ParentProcessId,
            @{ Name = "ParentName"; Expression = { $procMap[$_.ParentProcessId] } },
            Name, CreationDate, CommandLine |
        Format-Table -AutoSize -Wrap
}

Invoke-AuditBlock "All Running Processes with Executable Paths" {
    $allProcs |
        Sort-Object Name |
        Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath |
        Format-Table -AutoSize
}

# ==============================================================================
# 5. NETWORK CONNECTIONS & LISTENING PORTS
# ==============================================================================
Write-Section "5. NETWORK CONNECTIONS & LISTENING PORTS"

$procLookup = @{}
foreach ($p in $allProcs) { $procLookup[$p.ProcessId] = $p }

Invoke-AuditBlock "Listening TCP Ports" {
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort |
        Select-Object LocalAddress, LocalPort, OwningProcess,
            @{ Name = "ProcessName"; Expression = { if ($procLookup.ContainsKey($_.OwningProcess)) { $procLookup[$_.OwningProcess].Name } } },
            @{ Name = "ExecutablePath"; Expression = { if ($procLookup.ContainsKey($_.OwningProcess)) { $procLookup[$_.OwningProcess].ExecutablePath } } } |
        Format-Table -AutoSize
}

Invoke-AuditBlock "Active Established External TCP Connections (Excluding Loopback)" {
    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notin @("127.0.0.1", "::1", "0.0.0.0", "::") } |
        Sort-Object RemoteAddress, RemotePort |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
            @{ Name = "ProcessName"; Expression = { if ($procLookup.ContainsKey($_.OwningProcess)) { $procLookup[$_.OwningProcess].Name } } },
            @{ Name = "CommandLine"; Expression = { if ($procLookup.ContainsKey($_.OwningProcess)) { $procLookup[$_.OwningProcess].CommandLine } } } |
        Format-Table -AutoSize -Wrap
}

# ==============================================================================
# 6. PERSISTENCE QUICK CHECK
# ==============================================================================
Write-Section "6. PERSISTENCE QUICK CHECK"

Invoke-AuditBlock "Non-Microsoft Scheduled Tasks (or Tasks Modified Since $($sinceDt.ToString('yyyy-MM-dd')))" {
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object {
            $isRecent = $false
            if ($_.Date) {
                try { $isRecent = ([datetime]$_.Date -ge $sinceDt) } catch { $isRecent = $false }
            }
            ($_.TaskPath -notlike "\Microsoft\*") -or $isRecent
        } |
        Select-Object TaskName, TaskPath, State, Date,
            @{ Name = "RunAs"; Expression = { $_.Principal.UserId } },
            @{ Name = "Actions"; Expression = { ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | " } } |
        Format-Table -AutoSize -Wrap
}

Invoke-AuditBlock "Non-System32 Running or Auto-Start Services" {
    Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.State -eq "Running" -or $_.StartMode -eq "Auto") -and
            $_.PathName -and
            $_.PathName -notmatch '^"?C:\\Windows\\System32\\' -and
            $_.PathName -notmatch '^"?C:\\Windows\\SysWOW64\\'
        } |
        Select-Object Name, DisplayName, State, StartMode, StartName, PathName |
        Sort-Object Name |
        Format-Table -AutoSize -Wrap
}

Invoke-AuditBlock "Registry Run / RunOnce Startup Keys" {
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    $rows = foreach ($rk in $runKeys) {
        if (Test-Path $rk) {
            $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
            if ($props) {
                $names = $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS(Path|ParentPath|ChildName|Drive|Provider)$" }
                foreach ($n in $names) {
                    [PSCustomObject]@{
                        Key   = $rk
                        Name  = $n.Name
                        Value = $n.Value
                    }
                }
            }
        }
    }
    if ($rows) { $rows | Format-Table -AutoSize -Wrap }
}

# ==============================================================================
# 7. LOCAL ACCOUNTS, ADMIN GROUPS, DEFENDER & FIREWALL
# ==============================================================================
Write-Section "7. LOCAL ACCOUNTS, ADMIN GROUPS, DEFENDER & FIREWALL"

Invoke-AuditBlock "Local User Accounts" {
    try {
        Get-LocalUser -ErrorAction Stop |
            Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description |
            Format-Table -AutoSize
    } catch {
        Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=True" |
            Select-Object Name, Disabled, Lockout, PasswordChangeable, Description |
            Format-Table -AutoSize
    }
}

Invoke-AuditBlock "Local Administrators & Remote Desktop Users Group Members" {
    foreach ($grp in @("Administrators", "Remote Desktop Users")) {
        Write-Output ("Group: {0}" -f $grp)
        try {
            Get-LocalGroupMember -Group $grp -ErrorAction Stop |
                Select-Object ObjectClass, Name, PrincipalSource |
                Format-Table -AutoSize
        } catch {
            & net localgroup $grp
        }
    }
}

Invoke-AuditBlock "Microsoft Defender Status, Exclusions & Threat Detections" {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        Write-Output "[Defender Status]"
        Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled,
            BehaviorMonitorEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime |
            Format-List

        Write-Output "[Defender Exclusions (Verify No Attacker-Added Paths/Extensions)]"
        $pref = Get-MpPreference
        [PSCustomObject]@{
            ExclusionPath      = ($pref.ExclusionPath -join "; ")
            ExclusionExtension = ($pref.ExclusionExtension -join "; ")
            ExclusionProcess   = ($pref.ExclusionProcess -join "; ")
            DisableRealtime    = $pref.DisableRealtimeMonitoring
        } | Format-List

        Write-Output "[Defender Recent Threat Detections]"
        $threats = Get-MpThreatDetection -ErrorAction SilentlyContinue
        if ($threats) {
            $threats | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, ProcessName, Resources | Format-Table -AutoSize -Wrap
        } else {
            "(No Defender threat detections logged)"
        }
    } else {
        "Microsoft Defender cmdlets not available on this server."
    }
}

Invoke-AuditBlock "Windows Firewall Profile Status" {
    Get-NetFirewallProfile -ErrorAction SilentlyContinue |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
        Format-Table -AutoSize
}

Write-Report ("#" * 95)
Write-Report ("END OF LEVEL 1 AUDIT REPORT  |  Completed: {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Write-Report ("#" * 95)

Write-Host ""
Write-Host "[DONE] Level 1 Audit complete!" -ForegroundColor Green
Write-Host "Report saved to: $reportFile" -ForegroundColor Yellow
