<#
.SYNOPSIS
    Level 2 Deep Forensic Search Script for Windows Server (2016 / 2019 / 2022) IIS & .NET Servers.
.DESCRIPTION
    Second-iteration deep search. Runs locally with NO WinRM/Remoting required. Strictly READ-ONLY.
    Performs deep IIS module/handler signature verification, web-shell source pattern scanning, SHA-256 hashing of
    recent binaries, full IIS + HTTPERR log threat hunting with IP/URI aggregation, unsigned binary detection across
    temp/public/ProgramData folders, Alternate Data Stream checks, deep Windows Event Log forensics (Security, System,
    PowerShell 4104, Defender, TaskScheduler, Sysmon), and stealth persistence audits (WMI, IFEO, Winlogon, BITS, Firewall).
    Does NOT print raw passwords or machineKey secrets into the report so the output file is safer for offline AI analysis.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\IIS-Audit-Level2-DeepSearch.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\IIS-Audit-Level2-DeepSearch.ps1 -OutputDir "D:\AuditReports" -SinceDate "2026-11-15" -LookbackDays 45
#>

[CmdletBinding()]
param(
    [string]$OutputDir = "C:\SecurityAudit",
    [string]$SinceDate = "2026-12-01",
    [int]$LookbackDays = 30,
    [int]$MaxEventsPerLog = 300
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$hostName   = $env:COMPUTERNAME
$timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$reportFile = Join-Path -Path $OutputDir -ChildPath ("Level2-DeepAudit_{0}_{1}.txt" -f $hostName, $timestamp)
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
    Write-Host "[+] Deep Scan: $Title" -ForegroundColor Cyan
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

function Get-SafeFileHash {
    param([string]$Path)
    try {
        return (Get-FileHash -Path $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch {
        return "HASH_ERROR"
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# Discover IIS webroots and log folders
$webRoots = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
$logDirs  = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
if (Test-Path "C:\inetpub\wwwroot") { [void]$webRoots.Add("C:\inetpub\wwwroot") }
if (Test-Path "C:\inetpub\logs\LogFiles") { [void]$logDirs.Add("C:\inetpub\logs\LogFiles") }
if (Test-Path "C:\Windows\System32\LogFiles\HTTPERR") { [void]$logDirs.Add("C:\Windows\System32\LogFiles\HTTPERR") }

try {
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($s in (Get-Website)) {
        if ($s.physicalPath) {
            $phys = [Environment]::ExpandEnvironmentVariables($s.physicalPath)
            if ($phys -and (Test-Path $phys)) { [void]$webRoots.Add($phys) }
        }
        if ($s.logFile -and $s.logFile.directory) {
            $ld = [Environment]::ExpandEnvironmentVariables($s.logFile.directory)
            if ($ld -and (Test-Path $ld)) { [void]$logDirs.Add($ld) }
        }
    }
} catch {}

# Header
Write-Report ("#" * 95)
Write-Report "WINDOWS SERVER IIS / .NET - LEVEL 2 DEEP FORENSIC AUDIT REPORT (READ-ONLY)"
Write-Report ("#" * 95)
Write-Report ("Host Name        : {0}" -f $hostName)
Write-Report ("Generated At     : {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"))
Write-Report ("Executed As      : {0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
Write-Report ("Admin Elevated   : {0}" -f $isAdmin)
Write-Report ("Since Date       : {0}  |  Lookback Days: {1}" -f $sinceDt.ToString("yyyy-MM-dd"), $LookbackDays)
Write-Report ("Output Report    : {0}" -f $reportFile)
if (-not $isAdmin) {
    Write-Report "[WARNING] Script is NOT running as Administrator. Security/Sysmon Event Logs and IIS configs will be incomplete."
    Write-Warning "Not running as Administrator! Re-run in an elevated PowerShell prompt for full forensic visibility."
}

# ==============================================================================
# 1. DEEP IIS NATIVE/MANAGED MODULES, HANDLERS & CONFIG AUDIT
# ==============================================================================
Write-Section "1. DEEP IIS NATIVE/MANAGED MODULES, HANDLERS & CONFIG AUDIT"

Invoke-AuditBlock "IIS Global Native Modules & Authenticode Signature Verification (Detects Malicious IIS Backdoor DLLs)" {
    $appHost = "$env:windir\system32\inetsrv\config\applicationHost.config"
    if (Test-Path $appHost) {
        [xml]$xml = Get-Content -Path $appHost -Raw
        $mods = $xml.configuration.'system.webServer'.globalModules.add
        $rows = foreach ($m in $mods) {
            $imgPath = [Environment]::ExpandEnvironmentVariables($m.image)
            $sigStatus = "FileNotFound"
            $signer = ""
            $lwt = ""
            if (Test-Path $imgPath) {
                $sig = Get-AuthenticodeSignature -FilePath $imgPath -ErrorAction SilentlyContinue
                $sigStatus = if ($sig) { [string]$sig.Status } else { "Unknown" }
                $signer    = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "NONE" }
                $lwt       = (Get-Item $imgPath).LastWriteTime
            }
            [PSCustomObject]@{
                Name          = $m.name
                Image         = $imgPath
                SigStatus     = $sigStatus
                Signer        = $signer
                LastWriteTime = $lwt
            }
        }
        Write-Output "[Non-Valid or Non-Microsoft Native Modules - HIGH PRIORITY]"
        $flagged = $rows | Where-Object { $_.SigStatus -ne "Valid" -or $_.Signer -notlike "*Microsoft*" }
        if ($flagged) { $flagged | Format-Table -AutoSize -Wrap } else { "(All IIS global native modules are validly signed by Microsoft)" }

        Write-Output ""
        Write-Output "[Full IIS Global Native Modules List]"
        $rows | Select-Object Name, SigStatus, LastWriteTime, Image | Format-Table -AutoSize
    } else {
        "applicationHost.config not found at $appHost"
    }
}

Invoke-AuditBlock "IIS Managed Modules, Custom HTTP Handlers & machineKey / Cookieless Settings" {
    $configFiles = New-Object System.Collections.Generic.List[string]
    $appHost = "$env:windir\system32\inetsrv\config\applicationHost.config"
    if (Test-Path $appHost) { $configFiles.Add($appHost) }
    foreach ($wr in $webRoots) {
        Get-ChildItem -Path $wr -Filter "web.config" -Recurse -File -ErrorAction SilentlyContinue |
            ForEach-Object { $configFiles.Add($_.FullName) }
    }

    foreach ($cf in ($configFiles | Select-Object -Unique)) {
        try {
            [xml]$x = Get-Content -Path $cf -Raw -ErrorAction Stop
            $customMods = $x.SelectNodes("//system.webServer/modules/add") | ForEach-Object { "$($_.name) [$($_.type)]" }
            $customHandlers = $x.SelectNodes("//system.webServer/handlers/add") | ForEach-Object { "$($_.name) ($($_.path)) [$($_.type)$($_.scriptProcessor)]" }
            $machineKeyNode = $x.SelectSingleNode("//system.web/machineKey")
            $sessionNode    = $x.SelectSingleNode("//system.web/sessionState")
            $formsNode      = $x.SelectSingleNode("//system.web/authentication/forms")

            if ($customMods -or $customHandlers -or $machineKeyNode -or ($sessionNode -and $sessionNode.cookieless) -or ($formsNode -and $formsNode.cookieless)) {
                Write-Output ("Config File: {0} (LastWrite: {1})" -f $cf, (Get-Item $cf).LastWriteTime)
                if ($machineKeyNode) {
                    Write-Output ("  [machineKey PRESENT - Secrets Redacted] validation={0}, decryption={1}" -f $machineKeyNode.validation, $machineKeyNode.decryption)
                }
                if ($sessionNode -and $sessionNode.cookieless) {
                    Write-Output ("  [sessionState cookieless]: {0}" -f $sessionNode.cookieless)
                }
                if ($formsNode -and $formsNode.cookieless) {
                    Write-Output ("  [forms auth cookieless]  : {0}" -f $formsNode.cookieless)
                }
                if ($customMods -and $cf -notlike "*applicationHost.config") {
                    Write-Output "  [Custom Modules]:"
                    $customMods | ForEach-Object { "    - $_" }
                }
                if ($customHandlers -and $cf -notlike "*applicationHost.config") {
                    Write-Output "  [Custom Handlers]:"
                    $customHandlers | ForEach-Object { "    - $_" }
                }
            }
        } catch {
            Write-Output ("Config parse skipped ({0}): {1}" -f $cf, $_.Exception.Message)
        }
    }
}

# ==============================================================================
# 2. DEEP WEB-SHELL CODE PATTERN HUNT & RECENT BINARY SHA-256 HASHES
# ==============================================================================
Write-Section "2. DEEP WEB-SHELL CODE PATTERN HUNT & RECENT BINARY SHA-256 HASHES"

Invoke-AuditBlock "Web-Shell / Malicious Code Patterns Across All IIS Webroots" {
    $scanExts = @("*.aspx","*.ashx","*.asmx","*.ascx","*.cshtml","*.vbhtml","*.php","*.jsp","*.config")
    $shellPattern = "Process\.Start|System\.Diagnostics\.Process|cmd\.exe|WScript\.Shell|Assembly\.Load|VirtualAlloc|FromBase64String|ExecuteStatement|#If P=|vbc\.exe|eval\s*\(\s*Request|HttpContext\.Current\.Request\[|powershell(\.exe)?"
    $hits = @()
    foreach ($wr in $webRoots) {
        $files = Get-ChildItem -Path $wr -Include $scanExts -Recurse -File -Force -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            if ($f.Length -gt 5MB) { continue }
            $codeHits = Select-String -Path $f.FullName -Pattern $shellPattern -ErrorAction SilentlyContinue
            if ($codeHits) {
                $first = $codeHits | Select-Object -First 3
                foreach ($m in $first) {
                    $lineTrim = $m.Line.Trim()
                    if ($lineTrim.Length -gt 180) { $lineTrim = $lineTrim.Substring(0, 180) + "..." }
                    $hits += [PSCustomObject]@{
                        File          = $f.FullName
                        LastWriteTime = $f.LastWriteTime
                        LineNumber    = $m.LineNumber
                        MatchSnippet  = $lineTrim
                    }
                }
            }
        }
    }
    if ($hits.Count -gt 0) {
        Write-Output ("Total pattern hits found: {0} (up to 3 matches per file)" -f $hits.Count)
        $hits | Sort-Object LastWriteTime -Descending | Select-Object -First 300 | Format-Table -AutoSize -Wrap
    }
}

Invoke-AuditBlock "SHA-256 Hashes & Signatures of Recently Modified/Created Webroot Binaries & Scripts (Since $($sinceDt.ToString('yyyy-MM-dd')))" {
    $hashExts = @("*.dll","*.exe","*.aspx","*.ashx","*.asmx","*.ps1")
    $rows = @()
    foreach ($wr in $webRoots) {
        $files = Get-ChildItem -Path $wr -Include $hashExts -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $sinceDt -or $_.CreationTime -ge $sinceDt }
        foreach ($f in $files) {
            $sigStatus = "N/A"
            if ($f.Extension -in ".dll",".exe",".ps1") {
                $sig = Get-AuthenticodeSignature -FilePath $f.FullName -ErrorAction SilentlyContinue
                $sigStatus = if ($sig) { [string]$sig.Status } else { "Unknown" }
            }
            $rows += [PSCustomObject]@{
                LastWriteTime = $f.LastWriteTime
                SigStatus     = $sigStatus
                SHA256        = (Get-SafeFileHash -Path $f.FullName)
                FullName      = $f.FullName
            }
        }
    }
    if ($rows.Count -gt 0) {
        $rows | Sort-Object LastWriteTime -Descending | Select-Object -First 250 | Format-Table -AutoSize
    }
}

Invoke-AuditBlock "Alternate Data Streams (ADS) in IIS Webroots & Temp Folders" {
    $adsTargets = @($webRoots) + @("C:\Windows\Temp", "C:\Users\Public") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    $adsFound = @()
    foreach ($t in $adsTargets) {
        Get-ChildItem -Path $t -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $filePath = $_.FullName
            $streams = Get-Item -Path $filePath -Stream * -ErrorAction SilentlyContinue |
                Where-Object { $_.Stream -notin @(":`$DATA", "Zone.Identifier") }
            if ($streams) {
                foreach ($st in $streams) {
                    $adsFound += [PSCustomObject]@{
                        File   = $filePath
                        Stream = $st.Stream
                        Length = $st.Length
                    }
                }
            }
        }
    }
    if ($adsFound.Count -gt 0) {
        $adsFound | Format-Table -AutoSize
    }
}

# ==============================================================================
# 3. DEEP IIS & HTTPERR LOG THREAT HUNTING (AGGREGATED + RAW SAMPLES)
# ==============================================================================
Write-Section "3. DEEP IIS & HTTPERR LOG THREAT HUNTING (LAST $LookbackDays DAYS)"

Invoke-AuditBlock "Deep NemesIIS / Exploit / Web-Shell Pattern Hunt Across All IIS & HTTPERR Logs" {
    $deepPattern = "aspnet_webadmin|WinSxS|\(X\(A\)\)|#If P=|cmd\.exe|powershell|EncodedCommand|certutil|bitsadmin|whoami|net%20user|net\+user|\.\./\.\./|web\.config|eval\("
    $ipCounts    = @{}
    $uriCounts   = @{}
    $sampleLines = New-Object System.Collections.Generic.List[string]
    $totalHits   = 0

    foreach ($ld in $logDirs) {
        $files = Get-ChildItem -Path $ld -Filter "*.log" -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $lookbackDt } |
            Sort-Object LastWriteTime -Descending

        foreach ($lf in $files) {
            $logHits = Select-String -Path $lf.FullName -Pattern $deepPattern -ErrorAction SilentlyContinue
            foreach ($m in $logHits) {
                if ($m.Line.StartsWith("#")) { continue }
                $totalHits++
                $parts = $m.Line -split "\s+"
                foreach ($tok in $parts) {
                    if ($tok -match "^\d{1,3}(\.\d{1,3}){3}$" -and $tok -ne "127.0.0.1" -and $tok -notlike "10.*" -and $tok -notlike "192.168.*") {
                        if (-not $ipCounts.ContainsKey($tok)) { $ipCounts[$tok] = 0 }
                        $ipCounts[$tok]++
                    }
                    if ($tok.StartsWith("/") -and $tok.Length -gt 1) {
                        if (-not $uriCounts.ContainsKey($tok)) { $uriCounts[$tok] = 0 }
                        $uriCounts[$tok]++
                    }
                }
                if ($sampleLines.Count -lt 250) {
                    $ln = if ($m.Line.Length -gt 260) { $m.Line.Substring(0, 260) + "..." } else { $m.Line }
                    $sampleLines.Add(("{0}:{1} | {2}" -f $lf.Name, $m.LineNumber, $ln))
                }
            }
        }
    }

    Write-Output ("Total suspicious log lines matched: {0}" -f $totalHits)
    if ($ipCounts.Count -gt 0) {
        Write-Output ""
        Write-Output "[Top External IPs in Suspicious Hits]"
        $ipCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 30 @{N="IP";E={$_.Key}}, @{N="Hits";E={$_.Value}} | Format-Table -AutoSize
    }
    if ($uriCounts.Count -gt 0) {
        Write-Output "[Top URIs in Suspicious Hits]"
        $uriCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 30 @{N="URI";E={$_.Key}}, @{N="Hits";E={$_.Value}} | Format-Table -AutoSize
    }
    if ($sampleLines.Count -gt 0) {
        Write-Output "[Sample Matching Log Lines (Up to 250)]"
        $sampleLines
    }
}

# ==============================================================================
# 4. UNSIGNED / SUSPICIOUS BINARIES IN HIGH-RISK STAGING LOCATIONS
# ==============================================================================
Write-Section "4. UNSIGNED / SUSPICIOUS BINARIES IN HIGH-RISK STAGING LOCATIONS"

Invoke-AuditBlock "Unsigned or Non-Microsoft Binaries/Scripts in Temp, Public, ProgramData, PerfLogs" {
    $scanDirs = @("C:\Windows\Temp", "C:\Temp", "C:\Users\Public", "C:\PerfLogs", "C:\ProgramData") |
        Where-Object { Test-Path $_ }
    $binExts = @("*.exe","*.dll","*.ps1","*.vbs","*.bat","*.cmd","*.hta","*.scr","*.b64")
    $suspects = @()

    foreach ($sd in $scanDirs) {
        $files = Get-ChildItem -Path $sd -Include $binExts -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object {
                $_.FullName -notlike "C:\ProgramData\Microsoft\Windows Defender\*" -and
                $_.FullName -notlike "C:\ProgramData\Package Cache\*" -and
                ($_.LastWriteTime -ge $sinceDt -or $sd -ne "C:\ProgramData")
            }

        foreach ($f in $files) {
            $sigStatus = "N/A"
            $signer = "NONE"
            if ($f.Extension -in ".exe",".dll",".ps1",".scr") {
                $sig = Get-AuthenticodeSignature -FilePath $f.FullName -ErrorAction SilentlyContinue
                $sigStatus = if ($sig) { [string]$sig.Status } else { "Unknown" }
                $signer    = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "NONE" }
                if ($sigStatus -eq "Valid" -and $signer -like "*Microsoft*") { continue }
            }
            $suspects += [PSCustomObject]@{
                LastWriteTime = $f.LastWriteTime
                SizeKB        = [math]::Round($f.Length / 1KB, 1)
                SigStatus     = $sigStatus
                SHA256        = (Get-SafeFileHash -Path $f.FullName)
                FullName      = $f.FullName
            }
        }
    }
    if ($suspects.Count -gt 0) {
        $suspects | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | Format-Table -AutoSize
    }
}

# ==============================================================================
# 5. DEEP WINDOWS EVENT LOG FORENSICS
# ==============================================================================
Write-Section "5. DEEP WINDOWS EVENT LOG FORENSICS (LAST $LookbackDays DAYS)"

Invoke-AuditBlock "Security Log: Suspicious Process Creations (Event ID 4688 - w3wp Children & LOLBins)" {
    try {
        $evts = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $lookbackDt } -MaxEvents 5000 -ErrorAction Stop
        $flagged = $evts | Where-Object {
            $_.Message -and (
                $_.Message -match "w3wp\.exe" -or
                $_.Message -match "(cmd|powershell|vbc|csc|certutil|expand|mshta|bitsadmin|whoami|schtasks|rundll32)\.exe"
            )
        } | Select-Object -First $MaxEventsPerLog TimeCreated, Id, @{
            Name = "Details"
            Expression = { ($_.Message -replace "\r?\n", " | ") }
        }
        $flagged | Format-Table -AutoSize -Wrap
    } catch {
        "No matching 4688 events (or Process Creation Auditing / Security Log access not enabled): $($_.Exception.Message)"
    }
}

Invoke-AuditBlock "Security Log: Account Creation, Admin Group Changes, Scheduled Tasks & Audit Cleared (4720,4722,4724,4728,4732,4756,4698,4702,1102)" {
    try {
        $ids = @(4720, 4722, 4724, 4728, 4732, 4756, 4698, 4702, 1102)
        Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $ids; StartTime = $lookbackDt } -MaxEvents $MaxEventsPerLog -ErrorAction Stop |
            Select-Object TimeCreated, Id, @{
                Name = "Summary"
                Expression = { if ($_.Message) { ($_.Message -split "`n" | Select-Object -First 6) -join " | " } else { "" } }
            } |
            Format-Table -AutoSize -Wrap
    } catch {
        "No matching account/task/audit events found in Security log."
    }
}

Invoke-AuditBlock "Security Log: Top Failed Logon Sources (4625) & Recent Remote Interactive/RDP Logons (4624 Types 10 & 7)" {
    try {
        $fails = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = $lookbackDt } -MaxEvents 2000 -ErrorAction Stop
        Write-Output ("Total 4625 Failed Logons sampled (max 2000): {0}" -f $fails.Count)
        $fails | ForEach-Object {
            $xml = [xml]$_.ToXml()
            $ip  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "IpAddress" }).'#text'
            $usr = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
            [PSCustomObject]@{ SourceIP = $ip; TargetUser = $usr }
        } | Group-Object SourceIP, TargetUser | Sort-Object Count -Descending | Select-Object -First 25 Count, Name | Format-Table -AutoSize
    } catch {
        "No 4625 failed logon events found."
    }

    try {
        $rdp = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624; StartTime = $lookbackDt } -MaxEvents 3000 -ErrorAction Stop |
            ForEach-Object {
                $xml = [xml]$_.ToXml()
                $lt  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "LogonType" }).'#text'
                if ($lt -eq "10" -or $lt -eq "7") {
                    [PSCustomObject]@{
                        TimeCreated = $_.TimeCreated
                        LogonType   = $lt
                        TargetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
                        SourceIP    = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "IpAddress" }).'#text'
                    }
                }
            }
        Write-Output "[Recent RDP / Remote Interactive Logons (Types 10 & 7)]"
        $rdp | Select-Object -First 50 | Format-Table -AutoSize
    } catch {
        "No 4624 RDP logon events found."
    }
}

Invoke-AuditBlock "System Log: New Services Installed (Event ID 7045)" {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 7045; StartTime = $lookbackDt } -MaxEvents $MaxEventsPerLog -ErrorAction Stop |
            Select-Object TimeCreated, Id, @{ Name = "Message"; Expression = { ($_.Message -replace "\r?\n", " | ") } } |
            Format-Table -AutoSize -Wrap
    } catch {
        "No 7045 service installation events found in the lookback period."
    }
}

Invoke-AuditBlock "PowerShell Operational Log: Suspicious Script Block Logging (Event ID 4104)" {
    try {
        $psPattern = "FromBase64String|EncodedCommand|DownloadString|DownloadFile|Invoke-Expression|\bIEX\b|Net\.WebClient|Invoke-WebRequest|Add-MpPreference|Set-MpPreference|VirtualAlloc|System\.Reflection|w3wp|whoami|net user"
        Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $lookbackDt } -MaxEvents 3000 -ErrorAction Stop |
            Where-Object { $_.Message -and $_.Message -match $psPattern -and $_.Message -notmatch "IIS-Audit-Level" } |
            Select-Object -First 100 TimeCreated, Id, @{
                Name = "Snippet"
                Expression = {
                    $m = ($_.Message -replace "\r?\n", " ")
                    if ($m.Length -gt 350) { $m.Substring(0, 350) + "..." } else { $m }
                }
            } | Format-Table -AutoSize -Wrap
    } catch {
        "No matching PowerShell 4104 script block events found (or Script Block Logging not enabled)."
    }
}

Invoke-AuditBlock "Windows Defender Operational Log: Detections, Tampering & Config Changes (1116, 1117, 5001, 5007)" {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = @(1116, 1117, 5001, 5007); StartTime = $lookbackDt } -MaxEvents 150 -ErrorAction Stop |
            Select-Object TimeCreated, Id, @{ Name = "Message"; Expression = { ($_.Message -replace "\r?\n", " | ") } } |
            Format-Table -AutoSize -Wrap
    } catch {
        "No Defender 1116/1117/5001/5007 events found."
    }
}

Invoke-AuditBlock "TaskScheduler Operational Log: Newly Registered or Updated Tasks (106, 140)" {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-TaskScheduler/Operational"; Id = @(106, 140); StartTime = $lookbackDt } -MaxEvents 150 -ErrorAction Stop |
            Select-Object TimeCreated, Id, @{ Name = "Message"; Expression = { ($_.Message -replace "\r?\n", " | ") } } |
            Format-Table -AutoSize -Wrap
    } catch {
        "No TaskScheduler 106/140 events found."
    }
}

Invoke-AuditBlock "Sysmon Operational Log (If Installed): w3wp Child Processes & Network Events (IDs 1, 3, 11)" {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = @(1, 3, 11); StartTime = $lookbackDt } -MaxEvents 2000 -ErrorAction Stop |
            Where-Object { $_.Message -and $_.Message -match "w3wp\.exe|aspnet_webadmin|WinSxS|\.b64|inetpub" } |
            Select-Object -First 150 TimeCreated, Id, @{ Name = "Message"; Expression = { ($_.Message -replace "\r?\n", " | ") } } |
            Format-Table -AutoSize -Wrap
    } catch {
        "Sysmon log not installed or no matching Sysmon events found."
    }
}

# ==============================================================================
# 6. STEALTH PERSISTENCE, WMI, REGISTRY HIJACKS, BITS, HOSTS & FIREWALL
# ==============================================================================
Write-Section "6. STEALTH PERSISTENCE, WMI, REGISTRY HIJACKS, BITS, HOSTS & FIREWALL"

Invoke-AuditBlock "WMI Permanent Event Subscriptions (root\subscription)" {
    Write-Output "[__EventFilter]"
    Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select-Object Name, Query | Format-Table -AutoSize -Wrap
    Write-Output "[__EventConsumer]"
    Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath, ScriptText | Format-Table -AutoSize -Wrap
    Write-Output "[__FilterToConsumerBinding]"
    Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Select-Object Filter, Consumer | Format-Table -AutoSize -Wrap
}

Invoke-AuditBlock "Image File Execution Options (IFEO) Debugger Hijacks" {
    $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    if (Test-Path $ifeoPath) {
        Get-ChildItem -Path $ifeoPath -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
            if ($p -and ($p.Debugger -or $p.GlobalFlag)) {
                [PSCustomObject]@{
                    Target     = $_.PSChildName
                    Debugger   = $p.Debugger
                    GlobalFlag = $p.GlobalFlag
                }
            }
        } | Format-Table -AutoSize
    }
}

Invoke-AuditBlock "Winlogon Shell/Userinit, AppInit_DLLs & LSA Security Packages" {
    $wl  = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    $ai  = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
    $lsa = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Winlogon_Shell        = $wl.Shell
        Winlogon_Userinit     = $wl.Userinit
        AppInit_DLLs          = $ai.AppInit_DLLs
        LoadAppInit_DLLs      = $ai.LoadAppInit_DLLs
        LSA_SecurityPackages  = ($lsa.'Security Packages' -join ", ")
        LSA_AuthPackages      = ($lsa.'Authentication Packages' -join ", ")
        LSA_NotificationPkgs  = ($lsa.'Notification Packages' -join ", ")
    } | Format-List
}

Invoke-AuditBlock "Startup Folders & PowerShell Profile Scripts" {
    $startupPaths = @(
        "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    $startupItems = foreach ($sp in $startupPaths) {
        if (Test-Path $sp) {
            Get-ChildItem -Path $sp -Force -ErrorAction SilentlyContinue | Select-Object FullName, LastWriteTime
        }
    }
    if ($startupItems) { $startupItems | Format-Table -AutoSize }

    $profiles = @(
        "$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1",
        "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        "$HOME\Documents\WindowsPowerShell\profile.ps1",
        "$HOME\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
    ) | Where-Object { Test-Path $_ }
    if ($profiles) {
        Write-Output "Existing PowerShell Profile Files (Inspect Carefully):"
        $profiles | ForEach-Object { Get-Item $_ | Select-Object FullName, Length, LastWriteTime } | Format-Table -AutoSize
    } else {
        "No system/current-user PowerShell profile scripts exist."
    }
}

Invoke-AuditBlock "Hosts File Non-Comment Entries, BITS Jobs, SMB Shares & Active Sessions" {
    Write-Output "[Hosts File]"
    $hostsPath = "$env:windir\System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        Get-Content $hostsPath | Where-Object { $_ -and ($_ -notmatch "^\s*#") }
    }
    Write-Output ""
    Write-Output "[Active BITS Transfer Jobs]"
    Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Select-Object DisplayName, JobState, TransferType, OwnerAccount | Format-Table -AutoSize
    Write-Output "[SMB Shares]"
    Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description | Format-Table -AutoSize
    Write-Output "[Active Terminal/RDP Sessions]"
    & qwinsta 2>&1
}

Invoke-AuditBlock "Custom Enabled Inbound/Outbound Allow Firewall Rules (Non-Built-In Groups)" {
    Get-NetFirewallRule -Enabled True -Action Allow -ErrorAction SilentlyContinue |
        Where-Object { [string]::IsNullOrWhiteSpace($_.Group) } |
        Select-Object DisplayName, Direction, Profile,
            @{ Name = "Program"; Expression = { ($_ | Get-NetFirewallApplicationFilter).Program } },
            @{ Name = "LocalPort"; Expression = { (($_ | Get-NetFirewallPortFilter).LocalPort) -join "," } },
            @{ Name = "RemoteAddress"; Expression = { (($_ | Get-NetFirewallAddressFilter).RemoteAddress) -join "," } } |
        Sort-Object Direction, DisplayName |
        Format-Table -AutoSize -Wrap
}

Write-Report ("#" * 95)
Write-Report ("END OF LEVEL 2 DEEP AUDIT REPORT  |  Completed: {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Write-Report ("#" * 95)

Write-Host ""
Write-Host "[DONE] Level 2 Deep Search complete!" -ForegroundColor Green
Write-Host "Report saved to: $reportFile" -ForegroundColor Yellow
