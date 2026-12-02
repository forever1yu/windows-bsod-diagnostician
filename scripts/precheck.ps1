<#
.SYNOPSIS
  Read-only environment + skill precheck. Reports OS, PowerShell, token privilege,
  host WinDbg detection + sandbox invocation probe, Minidump access, event log access,
  and WER archive status. Never modifies anything.
#>
[CmdletBinding()]
param(
    [switch]$AsJson,
    [switch]$SkipInvocationProbe
)

function Get-OSInfo {
    $cc = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $os = [ordered]@{}
    if ($cc) {
        $os.DisplayVersion = $cc.DisplayVersion
        $os.CurrentBuild = $cc.CurrentBuild
        $os.UBR = $cc.UBR
        $os.InstallationType = $cc.InstallationType
        $os.ProductName = $cc.ProductName
        $os.EditionId = $cc.EditionID
    } else {
        $os.DisplayVersion = $null; $os.CurrentBuild = $null; $os.UBR = $null
        $os.InstallationType = $null; $os.ProductName = $null; $os.EditionId = $null
    }
    $os.Architecture = $env:PROCESSOR_ARCHITECTURE
    $os.ComputedBuild = if ($os.CurrentBuild) { "$($os.CurrentBuild).$($os.UBR)" } else { $null }
    return $os
}

function Get-PSInfo {
    return [ordered]@{ Version = $PSVersionTable.PSVersion.ToString(); Edition = $PSVersionTable.PSEdition }
}

function Get-TokenInfo {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object System.Security.Principal.WindowsPrincipal($id)
    return [ordered]@{
        AccountName = $id.Name
        IsAdminRoleMember = $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        IsElevated = $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        AuthenticationType = $id.AuthenticationType
    }
}

function Get-MinidumpStatus {
    $dir = 'C:\Windows\Minidump'
    $r = [ordered]@{ Exists = $false; Enumerable = $false; Count = 0; Readable = $false; ReadReason = 'N/A'; NeedsElevation = $false; Dumps = @() }
    if (-not (Test-Path -LiteralPath $dir)) { $r.ReadReason = 'NOT_FOUND'; return $r }
    $r.Exists = $true
    try {
        $items = Get-ChildItem -LiteralPath $dir -Filter '*.dmp' -File -Force -ErrorAction Stop
        $r.Enumerable = $true
        $r.Count = $items.Count
        $r.Dumps = $items | Sort-Object LastWriteTime -Descending | Select-Object -First 10 | ForEach-Object {
            [ordered]@{ Name = $_.Name; Length = $_.Length; LastWriteTime = $_.LastWriteTime.ToString('o') }
        }
    } catch {
        $r.Enumerable = $false
        $r.ReadReason = 'ENUMERATE_DENIED'
        $r.NeedsElevation = $true
        return $r
    }
    if ($items.Count -gt 0) {
        $newest = $items | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        try {
            $fs = [System.IO.File]::OpenRead($newest.FullName)
            try { $buf = New-Object byte[] 1; $null = $fs.Read($buf, 0, 1) } finally { $fs.Close() }
            $r.Readable = $true; $r.ReadReason = 'OK'
        } catch [System.UnauthorizedAccessException] {
            $r.Readable = $false; $r.ReadReason = 'ACCESS_DENIED'; $r.NeedsElevation = $true
        } catch [System.ComponentModel.Win32Exception] {
            $r.Readable = $false
            if ($_.Exception.NativeErrorCode -eq 5) { $r.ReadReason = 'ACCESS_DENIED'; $r.NeedsElevation = $true }
            else { $r.ReadReason = 'WIN32_' + $_.Exception.NativeErrorCode }
        } catch {
            $r.Readable = $false; $r.ReadReason = 'ERROR'
        }
    }
    return $r
}

function Get-EventCounts {
    $r = [ordered]@{ SystemLogReadable = $false; BugCheck1001 = $null; KernelPower41 = $null; Whea = $null; Error = $null }
    try {
        $null = Get-WinEvent -LogName System -MaxEvents 1 -ErrorAction Stop
        $r.SystemLogReadable = $true
        $r.BugCheck1001 = (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001 } -ErrorAction SilentlyContinue | Measure-Object).Count
        $r.KernelPower41 = (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41 } -ErrorAction SilentlyContinue | Measure-Object).Count
        $r.Whea = (Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' } -ErrorAction SilentlyContinue | Measure-Object).Count
    } catch {
        $r.Error = $_.Exception.Message
    }
    return $r
}

function Get-WerStatus {
    $arc = 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive'
    $r = [ordered]@{ Exists = $false; Enumerable = $false; KernelReportCount = $null; Error = $null }
    if (-not (Test-Path -LiteralPath $arc)) { $r.Error = 'NOT_FOUND'; return $r }
    $r.Exists = $true
    try {
        $r.Enumerable = $true
        $r.KernelReportCount = (Get-ChildItem -LiteralPath $arc -Directory -ErrorAction Stop | Where-Object { $_.Name -match '^Kernel_' } | Measure-Object).Count
    } catch {
        $r.Enumerable = $false
        $r.Error = $_.Exception.Message
    }
    return $r
}

$bridge = Join-Path $PSScriptRoot 'host_windbg_bridge.ps1'
$windbg = $null
if (Test-Path -LiteralPath $bridge) {
    $windbgArgs = @('-DetectOnly')
    if (-not $SkipInvocationProbe) { $windbgArgs = @('-ProbeLaunch') }
    try { $windbg = & $bridge @windbgArgs -AsJson | ConvertFrom-Json } catch { $windbg = $null }
}

$result = [ordered]@{
    GeneratedAt = (Get-Date).ToString('o')
    OS = Get-OSInfo
    PowerShell = Get-PSInfo
    Token = Get-TokenInfo
    WinDbg = $windbg
    Minidump = Get-MinidumpStatus
    EventLogs = Get-EventCounts
    Wer = Get-WerStatus
}

if ($AsJson) { return ($result | ConvertTo-Json -Depth 8) }
return $result
