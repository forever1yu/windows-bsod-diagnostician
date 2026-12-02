<#
.SYNOPSIS
  Read-only crash-evidence discovery: Minidump metadata, MEMORY.DMP, WER Kernel reports,
  and crash-relevant Event Log entries (1001 / 41 / WHEA). No writes, no elevation.
#>
[CmdletBinding()]
param(
    [string]$MinidumpDir = 'C:\Windows\Minidump',
    [string]$MemoryDumpPath = 'C:\Windows\MEMORY.DMP',
    [string]$WerArchive = 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive',
    [switch]$IncludeEvents = $true,
    [int]$MaxEvents = 25,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

function Get-DumpReadStatus {
    param([string]$DumpPath)
    if ([string]::IsNullOrWhiteSpace($DumpPath)) { return @{ Readable = $false; Reason = 'NOT_FOUND'; NeedsElevation = $false } }
$exists = $false
try { $exists = Test-Path -LiteralPath $DumpPath -ErrorAction Stop } catch [System.UnauthorizedAccessException] { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } } catch [System.ComponentModel.Win32Exception] { if ($_.Exception.NativeErrorCode -eq 5) { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } } } catch {}
if (-not $exists) { return @{ Readable = $false; Reason = 'NOT_FOUND'; NeedsElevation = $false } }
    try {
        $fs = [System.IO.File]::OpenRead($DumpPath)
        try { $buf = New-Object byte[] 1; $null = $fs.Read($buf, 0, 1) } finally { $fs.Close() }
        return @{ Readable = $true; Reason = 'OK'; NeedsElevation = $false }
    } catch [System.UnauthorizedAccessException] {
        return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true }
    } catch [System.ComponentModel.Win32Exception] {
        $code = $_.Exception.NativeErrorCode
        if ($code -eq 5) { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } }
        return @{ Readable = $false; Reason = ('WIN32_' + $code); NeedsElevation = $false }
    } catch {
        return @{ Readable = $false; Reason = 'ERROR'; NeedsElevation = $false; Detail = $_.Exception.Message }
    }
}

function Get-MinidumpStatus {
    param([string]$Dir)
    $r = [ordered]@{ Exists = $false; Enumerable = $false; Count = 0; Dumps = @(); ReadProbe = $null }
    if (-not (Test-Path -LiteralPath $Dir)) { return $r }
    $r.Exists = $true
    try {
        $items = @(Get-ChildItem -LiteralPath $Dir -Filter '*.dmp' -File -Force -ErrorAction Stop)
        $r.Enumerable = $true
        $r.Count = $items.Count
        $r.Dumps = $items | Sort-Object LastWriteTime -Descending | ForEach-Object {
            [ordered]@{ Name = $_.Name; Length = $_.Length; LastWriteTime = $_.LastWriteTime.ToString('o') }
        }
    } catch {
        $r.Enumerable = $false
        $r.ReadProbe = [ordered]@{ Readable = $false; Reason = 'ENUMERATE_DENIED'; NeedsElevation = $true }
        return $r
    }
    if ($items.Count -gt 0) {
        $newest = $items | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $probe = Get-DumpReadStatus -DumpPath $newest.FullName
        $r.ReadProbe = [ordered]@{ File = $newest.Name; Readable = $probe.Readable; Reason = $probe.Reason; NeedsElevation = $probe.NeedsElevation }
    }
    return $r
}

function Get-MemoryDmpStatus {
    param([string]$Path)
    $r = [ordered]@{ Exists = $false; Length = $null; Accessible = $false; Reason = 'N/A' }
    if (-not (Test-Path -LiteralPath $Path)) { $r.Reason = 'NOT_FOUND'; return $r }
    $r.Exists = $true
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $r.Length = $item.Length
        $r.Accessible = $true
        $r.Reason = 'OK'
    } catch {
        $r.Accessible = $false
        $r.Reason = 'ACCESS_DENIED'
    }
    return $r
}

function Get-WerKernelReports {
    param([string]$Archive)
    $r = [ordered]@{ Exists = $false; Enumerable = $false; Count = 0; Reports = @(); Reason = 'N/A' }
    if (-not (Test-Path -LiteralPath $Archive)) { $r.Reason = 'NOT_FOUND'; return $r }
    $r.Exists = $true
    try {
        $names = @(Get-ChildItem -LiteralPath $Archive -Directory -ErrorAction Stop | Where-Object { $_.Name -match '^Kernel_' } | Select-Object -ExpandProperty Name)
        $r.Enumerable = $true
        $r.Count = $names.Count
        $r.Reports = $names | Select-Object -First 50
    } catch {
        $r.Enumerable = $false
        $r.Reason = 'ACCESS_DENIED'
    }
    return $r
}

function Get-CrashEvents {
    param([int]$Max)
    $evts = @()
    try {
        $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001, 41 } -MaxEvents $Max -ErrorAction SilentlyContinue)
        $whea = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' } -MaxEvents $Max -ErrorAction SilentlyContinue)
        $evts = @($evts) + @($whea)
    } catch {}
    return $evts | Sort-Object TimeCreated -Descending | Select-Object -First $Max | ForEach-Object {
        [ordered]@{
            TimeCreated = $_.TimeCreated.ToString('o')
            EventId = $_.Id
            ProviderName = $_.ProviderName
            LevelDisplayName = $_.LevelDisplayName
            Message = $_.Message
            PropertyCount = $_.Properties.Count
        }
    }
}

if ($ImportFunctions) { return }

$os = $null
try {
    $cc = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    if ($cc) { $os = "$($cc.CurrentBuild).$($cc.UBR) ($($cc.DisplayVersion))" }
} catch {}

$result = [ordered]@{
    GeneratedAt = (Get-Date).ToString('o')
    OsBuild = $os
    Minidump = Get-MinidumpStatus -Dir $MinidumpDir
    MemoryDmp = Get-MemoryDmpStatus -Path $MemoryDumpPath
    WerKernelReports = Get-WerKernelReports -Archive $WerArchive
    Events = if ($IncludeEvents) { [ordered]@{ CrashEvents = @(Get-CrashEvents -Max $MaxEvents) } } else { $null }
    AccessNotes = @()
}

if ($result.Minidump.ReadProbe -and -not $result.Minidump.ReadProbe.Readable) {
    $result.AccessNotes += 'Minidump read probe: ' + $result.Minidump.ReadProbe.Reason + ' -> ' + $(if ($result.Minidump.ReadProbe.NeedsElevation) { 'DUMP ACCESS: NEEDS ELEVATION' } else { 'DUMP ACCESS: ' + $result.Minidump.ReadProbe.Reason })
}
if ($result.MemoryDmp.Exists -and -not $result.MemoryDmp.Accessible) {
    $result.AccessNotes += 'MEMORY.DMP present but not accessible -> NEEDS ELEVATION'
}

if ($AsJson) { return ($result | ConvertTo-Json -Depth 8) }
return $result
