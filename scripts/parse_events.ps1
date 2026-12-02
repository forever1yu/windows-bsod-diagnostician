<#
.SYNOPSIS
  Normalize crash-relevant events (BugCheck 1001, Kernel-Power 41, WHEA) into a stable,
  parseable schema. Works from live logs (-Source live) or a fixture JSON array (-InputFile).
  Never modifies or clears Event Logs.
#>
[CmdletBinding()]
param(
    [ValidateSet('live','file')]
    [string]$Source = 'live',
    [string]$InputFile,
    [int]$MaxEvents = 25,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

function ConvertTo-NormalizedHex {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $s = $Value.Trim()
    if ($s -match '^0x') { $s = $s.Substring(2) }
    if ($s -notmatch '^[0-9A-Fa-f]+$') { return $Value.Trim() }
    $s = $s.TrimStart('0')
    if ($s.Length -eq 0) { $s = '0' }
    return '0x' + $s.ToLowerInvariant()
}

function ConvertTo-NormalizedEvent {
    param($Raw)
    $msg = if ($Raw.Message) { [string]$Raw.Message } else { '' }
    $provider = if ($Raw.ProviderName) { [string]$Raw.ProviderName } else { '' }
    $eventId = [int]$Raw.EventId
    $time = if ($Raw.TimeCreated -is [datetime]) { $Raw.TimeCreated.ToString('o') } else { [string]$Raw.TimeCreated }

    $bugcheckCode = $null
    $bugcheckParams = @()
    $dumpFile = $null
    $eventType = 'Other'

    if ($eventId -eq 1001 -and $provider -match 'WER-SystemErrorReporting|BugCheck') {
        $eventType = 'BugCheck'
        $m = [regex]::Match($msg, '(?i)\b0x[0-9a-f]{8}\b')
        if ($m.Success) { $bugcheckCode = ConvertTo-NormalizedHex $m.Value }
        $pm = [regex]::Match($msg, '\(((?:0x[0-9A-Fa-f]+\s*,\s*){3}0x[0-9A-Fa-f]+)\)')
        if ($pm.Success) {
            $parts = $pm.Groups[1].Value -split ',' | ForEach-Object { $_.Trim() }
            $bugcheckParams = @($parts | ForEach-Object { ConvertTo-NormalizedHex $_ })
        }
        $dm = [regex]::Match($msg, '(?i)[a-z]:\\(?:[^\\\r\n]+\\)*[^\\\r\n]+\.dmp')
        if ($dm.Success) { $dumpFile = $dm.Value }
    } elseif ($eventId -eq 41 -and $provider -match 'Kernel-Power') {
        $eventType = 'KernelPower41'
    } elseif ($provider -match 'WHEA-Logger') {
        $eventType = 'Whea'
    }

    $summary = $msg
    if ($msg) {
        $firstLine = ($msg -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
        if ($firstLine) { $summary = $firstLine.Trim() }
    }

    return [ordered]@{
        TimeCreated = $time
        EventId = $eventId
        ProviderName = $provider
        EventType = $eventType
        LevelDisplayName = if ($Raw.LevelDisplayName) { [string]$Raw.LevelDisplayName } else { $null }
        BugCheckCode = $bugcheckCode
        BugCheckParameters = $bugcheckParams
        DumpFile = $dumpFile
        Summary = $summary
    }
}

if ($ImportFunctions) { return }

$normalized = @()
if ($Source -eq 'file') {
    if ([string]::IsNullOrWhiteSpace($InputFile) -or -not (Test-Path -LiteralPath $InputFile)) {
        throw 'InputFile required and must exist when -Source file'
    }
    $raw = @(Get-Content -LiteralPath $InputFile -Raw -Encoding utf8 | ConvertFrom-Json)
    foreach ($e in $raw) { $normalized += ConvertTo-NormalizedEvent -Raw $e }
} else {
    $evts = @()
    try {
        $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001, 41 } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
        $whea = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
        $evts = @($evts) + @($whea)
    } catch {}
    $evts = $evts | Sort-Object TimeCreated -Descending | Select-Object -First $MaxEvents
    foreach ($e in $evts) { $normalized += ConvertTo-NormalizedEvent -Raw $e }
}

$normalized = @($normalized | Sort-Object TimeCreated -Descending)
if ($AsJson) { return ($normalized | ConvertTo-Json -Depth 6) }
return $normalized
