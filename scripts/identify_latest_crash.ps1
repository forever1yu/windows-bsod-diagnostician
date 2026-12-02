<#
.SYNOPSIS
  Latest-crash identification (offline engine). Cross-references Event 1001 (BugCheck),
  Kernel-Power 41, dump metadata/timestamps, persistent History, and staged copies to decide
  whether the most recent BSOD is CONFIRMED, AMBIGUOUS, or NO_NEW_CRASH_FOUND - and whether an
  identical staged copy already exists so no duplicate UAC collection is needed.

  DESIGN / SAFETY:
  - "just crashed" is NEVER decided from the newest .dmp filename alone. The newest dump must be
    temporally aligned with the latest BugCheck event; otherwise the result is AMBIGUOUS and the
    dump is NOT presented as a brand-new crash.
  - Identification (which crash is current) is separate from acquisition (can we read it yet).
    analysis_source reports READABLE_DIRECT / STAGED_TWIN_REUSE / NEEDS_ELEVATION / NONE.
  - Pure offline, deterministic, input-driven. No elevation, no UAC, no writes.
  - Recency is reported as actual elapsed time plus a clearly documented label threshold
    (RecentThresholdHours, default 168 = 7 days). The elapsed time is always reported verbatim.

  MATCH SEMANTICS:
  CONFIRMED        - latest BugCheck event + newest dump, gap <= MatchToleranceMinutes (120).
  AMBIGUOUS        - event without aligned dump, dump without event, or misaligned event/dump.
  NO_NEW_CRASH_FOUND - no BugCheck event and no readable/protected dump.

  STAGED-EVIDENCE REUSE:
  If the newest dump has a staged twin (SHA-256 match, or filename match when source SHA is
  unavailable), staged_reuse.available = true, analysis_source = STAGED_TWIN_REUSE and the caller
  must NOT request another UAC collection for the same dump.
#>
[CmdletBinding()]
param(
    [string]$EventsFile,
    [string]$DumpsFile,
    [string]$StagedDumpsFile,
    [string]$HistoryFile,
    [string]$DiscoverFile,
    [string]$StagingRoot,
    $Events,
    $Dumps,
    $StagedDumps,
    $History,
    [datetime]$Now,
    [double]$MatchToleranceMinutes = 120,
    [double]$RecentThresholdHours = 168,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

$script:SchemaVersion = 1

function ConvertTo-NullIfEmpty {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    return $Value
}

function ConvertTo-DateTimeValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    try { return [datetime]$Value } catch { return $null }
}

function ConvertTo-BugCheckCode {
    param([AllowNull()][string]$Message)
    $t = ConvertTo-NullIfEmpty $Message
    if ($null -eq $t) { return $null }
    $m = [regex]::Match($t, '(?i)bugcheck was:\s*(0x[0-9a-f]+)')
    if (-not $m.Success) { $m = [regex]::Match($t, '(?i)(0x[0-9a-f]{8})') }
    if (-not $m.Success) { return $null }
    try {
        $v = [Convert]::ToInt64($m.Groups[1].Value, 16)
        return ('0x' + $v.ToString('x'))
    } catch { return $null }
}

function Get-BugCheckEvents {
    param($Events)
    return @($Events | Where-Object {
        $_.EventId -eq 1001 -or ("$($_.ProviderName)" -match '(?i)bugcheck')
    } | Sort-Object { ConvertTo-DateTimeValue $_.TimeCreated } -Descending)
}

function Get-KernelPowerEvents {
    param($Events)
    return @($Events | Where-Object {
        $_.EventId -eq 41 -and ("$($_.ProviderName)" -match '(?i)Kernel-Power')
    } | Sort-Object { ConvertTo-DateTimeValue $_.TimeCreated } -Descending)
}

function Get-AllDumps {
    param($Dumps)
    return @($Dumps | Sort-Object { ConvertTo-DateTimeValue $_.LastWriteTime } -Descending)
}

function Get-StagedDumpMatch {
    param($Dump, $StagedDumps)
    $r = [ordered]@{ available = $false; path = $null; sha256 = $null; identity_method = $null }
    $staged = @($StagedDumps)
    if ($staged.Count -eq 0 -or $null -eq $Dump) { return $r }
    $srcSha = ConvertTo-NullIfEmpty $Dump.Sha256
    if ($srcSha) {
        $hit = @($staged | Where-Object { "$($_.Sha256)" -eq $srcSha -and $_.Sha256 } | Select-Object -First 1)
        if ($hit.Count -eq 1) {
            $r.available = $true; $r.path = $hit[0].Path; $r.sha256 = $srcSha; $r.identity_method = 'SHA256_MATCH'
            return $r
        }
    }
    $srcName = ConvertTo-NullIfEmpty $Dump.Name
    if ($srcName) {
        $hit2 = @($staged | Where-Object { [System.IO.Path]::GetFileName("$($_.Path)") -eq $srcName } | Select-Object -First 1)
        if ($hit2.Count -eq 1) {
            $r.available = $true; $r.path = $hit2[0].Path; $r.sha256 = ConvertTo-NullIfEmpty $hit2[0].Sha256
            $r.identity_method = if ($r.sha256) { 'FILENAME_AND_SHA256' } else { 'FILENAME_ONLY' }
            return $r
        }
    }
    return $r
}

function ConvertTo-HistoryRecordList {
    param($RawHistory)
    if ($null -eq $RawHistory) { return @() }
    if ($RawHistory.records) { return @($RawHistory.records) }
    return @($RawHistory)
}
function Get-LatestCrashIdentification {
    param($Events, $Dumps, $StagedDumps, $History, [datetime]$Now,
          [double]$MatchToleranceMinutes, [double]$RecentThresholdHours)
    $bc = @(Get-BugCheckEvents -Events $Events)
    $kp = @(Get-KernelPowerEvents -Events $Events)
    $latestEvent = $null
    if ($bc.Count -gt 0) { $latestEvent = $bc[0] }
    $latestEventTime = ConvertTo-DateTimeValue $latestEvent.TimeCreated

    $all = @(Get-AllDumps -Dumps $Dumps)
    $newestDump = $null
    if ($all.Count -gt 0) { $newestDump = $all[0] }
    $newestDumpTime = ConvertTo-DateTimeValue $newestDump.LastWriteTime

    # Staged twin of the newest dump (identity proof without reading the protected source).
    $stagedReuse = Get-StagedDumpMatch -Dump $newestDump -StagedDumps $StagedDumps

    # Effective analysis source.
    $analysisSource = 'NONE'
    if ($null -ne $newestDump) {
        $readable = ($null -eq $newestDump.Readable -or $newestDump.Readable -eq $true)
        if ($readable) { $analysisSource = 'READABLE_DIRECT' }
        elseif ($stagedReuse.available) { $analysisSource = 'STAGED_TWIN_REUSE' }
        else { $analysisSource = 'NEEDS_ELEVATION' }
    }

    $match = 'NO_NEW_CRASH_FOUND'
    $timeRel = [ordered]@{ status = 'N/A'; gap_minutes = $null; tolerance_minutes = $MatchToleranceMinutes }
    $notes = @()

    if ($null -eq $latestEvent -and $null -eq $newestDump) {
        $match = 'NO_NEW_CRASH_FOUND'
        $notes += 'No BugCheck event and no dump found.'
    } elseif ($null -ne $latestEvent -and $null -ne $newestDump) {
        $gap = [Math]::Abs(($newestDumpTime - $latestEventTime).TotalMinutes)
        $timeRel.gap_minutes = [Math]::Round($gap, 1)
        if ($gap -le $MatchToleranceMinutes) {
            $match = 'CONFIRMED'
            $timeRel.status = 'ALIGNED'
        } else {
            $match = 'AMBIGUOUS'
            $timeRel.status = 'MISALIGNED'
            $notes += ('Newest dump (' + $newestDumpTime.ToString('o') + ') does not align with the latest BugCheck event (' + $latestEventTime.ToString('o') + '); it is NOT presented as the new crash.')
        }
    } elseif ($null -ne $latestEvent) {
        $match = 'AMBIGUOUS'
        $timeRel.status = 'EVENT_ONLY_NO_DUMP'
        $notes += 'BugCheck event found but no dump is available for this crash.'
    } else {
        $match = 'AMBIGUOUS'
        $timeRel.status = 'DUMP_ONLY_NO_EVENT'
        $notes += 'Dump found but no confirming BugCheck event; cannot confirm it is a new crash.'
    }

    if ($null -ne $newestDump -and -not $newestDump.Readable -and -not $stagedReuse.available) {
        $notes += 'Newest dump is protected and no staged twin exists -> analysis requires explicit UAC collection approval (NEEDS ELEVATION).'
    }
    if ($stagedReuse.available) {
        $notes += ('Identical staged copy already exists (' + $stagedReuse.path + '); no duplicate collection / no unnecessary UAC.')
    }

    $historyMatch = [ordered]@{ available = $false; record_id = $null; crash_timestamp = $null; bugcheck_code = $null; failure_bucket_id = $null; failure_hash = $null; process_name = $null; windows_build = $null; repeated_signature = $false; cluster_count = 0 }
    $hist = @($History)
    if ($null -ne $newestDump -and $hist.Count -gt 0) {
        $effSha = ConvertTo-NullIfEmpty ($(if ($stagedReuse.available) { $stagedReuse.sha256 } else { $newestDump.Sha256 }))
        if ($effSha) {
            $rec = @($hist | Where-Object { "$($_.dump_sha256)" -eq $effSha } | Select-Object -First 1)
            if ($rec.Count -eq 1) {
                $historyMatch.available = $true
                $historyMatch.record_id = $rec[0].record_id
                $historyMatch.crash_timestamp = $rec[0].crash_timestamp
                $historyMatch.bugcheck_code = $rec[0].bugcheck_code
                $historyMatch.failure_bucket_id = $rec[0].failure_bucket_id
                $historyMatch.failure_hash = $rec[0].failure_hash
                $historyMatch.process_name = $rec[0].process_name
                $historyMatch.windows_build = $rec[0].windows_build
                $fh = ConvertTo-NullIfEmpty $rec[0].failure_hash
                if ($fh) {
                    $same = @($hist | Where-Object { "$($_.failure_hash)" -eq $fh })
                    $historyMatch.cluster_count = $same.Count
                    if ($same.Count -gt 1) { $historyMatch.repeated_signature = $true }
                }
            }
        }
    }

    $refTime = $null
    if ($null -ne $latestEventTime) { $refTime = $latestEventTime }
    elseif ($null -ne $newestDumpTime) { $refTime = $newestDumpTime }
    $recency = [ordered]@{ elapsed_hours = $null; label = 'N/A'; reference_time = $null; now = $Now.ToString('o') }
    if ($null -ne $refTime) {
        $elapsed = ($Now - $refTime).TotalHours
        $recency.elapsed_hours = [Math]::Round($elapsed, 2)
        $recency.reference_time = $refTime.ToString('o')
        $recency.label = if ($elapsed -le $RecentThresholdHours) { 'RECENT' } else { 'HISTORICAL' }
        if ($recency.label -eq 'HISTORICAL') {
            $notes += ('Latest confirmed BSOD is historical (elapsed ' + [Math]::Round($elapsed,1) + ' hours > ' + $RecentThresholdHours + 'h threshold). Not presented as having happened moments ago.')
        }
    }

    $out = [ordered]@{
        schema_version = $script:SchemaVersion
        identified_at = $Now.ToString('o')
        current_crash_match = $match
        analysis_source = $analysisSource
        latest_crash_event = if ($null -ne $latestEvent) {
            [ordered]@{
                time_created = $latestEventTime.ToString('o')
                event_id = $latestEvent.EventId
                provider_name = $latestEvent.ProviderName
                bugcheck_code = ConvertTo-BugCheckCode $latestEvent.Message
            }
        } else { $null }
        latest_dump = if ($null -ne $newestDump) {
            [ordered]@{
                name = $newestDump.Name
                path = ConvertTo-NullIfEmpty $newestDump.Path
                length = $newestDump.Length
                last_write_time = $newestDumpTime.ToString('o')
                sha256 = ConvertTo-NullIfEmpty $newestDump.Sha256
                readable = [bool]($null -eq $newestDump.Readable -or $newestDump.Readable -eq $true)
                needs_elevation = [bool]$newestDump.NeedsElevation
                staged_twin = $stagedReuse.available
            }
        } else { $null }
        time_relationship = $timeRel
        staged_reuse = $stagedReuse
        history_match = $historyMatch
        recency = $recency
        supporting_evidence = [ordered]@{
            latest_bugcheck_event = if ($null -ne $latestEvent) { $latestEventTime.ToString('o') } else { $null }
            kernel_power_41_latest = if ($kp.Count -gt 0) { (ConvertTo-DateTimeValue $kp[0].TimeCreated).ToString('o') } else { $null }
        }
        notes = @($notes)
    }
    return $out
}

if ($ImportFunctions) { return }

$events = @($Events | Where-Object { $null -ne $_ })
if ($EventsFile) { $events = @(Get-Content -LiteralPath $EventsFile -Raw -Encoding utf8 | ConvertFrom-Json) }
$dumps = @($Dumps | Where-Object { $null -ne $_ })
if ($DumpsFile) { $dumps = @(Get-Content -LiteralPath $DumpsFile -Raw -Encoding utf8 | ConvertFrom-Json) }
$staged = @($StagedDumps | Where-Object { $null -ne $_ })
if ($StagedDumpsFile) { $staged = @(Get-Content -LiteralPath $StagedDumpsFile -Raw -Encoding utf8 | ConvertFrom-Json) }
$history = @($History | Where-Object { $null -ne $_ })
if ($HistoryFile) { $history = @(ConvertTo-HistoryRecordList (Get-Content -LiteralPath $HistoryFile -Raw -Encoding utf8 | ConvertFrom-Json)) }

# Optional discover-output mapping (realistic entry): extract events + minidump metadata + staged scan.
if ($DiscoverFile) {
    $discover = Get-Content -LiteralPath $DiscoverFile -Raw -Encoding utf8 | ConvertFrom-Json
    if ($discover.Events -and $discover.Events.CrashEvents) { $events = @($discover.Events.CrashEvents) }
    if ($discover.Minidump -and $discover.Minidump.Dumps) {
        $probe = $discover.Minidump.ReadProbe
        $dumps = @($discover.Minidump.Dumps | ForEach-Object {
            $readable = $false; $needElev = $false
            if ($probe -and $_.Name -eq $probe.File) { $readable = [bool]$probe.Readable; $needElev = [bool]$probe.NeedsElevation }
            [pscustomobject]@{ Name = $_.Name; Path = $null; Length = $_.Length; LastWriteTime = $_.LastWriteTime; Sha256 = $null; Readable = $readable; NeedsElevation = $needElev }
        })
    }
}

# Default staged scan: read-only enumeration + SHA-256 of user-accessible staged dumps.
$stagingRoot = $StagingRoot
if ([string]::IsNullOrWhiteSpace($stagingRoot)) { $stagingRoot = Join-Path $env:LOCALAPPDATA 'BSOD-Diagnostician\Dumps' }
if ($staged.Count -eq 0 -and (Test-Path -LiteralPath $stagingRoot)) {
    $staged = @(Get-ChildItem -LiteralPath $stagingRoot -Filter '*.dmp' -File -ErrorAction SilentlyContinue | ForEach-Object {
        $sha = $null
        try { $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant() } catch {}
        [pscustomobject]@{ Path = $_.FullName; Sha256 = $sha; LastWriteTime = $_.LastWriteTime }
    })
}

if ([string]::IsNullOrWhiteSpace($Now)) { $Now = Get-Date }

$result = Get-LatestCrashIdentification -Events $events -Dumps $dumps -StagedDumps $staged -History $history -Now $Now -MatchToleranceMinutes $MatchToleranceMinutes -RecentThresholdHours $RecentThresholdHours

if ($AsJson) { return ($result | ConvertTo-Json -Depth 10) }
return $result
