# TEST-ENTRY-004 — Existing staged identical SHA-256 prevents redundant UAC collection.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
. (Join-Path $skillRoot 'scripts\identify_latest_crash.ps1') -ImportFunctions
$failures = @()
function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}
function Assert-True($Name, $Cond) {
    if (-not $Cond) { $script:failures += "$Name : expected True" }
}$stateRoot = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician'
$testRoot = Join-Path $stateRoot ('_tests_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
try {
    $now = [datetime]'2026-08-20T12:00:00+10:00'
    $evt = [pscustomobject]@{ TimeCreated = '2026-08-20T04:00:00+10:00'; EventId = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Message = 'bugcheck was: 0x0000000a' }
    $dump = [pscustomobject]@{ Name = '082026-15125-01.dmp'; Path = 'C:\Windows\Minidump\082026-15125-01.dmp'; Length = 100; LastWriteTime = '2026-08-20T04:04:00+10:00'; Sha256 = 'abc123'; Readable = $false; NeedsElevation = $true }
    $staged = @([pscustomobject]@{ Path = 'C:\Users\ExampleUser\AppData\Local\BSOD-Diagnostician\Dumps\082026-15125-01.dmp'; Sha256 = 'abc123' })

    $r = Get-LatestCrashIdentification -Events @($evt) -Dumps @($dump) -StagedDumps $staged -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'MATCH_CONFIRMED' $r.current_crash_match 'CONFIRMED'
    Assert-Equal 'STAGED_REUSE' $r.staged_reuse.available $true
    Assert-Equal 'REUSE_METHOD' $r.staged_reuse.identity_method 'SHA256_MATCH'
    Assert-Equal 'ANALYSIS_SOURCE' $r.analysis_source 'STAGED_TWIN_REUSE'
    Assert-True 'NO_DUPLICATE_COLLECTION_NOTE' ((@($r.notes) -join ' ') -match 'no duplicate collection')
    Assert-True 'NO_UNNECESSARY_UAC_NOTE' ((@($r.notes) -join ' ') -match 'no unnecessary UAC')

    # Filename-only fallback when source SHA is unavailable (protected dump).
    $dump2 = [pscustomobject]@{ Name = '081826-15671-01.dmp'; Path = 'C:\Windows\Minidump\081826-15671-01.dmp'; Length = 90; LastWriteTime = '2026-08-18T23:44:32+10:00'; Sha256 = $null; Readable = $false; NeedsElevation = $true }
    $staged2 = @([pscustomobject]@{ Path = 'C:\Users\ExampleUser\AppData\Local\BSOD-Diagnostician\Dumps\081826-15671-01.dmp'; Sha256 = 'stagedsha' })
    $r2 = Get-LatestCrashIdentification -Events @($evt) -Dumps @($dump2) -StagedDumps $staged2 -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'FILENAME_FALLBACK_REUSE' $r2.staged_reuse.available $true
    Assert-True 'FILENAME_METHOD' ($r2.staged_reuse.identity_method -in @('FILENAME_AND_SHA256', 'FILENAME_ONLY'))

    # History index wrapper (real History file shape) -> records list; staged SHA matches a record.
    $wrapper = [pscustomobject]@{ schema_version = 1; record_count = 2; records = @(
        [pscustomobject]@{ dump_sha256 = 'abc123'; bugcheck_code = '0xa'; failure_hash = '{h1}'; process_name = 'msedge.exe'; windows_build = '10.0.26100.8655' },
        [pscustomobject]@{ dump_sha256 = 'other'; bugcheck_code = '0xa'; failure_hash = '{h1}'; process_name = 'dwm.exe' }
    ) }
    $recs = @(ConvertTo-HistoryRecordList $wrapper)
    Assert-Equal 'WRAPPER_RECORDS' $recs.Count 2
    $r3 = Get-LatestCrashIdentification -Events @($evt) -Dumps @($dump) -StagedDumps $staged -History $recs -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'HIST_MATCH_AVAILABLE' $r3.history_match.available $true
    Assert-Equal 'HIST_PROCESS' $r3.history_match.process_name 'msedge.exe'
    Assert-Equal 'HIST_REPEATED' $r3.history_match.repeated_signature $true
    Assert-Equal 'HIST_CLUSTER' $r3.history_match.cluster_count 2

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-004: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-004: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
