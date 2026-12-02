# TEST-ENTRY-005 — AMBIGUOUS latest-crash evidence returns AMBIGUOUS rather than guessing.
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
    # Two BugCheck events; the only dump aligns with the OLDER one.
    $evtLatest = [pscustomobject]@{ TimeCreated = '2026-08-20T04:00:00+10:00'; EventId = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Message = 'bugcheck was: 0x0000000a' }
    $evtOld = [pscustomobject]@{ TimeCreated = '2026-08-18T23:41:00+10:00'; EventId = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Message = 'bugcheck was: 0x00000139' }
    $dump = [pscustomobject]@{ Name = '081826-20312-01.dmp'; Path = 'C:\x\081826-20312-01.dmp'; Length = 80; LastWriteTime = '2026-08-18T23:44:00+10:00'; Sha256 = 'c'; Readable = $true; NeedsElevation = $false }
    $events = @($evtLatest, $evtOld)

    $r = Get-LatestCrashIdentification -Events $events -Dumps @($dump) -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'AMBIGUOUS_NOT_GUESS' $r.current_crash_match 'AMBIGUOUS'
    Assert-Equal 'REL_MISALIGNED' $r.time_relationship.status 'MISALIGNED'
    Assert-True 'NO_CONFIRMED' ($r.current_crash_match -ne 'CONFIRMED')
    Assert-True 'NOTE_NOT_NEW' ((@($r.notes) -join ' ') -match 'NOT presented as the new crash')

    # Event-only (no dump) -> AMBIGUOUS.
    $r2 = Get-LatestCrashIdentification -Events $events -Dumps @() -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'EVENT_ONLY_AMBIGUOUS' $r2.current_crash_match 'AMBIGUOUS'
    Assert-Equal 'EVENT_ONLY_REL' $r2.time_relationship.status 'EVENT_ONLY_NO_DUMP'

    # Dump-only (no event) -> AMBIGUOUS.
    $r3 = Get-LatestCrashIdentification -Events @() -Dumps @($dump) -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'DUMP_ONLY_AMBIGUOUS' $r3.current_crash_match 'AMBIGUOUS'
    Assert-Equal 'DUMP_ONLY_REL' $r3.time_relationship.status 'DUMP_ONLY_NO_EVENT'

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-005: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-005: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
