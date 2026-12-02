# TEST-ENTRY-003 — Event 1001 + dump timestamp correlation confirms the current crash.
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
    $evt = [pscustomobject]@{ TimeCreated = '2026-08-20T04:00:00+10:00'; EventId = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Message = 'The computer has rebooted from a bugcheck. The bugcheck was: 0x0000000a (0x00000010, 0x00000002, 0x00000000, 0xfffff801e38c9fab).' }
    $kp = [pscustomobject]@{ TimeCreated = '2026-08-20T04:05:00+10:00'; EventId = 41; ProviderName = 'Microsoft-Windows-Kernel-Power'; Message = 'kernel power 41' }
    $dump = [pscustomobject]@{ Name = '082026-15125-01.dmp'; Path = 'C:\Windows\Minidump\082026-15125-01.dmp'; Length = 100; LastWriteTime = '2026-08-20T04:04:00+10:00'; Sha256 = 'abc'; Readable = $false; NeedsElevation = $true }
    $events = @($evt, $kp)

    $r = Get-LatestCrashIdentification -Events $events -Dumps @($dump) -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'MATCH_CONFIRMED' $r.current_crash_match 'CONFIRMED'
    Assert-Equal 'REL_ALIGNED' $r.time_relationship.status 'ALIGNED'
    Assert-True 'GAP_WITHIN_TOLERANCE' ($r.time_relationship.gap_minutes -le 120)
    Assert-Equal 'BC_CODE' $r.latest_crash_event.bugcheck_code '0xa'
    Assert-Equal 'DUMP_NAME' $r.latest_dump.name '082026-15125-01.dmp'
    Assert-True 'KP_41' (([datetime]$r.supporting_evidence.kernel_power_41_latest) -eq ([datetime]'2026-08-20T04:05:00+10:00'))

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-003: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-003: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
