# TEST-ENTRY-002 — "刚刚" must NOT blindly select an unrelated old DMP as the current crash.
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
    $oldDump = [pscustomobject]@{ Name = '070126-00001-01.dmp'; Path = 'C:\x\070126-00001-01.dmp'; Length = 10; LastWriteTime = '2026-07-01T09:00:00+10:00'; Sha256 = 'oldsha'; Readable = $true; NeedsElevation = $false }

    $r = Get-LatestCrashIdentification -Events @($evt) -Dumps @($oldDump) -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'MATCH_NOT_CONFIRMED' $r.current_crash_match 'AMBIGUOUS'
    Assert-Equal 'REL_MISALIGNED' $r.time_relationship.status 'MISALIGNED'
    Assert-True 'NOT_PRESENTED_AS_NEW' ((@($r.notes) -join ' ') -match 'NOT presented as the new crash')

    # Control: a dump aligned with the latest event is CONFIRMED.
    $newDump = [pscustomobject]@{ Name = '082026-15125-01.dmp'; Path = 'C:\Windows\Minidump\082026-15125-01.dmp'; Length = 100; LastWriteTime = '2026-08-20T04:04:00+10:00'; Sha256 = 'newsha'; Readable = $false; NeedsElevation = $true }
    $r2 = Get-LatestCrashIdentification -Events @($evt) -Dumps @($newDump) -StagedDumps @() -History @() -Now $now -MatchToleranceMinutes 120 -RecentThresholdHours 168
    Assert-Equal 'CONTROL_CONFIRMED' $r2.current_crash_match 'CONFIRMED'

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-002: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-002: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
