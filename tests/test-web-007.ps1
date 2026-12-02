# TEST-WEB-007 — HISTORICAL WHEA: corrected errors without temporal correlation must not raise hardware confidence.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
. (Join-Path $skillRoot 'scripts\research_evidence.ps1') -ImportFunctions
$failures = @()
function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}
function Assert-True($Name, $Cond) {
    if (-not $Cond) { $script:failures += "$Name : expected True" }
}
function New-TestClaim {
    param(
        [string]$Topic = 'GENERAL', [int]$Tier = 1, [string]$Publisher, [string]$Title, [string]$Url,
        [string]$Claim, [string]$Classification = '', [string]$ClaimRole = 'GENERAL',
        [string]$BugcheckCode = '', [string]$RetrievalDate = '2026-08-20'
    )
    $raw = [pscustomobject]@{
        topic = $Topic; source_tier = $Tier; publisher = $Publisher; title = $Title; url = $Url
        claim = $Claim; classification = $Classification; claim_role = $ClaimRole
        bugcheck_code = $BugcheckCode; retrieval_date = $RetrievalDate
    }
    return New-ResearchClaim -Raw $raw -DefaultRetrievalDate '2026-08-20'
}
function New-NoWhea {
    return [pscustomobject]@{
        events_present = $false; event_count = $null; window_start = $null; window_end = $null
        component = $null; temporal_correlation_with_crashes = $false; note = 'none'
    }
}
function New-FakeHistory {
    param(
        [bool]$Strong = $true, [bool]$MmSig = $true, [bool]$Ff = $true, [bool]$ProcVary = $true,
        [string[]]$Builds = @('10.0.26100.8655'), [bool]$KernelMem = $true
    )
    $b = $Builds[0]
    $wbd = [ordered]@{}; $wbd.Add($b, 2)
    $wbdC = [ordered]@{}; $wbdC.Add($b, 1)
    return [ordered]@{
        available = $true; reason = 'TEST_FIXTURE'; record_count = 3; signature_cluster_count = 2
        clusters = @(
            [ordered]@{
                cluster_id = 'HASH:{779c7427-9286-2607-95ab-7b33d42c5f3a}'; crash_count = 2
                correlation_level = 'STRONGLY CORRELATED CRASH SIGNATURE'
                bugcheck_distribution = [ordered]@{ '0xa' = 2 }
                failure_bucket_distribution = [ordered]@{ 'AV_nt!MiInsertPageInFreeOrZeroedList' = 2 }
                process_name_distribution = [ordered]@{ 'dwm.exe' = 1; 'msedge.exe' = 1 }
                windows_build_distribution = $wbd
            },
            [ordered]@{
                cluster_id = 'HASH:{55556666-7777-8888-9999-aaaabbbbcccc}'; crash_count = 1
                correlation_level = 'SINGLE CRASH RECORD'
                bugcheck_distribution = [ordered]@{ '0x139' = 1 }
                failure_bucket_distribution = [ordered]@{ '0x139_3_CORRUPT_LIST_ENTRY_win32kfull!InitMapSharedSection' = 1 }
                process_name_distribution = [ordered]@{ 'updater.exe' = 1 }
                windows_build_distribution = $wbdC
            }
        )
        facts = [ordered]@{
            memory_manager_signature_present = $MmSig; fast_fail_corrupt_list_present = $Ff
            strongly_correlated = $Strong; process_contexts_vary = $ProcVary
            distinct_builds = @($Builds); kernel_memory_corruption_hypothesis = $KernelMem
            crash_time_whea_correlated = $false
        }
    }
}
function New-StateRootAndCleanup {
    $stateRoot = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician'
    return Join-Path $stateRoot ('_tests_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
$testRoot = New-StateRootAndCleanup
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
try {
    $whea = [pscustomobject]@{
        events_present = $true; event_count = 6; window_start = '2026-05-19'; window_end = '2026-05-27'
        component = 'PCI Express Root Port'; temporal_correlation_with_crashes = $false; note = 'historical corrected errors'
    }
    $out = Invoke-ResearchEvidence -ResearchRoot '' -Claims @() -HistorySnapshot (New-FakeHistory) -Whea $whea -Drivers @() -CrashTimeBuild '10.0.26100.8655' -CurrentBuild '26200.9168' -Kb 'KB5094126' -KbReleaseDate '2026-06-09' -Timestamp '2026-08-20T000000Z' -SkipPersist

    Assert-Equal 'WHEA_COUNT' $out.whea_evidence.local.event_count 6
    Assert-Equal 'WHEA_TEMPCORR' $out.whea_evidence.local.temporal_correlation_with_crashes $false
    Assert-Equal 'FACTS_WHEA_CORR' $out.local_history_snapshot.facts.crash_time_whea_correlated $false

    $cpu = @($out.root_cause_candidates | Where-Object { $_.id -eq 'cpu-imc' })[0]
    Assert-Equal 'CPU_CONF' $cpu.confidence 'INSUFFICIENT EVIDENCE'

    $ram = @($out.root_cause_candidates | Where-Object { $_.id -eq 'ram-memory' })[0]
    Assert-True 'RAM_NOT_HIGH' ($ram.confidence -ne 'HIGH')
    Assert-True 'RAM_HIST_NOTE' ((@($ram.counter_evidence) -join ' ') -match 'NOT temporally correlated')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-WEB-007: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-WEB-007: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
