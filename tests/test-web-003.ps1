# TEST-WEB-003 — TEMPORAL VERSION SEPARATION: crash-time build is never merged with the current build.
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
    $claims = @(
        New-TestClaim -Topic 'WINDOWS_UPDATE' -Tier 1 -Publisher 'Microsoft Support' -Title 'June 9, 2026 - KB5094126' -Url 'https://support.microsoft.com/en-us/topic/june-9-2026-kb5094126-os-builds-26200-8655-and-26100-8655-1a9bcba6-5f53-4075-8156-fe11ac631737' -Claim 'KB5094126 maps the crash-time build 10.0.26100.8655.' -Classification 'OFFICIALLY DOCUMENTED' -ClaimRole 'BUILD_MAPPING'
    )
    $out = Invoke-ResearchEvidence -ResearchRoot '' -Claims $claims -HistorySnapshot (New-FakeHistory) -Whea (New-NoWhea) -Drivers @() -CrashTimeBuild '10.0.26100.8655' -CurrentBuild '26200.9168' -Kb 'KB5094126' -KbReleaseDate '2026-06-09' -Timestamp '2026-08-20T000000Z' -SkipPersist

    Assert-Equal 'CRASH_BUILD' $out.crash_time_os_build '10.0.26100.8655'
    Assert-Equal 'CURRENT_BUILD' $out.current_os_build '26200.9168'
    Assert-True 'BUILDS_DISTINCT' ($out.crash_time_os_build -ne $out.current_os_build)
    Assert-True 'DISTINCT_BUILDS_ONLY_CRASH' ($out.local_history_snapshot.facts.distinct_builds -notcontains '26200.9168')
    Assert-Equal 'WU_CRASH_BUILD' $out.windows_update_evidence.crash_time_os_build '10.0.26100.8655'

    $wr = @($out.root_cause_candidates | Where-Object { $_.id -eq 'windows-regression' })[0]
    $txt = (($wr.supporting_evidence + $wr.counter_evidence + $wr.external_evidence)) -join ' '
    Assert-True 'NO_CANDIDATE_BUILD_MIX' ($txt -notmatch '26100\.8655' -or $txt -notmatch '26200\.9168')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-WEB-003: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-WEB-003: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
