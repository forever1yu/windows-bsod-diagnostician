# TEST-WEB-005 — NO EXACT OFFICIAL KB MATCH: never reports "Windows bug confirmed"; windows-regression stays LOW / NOT PROVEN.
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
    $c1 = New-TestClaim -Topic 'BUGCHECK' -Tier 1 -Publisher 'Microsoft Learn' -Title 'Bug check 0xA' -Url 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xa--irql-not-less-or-equal' -Claim '0xA official definition.' -Classification 'OFFICIALLY DOCUMENTED' -ClaimRole 'GENERAL' -BugcheckCode '0xa'
    $c2 = New-TestClaim -Topic 'BUGCHECK' -Tier 1 -Publisher 'Microsoft Learn' -Title 'Bug check 0x139' -Url 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x139--kernel-security-check-failure' -Claim '0x139 official definition.' -Classification 'OFFICIALLY DOCUMENTED' -ClaimRole 'GENERAL' -BugcheckCode '0x139'
    $c3 = New-TestClaim -Topic 'WINDOWS_UPDATE' -Tier 1 -Publisher 'Microsoft Support' -Title 'KB5094126' -Url 'https://support.microsoft.com/en-us/topic/june-9-2026-kb5094126-os-builds-26200-8655-and-26100-8655-1a9bcba6-5f53-4075-8156-fe11ac631737' -Claim 'KB5094126 maps the crash-time build 10.0.26100.8655; documented known issues are unrelated to the observed signature.' -Classification 'OFFICIALLY DOCUMENTED' -ClaimRole 'BUILD_MAPPING'
    $c4 = New-TestClaim -Topic 'WINDOWS_UPDATE' -Tier 5 -Publisher 'WindowsReport' -Title 'Community KB BSOD report' -Url 'https://windowsreport.com/windows-11-kb5094126-users-report-bsods-freezes-and-onedrive-issues/' -Claim 'Community BSOD reports (non-matching signature).' -Classification 'COMMUNITY REPORTED' -ClaimRole 'RELATED'
    $claims = @($c1, $c2, $c3, $c4)
    $out = Invoke-ResearchEvidence -ResearchRoot '' -Claims $claims -HistorySnapshot (New-FakeHistory) -Whea (New-NoWhea) -Drivers @() -CrashTimeBuild '10.0.26100.8655' -CurrentBuild '26200.9168' -Kb 'KB5094126' -KbReleaseDate '2026-06-09' -Timestamp '2026-08-20T000000Z' -SkipPersist

    Assert-Equal 'EXACT' $out.windows_update_evidence.exact_official_match $false
    Assert-Equal 'SUMMARY' $out.windows_update_evidence.summary 'NO OFFICIAL EXACT MATCH FOUND'

    $wr = @($out.root_cause_candidates | Where-Object { $_.id -eq 'windows-regression' })[0]
    Assert-Equal 'WR_CONF' $wr.confidence 'LOW'
    Assert-Equal 'WR_CLASS' $wr.evidence_class 'NOT PROVEN'
    Assert-True 'WR_FORBIDDEN_KB' (@($wr.forbidden_conclusions) -contains 'KB5094126 caused these crashes (community reports are weak and non-matching)')

    $json = ($out | ConvertTo-Json -Depth 20)
    Assert-True 'NO_WINDOWS_BUG_CONFIRMED' ($json -notmatch 'Windows bug confirmed')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-WEB-005: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-WEB-005: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
