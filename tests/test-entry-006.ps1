# TEST-ENTRY-006 — Final user report preserves PROCESS CONTEXT VARIES.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
. (Join-Path $skillRoot 'scripts\render_report.ps1') -ImportFunctions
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
    $w = [pscustomobject]@{
        crash_time_os_build = '10.0.26100.8655'
        root_cause_candidates = @(
            [pscustomobject]@{ candidate = 'RAM / memory subsystem'; confidence = 'MEDIUM'; evidence_class = 'INFERENCE'; supporting_evidence = @('Two dumps share the same memory-manager signature.'); counter_evidence = @('No memory diagnostic run.'); forbidden_conclusions = @('RAM is faulty') },
            [pscustomobject]@{ candidate = 'Third-party kernel driver'; confidence = 'LOW'; evidence_class = 'INFERENCE'; supporting_evidence = @('Official 0xA doc lists driver trigger class.'); counter_evidence = @('No faulting third-party module.') },
            [pscustomobject]@{ candidate = 'Unknown'; confidence = 'INSUFFICIENT EVIDENCE'; evidence_class = 'NOT PROVEN'; supporting_evidence = @(); counter_evidence = @() }
        )
        interpretation = @([pscustomobject]@{ item = '0xA repeated memory-manager signature (2 dumps)'; classification = 'CORRELATED EVIDENCE'; note = 'Two dumps share BugCheck/parameters/FAILURE_HASH/FAILURE_BUCKET_ID/faulting function; PROCESS CONTEXT VARIES (dwm.exe, msedge.exe) so no single user-mode process hypothesis is supported.' })
        windows_update_evidence = [pscustomobject]@{ exact_official_match = $false; summary = 'NO OFFICIAL EXACT MATCH FOUND' }
        whea_evidence = [pscustomobject]@{ local = [pscustomobject]@{ events_present = $true; temporal_correlation_with_crashes = $false } }
        recommended_next_action = [pscustomobject]@{ action = 'Run Windows Memory Diagnostic (mdsched.exe)'; requires_explicit_user_approval = $true; executed = $false; rationale = 'Not executed by this skill.' }
    }
    $corr = [pscustomobject]@{ CorrelatedCount = 1; ProcessDifferences = @('dwm.exe', 'msedge.exe'); KernelMemoryCorruptionHypothesis = $true }
    $id = [pscustomobject]@{ current_crash_match = 'CONFIRMED'; latest_crash_event = [pscustomobject]@{ time_created = '2026-08-20T04:04:00+10:00'; bugcheck_code = '0xa' }; history_match = [pscustomobject]@{ repeated_signature = $true; cluster_count = 2 } }

    $md = ConvertTo-UserReportMarkdown -Identification $id -Analysis $null -Correlation $corr -Web $w
    Assert-True 'REPORT_HAS_PROCESS_CONTEXT_VARIES' ($md -match 'PROCESS CONTEXT VARIES')
    Assert-True 'REPORT_NOT_BLAME_PROCESS' ($md -notmatch 'msedge\.exe.*root cause|dwm\.exe.*root cause')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-006: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-006: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
