# TEST-ENTRY-007 — Final user report returns exactly ONE best next diagnostic action.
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
        root_cause_candidates = @([pscustomobject]@{ candidate = 'RAM / memory subsystem'; confidence = 'MEDIUM'; evidence_class = 'INFERENCE'; supporting_evidence = @('sig'); counter_evidence = @('no diag') })
        interpretation = @()
        windows_update_evidence = [pscustomobject]@{ exact_official_match = $false; summary = 'NO OFFICIAL EXACT MATCH FOUND' }
        whea_evidence = $null
        recommended_next_action = [pscustomobject]@{ action = 'Run Windows Memory Diagnostic (mdsched.exe)'; requires_explicit_user_approval = $true; executed = $false; rationale = 'Not executed by this skill.' }
    }
    $corr = [pscustomobject]@{ CorrelatedCount = 0; ProcessDifferences = @(); KernelMemoryCorruptionHypothesis = $false }
    $id = $null

    $md = ConvertTo-UserReportMarkdown -Identification $id -Analysis $null -Correlation $corr -Web $w
    $sections = @([regex]::Matches($md, '## Best next step')).Count
    Assert-Equal 'ONE_BEST_NEXT_SECTION' $sections 1
    $after = $md.Substring($md.IndexOf('## Best next step'))
    $actionLines = @($after -split "`r?`n" | Where-Object { $_ -match '^\- ' })
    Assert-Equal 'ONE_ACTION_LINE' $actionLines.Count 1
    Assert-True 'ACTION_IS_MDSCHED' ($actionLines[0] -match 'Windows Memory Diagnostic')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-007: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-007: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
