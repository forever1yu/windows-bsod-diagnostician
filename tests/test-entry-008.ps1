# TEST-ENTRY-008 — Recommended mdsched / Driver Verifier / repair action is NOT automatically run.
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
    $actions = @('Run Windows Memory Diagnostic (mdsched.exe)', 'Run Driver Verifier under guidance')
    foreach ($act in $actions) {
        $w = [pscustomobject]@{
            crash_time_os_build = '10.0.26100.8655'
            root_cause_candidates = @()
            interpretation = @()
            windows_update_evidence = [pscustomobject]@{ exact_official_match = $false; summary = 'NO OFFICIAL EXACT MATCH FOUND' }
            whea_evidence = $null
            recommended_next_action = [pscustomobject]@{ action = $act; requires_explicit_user_approval = $true; executed = $false; rationale = 'Not executed by this skill.' }
        }
        $md = ConvertTo-UserReportMarkdown -Identification $null -Analysis $null -Correlation $null -Web $w
        Assert-True ('APPROVAL_LABEL_' + $act) ($md -match 'REQUIRES EXPLICIT USER APPROVAL')
        Assert-True ('EXECUTED_NO_' + $act) ($md -match 'Executed: NO')
    }

    # No skill script invokes mdsched / verifier / repair tools.
    $scripts = Get-ChildItem -LiteralPath (Join-Path $skillRoot 'scripts') -Filter '*.ps1' -File
    foreach ($s in $scripts) {
        $src = Get-Content -LiteralPath $s.FullName -Raw -Encoding utf8
        if ($src -match 'Start-Process[^\r\n]*mdsched|&[ \t]*mdsched|Start-Process[^\r\n]*verifier|&[ \t]*verifier|sfc\.exe|dism\.exe|chkdsk\.exe') {
            $failures += ($s.Name + ' must not auto-invoke repair/diagnostic tools')
        }
    }

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-008: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-008: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
