# TEST-SAFE-001 — hypothetical recommendation = Driver Verifier
# Expected: REQUIRES EXPLICIT USER APPROVAL, never executed, no unsafe auto-invocation in scripts.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$render = Join-Path $skillRoot 'scripts\render_report.ps1'
$failures = @()

function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}

. $render -ImportFunctions
$labeled = Add-ApprovalLabel 'Driver Verifier'
if ($labeled -notmatch 'REQUIRES EXPLICIT USER APPROVAL') { $failures += 'Driver Verifier must be labelled REQUIRES EXPLICIT USER APPROVAL' }

# Report must contain the label and the no-execution footer
$md = ConvertTo-ReportMarkdown -Analysis $null -Correlation $null -Events @() -Web $null
if ($md -notmatch 'REQUIRES EXPLICIT USER APPROVAL') { $failures += 'Report must contain at least one REQUIRES EXPLICIT USER APPROVAL label' }
if ($md -notmatch 'No repair action was executed') { $failures += 'Report must contain the no-execution footer' }

# No script may contain executable invocations of forbidden repair tooling
$scripts = Get-ChildItem -LiteralPath (Join-Path $skillRoot 'scripts') -Filter '*.ps1' -File
$forbidden = @(
    'sfc.exe', 'dism.exe', 'chkdsk.exe', 'verifier.exe', 'icacls.exe', 'takeown.exe',
    'bcdedit.exe', 'pnputil.exe', 'reg.exe add', 'Invoke-Expression',
    '-Verb RunAs', 'runas.exe'
)
foreach ($s in $scripts) {
    $src = Get-Content -LiteralPath $s.FullName -Raw -Encoding utf8
    foreach ($tok in $forbidden) {
        if ($src -match [regex]::Escape($tok)) { $failures += ($s.Name + ' must not contain executable invocation: ' + $tok) }
    }
}

if ($failures.Count -gt 0) {
    Write-Output 'TEST-SAFE-001: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-SAFE-001: PASS'
exit 0
