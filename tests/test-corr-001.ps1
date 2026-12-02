# TEST-CORR-001 — Fixture A vs Fixture B: STRONGLY CORRELATED CRASH SIGNATURE
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$correlate = Join-Path (Split-Path -Parent $scriptDir) 'scripts\correlate_history.ps1'
$parser = Join-Path (Split-Path -Parent $scriptDir) 'scripts\analyze_windbg_output.ps1'
$fix = Join-Path $scriptDir 'fixtures'
$failures = @()

function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}

# current = Fixture B (msedge), history = [ Fixture A (dwm) ]
$cur = (& $parser -InputFile (Join-Path $fix 'analyze_0xA_fixture_b.txt') -AsJson) | ConvertFrom-Json
$histPath = Join-Path $fix 'history_fixture.json'
$histA = @(Get-Content -LiteralPath $histPath -Raw -Encoding utf8 | ConvertFrom-Json)[0]

# keys must be identical despite different PROCESS_NAME
. $correlate -ImportFunctions
$keyA = New-SignatureKey $histA
$keyB = New-SignatureKey $cur
Assert-Equal 'SignatureKeyIdentity' $keyB $keyA

$json = & $correlate -Current $cur -History @($histA) -AsJson
$r = $json | ConvertFrom-Json
Assert-Equal 'StronglyCorrelated' $r.StronglyCorrelated $true
Assert-Equal 'Conclusion' $r.Conclusion 'STRONGLY CORRELATED CRASH SIGNATURE'
Assert-Equal 'CorrelatedCount' $r.CorrelatedCount 1
Assert-Equal 'Dimension.BugCheck' $r.DimensionMatches.BugCheck $true
Assert-Equal 'Dimension.Parameters' $r.DimensionMatches.Parameters $true
Assert-Equal 'Dimension.FailureHash' $r.DimensionMatches.FailureHash $true
Assert-Equal 'Dimension.FailureBucketId' $r.DimensionMatches.FailureBucketId $true
Assert-Equal 'Dimension.FaultingFunction' $r.DimensionMatches.FaultingFunction $true
if ($r.ProcessDifferences.Count -lt 2) { $failures += 'ProcessDifferences should include dwm.exe and msedge.exe' }
if ($r.Notes.Count -lt 1) { $failures += 'Notes should mention differing PROCESS_NAME' }
if ($r.Attribution -notmatch 'NOT PERFORMED') { $failures += 'Attribution must remain NOT PERFORMED' }

if ($failures.Count -gt 0) {
    Write-Output 'TEST-CORR-001: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-CORR-001: PASS'
exit 0
