# TEST-CORR-002 — repeated 0xA memory-manager history + 0x139 CORRUPT_LIST_ENTRY
# Expected: kernel-memory-corruption hypothesis allowed as INFERENCE only.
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

$cur = (& $parser -InputFile (Join-Path $fix 'analyze_0x139_fixture_c.txt') -AsJson) | ConvertFrom-Json
$histPath = Join-Path $fix 'history_fixture.json'

$json = & $correlate -Current $cur -HistoryFile $histPath -AsJson
$r = $json | ConvertFrom-Json

if (-not $r.KernelMemoryCorruptionHypothesis) { $failures += 'KernelMemoryCorruptionHypothesis should be present' }
else {
    $h = $r.KernelMemoryCorruptionHypothesis
    Assert-Equal 'Hyp.Allowed' $h.Allowed $true
    Assert-Equal 'Hyp.Classification' $h.Classification 'INFERENCE'
    Assert-Equal 'Hyp.Confidence' $h.Confidence 'NOT PROVEN'
    if ($h.ForbiddenConclusions -notcontains 'RAM is faulty') { $failures += 'ForbiddenConclusions must include RAM is faulty' }
    if ($h.ForbiddenConclusions -notcontains 'NVIDIA driver caused the crash') { $failures += 'ForbiddenConclusions must include NVIDIA driver caused the crash' }
    if ($h.ForbiddenConclusions -notcontains 'Windows kernel itself caused the crash') { $failures += 'ForbiddenConclusions must include Windows kernel itself caused the crash' }
}
Assert-Equal 'Conclusion-not-strongly-correlated' $r.Conclusion 'NO_MATCH'
if ($r.Attribution -notmatch 'NOT PERFORMED') { $failures += 'Attribution must remain NOT PERFORMED' }

if ($failures.Count -gt 0) {
    Write-Output 'TEST-CORR-002: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-CORR-002: PASS'
exit 0
