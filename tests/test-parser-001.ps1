# TEST-PARSER-001 — parse sanitized 0xA !analyze -v output (plus 0x139 and degraded fixtures)
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$parser = Join-Path (Split-Path -Parent $scriptDir) 'scripts\analyze_windbg_output.ps1'
$fix = Join-Path $scriptDir 'fixtures'
$failures = @()

function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}

$jsonA = & $parser -InputFile (Join-Path $fix 'analyze_0xA_fixture_a.txt') -AsJson
$a = $jsonA | ConvertFrom-Json
Assert-Equal 'A.BugCheckCode' $a.BugCheckCode '0xa'
Assert-Equal 'A.BugCheckName' $a.BugCheckName 'IRQL_NOT_LESS_OR_EQUAL'
Assert-Equal 'A.Parameters' (($a.BugCheckParameters -join ',')) '0x10,0x2,0x0,0xfffff801e38c9fab'
Assert-Equal 'A.ProcessName' $a.ProcessName 'dwm.exe'
Assert-Equal 'A.FailureBucketId' $a.FailureBucketId 'AV_nt!MiInsertPageInFreeOrZeroedList'
Assert-Equal 'A.FailureHash' $a.FailureHash '{779c7427-9286-2607-95ab-7b33d42c5f3a}'
Assert-Equal 'A.SymbolName' $a.SymbolName 'nt!MiInsertPageInFreeOrZeroedList+0x2bb'
Assert-Equal 'A.ModuleName' $a.ModuleName 'nt'
Assert-Equal 'A.ImageName' $a.ImageName 'ntkrnlmp.exe'
Assert-Equal 'A.DumpFileAttributes' $a.DumpFileAttributes '0x8'
if (-not ($a.StackTraceFunctions -contains 'nt!MiInsertPageInFreeOrZeroedList')) { $failures += 'A.StackTraceFunctions missing nt!MiInsertPageInFreeOrZeroedList' }
if ([string]::IsNullOrWhiteSpace($a.StackTrace)) { $failures += 'A.StackTrace empty' }

$jsonB = & $parser -InputFile (Join-Path $fix 'analyze_0xA_fixture_b.txt') -AsJson
$b = $jsonB | ConvertFrom-Json
Assert-Equal 'B.ProcessName' $b.ProcessName 'msedge.exe'
Assert-Equal 'B.BugCheckCode' $b.BugCheckCode '0xa'

$jsonC = & $parser -InputFile (Join-Path $fix 'analyze_0x139_fixture_c.txt') -AsJson
$c = $jsonC | ConvertFrom-Json
Assert-Equal 'C.BugCheckCode' $c.BugCheckCode '0x139'
Assert-Equal 'C.BugCheckName' $c.BugCheckName 'KERNEL_SECURITY_CHECK_FAILURE'
Assert-Equal 'C.Parameters' (($c.BugCheckParameters -join ',')) '0x3,0xffffba8c2e03f090,0xffffba8c2e03efe8,0x0'
Assert-Equal 'C.FastFailCode' $c.FastFailCode 'CORRUPT_LIST_ENTRY'

$jsonD = & $parser -InputFile (Join-Path $fix 'analyze_missing_symbols_fixture.txt') -AsJson
$d = $jsonD | ConvertFrom-Json
Assert-Equal 'D.BugCheckCode' $d.BugCheckCode '0xa'
if ($d.ParseWarnings.Count -lt 1) { $failures += 'D.ParseWarnings should be non-empty for missing-symbols fixture' }
if ($null -ne $d.SymbolName) { $failures += 'D.SymbolName should be null when absent' }
if ($null -ne $d.StackTrace) { $failures += 'D.StackTrace should be null when absent' }

if ($failures.Count -gt 0) {
    Write-Output 'TEST-PARSER-001: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-PARSER-001: PASS'
exit 0
