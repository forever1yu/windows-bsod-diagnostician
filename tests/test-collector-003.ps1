# TEST-COLLECTOR-003 — DESTINATION SAFETY.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$collector = Join-Path $skillRoot 'scripts\collect_evidence_elevated.ps1'
. $collector -ImportFunctions
$failures = @()
function Assert-Equal($Name,$Actual,$Expected){ if("$Actual" -ne "$Expected"){ $script:failures += "$Name : expected '$Expected' got '$Actual'" } }

$cases = @(
    @{ r='C:\Windows\Temp'; e=$false },
    @{ r='C:\Windows'; e=$false },
    @{ r='C:\Program Files'; e=$false },
    @{ r='C:\Program Files (x86)'; e=$false },
    @{ r='C:\ProgramData'; e=$false },
    @{ r=(Join-Path $skillRoot 'tests\fixtures'); e=$false },
    @{ r=$skillRoot; e=$false },
    @{ r='\\server\share'; e=$false },
    @{ r='C:\Windows\Minidump'; e=$false },
    @{ r=(Join-Path $env:TEMP ('bsod_coll_staging_ok_' + [guid]::NewGuid().ToString('N').Substring(0,6))); e=$true }
)
foreach($case in $cases){
    $r = Test-DestinationRoot -Root $case.r -SkillRoot $skillRoot
    Assert-Equal ('dest(' + $case.r + ')') $r.Allowed $case.e
    if(-not $case.e -and [string]::IsNullOrWhiteSpace($r.Reason)){ $failures += 'reason missing for ' + $case.r }
}
if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-003: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-003: PASS'
exit 0
