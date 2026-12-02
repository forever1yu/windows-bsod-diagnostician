# TEST-COLLECTOR-002 — SOURCE ALLOWLIST rejection/acceptance (pure path validation, no elevation).
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collector = Join-Path (Split-Path -Parent $scriptDir) 'scripts\collect_evidence_elevated.ps1'
. $collector -ImportFunctions
$failures = @()
function Assert-Equal($Name,$Actual,$Expected){ if("$Actual" -ne "$Expected"){ $script:failures += "$Name : expected '$Expected' got '$Actual'" } }

$cases = @(
    @{ p='C:\Windows\System32\config\SAM'; e=$false },
    @{ p='C:\Users\ExampleUser\Documents\anything.dmp'; e=$false },
    @{ p='..\Windows\Minidump\fake.dmp'; e=$false },
    @{ p='C:\Windows\Minidump\..\System32\config\SAM'; e=$false },
    @{ p='C:\Windows\Minidump/evil.dmp'; e=$false },
    @{ p='\\server\share\x.dmp'; e=$false },
    @{ p='\\.\C:\Windows\Minidump\x.dmp'; e=$false },
    @{ p='C:\Windows\Minidump\*.dmp'; e=$false },
    @{ p='C:\Windows\Minidump\nested\fake.dmp'; e=$false },
    @{ p='C:\Windows\Minidump\fake.dmp'; e=$true; cls='Minidump' },
    @{ p='C:\Windows\MEMORY.DMP'; e=$true; cls='MemoryDump' },
    @{ p='C:\Windows\Minidump\...\..\System32\config\SAM'; e=$false }
)
foreach($case in $cases){
    $r = Test-SourceAllowlist -Path $case.p
    Assert-Equal ('allow(' + $case.p + ')') $r.Allowed $case.e
    if($case.e -and $null -eq $r.Class){ $failures += 'class missing for ' + $case.p }
    if($case.e -and $r.Class -ne $case.cls){ $failures += ('class mismatch ' + $case.p + ': ' + $r.Class) }
    if(-not $case.e -and [string]::IsNullOrWhiteSpace($r.Reason)){ $failures += 'reason missing for rejected ' + $case.p }
}
if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-002: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-002: PASS'
exit 0
