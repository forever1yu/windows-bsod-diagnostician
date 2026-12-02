# TEST-COLLECTOR-001 — NOT ELEVATED -> NEEDS_ELEVATION, no copy, no UAC, no self-elevation.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collector = Join-Path (Split-Path -Parent $scriptDir) 'scripts\collect_evidence_elevated.ps1'
$failures = @()
function Assert-Equal($Name,$Actual,$Expected){ if("$Actual" -ne "$Expected"){ $script:failures += "$Name : expected '$Expected' got '$Actual'" } }

$staging = Join-Path $env:TEMP ('bsod_coll_001_' + [guid]::NewGuid().ToString('N').Substring(0,8))
$json = & $collector -SourcePath 'C:\Windows\Minidump\082026-15125-01.dmp' -StagingRoot $staging -AsJson
$r = $json | ConvertFrom-Json
Assert-Equal 'COLLECTOR_STATUS' $r.COLLECTOR_STATUS 'NEEDS_ELEVATION'
Assert-Equal 'ELEVATED' $r.ELEVATED $false
Assert-Equal 'COPY_STATUS' $r.COPY_STATUS 'NOT_ATTEMPTED'
if (Test-Path -LiteralPath (Join-Path $staging 'Dumps')) { $failures += 'No Dumps dir should be created when NOT elevated' }
Write-Output ("(info) token elevated reported: " + $r.ELEVATED)
if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-001: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-001: PASS'
exit 0
