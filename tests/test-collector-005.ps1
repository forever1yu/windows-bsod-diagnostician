# TEST-COLLECTOR-005 — COLLISION: identical -> ALREADY_COLLECTED_IDENTICAL; different -> collision-safe filename, no overwrite.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$collector = Join-Path $skillRoot 'scripts\collect_evidence_elevated.ps1'
. $collector -ImportFunctions
$failures = @()
function Assert-Equal($Name,$Actual,$Expected){ if("$Actual" -ne "$Expected"){ $script:failures += "$Name : expected '$Expected' got '$Actual'" } }

$tmp = Join-Path $env:TEMP ('bsod_coll_005_' + [guid]::NewGuid().ToString('N').Substring(0,8))
$srcA = Join-Path (Join-Path $tmp 'a') 'fixture_coll.dmp'
$srcB = Join-Path (Join-Path $tmp 'b') 'fixture_coll.dmp'
$staging = Join-Path $tmp 'staging'
New-Item -ItemType Directory -Path (Split-Path -Parent $srcA),(Split-Path -Parent $srcB),$staging -Force | Out-Null
[System.IO.File]::WriteAllBytes($srcA, [System.Text.Encoding]::ASCII.GetBytes('CONTENT_A_AAAAAAAAAA'))
[System.IO.File]::WriteAllBytes($srcB, [System.Text.Encoding]::ASCII.GetBytes('CONTENT_B_BBBBBBBBBB'))
$hashA = (Get-FileHash -Algorithm SHA256 -LiteralPath $srcA).Hash.ToLowerInvariant()
$hashB = (Get-FileHash -Algorithm SHA256 -LiteralPath $srcB).Hash.ToLowerInvariant()

$r1 = Copy-Evidence -Source $srcA -StagingRoot $staging -SkillRoot $skillRoot
Assert-Equal 'r1.STATUS' $r1.COLLECTOR_STATUS 'SUCCESS'
$dest1 = $r1.DESTINATION_PATH

$r2 = Copy-Evidence -Source $srcA -StagingRoot $staging -SkillRoot $skillRoot
Assert-Equal 'r2.STATUS' $r2.COLLECTOR_STATUS 'ALREADY_COLLECTED_IDENTICAL'
Assert-Equal 'r2.COPY_STATUS' $r2.COPY_STATUS 'ALREADY_COLLECTED_IDENTICAL'
Assert-Equal 'r2.VERIFY_STATUS' $r2.VERIFY_STATUS 'PASS'
Assert-Equal 'r2.DESTINATION_PATH' $r2.DESTINATION_PATH $dest1

$r3 = Copy-Evidence -Source $srcB -StagingRoot $staging -SkillRoot $skillRoot
Assert-Equal 'r3.STATUS' $r3.COLLECTOR_STATUS 'SUCCESS'
if ($r3.DESTINATION_PATH -eq $dest1) { $failures += 'Different-content collision must not reuse original destination' }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $dest1).Hash.ToLowerInvariant() -ne $hashA) { $failures += 'ORIGINAL DESTINATION WAS OVERWRITTEN' }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $r3.DESTINATION_PATH).Hash.ToLowerInvariant() -ne $hashB) { $failures += 'New destination hash mismatch' }

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-005: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-005: PASS'
exit 0
