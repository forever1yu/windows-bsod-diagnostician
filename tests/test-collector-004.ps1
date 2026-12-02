# TEST-COLLECTOR-004 — COPY LOGIC (sanitized fixtures in a temp user-writable dir; NO elevation).
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$collector = Join-Path $skillRoot 'scripts\collect_evidence_elevated.ps1'
. $collector -ImportFunctions
$failures = @()
function Assert-Equal($Name,$Actual,$Expected){ if("$Actual" -ne "$Expected"){ $script:failures += "$Name : expected '$Expected' got '$Actual'" } }

$tmp = Join-Path $env:TEMP ('bsod_coll_004_' + [guid]::NewGuid().ToString('N').Substring(0,8))
$srcDir = Join-Path $tmp 'src'; $staging = Join-Path $tmp 'staging'
New-Item -ItemType Directory -Path $srcDir,$staging -Force | Out-Null
$src = Join-Path $srcDir 'fixture_coll.dmp'
$bytes = [System.Text.Encoding]::ASCII.GetBytes(('PAGEDU64' + ('0123456789abcdef' * 64)))
[System.IO.File]::WriteAllBytes($src, $bytes)
$srcSize = (Get-Item -LiteralPath $src).Length
$srcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $src).Hash.ToLowerInvariant()

$r = Copy-Evidence -Source $src -StagingRoot $staging -SkillRoot $skillRoot
Assert-Equal 'COLLECTOR_STATUS' $r.COLLECTOR_STATUS 'SUCCESS'
Assert-Equal 'COPY_STATUS' $r.COPY_STATUS 'SUCCESS'
Assert-Equal 'VERIFY_STATUS' $r.VERIFY_STATUS 'PASS'
if (-not (Test-Path -LiteralPath $src)) { $failures += 'SOURCE PRESERVED FAILED' }
if (-not (Test-Path -LiteralPath $r.DESTINATION_PATH)) { $failures += 'DESTINATION NOT CREATED' }
Assert-Equal 'DESTINATION_SIZE' $r.DESTINATION_SIZE $srcSize
Assert-Equal 'DESTINATION_SHA256' $r.DESTINATION_SHA256 $srcHash
Assert-Equal 'DESTINATION_FILENAME' ([System.IO.Path]::GetFileName($r.DESTINATION_PATH)) 'fixture_coll.dmp'

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-004: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-004: PASS'
exit 0
