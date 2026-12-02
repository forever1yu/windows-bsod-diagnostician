# TEST-HISTORY-001 — PERSIST RECORD: valid schema record created.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$scriptDir=Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot=Split-Path -Parent $scriptDir
. (Join-Path $skillRoot 'scripts\history.ps1') -ImportFunctions
$failures=@()
function Assert-Equal($N,$A,$E){ if("$A" -ne "$E"){ $script:failures += "$N : expected '$E' got '$A'" } }
$stateRoot=Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician'
$testRoot=Join-Path $stateRoot ('_tests_'+[guid]::NewGuid().ToString('N').Substring(0,8))
$hist=Join-Path $testRoot 'History'; New-Item -ItemType Directory -Path $testRoot -Force|Out-Null
try{
  $parsed=[pscustomobject]@{ BugCheckCode='0xa'; BugCheckName='IRQL_NOT_LESS_OR_EQUAL'; BugCheckParameters=@('0x10','0x2','0x0','0xfffff800acec9fab'); ProcessName='dwm.exe'; FailureBucketId='AV_nt!MiInsertPageInFreeOrZeroedList'; FailureHash='{779c7427-9286-2607-95ab-7b33d42c5f3a}'; SymbolName='nt!MiInsertPageInFreeOrZeroedList+2bb'; ModuleName='nt'; ImageName='ntkrnlmp.exe'; ImageVersion='10.0.26100.8655'; FastFailCode=$null; StackTraceFunctions=@('nt!KeBugCheckEx','nt!MiInsertPageInFreeOrZeroedList'); Blackbox=@([pscustomobject]@{Name='BLACKBOXBSD';Value='1'}); OsVersion=$null; Ip=$null; ParseWarnings=@() }
  $prov=@{ DumpSha256='aa11bb22cc33dd44ee55ff6677889900aabbccddeeff00112233445566778899'; DumpFilename='081826-15671-01.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild='10.0.26100.8655'; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $rec=New-CrashRecord -Parsed $parsed -Provenance $prov
  $act=Import-CrashRecord -HistoryRoot $hist -Record $rec
  Assert-Equal 'ACTION' $act.HISTORY_ACTION 'CREATED'
  Assert-Equal 'RECORD_EXISTS' (Test-Path -LiteralPath $act.RECORD_PATH) $true
  $saved=Get-Content -LiteralPath $act.RECORD_PATH -Raw -Encoding utf8|ConvertFrom-Json
  Assert-Equal 'SCHEMA_VERSION' $saved.schema_version 1
  Assert-Equal 'IDENTITY_STRENGTH' $saved.identity_strength 'STRONG'
  Assert-Equal 'RECORD_ID_PREFIX' ($saved.record_id.Substring(0,7)) 'sha256_'
  Assert-Equal 'SOURCE_TYPE' $saved.source_type 'WER_USER_READABLE'
  Assert-Equal 'FILENAME_IS_BASENAME' $saved.dump_filename '081826-15671-01.dmp'
  Assert-Equal 'EVIDENCE_QUALITY' $saved.evidence_quality 'HIGH'
  if($failures.Count){ Write-Output 'TEST-HISTORY-001: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-001: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
