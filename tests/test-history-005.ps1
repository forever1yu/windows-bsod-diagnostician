# TEST-HISTORY-005 — INDEX REBUILD: corrupted index rebuilds from records; no record loss.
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
  $parsed=[pscustomobject]@{ BugCheckCode='0xa'; BugCheckName=$null; BugCheckParameters=@('0x10','0x2','0x0','0xfffff800acec9fab'); ProcessName='dwm.exe'; FailureBucketId='AV_nt!MiInsertPageInFreeOrZeroedList'; FailureHash='{779c7427-9286-2607-95ab-7b33d42c5f3a}'; SymbolName='nt!MiInsertPageInFreeOrZeroedList+2bb'; ModuleName='nt'; ImageName='ntkrnlmp.exe'; ImageVersion=$null; FastFailCode=$null; StackTraceFunctions=@('nt!KeBugCheckEx'); Blackbox=@(); OsVersion=$null; Ip=$null; ParseWarnings=@() }
  $prov=@{ DumpSha256=('e1'*32); DumpFilename='a.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild='10.0.26100.8655'; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $rec=New-CrashRecord -Parsed $parsed -Provenance $prov
  $null=Import-CrashRecord -HistoryRoot $hist -Record $rec
  $null=Rebuild-Index -HistoryRoot $hist -Records @($rec)
  Set-Content -LiteralPath (Join-Path $hist 'index.json') -Value 'CORRUPTED{{{' -Encoding utf8
  $recs=Get-HistoryRecords -HistoryRoot $hist
  Assert-Equal 'RECORDS_INTACT' @($recs.Records).Count 1
  $idx=Rebuild-Index -HistoryRoot $hist -Records $recs.Records
  Assert-Equal 'REBUILT_COUNT' $idx.record_count 1
  $chk=Get-Content -LiteralPath (Join-Path $hist 'index.json') -Raw -Encoding utf8|ConvertFrom-Json
  Assert-Equal 'INDEX_VALID' $chk.record_count 1
  if($failures.Count){ Write-Output 'TEST-HISTORY-005: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-005: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
