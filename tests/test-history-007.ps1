# TEST-HISTORY-007 — ATOMIC WRITE: stray .tmp must not corrupt the valid record.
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
  $rec=New-CrashRecord -Parsed $parsed -Provenance @{ DumpSha256=('ab'*32); DumpFilename='a.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild=$null; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $act=Import-CrashRecord -HistoryRoot $hist -Record $rec
  $valid=Get-Content -LiteralPath $act.RECORD_PATH -Raw -Encoding utf8
  Set-Content -LiteralPath ($act.RECORD_PATH + '.tmp') -Value 'INTERRUPTED GARBAGE' -Encoding utf8
  $recs=Get-HistoryRecords -HistoryRoot $hist
  Assert-Equal 'VALID_COUNT' @($recs.Records).Count 1
  $now=Get-Content -LiteralPath $act.RECORD_PATH -Raw -Encoding utf8
  Assert-Equal 'RECORD_UNCHANGED' ($now -eq $valid) $true
  $again=Import-CrashRecord -HistoryRoot $hist -Record $rec
  Assert-Equal 'REIMPORT' $again.HISTORY_ACTION 'ALREADY_PRESENT'
  $now2=Get-Content -LiteralPath $act.RECORD_PATH -Raw -Encoding utf8
  Assert-Equal 'RECORD_STILL_VALID' ($now2 -eq $valid) $true
  if($failures.Count){ Write-Output 'TEST-HISTORY-007: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-007: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
