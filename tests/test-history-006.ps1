# TEST-HISTORY-006 — MALFORMED RECORD: warned, not counted, others preserved.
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
  $rec=New-CrashRecord -Parsed $parsed -Provenance @{ DumpSha256=('f1'*32); DumpFilename='a.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild=$null; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $null=Import-CrashRecord -HistoryRoot $hist -Record $rec
  Set-Content -LiteralPath (Join-Path $hist 'records\bad.json') -Value 'not json {{{' -Encoding utf8
  $recs=Get-HistoryRecords -HistoryRoot $hist
  Assert-Equal 'VALID_COUNT' @($recs.Records).Count 1
  Assert-Equal 'WARNINGS_NONEMPTY' @($recs.Warnings).Count 1
  Assert-Equal 'WARN_LABEL' ($recs.Warnings[0].Substring(0,9)) 'MALFORMED'
  Assert-Equal 'BAD_FILE_NOT_DESTROYED' (Test-Path -LiteralPath (Join-Path $hist 'records\bad.json')) $true
  $idx=Rebuild-Index -HistoryRoot $hist -Records $recs.Records
  Assert-Equal 'REBUILD_USES_VALID_ONLY' $idx.record_count 1
  if($failures.Count){ Write-Output 'TEST-HISTORY-006: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-006: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
