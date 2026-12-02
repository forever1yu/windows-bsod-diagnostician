# TEST-HISTORY-002 — IDEMPOTENT SAME DUMP: same SHA-256 from different simulated paths -> one record.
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
  $sha='bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00bb00'
  $prov1=@{ DumpSha256=$sha; DumpFilename='orig.dmp'; SourceType='WINDOWS_MINIDUMP_STAGED'; SourcePathClass='LOCALAPPDATA_STAGED'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild=$null; BiosVersion=$null; SymbolStatus='OK'; AnalysisStatus='ANALYZED' }
  $prov2=@{ DumpSha256=$sha; DumpFilename='copy_in_wer.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild=$null; BiosVersion=$null; SymbolStatus='OK'; AnalysisStatus='ANALYZED' }
  $r1=Import-CrashRecord -HistoryRoot $hist -Record (New-CrashRecord -Parsed $parsed -Provenance $prov1)
  $r2=Import-CrashRecord -HistoryRoot $hist -Record (New-CrashRecord -Parsed $parsed -Provenance $prov2)
  Assert-Equal 'ACTION1' $r1.HISTORY_ACTION 'CREATED'
  if($r2.HISTORY_ACTION -notin @('ALREADY_PRESENT','UPDATED_EXISTING_RECORD')){ $script:failures += ('ACTION2 unexpected: ' + $r2.HISTORY_ACTION) }
  $files=@(Get-ChildItem -LiteralPath (Join-Path $hist 'records') -Filter '*.json' -File)
  Assert-Equal 'RECORD_COUNT' $files.Count 1
  if($failures.Count){ Write-Output 'TEST-HISTORY-002: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-002: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
