# TEST-HISTORY-003 — DISTINCT DUMPS, SAME SIGNATURE: 2 records, 1 STRONGLY CORRELATED cluster.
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
  $base=[pscustomobject]@{ BugCheckCode='0xa'; BugCheckName='IRQL_NOT_LESS_OR_EQUAL'; ProcessName=$null; BugCheckParameters=@('0x10','0x2','0x0','0xfffff801e38c9fab'); FailureBucketId='AV_nt!MiInsertPageInFreeOrZeroedList'; FailureHash='{779c7427-9286-2607-95ab-7b33d42c5f3a}'; SymbolName='nt!MiInsertPageInFreeOrZeroedList+2bb'; ModuleName='nt'; ImageName='ntkrnlmp.exe'; ImageVersion='10.0.26100.8655'; FastFailCode=$null; StackTraceFunctions=@('nt!KeBugCheckEx','nt!KiBugCheckDispatch','nt!MiInsertPageInFreeOrZeroedList'); Blackbox=@(); OsVersion=$null; Ip=$null; ParseWarnings=@() }
  $pA=New-CrashRecord -Parsed ($base|ForEach-Object{ $_.ProcessName='dwm.exe'; $_ }) -Provenance @{ DumpSha256=('c1'*32); DumpFilename='a.dmp'; SourceType='WER_USER_READABLE'; SourcePathClass='WER_TEMP_STAGING'; CrashTimestamp='2026-08-18T23:44:32+10:00'; WindowsBuild='10.0.26100.8655'; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $pB=New-CrashRecord -Parsed ($base|ForEach-Object{ $_.ProcessName='msedge.exe'; $_ }) -Provenance @{ DumpSha256=('c2'*32); DumpFilename='b.dmp'; SourceType='WINDOWS_MINIDUMP_STAGED'; SourcePathClass='LOCALAPPDATA_STAGED'; CrashTimestamp='2026-08-20T04:04:00+10:00'; WindowsBuild='10.0.26100.8655'; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $null=Import-CrashRecord -HistoryRoot $hist -Record $pA
  $null=Import-CrashRecord -HistoryRoot $hist -Record $pB
  $recs=Get-HistoryRecords -HistoryRoot $hist
  Assert-Equal 'PHYSICAL_RECORDS' @($recs.Records).Count 2
  $trend=Build-TrendSummary -HistoryRoot $hist -Records $recs.Records
  Assert-Equal 'CLUSTER_COUNT' $trend.signature_cluster_count 1
  $cl=$trend.clusters[0]
  Assert-Equal 'CRASH_COUNT' $cl.crash_count 2
  Assert-Equal 'DISTINCT_PHYSICAL' $cl.distinct_physical_count 2
  Assert-Equal 'CORRELATION' $cl.correlation_level 'STRONGLY CORRELATED CRASH SIGNATURE'
  if(-not (Get-ObjectKeys $cl.process_name_distribution -contains 'dwm.exe')){ $failures+='process context dwm.exe missing' }
  if(-not (Get-ObjectKeys $cl.process_name_distribution -contains 'msedge.exe')){ $failures+='process context msedge.exe missing' }
  if($failures.Count){ Write-Output 'TEST-HISTORY-003: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-003: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
