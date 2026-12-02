# TEST-HISTORY-004 — 0x139 cross-signature: distinct cluster; kernel-memory-corruption = INFERENCE only.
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
  function New-ParsedCrash($bc,$params,$proc,$bucket,$hash,$sym,$ff){
    [pscustomobject]@{ BugCheckCode=$bc; BugCheckName=$null; BugCheckParameters=@($params); ProcessName=$proc; FailureBucketId=$bucket; FailureHash=$hash; SymbolName=$sym; ModuleName='nt'; ImageName='ntkrnlmp.exe'; ImageVersion='10.0.26100.8655'; FastFailCode=$ff; StackTraceFunctions=@('nt!KeBugCheckEx','nt!Foo'); Blackbox=@(); OsVersion=$null; Ip=$null; ParseWarnings=@() }
  }
  $defs=@(
    @{ p=(New-ParsedCrash '0xa' @('0x10','0x2','0x0','0xfffff801e38c9fab') 'dwm.exe' 'AV_nt!MiInsertPageInFreeOrZeroedList' '{779c7427-9286-2607-95ab-7b33d42c5f3a}' 'nt!MiInsertPageInFreeOrZeroedList+2bb' $null); sha=('d1'*32); fn='a.dmp'; ts='2026-08-18T23:44:32+10:00' }
    @{ p=(New-ParsedCrash '0xa' @('0x10','0x2','0x0','0xfffff801e38c9fab') 'msedge.exe' 'AV_nt!MiInsertPageInFreeOrZeroedList' '{779c7427-9286-2607-95ab-7b33d42c5f3a}' 'nt!MiInsertPageInFreeOrZeroedList+2bb' $null); sha=('d2'*32); fn='b.dmp'; ts='2026-08-20T04:04:00+10:00' }
    @{ p=(New-ParsedCrash '0x139' @('0x3','0xffffba8c2e03f090','0xffffba8c2e03efe8','0x0') 'updater.exe' '0x139_3_CORRUPT_LIST_ENTRY_win32kfull!InitMapSharedSection' '{55556666-7777-8888-9999-aaaabbbbcccc}' 'win32kfull!InitMapSharedSection' 'CORRUPT_LIST_ENTRY'); sha=('d3'*32); fn='c.dmp'; ts='2026-08-18T23:41:03+10:00' }
  )
  foreach($d in $defs){
    $prov=@{ DumpSha256=$d.sha; DumpFilename=$d.fn; SourceType='WER_USER_READABLE'; SourcePathClass='WER_STAGING'; CrashTimestamp=$d.ts; WindowsBuild='10.0.26100.8655'; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
    $null=Import-CrashRecord -HistoryRoot $hist -Record (New-CrashRecord -Parsed $d.p -Provenance $prov)
  }
  $recs=Get-HistoryRecords -HistoryRoot $hist
  $trend=Build-TrendSummary -HistoryRoot $hist -Records $recs.Records
  Assert-Equal 'CLUSTER_COUNT' $trend.signature_cluster_count 2
  $clusterA=@($trend.clusters | Where-Object { $_.cluster_id -like 'HASH:{779c*' })
  $clusterC=@($trend.clusters | Where-Object { $_.cluster_id -like 'HASH:{5555*' })
  Assert-Equal 'A_CLUSTER_EXISTS' @($clusterA).Count 1
  Assert-Equal 'C139_DISTINCT' @($clusterC).Count 1
  if($clusterA.Count -eq 1){ Assert-Equal 'A_CLUSTER_CRASH_COUNT' $clusterA[0].crash_count 2 }
  if($clusterA.Count -eq 1){ Assert-Equal 'A_CORRELATION' $clusterA[0].correlation_level 'STRONGLY CORRELATED CRASH SIGNATURE' }
  $hyp=$trend.cross_signature_hypotheses
  Assert-Equal 'HYP_COUNT' @($hyp).Count 1
  if($hyp){ Assert-Equal 'HYP_CLASS' $hyp[0].classification 'INFERENCE'; Assert-Equal 'HYP_CONFIDENCE' $hyp[0].confidence 'NOT PROVEN' }
  if($failures.Count){ Write-Output 'TEST-HISTORY-004: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-004: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
