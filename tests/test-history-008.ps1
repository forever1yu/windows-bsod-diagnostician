# TEST-HISTORY-008 — PRIVACY: persisted records must not contain private absolute paths / sensitive data.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$scriptDir=Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot=Split-Path -Parent $scriptDir
. (Join-Path $skillRoot 'scripts\history.ps1') -ImportFunctions
$failures=@()
$stateRoot=Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician'
$testRoot=Join-Path $stateRoot ('_tests_'+[guid]::NewGuid().ToString('N').Substring(0,8))
$hist=Join-Path $testRoot 'History'; New-Item -ItemType Directory -Path $testRoot -Force|Out-Null
try{
  $parsed=[pscustomobject]@{ BugCheckCode='0xa'; BugCheckName=$null; BugCheckParameters=@('0x10','0x2','0x0','0xfffff800acec9fab'); ProcessName='dwm.exe'; FailureBucketId='AV_nt!MiInsertPageInFreeOrZeroedList'; FailureHash='{779c7427-9286-2607-95ab-7b33d42c5f3a}'; SymbolName='nt!MiInsertPageInFreeOrZeroedList+2bb'; ModuleName='nt'; ImageName='ntkrnlmp.exe'; ImageVersion=$null; FastFailCode=$null; StackTraceFunctions=@('nt!KeBugCheckEx'); Blackbox=@(); OsVersion=$null; Ip=$null; ParseWarnings=@() }
  $rec=New-CrashRecord -Parsed $parsed -Provenance @{ DumpSha256=('cd'*32); DumpFilename='C:\Users\ExampleUser\AppData\Local\BSOD-Diagnostician\Dumps\082026-15125-01.dmp'; SourceType='WINDOWS_MINIDUMP_STAGED'; SourcePathClass='STAGED_MINIDUMP'; CrashTimestamp='2026-08-20T04:04:00+10:00'; WindowsBuild=$null; BiosVersion=$null; SymbolStatus='PARTIAL'; AnalysisStatus='ANALYZED' }
  $null=Import-CrashRecord -HistoryRoot $hist -Record $rec
  $recs=Get-HistoryRecords -HistoryRoot $hist
  $json=($recs.Records | ConvertTo-Json -Depth 6)
  foreach($bad in @('C:\Users','ExampleUser','AppData','@','password','token','Environment','PAGEDU64','RawTranscript','BSOD-Diagnostician\Dumps')){
    if($json -match [regex]::Escape($bad)){ $failures += ('persisted record contains sensitive marker: ' + $bad) }
  }
  if($recs.Records[0].dump_filename -ne '082026-15125-01.dmp'){ $failures += 'dump_filename must be basename only' }
  if($failures.Count){ Write-Output 'TEST-HISTORY-008: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
  Write-Output 'TEST-HISTORY-008: PASS'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
