# Regression checks use synthetic child processes, not real dumps or debuggers.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\host_windbg_bridge.ps1') -ImportFunctions

function Start-SyntheticProcess {
    param([string]$Code)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = (Get-Command pwsh -ErrorAction Stop).Source
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $encoded
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    $null = $process.Start()
    return $process
}

$process = Start-SyntheticProcess '[Console]::Out.Write("ready"); [Console]::Error.Write("note"); exit 0'
$result = Receive-ProcessOutput -Process $process -TimeoutMilliseconds 10000
if ($result.TimedOut -or $result.ExitCode -ne 0 -or $result.StdOut -ne 'ready' -or $result.StdErr -ne 'note') { throw 'Normal completion/output check failed' }
Write-Output 'PROCESS-NORMAL: PASS'

# Fill stderr before emitting stdout: sequential pipe reads used to deadlock here.
$process = Start-SyntheticProcess '[Console]::Error.Write(("e" * 131072)); [Console]::Out.Write(("o" * 131072)); exit 7'
$result = Receive-ProcessOutput -Process $process -TimeoutMilliseconds 10000
if ($result.TimedOut -or $result.ExitCode -ne 7 -or $result.StdOut.Length -ne 131072 -or $result.StdErr.Length -ne 131072) { throw 'Concurrent pipe-drain/exit-code check failed' }
Write-Output 'PROCESS-BOTH-PIPES: PASS'

$process = Start-SyntheticProcess '[Threading.Thread]::Sleep(30000)'
$childId = $process.Id
$timer = [Diagnostics.Stopwatch]::StartNew()
$result = Receive-ProcessOutput -Process $process -TimeoutMilliseconds 300
$timer.Stop()
if (-not $result.TimedOut -or $null -ne $result.ExitCode -or $timer.Elapsed.TotalSeconds -gt 7) { throw 'Bounded timeout check failed' }
if (Get-Process -Id $childId -ErrorAction SilentlyContinue) { throw 'Timed-out child was not terminated' }
Write-Output 'PROCESS-TIMEOUT: PASS'
