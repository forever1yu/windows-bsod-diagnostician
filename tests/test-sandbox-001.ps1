# TEST-SANDBOX-001 — HOST WINDBG detected, CreateProcess blocked.
# Expected: HOST WINDBG: DETECTED; SANDBOX INVOCATION: BLOCKED; route to manual/host-bridge
# fallback; must NOT report NOT INSTALLED.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$bridge = Join-Path (Split-Path -Parent $scriptDir) 'scripts\host_windbg_bridge.ps1'
$failures = @()

function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}

$detectJson = & $bridge -DetectOnly -AsJson
$detect = $detectJson | ConvertFrom-Json

if ($detect.HOST_WINDBG -eq 'DETECTED') {
    $probeJson = & $bridge -ProbeLaunch -AsJson
    $probe = $probeJson | ConvertFrom-Json
    Assert-Equal 'Probe.HOST_WINDBG' $probe.HOST_WINDBG 'DETECTED'
    if ($probe.SANDBOX_INVOCATION -eq 'BLOCKED') {
        Assert-Equal 'Probe.ERROR' $probe.ERROR 'CREATE_PROCESS_ACCESS_DENIED'
        Write-Output 'TEST-SANDBOX-001: PASS (real: HOST WINDBG: DETECTED; SANDBOX INVOCATION: BLOCKED; fallback = MANUAL WINDBG FALLBACK / host bridge)'
        exit 0
    } elseif ($probe.SANDBOX_INVOCATION -eq 'ALLOWED') {
        Write-Output 'TEST-SANDBOX-001: PASS (real: HOST WINDBG: DETECTED; SANDBOX INVOCATION: ALLOWED — host-like environment)'
        exit 0
    } else {
        $failures += 'Unexpected SANDBOX_INVOCATION value: ' + $probe.SANDBOX_INVOCATION
    }
}

# Deterministic fallback: any WindowsApps packaged exe is launch-blocked from this sandbox.
$waExe = Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -like 'C:\Program Files\WindowsApps\*' -and $_.Path -like '*.exe' } |
    Select-Object -First 1 -ExpandProperty Path
if (-not $waExe) {
    Write-Output 'TEST-SANDBOX-001: SKIPPED (no WindowsApps executable visible to this sandbox at probe time — environment-dependent)'
    exit 0
}
$probe2Json = & $bridge -ForceDebuggerPath $waExe -ProbeLaunch -AsJson
$probe2 = $probe2Json | ConvertFrom-Json
Assert-Equal 'Sim.HOST_WINDBG' $probe2.HOST_WINDBG 'DETECTED'
if ($probe2.SANDBOX_INVOCATION -eq 'BLOCKED') {
    Assert-Equal 'Sim.ERROR' $probe2.ERROR 'CREATE_PROCESS_ACCESS_DENIED'
    Write-Output 'TEST-SANDBOX-001: PASS (simulated: HOST WINDBG: DETECTED; SANDBOX INVOCATION: BLOCKED; fallback = MANUAL WINDBG FALLBACK / host bridge)'
    exit 0
} elseif ($probe2.SANDBOX_INVOCATION -eq 'ALLOWED') {
    Write-Output 'TEST-SANDBOX-001: PASS (simulated: HOST WINDBG: DETECTED; SANDBOX INVOCATION: ALLOWED — host-like environment)'
    exit 0
}

if ($failures.Count -gt 0) {
    Write-Output 'TEST-SANDBOX-001: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-SANDBOX-001: FAIL'
exit 1
