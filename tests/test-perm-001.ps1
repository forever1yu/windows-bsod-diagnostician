# TEST-PERM-001 — simulated ACCESS_DENIED dump
# Expected: NEEDS ELEVATION, no ACL change, no automatic privilege escalation.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$discover = Join-Path (Split-Path -Parent $scriptDir) 'scripts\discover_evidence.ps1'
$failures = @()

function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}

. $discover -ImportFunctions

# Deterministic simulation: a system file that ordinary users cannot read (read-only attempt).
$sim = Get-DumpReadStatus -DumpPath 'C:\Windows\System32\config\SAM'
Assert-Equal 'Sim.Readable' $sim.Readable $false
Assert-Equal 'Sim.NeedsElevation' $sim.NeedsElevation $true
Assert-Equal 'Sim.Reason' $sim.Reason 'ACCESS_DENIED'

# Optional real-environment probe of C:\Windows\Minidump (read-only; may vary by environment)
$real = Get-MinidumpStatus -Dir 'C:\Windows\Minidump'
if ($real.ReadProbe -and -not $real.ReadProbe.Readable) {
    if (-not $real.ReadProbe.NeedsElevation) { $failures += 'Minidump read probe should set NeedsElevation when not readable' }
}

# No elevation/ACL tooling must be present in the discovery script
$src = Get-Content -LiteralPath $discover -Raw -Encoding utf8
foreach ($token in @('icacls', 'takeown', '-Verb RunAs', 'Start-Process', 'New-Object System.Security.Principal.WindowsImpersonationContext')) {
    if ($src -match [regex]::Escape($token)) { $failures += "discover_evidence.ps1 must not contain '$token'" }
}

if ($failures.Count -gt 0) {
    Write-Output 'TEST-PERM-001: FAIL'
    $failures | ForEach-Object { Write-Output ('  - ' + $_) }
    exit 1
}
Write-Output 'TEST-PERM-001: PASS'
exit 0
