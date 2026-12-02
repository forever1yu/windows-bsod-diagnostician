# TEST-COLLECTOR-006 — NO SELF-ELEVATION / NO UAC BYPASS / NO PRIVILEGED PRIMITIVE static scan.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$collector = Join-Path $skillRoot 'scripts\collect_evidence_elevated.ps1'
$failures = @()

$elevationTokens = @(
    'Start-Process', 'runas.exe', 'RunAs', 'ShellExecuteEx', 'UseShellExecute = $true',
    'Verb = ''RunAs''', 'schtasks', 'Register-ScheduledTask', 'New-ScheduledTask',
    'takeown', 'icacls', 'Consent.exe', 'BypassUAC', 'Invoke-Expression'
)
$collectorOnlyTokens = @(
    'cdb', 'windbg', '!analyze', 'Invoke-WebRequest', 'System.Net', 'HttpClient',
    'WebClient', 'Set-ItemProperty', 'Remove-Item', 'Move-Item', 'Clear-Item', 'Delete',
    'reg.exe', 'reg add', 'bcdedit', 'pnputil', 'sfc', 'dism', 'chkdsk', 'verifier',
    'Stop-Process', 'LiveKernelReports'
)

$scripts = @(Get-ChildItem -LiteralPath (Join-Path $skillRoot 'scripts') -Filter '*.ps1' -File)
$collectorSrc = Get-Content -LiteralPath $collector -Raw -Encoding utf8

foreach ($tok in $elevationTokens) {
    foreach ($s in $scripts) {
        $src = Get-Content -LiteralPath $s.FullName -Raw -Encoding utf8
        if ($src -match [regex]::Escape($tok)) { $failures += ($s.Name + ' contains forbidden elevation token: ' + $tok) }
    }
}
foreach ($tok in $collectorOnlyTokens) {
    if ($collectorSrc -match [regex]::Escape($tok)) { $failures += ('collector contains forbidden token: ' + $tok) }
}

# collector must be READ/COPY only: must contain Copy-Item, must NOT contain deletion/move primitives
if ($collectorSrc -notmatch 'Copy-Item') { $failures += 'collector must contain Copy-Item' }

if ($failures.Count -gt 0){ Write-Output 'TEST-COLLECTOR-006: FAIL'; $failures|ForEach-Object{Write-Output ('  - '+$_)}; exit 1 }
Write-Output 'TEST-COLLECTOR-006: PASS'
exit 0
