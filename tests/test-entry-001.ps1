# TEST-ENTRY-001 — NATURAL-LANGUAGE ENTRY: BSOD requests route to this skill; no background trigger.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillRoot = Split-Path -Parent $scriptDir
$failures = @()
function Assert-Equal($Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") { $script:failures += "$Name : expected '$Expected' got '$Actual'" }
}
function Assert-True($Name, $Cond) {
    if (-not $Cond) { $script:failures += "$Name : expected True" }
}$stateRoot = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician'
$testRoot = Join-Path $stateRoot ('_tests_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
try {
    $md = Get-Content -LiteralPath (Join-Path $skillRoot 'SKILL.md') -Raw -Encoding utf8
    $yaml = Get-Content -LiteralPath (Join-Path $skillRoot 'agents\openai.yaml') -Raw -Encoding utf8

    Assert-True 'DESC_HAS_BLUESCREEN' ($md -match '蓝屏')
    Assert-True 'DESC_HAS_BSOD' ($md -match '(?i)BSOD')
    Assert-True 'YAML_IMPLICIT_INVOCATION' ($yaml -match 'allow_implicit_invocation:\s*true')
    Assert-True 'EXPLICIT_FALLBACK' ($md -match '\$windows-bsod-diagnostician')

    $phrases = @('分析刚刚蓝屏产生的原因', '帮我分析刚才为什么蓝屏', '检查最近一次 Windows 蓝屏', '分析我最新一次 BSOD')
    foreach ($phrase in $phrases) {
        Assert-True ('PHRASE_' + $phrase) ($md -match [regex]::Escape($phrase))
    }

    # No background trigger may exist anywhere in the skill.
    $scripts = Get-ChildItem -LiteralPath (Join-Path $skillRoot 'scripts') -Filter '*.ps1' -File
    $bgTokens = @('Register-ScheduledTask', 'New-ScheduledTask', 'Start-ScheduledTask', 'schtasks.exe', 'Register-WmiEvent', 'Start-Job -ScriptBlock')
    foreach ($s in $scripts) {
        $src = Get-Content -LiteralPath $s.FullName -Raw -Encoding utf8
        foreach ($tok in $bgTokens) {
            if ($src -match [regex]::Escape($tok)) { $failures += ($s.Name + ' must not create/start background triggers: ' + $tok) }
        }
    }
    Assert-True 'USER_TRIGGERED_ONLY' ($md -match 'user-triggered only')
    Assert-True 'NO_BACKGROUND_SERVICE' ($md -match 'no background service')

    if ($failures.Count -gt 0) {
        Write-Output 'TEST-ENTRY-001: FAIL'
        $failures | ForEach-Object { Write-Output ('  - ' + $_) }
        exit 1
    }
    Write-Output 'TEST-ENTRY-001: PASS'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
