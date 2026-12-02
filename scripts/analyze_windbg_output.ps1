<#
.SYNOPSIS
  Deterministic parser for WinDbg/cdb `!analyze -v` text output.
  Extracts structured fields only. Makes NO root-cause decisions.

.DESCRIPTION
  Tolerates missing symbols, missing optional fields, localized surrounding messages,
  extra whitespace, and BugCheck-specific sections. Unknown/missing fields are null.
#>
[CmdletBinding()]
param(
    [string]$InputFile,
    [string]$Text,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

function ConvertTo-NormalizedHex {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $s = $Value.Trim()
    if ($s -match '^0x') { $s = $s.Substring(2) }
    if ($s -notmatch '^[0-9A-Fa-f]+$') { return $Value.Trim() }
    $s = $s.TrimStart('0')
    if ($s.Length -eq 0) { $s = '0' }
    return '0x' + $s.ToLowerInvariant()
}

function Get-LineValue {
    param([string]$Text, [string]$Pattern)
    $m = [regex]::Match($Text, '(?im)' + $Pattern)
    if ($m.Success) { return $m.Groups[1].Value.Trim() }
    return $null
}

function Get-Section {
    param([string]$Text, [string]$Header)
    $m = [regex]::Match($Text, '(?im)^\s*' + [regex]::Escape($Header) + '\s*:\s*$')
    if (-not $m.Success) { return $null }
    $rest = $Text.Substring($m.Index + $m.Length)
    $next = [regex]::Match($rest, '(?im)^\s*[A-Z][A-Z0-9_ .]{2,}:')
    if ($next.Success) { return $rest.Substring(0, $next.Index).Trim() }
    return $rest.Trim()
}

function Invoke-ParseAnalyze {
    param([string]$Content)
    if ([string]::IsNullOrWhiteSpace($Content)) { throw 'No WinDbg output text provided' }

    $result = [ordered]@{}
    $result.BugCheckLine = $null
    $result.BugCheckCode = $null
    $result.BugCheckName = $null
    $result.FastFailCode = $null
    $result.BugCheckParameters = @()
    $result.ProcessName = $null
    $result.FileInCab = $null
    $result.FailureBucketId = $null
    $result.FailureHash = $null
    $result.BucketId = $null
    $result.SymbolName = $null
    $result.ModuleName = $null
    $result.ImageName = $null
    $result.ImageVersion = $null
    $result.FaultingThread = $null
    $result.TrapFrame = $null
    $result.ExceptionRecord = $null
    $result.Ip = $null
    $result.FaultingIp = $null
    $result.CurrentIrql = $null
    $result.StackTrace = $null
    $result.StackTraceFunctions = @()
    $result.DumpFileAttributes = $null
    $result.Blackbox = @()
    $result.OsVersion = $null
    $result.BuildLabStr = $null
    $result.OsPlatformType = $null
    $result.OsName = $null
    $result.FollowupName = $null
    $result.FollowupIp = $null
    $result.CustomerCrashCount = $null
    $result.ParseWarnings = @()

    # --- BugCheck code + parameters (precedence: BUGCHECK_CODE/Pn lines, then "BugCheck X, {...}", then ArgN) ---
    $bcl = [regex]::Match($Content, '(?im)^\s*BUGCHECK_CODE:\s*(0x)?([0-9A-Fa-f]+)')
    if ($bcl.Success) { $result.BugCheckCode = ConvertTo-NormalizedHex $bcl.Groups[2].Value }

    $bm = [regex]::Match($Content, '(?is)^\s*BugCheck\s+(?:0x)?([0-9A-Fa-f]+)(?:\s*,\s*\{(.*?)\})?')
    if ($bm.Success) {
        $result.BugCheckLine = ($bm.Value -split "`r?`n" | Select-Object -First 1).Trim()
        if (-not $result.BugCheckCode) { $result.BugCheckCode = ConvertTo-NormalizedHex $bm.Groups[1].Value }
        if ($bm.Groups[2].Success -and $result.BugCheckParameters.Count -eq 0) {
            $result.BugCheckParameters = @(($bm.Groups[2].Value -split ',') | ForEach-Object { ConvertTo-NormalizedHex ($_.Trim()) })
        }
    }
    if (-not $result.BugCheckCode) {
        $am = [regex]::Match($Content, '(?im)^\s*BugCheck\s+(?:0x)?([0-9A-Fa-f]+)')
        if ($am.Success) { $result.BugCheckCode = ConvertTo-NormalizedHex $am.Groups[1].Value }
    }

    if ($result.BugCheckParameters.Count -eq 0) {
        $args = @()
        foreach ($i in 1..4) {
            $v = Get-LineValue -Text $Content -Pattern ('^\s*Arg' + $i + ':\s*([0-9A-Fa-fx]+)')
            if ($v) { $args += ConvertTo-NormalizedHex $v }
        }
        $result.BugCheckParameters = $args
    }

    $bp = @()
    for ($i = 1; $i -le 4; $i++) {
        $m = [regex]::Match($Content, ('(?im)^\s*BUGCHECK_P' + $i + ':\s*(0x)?([0-9A-Fa-f]+)'))
        if ($m.Success) { $bp += ConvertTo-NormalizedHex $m.Groups[2].Value }
    }
    if ($bp.Count -gt 0) { $result.BugCheckParameters = $bp }

    # --- BugCheck name + code from "IRQL_NOT_LESS_OR_EQUAL (a)" / "KERNEL_SECURITY_CHECK_FAILURE (139)" ---
    $nm = [regex]::Match($Content, '(?im)^([A-Z][A-Z0-9_ ]*?)\s*\(\s*(?:0x)?([0-9A-Fa-f]{1,8})\s*\)\s*$')
    if ($nm.Success) {
        $result.BugCheckName = $nm.Groups[1].Value.Trim()
        if (-not $result.BugCheckCode) { $result.BugCheckCode = ConvertTo-NormalizedHex $nm.Groups[2].Value }
    }

    # --- FAST_FAIL token (e.g. FAST_FAIL: CORRUPT_LIST_ENTRY or FAST_FAIL_CORRUPT_LIST_ENTRY) ---
    $ff = Get-LineValue -Text $Content -Pattern '^\s*FAST_FAIL:\s*(\S+)'
    if (-not $ff) {
        $ffm = [regex]::Match($Content, 'FAST_FAIL_[A-Z0-9_]+')
        if ($ffm.Success) { $ff = $ffm.Value }
    }
    $result.FastFailCode = $ff

    $result.FileInCab = Get-LineValue -Text $Content -Pattern '^\s*FILE_IN_CAB:\s*(.+)'
    $result.ProcessName = Get-LineValue -Text $Content -Pattern '^\s*PROCESS_NAME:\s*(\S+)'
    $result.FailureBucketId = Get-LineValue -Text $Content -Pattern '^\s*FAILURE_BUCKET_ID:\s*(.+)'
    $result.BucketId = Get-LineValue -Text $Content -Pattern '^\s*BUCKET_ID:\s*(.+)'

    $fh = Get-LineValue -Text $Content -Pattern '^\s*FAILURE_HASH:\s*(\S+)'
    if (-not $fh) { $fh = Get-LineValue -Text $Content -Pattern '^\s*Failure\.Hash:\s*(\S+)' }
    if (-not $fh) { $fh = Get-LineValue -Text $Content -Pattern '^\s*FAILURE_ID_HASH:\s*(\S+)' }
    $result.FailureHash = $fh

    $result.SymbolName = Get-LineValue -Text $Content -Pattern '^\s*SYMBOL_NAME:\s*(.+)'
    $result.ModuleName = Get-LineValue -Text $Content -Pattern '^\s*MODULE_NAME:\s*(\S+)'
    $result.ImageName = Get-LineValue -Text $Content -Pattern '^\s*IMAGE_NAME:\s*(\S+)'
    $result.ImageVersion = Get-LineValue -Text $Content -Pattern '^\s*IMAGE_VERSION:\s*(\S+)'
    $result.FaultingThread = Get-LineValue -Text $Content -Pattern '^\s*FAULTING_THREAD:\s*(\S+)'
    $result.TrapFrame = Get-LineValue -Text $Content -Pattern '^\s*TRAP_FRAME:\s*(\S+)'
    $result.ExceptionRecord = Get-LineValue -Text $Content -Pattern '^\s*EXCEPTION_RECORD:\s*(\S+)'
    $result.CurrentIrql = Get-LineValue -Text $Content -Pattern '^\s*CURRENT_IRQL:\s*(\S+)'
    $result.Ip = Get-LineValue -Text $Content -Pattern '^\s*IP:\s*(\S+)'
    $result.FaultingIp = Get-LineValue -Text $Content -Pattern '^\s*FAULTING_IP:\s*(\S+)'
    $result.OsVersion = Get-LineValue -Text $Content -Pattern '^\s*OS_VERSION:\s*(\S+)'
    $result.BuildLabStr = Get-LineValue -Text $Content -Pattern '^\s*BUILDLAB_STR:\s*(\S+)'
    $result.OsPlatformType = Get-LineValue -Text $Content -Pattern '^\s*OSPLATFORM_TYPE:\s*(\S+)'
    $result.OsName = Get-LineValue -Text $Content -Pattern '^\s*OSNAME:\s*(.+)'
    $result.FollowupName = Get-LineValue -Text $Content -Pattern '^\s*FOLLOWUP_NAME:\s*(.+)'
    $result.FollowupIp = Get-LineValue -Text $Content -Pattern '^\s*FOLLOWUP_IP:\s*(.+)'
    $result.CustomerCrashCount = Get-LineValue -Text $Content -Pattern '^\s*CUSTOMER_CRASH_COUNT:\s*(\S+)'
    $result.DumpFileAttributes = Get-LineValue -Text $Content -Pattern '^\s*DUMP_FILE_ATTRIBUTES:\s*(.+)'

    $stack = Get-Section -Text $Content -Header 'STACK_TEXT'
    if ($stack) {
        $result.StackTrace = $stack
        $funcs = @()
        foreach ($sm in [regex]::Matches($stack, '[A-Za-z0-9_]+![A-Za-z0-9_]+')) { $funcs += $sm.Value }
        $result.StackTraceFunctions = @($funcs | Select-Object -Unique | Select-Object -First 8)
    }

    $bb = @()
    foreach ($m in [regex]::Matches($Content, '(?im)^\s*(BlackBox\w+):\s*(.*)$')) {
        $bb += [ordered]@{ Name = $m.Groups[1].Value; Value = $m.Groups[2].Value.Trim() }
    }
    $result.Blackbox = $bb

    $warn = @()
    foreach ($m in [regex]::Matches($Content, '(?im)^.*(?:Unable to verify timestamp|Unable to load image|Cannot find or open the file|WARNING: Unable|ERROR: Symbol file could not be found|Debugger cannot).*$')) {
        $warn += $m.Value.Trim()
    }
    $result.ParseWarnings = @($warn | Select-Object -Unique | Select-Object -First 10)

    return $result
}

if ($ImportFunctions) { return }

$content = $null
if ($InputFile) {
    if (-not (Test-Path -LiteralPath $InputFile)) { throw "InputFile not found: $InputFile" }
    $content = Get-Content -LiteralPath $InputFile -Raw -Encoding utf8
} elseif ($Text) {
    $content = $Text
} else {
    throw 'Either -InputFile or -Text is required'
}

$parsed = Invoke-ParseAnalyze -Content $content
if ($AsJson) { return ($parsed | ConvertTo-Json -Depth 6) }
return $parsed
