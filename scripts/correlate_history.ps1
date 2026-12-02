<#
.SYNOPSIS
  Correlate a current crash signature against crash history (sanitized fixture data or
  previously parsed WinDbg output). Keeps SIGNATURE CORRELATION strictly separate from
  ROOT-CAUSE ATTRIBUTION.
#>
[CmdletBinding()]
param(
    [string]$CurrentFile,
    [string]$HistoryFile,
    $Current,
    $History,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

function Get-FunctionBase {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $m = [regex]::Match($Value, '[A-Za-z0-9_]+![A-Za-z0-9_]+')
    if ($m.Success) { return $m.Value }
    return $null
}

function New-SignatureKey {
    param($A)
    $params = if ($A.BugCheckParameters) { @($A.BugCheckParameters) } else { @() }
    return ('bc=' + $A.BugCheckCode + ';p=' + ($params -join ',') + ';hash=' + $A.FailureHash + ';bucket=' + $A.FailureBucketId + ';fn=' + (Get-FunctionBase $A.SymbolName))
}

function Compare-Dimensions {
    param($A, $B)
    $fnA = Get-FunctionBase $A.SymbolName; if (-not $fnA) { $fnA = Get-FunctionBase $A.Ip }
    $fnB = Get-FunctionBase $B.SymbolName; if (-not $fnB) { $fnB = Get-FunctionBase $B.Ip }
    $pa = if ($A.BugCheckParameters) { @($A.BugCheckParameters) } else { @() }
    $pb = if ($B.BugCheckParameters) { @($B.BugCheckParameters) } else { @() }
    $paramEq = ($pa.Count -eq $pb.Count) -and ($pa.Count -gt 0)
    if ($paramEq) { for ($i = 0; $i -lt $pa.Count; $i++) { if (("$($pa[$i])" -ne "$($pb[$i])")) { $paramEq = $false; break } } }
    return [ordered]@{
        BugCheck = ("$($A.BugCheckCode)" -ieq "$($B.BugCheckCode)")
        Parameters = $paramEq
        FailureHash = (("$($A.FailureHash)" -ne '') -and ("$($A.FailureHash)" -ieq "$($B.FailureHash)"))
        FailureBucketId = (("$($A.FailureBucketId)" -ne '') -and ("$($A.FailureBucketId)" -ieq "$($B.FailureBucketId)"))
        FaultingFunction = ($null -ne $fnA) -and ($fnA -ieq $fnB)
        Module = ("$($A.ModuleName)" -ne '') -and ("$($A.ModuleName)" -ieq "$($B.ModuleName)")
        Process = ("$($A.ProcessName)" -ne '') -and ("$($A.ProcessName)" -ieq "$($B.ProcessName)")
        OsBuild = ("$($A.OsVersion)" -ne '') -and ("$($A.OsVersion)" -ieq "$($B.OsVersion)")
        Bios = ("$($A.BiosVersion)" -ne '') -and ("$($A.BiosVersion)" -ieq "$($B.BiosVersion)")
    }
}

function Get-StackOverlap {
    param($A, $B)
    $fa = @($A.StackTraceFunctions); $fb = @($B.StackTraceFunctions)
    if ($fa.Count -eq 0 -or $fb.Count -eq 0) { return $null }
    $common = @($fa | Where-Object { $fb -contains $_ }).Count
    $union = @($fa + $fb | Select-Object -Unique).Count
    if ($union -eq 0) { return 0 }
    return [Math]::Round($common / $union, 3)
}

function Test-MemoryManagerSignature {
    param($A)
    $bc = "$($A.BugCheckCode)"
    if ($bc -in @('0x1a', '0x50')) { return $true }
    $fn = Get-FunctionBase $A.SymbolName; if (-not $fn) { $fn = Get-FunctionBase $A.Ip }
    $bucket = "$($A.FailureBucketId)"
    if ($bc -eq '0xa' -and ($fn -match 'Mi.*(Page|List|Zeroed|Free)' -or $bucket -match 'AV_nt!Mi' -or $bucket -match 'MEMORY_MANAGEMENT')) { return $true }
    if ($fn -match 'Mi.*(Page|List|Zeroed)' -or $bucket -match 'MEMORY_MANAGEMENT' -or $bucket -match 'PFN_LIST') { return $true }
    return $false
}

function Test-FastFailCorruptList {
    param($A)
    $bc = "$($A.BugCheckCode)"
    if ($bc -ne '0x139') { return $false }
    $ff = "$($A.FastFailCode)"
    if ($ff -match 'CORRUPT_LIST_ENTRY') { return $true }
    $p1 = if ($A.BugCheckParameters -and $A.BugCheckParameters.Count -gt 0) { "$($A.BugCheckParameters[0])" } else { '' }
    if ($p1 -eq '0x3') { return $true }
    if ("$($A.BugCheckName)" -match 'KERNEL_SECURITY_CHECK_FAILURE') { return $true }
    return $false
}

function Invoke-Correlate {
    param($Current, $History)
    if (-not $Current) { throw 'Current signature is required' }
    $hist = @($History)
    $currentKey = New-SignatureKey $Current

    $correlated = @()
    $any = $false
    $dimSummary = [ordered]@{ BugCheck = $false; Parameters = $false; FailureHash = $false; FailureBucketId = $false; FaultingFunction = $false; Module = $false; Process = $false; OsBuild = $false; Bios = $false }
    $stackOverlaps = @()

    foreach ($h in $hist) {
        $dims = Compare-Dimensions -A $Current -B $h
        foreach ($k in @($dimSummary.Keys)) { if ($dims.$k) { $dimSummary.$k = $true } }
        $overlap = Get-StackOverlap -A $Current -B $h
        if ($null -ne $overlap) { $stackOverlaps += $overlap }
        $key = New-SignatureKey $h
        if ($key -ieq $currentKey) {
            $correlated += $h
            $any = $true
        } elseif ($dims.BugCheck -and $dims.Parameters) {
            $any = $true
        }
    }

    $procDiffs = @($correlated + @($Current) | Where-Object { $_.ProcessName } | Select-Object -ExpandProperty ProcessName -Unique)
    $notes = @()
    if ($procDiffs.Count -gt 1) {
        $notes += 'Different PROCESS_NAME values across correlated crashes weaken the hypothesis that any single user-mode process is the root cause. Correlation is not attribution.'
    }

    $conclusion = 'NO_MATCH'
    if ($correlated.Count -gt 0) { $conclusion = 'STRONGLY CORRELATED CRASH SIGNATURE' }
    elseif ($any) { $conclusion = 'CORRELATED (PARTIAL)' }

    $hyp = $null
    $mmHistory = @($hist | Where-Object { Test-MemoryManagerSignature $_ })
    if ((Test-FastFailCorruptList $Current) -and $mmHistory.Count -gt 0) {
        $hyp = [ordered]@{
            Allowed = $true
            Classification = 'INFERENCE'
            Confidence = 'NOT PROVEN'
            BasedOn = @(
                'Current: 0x139 with FAST_FAIL_CORRUPT_LIST_ENTRY',
                ('History: ' + $mmHistory.Count + ' memory-manager signature(s) (repeated 0xA / nt!Mi* / memory-management bucket)')
            )
            ForbiddenConclusions = @('RAM is faulty', 'NVIDIA driver caused the crash', 'Windows kernel itself caused the crash')
        }
    }

    return [ordered]@{
        GeneratedAt = (Get-Date).ToString('o')
        CurrentKey = $currentKey
        HistoryCount = $hist.Count
        CorrelatedCount = $correlated.Count
        StronglyCorrelated = $correlated.Count -gt 0
        Conclusion = $conclusion
        DimensionMatches = $dimSummary
        ProcessDifferences = @($procDiffs)
        StackOverlapMax = if ($stackOverlaps.Count -gt 0) { ($stackOverlaps | Measure-Object -Maximum).Maximum } else { $null }
        KernelMemoryCorruptionHypothesis = $hyp
        Notes = $notes
        Attribution = 'NOT PERFORMED — crash-signature correlation is not root-cause attribution'
    }
}

if ($ImportFunctions) { return }

$current = $Current
if ($CurrentFile) {
    $current = Get-Content -LiteralPath $CurrentFile -Raw -Encoding utf8 | ConvertFrom-Json
}
if ($null -eq $current) { throw 'Current signature required (use -CurrentFile or -Current)' }

$history = $History
if ($HistoryFile) {
    $history = @(Get-Content -LiteralPath $HistoryFile -Raw -Encoding utf8 | ConvertFrom-Json)
}
if (-not $history) { $history = @() }

$out = Invoke-Correlate -Current $current -History $history
if ($AsJson) { return ($out | ConvertTo-Json -Depth 8) }
return $out
