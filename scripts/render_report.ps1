<#
.SYNOPSIS
  Render a Markdown diagnostic report from parsed WinDbg output, correlation results,
  and optional event/web inputs. Pure text generation; performs no actions.
#>
[CmdletBinding()]
param(
    [string]$AnalysisFile,
    [string]$CorrelationFile,
    [string]$EventsFile,
    [string]$WebFile,
    $Analysis,
    $Correlation,
    $Events,
    $Web,
    [string]$OutFile,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

$script:BugCheckNameMap = @{
    '0xa' = 'IRQL_NOT_LESS_OR_EQUAL'; '0x139' = 'KERNEL_SECURITY_CHECK_FAILURE'
    '0x3b' = 'SYSTEM_SERVICE_EXCEPTION'; '0xef' = 'CRITICAL_PROCESS_DIED'
    '0x4e' = 'PFN_LIST_CORRUPT'; '0x1a' = 'MEMORY_MANAGEMENT'; '0x50' = 'PAGE_FAULT_IN_NONPAGED_AREA'
}

$script:UnsafeActions = @(
    'Driver Verifier', 'SFC', 'DISM', 'CHKDSK', 'Driver update', 'Driver uninstall',
    'Device disable', 'Registry change', 'BIOS update', 'Firmware update',
    'XMP / overclock / undervolt change',
    'Memory Diagnostic',
    'Windows reset / reinstall'
)

function Get-BugCheckDisplayName {
    param([AllowNull()][string]$Code)
    if ([string]::IsNullOrWhiteSpace($Code)) { return $null }
    $key = $Code.ToLowerInvariant()
    if ($script:BugCheckNameMap.ContainsKey($key)) { return $script:BugCheckNameMap[$key] }
    return $null
}

function Add-ApprovalLabel {
    param([string]$Action)
    foreach ($u in $script:UnsafeActions) {
        if ($Action -like ('*' + $u + '*')) { return $Action + ' — REQUIRES EXPLICIT USER APPROVAL' }
    }
    return $Action
}

function Get-ConfidenceRanking {
    param($Analysis, $Correlation)
    $ranking = @()
    $support = @()
    $counter = @()
    $hasDump = $null -ne $Analysis -and $null -ne $Analysis.BugCheckCode

    if ($Correlation) {
        if ($Correlation.KernelMemoryCorruptionHypothesis) {
            $support += 'Repeated 0xA memory-manager crash signature in history.'
            $support += 'Current 0x139 FAST_FAIL_CORRUPT_LIST_ENTRY.'
            $counter += 'No hardware diagnostic (e.g., memory test) has been run; corruption can also be caused by a faulty driver.'
            $counter += 'No official vendor/KB confirmation ingested.'
            $ranking += [ordered]@{
                Candidate = 'RAM / memory subsystem'; Confidence = 'MEDIUM'; EvidenceClass = 'INFERENCE'
                Supporting = ($support -join ' '); Counter = ($counter -join ' ')
            }
            $ranking += [ordered]@{
                Candidate = 'Third-party kernel driver'; Confidence = 'LOW'; EvidenceClass = 'INFERENCE'
                Supporting = 'Kernel memory corruption is commonly triggered by a buggy kernel driver; candidate drivers should be checked against loaded-module history.'
                Counter = 'No specific driver appears in a faulting position with current evidence.'
            }
            $ranking += [ordered]@{
                Candidate = 'Windows regression'; Confidence = 'LOW'; EvidenceClass = 'NOT PROVEN'
                Supporting = 'Crash timing may correlate with a recent update; not yet verified.'
                Counter = 'No KB / release note ingested; nt!Mi* faulting frames are not by themselves proof of an OS defect.'
            }
            $ranking += [ordered]@{
                Candidate = 'Unknown'; Confidence = 'INSUFFICIENT EVIDENCE'; EvidenceClass = 'NOT PROVEN'
                Supporting = 'Default when no candidate meets a higher bar.'; Counter = 'More evidence (driver inventory, update timeline, memory test) required.'
            }
            return $ranking
        }

        if ($Correlation.StronglyCorrelated) {
            $ranking += [ordered]@{
                Candidate = 'RAM / memory subsystem'; Confidence = 'LOW'; EvidenceClass = 'CORRELATED EVIDENCE + INFERENCE'
                Supporting = 'Repeated identical crash signature (bugcheck + parameters + failure hash + faulting function).'
                Counter = 'Signature repetition indicates a recurring fault, not its cause; no hardware diagnostic performed.'
            }
            $ranking += [ordered]@{
                Candidate = 'Third-party kernel driver'; Confidence = 'LOW'; EvidenceClass = 'INFERENCE'
                Supporting = 'Recurring kernel-mode crash; third-party kernel drivers are a common trigger class.'
                Counter = 'No specific driver is faulting in current evidence.'
            }
            $ranking += [ordered]@{
                Candidate = 'Unknown'; Confidence = 'INSUFFICIENT EVIDENCE'; EvidenceClass = 'NOT PROVEN'
                Supporting = 'Default when no candidate meets a higher bar.'; Counter = 'More evidence required.'
            }
            return $ranking
        }
    }

    $ranking += [ordered]@{
        Candidate = 'Unknown'; Confidence = 'INSUFFICIENT EVIDENCE'; EvidenceClass = 'NOT PROVEN'
        Supporting = if ($hasDump) { 'No strong correlation with history; single crash does not establish a pattern.' } else { 'No dump analysis available; event-only triage.' }
        Counter = 'More evidence required: dump analysis, history, driver inventory, update timeline.'
    }
    return $ranking
}


function Format-DimensionMatches {
    param($Dims)
    $pairs = @()
    if ($null -eq $Dims) { return '' }
    if ($Dims -is [System.Collections.IDictionary]) {
        foreach ($k in $Dims.Keys) { $pairs += ($k + '=' + $Dims[$k]) }
    } else {
        foreach ($p in $Dims.PSObject.Properties) { $pairs += ($p.Name + '=' + $p.Value) }
    }
    return ($pairs -join ', ')
}
function ConvertTo-ReportMarkdown {
    param($Analysis, $Correlation, $Events, $Web)
    $sb = New-Object System.Text.StringBuilder

    $null = $sb.AppendLine('# Windows BSOD Diagnostic Report')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine(('Generated: ' + (Get-Date).ToString('o')))
    $null = $sb.AppendLine(('OS build (from analysis): ' + $(if ($Analysis -and $Analysis.OsVersion) { $Analysis.OsVersion } else { 'UNKNOWN' })))
    $null = $sb.AppendLine()

    $dumpAvailable = $null -ne $Analysis -and $null -ne $Analysis.BugCheckCode
    $null = $sb.AppendLine(('DUMP ANALYSIS: ' + $(if ($dumpAvailable) { 'AVAILABLE' } else { 'UNAVAILABLE' })))
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## 1. Evidence Summary (classified)')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('| Claim | Value | Evidence class |')
    $null = $sb.AppendLine('| --- | --- | --- |')
    if ($Analysis) {
        $bcName = Get-BugCheckDisplayName $Analysis.BugCheckCode
        $null = $sb.AppendLine(('| BugCheck | ' + $(if ($Analysis.BugCheckCode) { $Analysis.BugCheckCode } else { '—' }) + $(if ($bcName) { ' (' + $bcName + ')' } else { '' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| BugCheck parameters | ' + $(if ($Analysis.BugCheckParameters -and $Analysis.BugCheckParameters.Count) { ($Analysis.BugCheckParameters -join ', ') } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| PROCESS_NAME | ' + $(if ($Analysis.ProcessName) { $Analysis.ProcessName } else { '—' }) + ' | DIRECT EVIDENCE (dump); NOT a root cause by itself |'))
        $null = $sb.AppendLine(('| FAILURE_BUCKET_ID | ' + $(if ($Analysis.FailureBucketId) { $Analysis.FailureBucketId } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| FAILURE_HASH | ' + $(if ($Analysis.FailureHash) { $Analysis.FailureHash } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| SYMBOL_NAME | ' + $(if ($Analysis.SymbolName) { $Analysis.SymbolName } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| MODULE_NAME / IMAGE_NAME | ' + $(if ($Analysis.ModuleName) { $Analysis.ModuleName } else { '—' }) + ' / ' + $(if ($Analysis.ImageName) { $Analysis.ImageName } else { '—' }) + ' | DIRECT EVIDENCE (dump); loaded module is not guilt |'))
        $null = $sb.AppendLine(('| FAST_FAIL | ' + $(if ($Analysis.FastFailCode) { $Analysis.FastFailCode } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        $null = $sb.AppendLine(('| Stack trace functions | ' + $(if ($Analysis.StackTraceFunctions -and $Analysis.StackTraceFunctions.Count) { ($Analysis.StackTraceFunctions -join ', ') } else { '—' }) + ' | DIRECT EVIDENCE (dump) |'))
        if ($Analysis.ParseWarnings -and $Analysis.ParseWarnings.Count) {
            $null = $sb.AppendLine(('| Parser warnings | ' + ($Analysis.ParseWarnings -join '; ') + ' | LIMITATION |'))
        }
    }
    if ($Events -and $Events.Count) {
        foreach ($e in ($Events | Select-Object -First 5)) {
            $val = if ($e.BugCheckCode) { $e.BugCheckCode + ' dump=' + $e.DumpFile } else { $e.Summary }
            $null = $sb.AppendLine(('| Event ' + $e.EventId + ' (' + $e.EventType + ') @ ' + $e.TimeCreated + ' | ' + $val + ' | DIRECT EVIDENCE (event log) |'))
        }
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## 2. Crash-Signature Correlation (not attribution)')
    $null = $sb.AppendLine()
    if ($Correlation) {
        $null = $sb.AppendLine(('Conclusion: **' + $Correlation.Conclusion + '**'))
        $null = $sb.AppendLine(('Correlated history count: ' + $Correlation.CorrelatedCount + ' / ' + $Correlation.HistoryCount))
        $null = $sb.AppendLine(('Dimension matches: ' + (Format-DimensionMatches $Correlation.DimensionMatches)))
        if ($Correlation.ProcessDifferences -and $Correlation.ProcessDifferences.Count) {
            $null = $sb.AppendLine(('Distinct PROCESS_NAME values in correlated set: ' + ($Correlation.ProcessDifferences -join ', ')))
        }
        foreach ($n in $Correlation.Notes) { $null = $sb.AppendLine(('- ' + $n)) }
        if ($Correlation.KernelMemoryCorruptionHypothesis) {
            $null = $sb.AppendLine()
            $null = $sb.AppendLine('**Kernel-memory-corruption hypothesis (INFERENCE / NOT PROVEN):** allowed because repeated memory-manager signatures correlate with a FAST_FAIL_CORRUPT_LIST_ENTRY. It is NOT proven that RAM is faulty, that a specific vendor driver caused it, or that the Windows kernel itself is defective.')
        }
        $null = $sb.AppendLine(('Attribution: ' + $Correlation.Attribution))
    } else {
        $null = $sb.AppendLine('No correlation data provided.')
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## 3. Confidence Ranking (conservative)')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('| Candidate | Confidence | Evidence class | Supporting | Counter / limitations |')
    $null = $sb.AppendLine('| --- | --- | --- | --- | --- |')
    foreach ($row in (Get-ConfidenceRanking -Analysis $Analysis -Correlation $Correlation)) {
        $null = $sb.AppendLine(('| ' + $row.Candidate + ' | ' + $row.Confidence + ' | ' + $row.EvidenceClass + ' | ' + $row.Supporting + ' | ' + $row.Counter + ' |'))
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## 4. Web Research')
    $null = $sb.AppendLine()
    if ($Web) {
        $null = $sb.AppendLine($Web)
    } else {
        $null = $sb.AppendLine('WEB RESEARCH: SKIPPED — NETWORK UNAVAILABLE')
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## 5. Recommended Next Actions (no execution by this skill)')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('- Provide a user-accessible dump (or run the Host WinDbg bridge) for full dump analysis (read-only).')
    $null = $sb.AppendLine('- ' + (Add-ApprovalLabel 'Check Windows Update and driver release notes'))
    $null = $sb.AppendLine('- ' + (Add-ApprovalLabel 'Run Windows Memory Diagnostic') + ' (requires a reboot)')
    $null = $sb.AppendLine('- ' + (Add-ApprovalLabel 'Run Driver Verifier under guidance') + ' (risk: repeat crash loop; requires a recovery plan such as safe mode to disable)')
    $null = $sb.AppendLine('- ' + (Add-ApprovalLabel 'Check BIOS / firmware advisory') + ' (updating changes firmware state)')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('---')
    $null = $sb.AppendLine('Diagnostic only. No repair action was executed by this report.')

    return $sb.ToString()
}

function ConvertTo-UserReportMarkdown {
    param($Identification, $Analysis, $Correlation, $Web)
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('## Latest crash')
    $null = $sb.AppendLine()
    $match = 'NO_NEW_CRASH_FOUND'
    if ($Identification) { $match = $Identification.current_crash_match }
    $null = $sb.AppendLine(('Match: **' + $match + '**'))
    $time = $null; $bc = $null; $sig = $null
    if ($Identification -and $Identification.latest_crash_event) {
        $time = $Identification.latest_crash_event.time_created
        $bc = $Identification.latest_crash_event.bugcheck_code
    }
    if ($Analysis) {
        if (-not $time -and $Analysis.CrashTimestamp) { $time = $Analysis.CrashTimestamp }
        if (-not $bc -and $Analysis.BugCheckCode) { $bc = $Analysis.BugCheckCode }
        if (-not $sig) {
            $parts = @()
            if ($Analysis.FailureBucketId) { $parts += $Analysis.FailureBucketId }
            if ($Analysis.FailureHash) { $parts += $Analysis.FailureHash }
            if ($parts.Count) { $sig = ($parts -join ' ') }
        }
    }
    if ($time) { $null = $sb.AppendLine(('Time: ' + $time)) }
    if ($bc) {
        $name = Get-BugCheckDisplayName $bc
        if ($name) { $null = $sb.AppendLine(('BugCheck: ' + $bc + ' ' + $name)) } else { $null = $sb.AppendLine(('BugCheck: ' + $bc)) }
    }
    if ($sig) { $null = $sb.AppendLine(('Failure signature: ' + $sig)) }
    $repeated = $false; $repCount = 0
    if ($Correlation -and $Correlation.CorrelatedCount -gt 0) { $repeated = $true; $repCount = [int]$Correlation.CorrelatedCount }
    if ($Identification -and $Identification.history_match -and $Identification.history_match.repeated_signature) {
        $repeated = $true
        if ([int]$Identification.history_match.cluster_count -gt $repCount) { $repCount = [int]$Identification.history_match.cluster_count }
    }
    $null = $sb.AppendLine(('Repeated before: ' + $(if ($repeated) { 'YES (' + $repCount + ' record(s) with the same signature in history)' } else { 'NO' })))
    $build = $null
    if ($Web -and $Web.crash_time_os_build) { $build = $Web.crash_time_os_build }
    elseif ($Analysis -and $Analysis.ImageVersion) { $build = $Analysis.ImageVersion }
    if ($build) { $null = $sb.AppendLine(('Windows crash-time build: ' + $build)) }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Most likely causes')
    $null = $sb.AppendLine()
    $cands = @()
    if ($Web -and $Web.root_cause_candidates) { $cands = @($Web.root_cause_candidates) }
    $shown = @($cands | Where-Object { $_.confidence -ne 'INSUFFICIENT EVIDENCE' -and $_.candidate -ne 'Unknown' } | Select-Object -First 3)
    if ($shown.Count -eq 0) {
        $null = $sb.AppendLine('No candidate reaches a meaningful confidence level with current evidence.')
    } else {
        $i = 1
        foreach ($cn in $shown) {
            $null = $sb.AppendLine(($i.ToString() + '. ' + $cn.candidate + ' — ' + $cn.confidence + ' (' + $cn.evidence_class + ')'))
            $sup = @($cn.supporting_evidence); $cnt = @($cn.counter_evidence)
            if ($sup.Count) { $null = $sb.AppendLine(('   Evidence: ' + $sup[0])) }
            if ($cnt.Count) { $null = $sb.AppendLine(('   Limitation: ' + $cnt[0])) }
            $i++
        }
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## What is NOT proven')
    $null = $sb.AppendLine()
    $notProven = @()
    $procVary = $null
    if ($Correlation -and $Correlation.ProcessDifferences -and @($Correlation.ProcessDifferences).Count -gt 1) {
        $procVary = 'PROCESS CONTEXT VARIES (' + (@($Correlation.ProcessDifferences) -join ', ') + ') — no single user-mode process hypothesis is supported.'
    }
    if (-not $procVary -and $Web -and $Web.interpretation) {
        $item = @($Web.interpretation | Where-Object { $_.item -like '0xA repeated*' } | Select-Object -First 1)
        if ($item.Count -eq 1 -and $item[0].note -match 'PROCESS CONTEXT VARIES') { $procVary = $item[0].note }
    }
    if ($procVary) { $notProven += $procVary }
    if ($Correlation -and $Correlation.KernelMemoryCorruptionHypothesis) {
        $notProven += 'RAM failure, a specific vendor driver, or a Windows kernel defect are NOT proven by the crash signature alone.'
    }
    $notProven += 'A loaded driver is not guilty without a faulting position; PROCESS_NAME / MODULE_NAME are not root cause.'
    if ($Web -and $Web.windows_update_evidence -and -not $Web.windows_update_evidence.exact_official_match) {
        $notProven += ($Web.windows_update_evidence.summary + ' — "Windows bug confirmed" is not claimed from community reports.')
    }
    if ($Web -and $Web.whea_evidence -and $Web.whea_evidence.local -and $Web.whea_evidence.local.events_present -and -not $Web.whea_evidence.local.temporal_correlation_with_crashes) {
        $notProven += 'Historical corrected WHEA events are NOT temporally correlated with these crashes; hardware failure is not proven.'
    }
    if ($notProven.Count -eq 0) { $notProven += 'No unsupported conclusion is asserted.' }
    foreach ($n in $notProven) { $null = $sb.AppendLine(('- ' + $n)) }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Best next step')
    $null = $sb.AppendLine()
    $action = $null; $needsApproval = $true; $executed = $false; $rationale = $null
    if ($Web -and $Web.recommended_next_action) {
        $action = $Web.recommended_next_action.action
        $needsApproval = [bool]$Web.recommended_next_action.requires_explicit_user_approval
        $executed = [bool]$Web.recommended_next_action.executed
        $rationale = $Web.recommended_next_action.rationale
    }
    if (-not $action) { $action = 'Run Windows Memory Diagnostic (mdsched.exe)' }
    $label = Add-ApprovalLabel $action
    if ($needsApproval -and $label -notmatch 'REQUIRES EXPLICIT USER APPROVAL') { $label += ' — REQUIRES EXPLICIT USER APPROVAL' }
    $null = $sb.AppendLine(('- ' + $label))
    if ($rationale) { $null = $sb.AppendLine(('  ' + $rationale)) }
    $null = $sb.AppendLine()
    $null = $sb.AppendLine(('Executed: ' + $(if ($executed) { 'YES' } else { 'NO — this skill never executes the recommended step automatically.' })))
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('---')
    $null = $sb.AppendLine('Diagnostic only. No repair action was executed by this skill.')
    return $sb.ToString()
}
if ($ImportFunctions) { return }

$analysis = $Analysis
if ($AnalysisFile) { $analysis = Get-Content -LiteralPath $AnalysisFile -Raw -Encoding utf8 | ConvertFrom-Json }
$correlation = $Correlation
if ($CorrelationFile) { $correlation = Get-Content -LiteralPath $CorrelationFile -Raw -Encoding utf8 | ConvertFrom-Json }
$events = @()
if ($Events) { $events = @($Events) }
if ($EventsFile) { $events = @(Get-Content -LiteralPath $EventsFile -Raw -Encoding utf8 | ConvertFrom-Json) }
$web = $Web
if ($WebFile) { $web = Get-Content -LiteralPath $WebFile -Raw -Encoding utf8 }

$md = ConvertTo-ReportMarkdown -Analysis $analysis -Correlation $correlation -Events $events -Web $web

if ($OutFile) {
    $resolved = [System.IO.Path]::GetFullPath($OutFile)
    $skillRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
    if (-not $resolved.StartsWith($skillRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'OutFile must be inside the skill directory (Phase 2 write scope).'
    }
    Set-Content -LiteralPath $resolved -Value $md -Encoding utf8
    if ($AsJson) { return ([ordered]@{ Written = $resolved; Length = $md.Length } | ConvertTo-Json) }
    return $md
}
if ($AsJson) { return ([ordered]@{ Markdown = $md } | ConvertTo-Json -Depth 4) }
return $md
