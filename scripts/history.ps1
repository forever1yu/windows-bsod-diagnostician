<#
.SYNOPSIS
  Cross-crash history persistence & trend correlation (Phase 3C).

  DESIGN:
  - Record-per-crash: History\records\<record_id>.json is the source of truth.
  - index.json and trend-summary.json are DERIVED and rebuildable from records.
  - Atomic writes: new JSON goes to a .tmp file in the same directory, is
    validated, then moved into place. A malformed file is reported, never
    silently counted, and never destroys other records.
  - Stable identity: full dump SHA-256 (STRONG). Weak event-only fallback is
    explicitly labelled IDENTITY_STRENGTH=WEAK and never treated as equal to
    a dump identity.

  PRIVACY: persisted records contain normalized fields only (basename,
  classification, signature fields). No absolute user paths, no emails,
  no tokens, no environment dumps, no raw DMP bytes, no raw transcripts.

  No elevation. No UAC. No network. No Task Scheduler.
#>
[CmdletBinding()]
param(
    [string]$HistoryRoot,
    [string]$ImportFile,
    [string]$DumpSha256,
    [string]$DumpFilename,
    [ValidateSet('WINDOWS_MINIDUMP_STAGED','WER_USER_READABLE','USER_PROVIDED','EVENT_ONLY')]
    [string]$SourceType,
    [string]$SourcePathClass,
    [string]$CrashTimestamp,
    [string]$WindowsBuild,
    [string]$BiosVersion,
    [switch]$RebuildOnly,
    [switch]$TrendOnly,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

$script:SchemaVersion = 1

function Get-Sha256Hex {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
}

function ConvertTo-NullIfEmpty {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    return $Value
}
function Get-FunctionBase {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $m = [regex]::Match($Value, '[A-Za-z0-9_]+![A-Za-z0-9_]+')
    if ($m.Success) { return $m.Value }
    return $null
}

function Get-StableRecordId {
    param([AllowNull()][string]$DumpSha256, [string]$IdentityStrength, [AllowNull()][string]$Composite)
    if ($IdentityStrength -eq 'STRONG' -and -not [string]::IsNullOrWhiteSpace($DumpSha256)) {
        return 'sha256_' + $DumpSha256.Trim().ToLowerInvariant()
    }
    $base = if ([string]::IsNullOrWhiteSpace($Composite)) { 'unknown' } else { $Composite }
    return 'event_' + (Get-Sha256Hex $base)
}

function New-CrashRecord {
    param($Parsed, $Provenance)
    $dumpSha = if ($Provenance.DumpSha256) { $Provenance.DumpSha256.Trim().ToLowerInvariant() } else { $null }
    $isStrong = -not [string]::IsNullOrWhiteSpace($dumpSha)
    $weakComposite = ''
    if (-not $isStrong) {
        $weakComposite = [string]::Join('|', @(
            $Provenance.CrashTimestamp, $Parsed.BugCheckCode,
            ($Parsed.BugCheckParameters -join ','), $Provenance.EventRecordId
        ))
    }
    $recordId = Get-StableRecordId -DumpSha256 $dumpSha -IdentityStrength $(if ($isStrong) { 'STRONG' } else { 'WEAK' }) -Composite $weakComposite
    $fn = Get-FunctionBase $Parsed.SymbolName
    if (-not $fn) { $fn = Get-FunctionBase $Parsed.Ip }
    $stackFns = @($Parsed.StackTraceFunctions)
    if ($null -eq $stackFns) { $stackFns = @() }
    $stackSig = @($stackFns | Select-Object -Unique | Select-Object -First 6) -join '|'
    $build = if ($Provenance.WindowsBuild) { $Provenance.WindowsBuild } else { $Parsed.OsVersion }

    return [ordered]@{
        schema_version = $script:SchemaVersion
        record_id = $recordId
        identity_strength = if ($isStrong) { 'STRONG' } else { 'WEAK' }
        dump_sha256 = $dumpSha
        dump_filename = ConvertTo-NullIfEmpty $(if ($Provenance.DumpFilename) { [System.IO.Path]::GetFileName($Provenance.DumpFilename) } else { $null })
        source_type = ConvertTo-NullIfEmpty $Provenance.SourceType
        source_path_class = ConvertTo-NullIfEmpty $Provenance.SourcePathClass
        crash_timestamp = ConvertTo-NullIfEmpty $Provenance.CrashTimestamp
        analysis_timestamp = (Get-Date).ToString('o')
        windows_version = ConvertTo-NullIfEmpty $Parsed.OsName
        windows_build = ConvertTo-NullIfEmpty $build
        bios_version = ConvertTo-NullIfEmpty $Provenance.BiosVersion
        bugcheck_code = $Parsed.BugCheckCode
        bugcheck_name = $Parsed.BugCheckName
        bugcheck_parameters = @($Parsed.BugCheckParameters)
        process_name = $Parsed.ProcessName
        failure_bucket_id = $Parsed.FailureBucketId
        failure_hash = $Parsed.FailureHash
        symbol_name = $Parsed.SymbolName
        module_name = $Parsed.ModuleName
        image_name = $Parsed.ImageName
        image_version = $Parsed.ImageVersion
        faulting_function = $fn
        fast_fail_code = ConvertTo-NullIfEmpty $Parsed.FastFailCode
        stack_functions = $stackFns
        stack_signature = $stackSig
        blackbox_available = ($null -ne $Parsed.Blackbox -and @($Parsed.Blackbox).Count -gt 0)
        symbol_status = $Provenance.SymbolStatus
        analysis_status = $Provenance.AnalysisStatus
        evidence_quality = if ($isStrong) { 'HIGH' } else { 'LOW' }
        correlation_tags = @()
    }
}

function ConvertTo-RecordJson {
    param($Record)
    return ($Record | ConvertTo-Json -Depth 6)
}

function Write-AtomicJson {
    param([string]$Path, [string]$Json)
    $dir = Split-Path -Parent $Path
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $tmp = $Path + '.tmp'
    Set-Content -LiteralPath $tmp -Value $Json -Encoding utf8
    $null = Get-Content -LiteralPath $tmp -Raw -Encoding utf8 | ConvertFrom-Json
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Import-CrashRecord {
    param([string]$HistoryRoot, $Record)
    $recordsDir = Join-Path $HistoryRoot 'records'
    New-Item -ItemType Directory -Path $recordsDir -Force | Out-Null
    $recordId = $Record.record_id
    $finalPath = Join-Path $recordsDir ($recordId + '.json')
    $json = ConvertTo-RecordJson $Record
    if (Test-Path -LiteralPath $finalPath) {
        $existing = Get-Content -LiteralPath $finalPath -Raw -Encoding utf8 | ConvertFrom-Json
        $existingJson = ConvertTo-RecordJson $existing
        if ($existingJson -eq $json) {
            return @{ HISTORY_ACTION = 'ALREADY_PRESENT'; RECORD_ID = $recordId; RECORD_PATH = $finalPath }
        }
        Write-AtomicJson -Path $finalPath -Json $json
        return @{ HISTORY_ACTION = 'UPDATED_EXISTING_RECORD'; RECORD_ID = $recordId; RECORD_PATH = $finalPath }
    }
    Write-AtomicJson -Path $finalPath -Json $json
    return @{ HISTORY_ACTION = 'CREATED'; RECORD_ID = $recordId; RECORD_PATH = $finalPath }
}

function Get-HistoryRecords {
    param([string]$HistoryRoot)
    $recordsDir = Join-Path $HistoryRoot 'records'
    $out = @()
    $warnings = @()
    if (Test-Path -LiteralPath $recordsDir) {
        $files = @(Get-ChildItem -LiteralPath $recordsDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.json.tmp' })
        foreach ($f in $files) {
            try {
                $obj = Get-Content -LiteralPath $f.FullName -Raw -Encoding utf8 | ConvertFrom-Json
                if ($null -eq $obj -or $null -eq $obj.record_id) { $warnings += ('MALFORMED: ' + $f.Name); continue }
                $out += $obj
            } catch {
                $warnings += ('MALFORMED: ' + $f.Name + ' :: ' + $_.Exception.Message)
            }
        }
    }
    return @{ Records = $out; Warnings = $warnings }
}

function Rebuild-Index {
    param([string]$HistoryRoot, $Records)
    $entries = @($Records | ForEach-Object {
        [ordered]@{
            record_id = $_.record_id
            identity_strength = $_.identity_strength
            dump_sha256 = $_.dump_sha256
            bugcheck_code = $_.bugcheck_code
            failure_bucket_id = $_.failure_bucket_id
            failure_hash = $_.failure_hash
            crash_timestamp = $_.crash_timestamp
            process_name = $_.process_name
        }
    })
    $index = [ordered]@{ schema_version = $script:SchemaVersion; generated_at = (Get-Date).ToString('o'); record_count = $entries.Count; records = $entries }
    Write-AtomicJson -Path (Join-Path $HistoryRoot 'index.json') -Json ($index | ConvertTo-Json -Depth 6)
    return $index
}

function Get-SignatureClusterId {
    param($Record)
    if ($Record.failure_hash) { return 'HASH:' + $Record.failure_hash }
    if ($Record.failure_bucket_id) { return 'BUCKET:' + $Record.failure_bucket_id }
    $params = @($Record.bugcheck_parameters) -join ','
    return 'SIG:' + $Record.bugcheck_code + ':' + $params + ':' + $Record.faulting_function
}

function Get-CorrelationLevel {
    param($ClusterRecords)
    $recs = @($ClusterRecords)
    if ($recs.Count -lt 2) { return 'INSUFFICIENT DATA' }
    $shas = @($recs | Where-Object { $_.dump_sha256 } | Select-Object -ExpandProperty dump_sha256 -Unique)
    if ($shas.Count -eq 1) { return 'IDENTICAL PHYSICAL CRASH' }
    $hashSet = @($recs | Select-Object -ExpandProperty failure_hash -Unique)
    $bucketSet = @($recs | Select-Object -ExpandProperty failure_bucket_id -Unique)
    $fnSet = @($recs | Select-Object -ExpandProperty faulting_function -Unique)
    $bcSet = @($recs | Select-Object -ExpandProperty bugcheck_code -Unique)
    $paramMatch = $true
    $firstParams = @($recs[0].bugcheck_parameters)
    foreach ($r in $recs) {
        $p = @($r.bugcheck_parameters)
        if ($p.Count -ne $firstParams.Count) { $paramMatch = $false; break }
        for ($i = 0; $i -lt $p.Count; $i++) { if ("$($p[$i])" -ne "$($firstParams[$i])") { $paramMatch = $false; break } }
        if (-not $paramMatch) { break }
    }
    if ($hashSet.Count -eq 1 -and $bucketSet.Count -eq 1 -and $fnSet.Count -eq 1 -and $bcSet.Count -eq 1) {
        return 'STRONGLY CORRELATED CRASH SIGNATURE'
    }
    if ($bcSet.Count -eq 1 -and $paramMatch) { return 'MODERATELY CORRELATED' }
    return 'WEAKLY CORRELATED'
}

function ConvertTo-DateOrNull {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [ref]$d)) { return $d }
    return $null
}

function Get-IntervalDays {
    param([string]$From, [string]$To)
    $a = ConvertTo-DateOrNull $From
    $b = ConvertTo-DateOrNull $To
    if ($null -eq $a -or $null -eq $b) { return $null }
    return [Math]::Round(($b - $a).TotalDays, 3)
}

function Get-ObjectKeys {
    param($Obj)
    if ($null -eq $Obj) { return @() }
    if ($Obj -is [System.Collections.IDictionary]) { return @($Obj.Keys) }
    return @($Obj.PSObject.Properties.Name)
}
function Get-Distribution {
    param($Values)
    $d = @{}
    foreach ($v in @($Values | Where-Object { $null -ne $_ -and "$_" -ne '' })) { $d["$v"] = 1 + $d["$v"] }
    return $d
}

function Test-MemoryManagerRecord {
    param($Record)
    $bc = "$($Record.bugcheck_code)"
    if ($bc -in @('0x1a', '0x50')) { return $true }
    $fn = "$($Record.faulting_function)"
    $bucket = "$($Record.failure_bucket_id)"
    if ($bc -eq '0xa' -and ($fn -match 'Mi.*(Page|List|Zeroed|Free)' -or $bucket -match 'AV_nt!Mi' -or $bucket -match 'MEMORY_MANAGEMENT')) { return $true }
    if ($fn -match 'Mi.*(Page|List|Zeroed)' -or $bucket -match 'MEMORY_MANAGEMENT' -or $bucket -match 'PFN_LIST') { return $true }
    return $false
}

function Test-FastFailCorruptList {
    param($Record)
    $bc = "$($Record.bugcheck_code)"
    if ($bc -ne '0x139') { return $false }
    $ff = "$($Record.fast_fail_code)"
    if ($ff -match 'CORRUPT_LIST_ENTRY') { return $true }
    $p1 = if (@($Record.bugcheck_parameters).Count -gt 0) { "$(@($Record.bugcheck_parameters)[0])" } else { '' }
    if ($p1 -eq '0x3') { return $true }
    return $false
}

function Build-TrendSummary {
    param([string]$HistoryRoot, $Records)
    $clusters = @{}
    foreach ($r in $Records) {
        $cid = Get-SignatureClusterId $r
        if (-not $clusters.ContainsKey($cid)) { $clusters[$cid] = @() }
        $clusters[$cid] = @($clusters[$cid]) + @($r)
    }
    $clusterOut = @()
    foreach ($cid in $clusters.Keys) {
        $recs = @($clusters[$cid])
        $times = @($recs | Where-Object { $_.crash_timestamp } | Select-Object -ExpandProperty crash_timestamp | Sort-Object)
        $first = if ($times.Count) { $times[0] } else { $null }
        $last = if ($times.Count) { $times[-1] } else { $null }
        $interval = if ($times.Count -ge 2) { Get-IntervalDays -From $first -To $last } else { $null }
        $clusterOut += [ordered]@{
            cluster_id = $cid
            crash_count = $recs.Count
            distinct_physical_count = @($recs | Where-Object { $_.dump_sha256 } | Select-Object -ExpandProperty dump_sha256 -Unique).Count
            first_seen = $first
            last_seen = $last
            recurrence_count = [Math]::Max(0, $recs.Count - 1)
            time_between_crashes_days = $interval
            correlation_level = Get-CorrelationLevel $recs
            bugcheck_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty bugcheck_code)
            failure_hash_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty failure_hash)
            failure_bucket_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty failure_bucket_id)
            process_name_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty process_name)
            windows_build_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty windows_build)
            bios_distribution = Get-Distribution @($recs | Select-Object -ExpandProperty bios_version)
            root_cause = 'NOT ATTRIBUTED'
        }
    }
    $clusterOut = @($clusterOut | Sort-Object { $_.crash_count } -Descending)

    $hypotheses = @()
    $mmPresent = @($Records | Where-Object { Test-MemoryManagerRecord $_ }).Count -gt 0
    $ffPresent = @($Records | Where-Object { Test-FastFailCorruptList $_ }).Count -gt 0
    if ($mmPresent -and $ffPresent) {
        $hypotheses += [ordered]@{
            hypothesis = 'kernel-memory-corruption pattern'
            classification = 'INFERENCE'
            confidence = 'NOT PROVEN'
            based_on = @('Repeated memory-manager crash signature (0xA / nt!Mi* / memory-management bucket)', 'Separate 0x139 FAST_FAIL_CORRUPT_LIST_ENTRY')
            not_proven = @('RAM failure', 'NVIDIA fault', 'Windows kernel defect', 'specific driver fault')
        }
    }

    $trend = [ordered]@{
        schema_version = $script:SchemaVersion
        generated_at = (Get-Date).ToString('o')
        record_count = @($Records).Count
        signature_cluster_count = $clusterOut.Count
        clusters = $clusterOut
        cross_signature_hypotheses = $hypotheses
        attribution = 'NOT PERFORMED - history/signature correlation is not root-cause attribution'
    }
    Write-AtomicJson -Path (Join-Path $HistoryRoot 'trend-summary.json') -Json ($trend | ConvertTo-Json -Depth 8)
    return $trend
}

function ConvertTo-TrendMarkdown {
    param($Trend)
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('# BSOD History & Trend Summary')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine(('Generated: ' + $Trend.generated_at))
    $null = $sb.AppendLine(('Records: ' + $Trend.record_count + ' | Signature clusters: ' + $Trend.signature_cluster_count))
    $null = $sb.AppendLine()
    foreach ($c in $Trend.clusters) {
        $null = $sb.AppendLine(('## SIGNATURE CLUSTER: ' + $c.cluster_id))
        $null = $sb.AppendLine(('CRASH COUNT: ' + $c.crash_count))
        $null = $sb.AppendLine(('DISTINCT PHYSICAL: ' + $c.distinct_physical_count))
        $null = $sb.AppendLine(('FIRST SEEN: ' + $c.first_seen))
        $null = $sb.AppendLine(('LAST SEEN: ' + $c.last_seen))
        $null = $sb.AppendLine(('RECURRENCE: ' + $c.recurrence_count + (if ($null -ne $c.time_between_crashes_days) { ' | interval(days): ' + $c.time_between_crashes_days } else { '' })))
        $null = $sb.AppendLine(('PROCESS CONTEXTS: ' + (($c.process_name_distribution.Keys | Sort-Object) -join ', ')))
        $null = $sb.AppendLine(('CORRELATION: ' + $c.correlation_level))
        $null = $sb.AppendLine(('ROOT CAUSE: ' + $c.root_cause))
        $null = $sb.AppendLine()
    }
    foreach ($h in $Trend.cross_signature_hypotheses) {
        $null = $sb.AppendLine(('RELATED CROSS-SIGNATURE HYPOTHESIS: ' + $h.hypothesis + ' — ' + $h.classification + ' / ' + $h.confidence))
        $null = $sb.AppendLine(('NOT PROVEN: ' + ($h.not_proven -join '; ')))
        $null = $sb.AppendLine()
    }
    $null = $sb.AppendLine(('Attribution: ' + $Trend.attribution))
    return $sb.ToString()
}

if ($ImportFunctions) { return }

if ([string]::IsNullOrWhiteSpace($HistoryRoot)) { throw 'HistoryRoot is required' }
try { New-Item -ItemType Directory -Path $HistoryRoot -Force | Out-Null } catch { throw 'HISTORY STORAGE BLOCKED: ' + $_.Exception.Message }

if ($ImportFile) {
    $parsed = Get-Content -LiteralPath $ImportFile -Raw -Encoding utf8 | ConvertFrom-Json
    $prov = @{
        DumpSha256 = $DumpSha256; DumpFilename = $DumpFilename; SourceType = $SourceType
        SourcePathClass = $SourcePathClass; CrashTimestamp = $CrashTimestamp
        WindowsBuild = $WindowsBuild; BiosVersion = $BiosVersion
        SymbolStatus = if ($parsed.ParseWarnings) { 'PARTIAL' } else { 'OK' }; AnalysisStatus = 'ANALYZED'
    }
    if ($parsed.ParseWarnings -and @($parsed.ParseWarnings).Count -gt 0) { $prov.SymbolStatus = 'PARTIAL' }
    $record = New-CrashRecord -Parsed $parsed -Provenance $prov
    $action = Import-CrashRecord -HistoryRoot $HistoryRoot -Record $record
}

$recs = Get-HistoryRecords -HistoryRoot $HistoryRoot
if (-not $RebuildOnly -and -not $TrendOnly) {
    $index = Rebuild-Index -HistoryRoot $HistoryRoot -Records $recs.Records
    $trend = Build-TrendSummary -HistoryRoot $HistoryRoot -Records $recs.Records
} elseif ($RebuildOnly) {
    $index = Rebuild-Index -HistoryRoot $HistoryRoot -Records $recs.Records
    $trend = $null
} else {
    $trend = Build-TrendSummary -HistoryRoot $HistoryRoot -Records $recs.Records
    $index = $null
}

$out = [ordered]@{
    history_root = $HistoryRoot
    import = if ($action) { $action } else { $null }
    warnings = $recs.Warnings
    index = $index
    trend = $trend
}
if ($AsJson) { return ($out | ConvertTo-Json -Depth 10) }
return $out
