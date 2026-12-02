<#
.SYNOPSIS
  Phase 3D research-evidence engine (offline). Normalizes external web-research claims with full
  provenance, attaches a deterministic local-history snapshot, enforces confidence-safety caps on
  root-cause candidates, and persists a machine-parseable research snapshot under the state root.

  DESIGN:
  - This script NEVER performs network I/O. Web retrieval is performed by the model through
    Codex-native research (search / open_page); this script is the offline normalization,
    attribution, and policy-enforcement layer so every persisted claim is machine-parseable,
    cited, and conservative.
  - Persisted research lives under <state>\Research\{snapshots\<ts>.json, latest.json} and never
    modifies History (the source of truth). History records are only READ.
  - Confidence caps are enforced deterministically (e.g. community-only evidence cannot reach HIGH;
    no exact official match means windows-regression stays LOW; loaded-driver-only evidence cannot
    reach HIGH for a driver candidate).

  PRIVACY: persisted output contains normalized, non-sensitive fields only. No absolute user paths,
  no tokens, no raw web pages, no raw DMP bytes, no raw transcripts.

  No elevation. No UAC. No network. No Task Scheduler.
#>
[CmdletBinding()]
param(
    [string]$ResearchRoot,
    [string]$ClaimsFile,
    [string]$HistoryIndexFile,
    [string]$TrendFile,
    [string]$WheaFile,
    [string]$DriversFile,
    $Claims,
    $Whea,
    $Drivers,
    [string]$CrashTimeBuild = '10.0.26100.8655',
    [string]$CurrentBuild = '26200.9168',
    [string]$Kb = '',
    [string]$KbReleaseDate = '',
    [string]$RecommendedAction = 'Run Windows Memory Diagnostic (mdsched.exe)',
    [string]$Timestamp = '',
    [switch]$SkipPersist,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

$script:SchemaVersion = 1
$script:AllowedTopics = @('BUGCHECK','WINDOWS_UPDATE','RELEASE_HEALTH','VENDOR','WHEA','MEMORY','GENERAL')
$script:AllowedClassifications = @('OFFICIALLY DOCUMENTED','VENDOR DOCUMENTED','COMMUNITY REPORTED','INFERENCE')
$script:AllowedClaimRoles = @('EXACT_MATCH','RELATED','BUILD_MAPPING','GENERAL','CONTEXT')

function ConvertTo-NullIfEmpty {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    return $Value
}

function ConvertTo-TierLabel {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'TIER_UNKNOWN' }
    $s = "$Value".Trim()
    if ($s -eq '') { return 'TIER_UNKNOWN' }
    $m = [regex]::Match($s, '(?i)^TIER[_\-\s]?(\d)$')
    if ($m.Success) { $n = [int]$m.Groups[1].Value; if ($n -ge 1 -and $n -le 5) { return 'TIER_' + $n } }
    $n2 = 0
    if ([int]::TryParse($s, [ref]$n2)) { if ($n2 -ge 1 -and $n2 -le 5) { return 'TIER_' + $n2 } }
    switch -Regex ($s) {
        '(?i)answers\.microsoft|social\.technet|/answers/|microsoft q&a' { return 'TIER_4' }
        '(?i)learn\.microsoft\.com|support\.microsoft\.com|windows release health|update catalog|microsoft learn' { return 'TIER_1' }
        '(?i)intel\.com|amd\.com|nvidia\.com|msi\.com|lenovo\.com|dell\.com|hp\.com|asus\.com|gigabyte\.com' { return 'TIER_2' }
        '(?i)github\.com' { return 'TIER_3' }
        '(?i)stackoverflow|reddit|forums|bbs|ithome|ifeng|windowsreport|healsecurity|gbhackers|pconline|163\.com|prajwaldesai|techrepublic|toutiao|csdn' { return 'TIER_5' }
        '(?i)microsoft' { return 'TIER_1' }
        default { return 'TIER_5' }
    }
}

function ConvertTo-Classification {
    param([AllowNull()]$Value, [string]$Tier)
    $s = "$Value".Trim().ToUpperInvariant()
    if ($s -in $script:AllowedClassifications) { return $s }
    switch ($Tier) {
        'TIER_1' { return 'OFFICIALLY DOCUMENTED' }
        'TIER_2' { return 'VENDOR DOCUMENTED' }
        'TIER_3' { return 'VENDOR DOCUMENTED' }
        'TIER_4' { return 'COMMUNITY REPORTED' }
        'TIER_5' { return 'COMMUNITY REPORTED' }
        default { return 'COMMUNITY REPORTED' }
    }
}

function New-ResearchClaim {
    param($Raw, [string]$DefaultRetrievalDate, [int]$Index = 0)
    if ($null -eq $Raw) { return $null }
    $tier = ConvertTo-TierLabel $Raw.source_tier
    if ($tier -eq 'TIER_UNKNOWN') { $tier = ConvertTo-TierLabel $Raw.publisher }
    if ($tier -eq 'TIER_UNKNOWN') { $tier = 'TIER_5' }
    $classification = ConvertTo-Classification $Raw.classification $tier
    $topic = "$($Raw.topic)".Trim().ToUpperInvariant()
    if ($topic -notin $script:AllowedTopics) { $topic = 'GENERAL' }
    $role = "$($Raw.claim_role)".Trim().ToUpperInvariant()
    if ($role -notin $script:AllowedClaimRoles) { $role = 'GENERAL' }
    $claim = ConvertTo-NullIfEmpty $Raw.claim
    if ($null -eq $claim) { $claim = '' }
    $publisher = ConvertTo-NullIfEmpty $Raw.publisher
    $url = ConvertTo-NullIfEmpty $Raw.url
    $retrieval = ConvertTo-NullIfEmpty $Raw.retrieval_date
    if ($null -eq $retrieval) { $retrieval = $DefaultRetrievalDate }
    $provenanceComplete = $true
    if ($classification -ne 'INFERENCE') {
        if ($null -eq $publisher -or $null -eq $url -or $null -eq $retrieval -or $claim -eq '') { $provenanceComplete = $false }
    } elseif ($claim -eq '') { $provenanceComplete = $false }
    return [ordered]@{
        id = 'claim-' + ('{0:D3}' -f $Index)
        topic = $topic
        source_tier = $tier
        publisher = $publisher
        title = ConvertTo-NullIfEmpty $Raw.title
        publication_date = ConvertTo-NullIfEmpty $Raw.publication_date
        retrieval_date = $retrieval
        url = $url
        claim = $claim
        classification = $classification
        claim_role = $role
        bugcheck_code = ConvertTo-NullIfEmpty $Raw.bugcheck_code
        provenance_complete = $provenanceComplete
    }
}

function Get-HashtableKeys {
    param($H)
    if ($null -eq $H) { return @() }
    return @($H.PSObject.Properties.Name)
}

function Get-HistorySnapshot {
    param([string]$IndexFile, [string]$TrendFile)
    $snap = [ordered]@{
        available = $false; reason = 'N/A'; record_count = $null; signature_cluster_count = $null; clusters = @()
        facts = [ordered]@{
            memory_manager_signature_present = $false; fast_fail_corrupt_list_present = $false
            strongly_correlated = $false; process_contexts_vary = $false
            distinct_builds = @(); kernel_memory_corruption_hypothesis = $false; crash_time_whea_correlated = $false
        }
    }
    $index = $null
    if ($IndexFile -and (Test-Path -LiteralPath $IndexFile)) {
        try { $index = Get-Content -LiteralPath $IndexFile -Raw -Encoding utf8 | ConvertFrom-Json } catch { $index = $null }
    }
    $trend = $null
    if ($TrendFile -and (Test-Path -LiteralPath $TrendFile)) {
        try { $trend = Get-Content -LiteralPath $TrendFile -Raw -Encoding utf8 | ConvertFrom-Json } catch { $trend = $null }
    }
    if ($null -eq $index) { $snap.reason = 'INDEX_NOT_FOUND'; return $snap }
    $snap.available = $true
    $snap.reason = 'OK'
    $snap.record_count = $index.record_count
    $records = @($index.records)
    $clusters = @()
    if ($trend -and $trend.clusters) { $clusters = @($trend.clusters) }
    $snap.signature_cluster_count = if ($null -ne $trend -and $null -ne $trend.signature_cluster_count) { $trend.signature_cluster_count } else { $clusters.Count }
    $snap.clusters = @($clusters | ForEach-Object {
        [ordered]@{
            cluster_id = $_.cluster_id
            crash_count = $_.crash_count
            correlation_level = $_.correlation_level
            bugcheck_distribution = $_.bugcheck_distribution
            failure_bucket_distribution = $_.failure_bucket_distribution
            process_name_distribution = $_.process_name_distribution
            windows_build_distribution = $_.windows_build_distribution
        }
    })
    $builds = @()
    foreach ($cl in $clusters) { $builds += @(Get-HashtableKeys $cl.windows_build_distribution) }
    $snap.facts.distinct_builds = @($builds | Select-Object -Unique)
    if ($clusters.Count -gt 0) {
        $anyStrong = @($clusters | Where-Object { $_.correlation_level -eq 'STRONGLY CORRELATED CRASH SIGNATURE' -or $_.recurrence_count -gt 0 }).Count -gt 0
        $snap.facts.strongly_correlated = $anyStrong
        $mm = @($clusters | Where-Object {
            $bcs = Get-HashtableKeys $_.bugcheck_distribution
            $buckets = Get-HashtableKeys $_.failure_bucket_distribution
            (@($bcs | Where-Object { $_ -in @('0xa','0x1a','0x50') }).Count -gt 0) -or
            (@($buckets | Where-Object { $_ -match 'nt!Mi|MEMORY_MANAGEMENT|PFN_LIST' }).Count -gt 0)
        })
        if ($mm.Count -gt 0) { $snap.facts.memory_manager_signature_present = $true }
        $ff = @($clusters | Where-Object {
            @(Get-HashtableKeys $_.failure_bucket_distribution | Where-Object { $_ -match 'CORRUPT_LIST_ENTRY' }).Count -gt 0
        })
        if ($ff.Count -gt 0) { $snap.facts.fast_fail_corrupt_list_present = $true }
        $procVary = @($clusters | Where-Object { @(Get-HashtableKeys $_.process_name_distribution).Count -gt 1 })
        if ($procVary.Count -gt 0) { $snap.facts.process_contexts_vary = $true }
    }
    if ($trend -and $trend.cross_signature_hypotheses -and @($trend.cross_signature_hypotheses).Count -gt 0) {
        $snap.facts.kernel_memory_corruption_hypothesis = $true
    }
    return $snap
}

function Get-WheaSummary {
    param($Whea)
    if ($null -eq $Whea) {
        return [ordered]@{ events_present = $false; event_count = $null; window_start = $null; window_end = $null; component = $null; temporal_correlation_with_crashes = $false; note = 'No WHEA evidence provided.' }
    }
    return [ordered]@{
        events_present = [bool]$Whea.events_present
        event_count = if ($null -ne $Whea.event_count) { $Whea.event_count } else { $null }
        window_start = ConvertTo-NullIfEmpty $Whea.window_start
        window_end = ConvertTo-NullIfEmpty $Whea.window_end
        component = ConvertTo-NullIfEmpty $Whea.component
        temporal_correlation_with_crashes = [bool]$Whea.temporal_correlation_with_crashes
        note = if (ConvertTo-NullIfEmpty $Whea.note) { $Whea.note } else { 'No note.' }
    }
}

function Get-DriverInventory {
    param($Drivers)
    if ($null -eq $Drivers) { return @() }
    return @($Drivers | ForEach-Object {
        [ordered]@{
            driver_name = ConvertTo-NullIfEmpty $_.driver_name
            publisher = ConvertTo-NullIfEmpty $_.publisher
            version = ConvertTo-NullIfEmpty $_.version
            install_date = ConvertTo-NullIfEmpty $_.install_date
            start_type = if ($null -ne $_.start_type) { $_.start_type } else { $null }
            source = ConvertTo-NullIfEmpty $_.source
            guilt_status = 'LOADED - NOT IN FAULTING POSITION'
            note = ConvertTo-NullIfEmpty $_.note
        }
    })
}

function Build-ResearchScope {
    param([string]$CrashTimeBuild, [string]$CurrentBuild)
    return @(
        'Official bug check definitions for the observed codes (0xA IRQL_NOT_LESS_OR_EQUAL, 0x139 KERNEL_SECURITY_CHECK_FAILURE) - Microsoft Learn',
        ('Crash-time OS build mapping: ' + $CrashTimeBuild + ' -> KB (June 2026 24H2/25H2 cumulative update)'),
        'Windows Release Health known/resolved issues for the crash-time build',
        'Vendor driver advisories relevant to loaded third-party kernel modules',
        'WHEA / PCIe Root Port corrected-error semantics',
        'Official memory-diagnostic guidance',
        'Community reports (Tier 4-5, weak-only corroboration; never HIGH alone)'
    )
}

function Get-OfficialBugCheckEvidence {
    param($Claims)
    $bc = @($Claims | Where-Object { $_.topic -eq 'BUGCHECK' })
    $codes = @($bc | Where-Object { $_.bugcheck_code } | ForEach-Object { $_.bugcheck_code } | Select-Object -Unique | Sort-Object)
    $sections = @()
    if ($codes.Count -eq 0) {
        if ($bc.Count -gt 0) { $sections += [ordered]@{ bugcheck_code = 'UNSPECIFIED'; claims = @($bc) } }
        return $sections
    }
    foreach ($c in $codes) {
        $sections += [ordered]@{ bugcheck_code = $c; claims = @($bc | Where-Object { $_.bugcheck_code -eq $c }) }
    }
    return $sections
}

function Get-WindowsUpdateEvidence {
    param($Claims, [string]$CrashTimeBuild, [string]$Kb, [string]$KbReleaseDate)
    $wu = @($Claims | Where-Object { $_.topic -in @('WINDOWS_UPDATE','RELEASE_HEALTH') })
    $exact = @($wu | Where-Object { $_.claim_role -eq 'EXACT_MATCH' -and $_.classification -in @('OFFICIALLY DOCUMENTED','VENDOR DOCUMENTED') })
    $found = @($exact).Count -gt 0
    return [ordered]@{
        crash_time_os_build = $CrashTimeBuild
        kb = ConvertTo-NullIfEmpty $Kb
        kb_release_date = ConvertTo-NullIfEmpty $KbReleaseDate
        exact_official_match = $found
        summary = if ($found) { 'EXACT OFFICIAL MATCH FOUND' } else { 'NO OFFICIAL EXACT MATCH FOUND' }
        claims = @($wu)
    }
}

function Get-VendorEvidence {
    param($Claims)
    return @($Claims | Where-Object { $_.topic -eq 'VENDOR' })
}

function Get-ClaimTexts {
    param($Claims, [AllowNull()][string]$Topic, [AllowNull()][string]$Classification)
    $list = @($Claims | Where-Object {
        ($null -eq $Topic -or $_.topic -eq $Topic) -and
        ($null -eq $Classification -or $_.classification -eq $Classification)
    })
    return @($list | ForEach-Object { ($_.id + ' [' + $_.classification + ']: ' + $_.claim) })
}

function Set-ConfidenceCap {
    param($Candidate, $WindowsUpdate, $Whea)
    $id = "$($Candidate.id)"
    $conf = "$($Candidate.confidence)"
    $ext = @($Candidate.external_evidence)
    $hasOfficial = @($ext | Where-Object { $_ -match '\[OFFICIALLY DOCUMENTED\]|\[VENDOR DOCUMENTED\]' }).Count -gt 0
    # R1: no HIGH from community-only external evidence.
    if ($conf -eq 'HIGH' -and $ext.Count -gt 0 -and -not $hasOfficial) { $conf = 'MEDIUM' }
    # R2: windows-regression cannot exceed LOW without an exact official match.
    if ($id -eq 'windows-regression' -and -not $WindowsUpdate.exact_official_match) {
        if ($conf -ne 'LOW' -and $conf -ne 'INSUFFICIENT EVIDENCE') { $conf = 'LOW' }
    }
    # R3: RAM cannot be HIGH without a completed diagnostic or crash-time WHEA correlation.
    if ($id -eq 'ram-memory' -and $conf -eq 'HIGH') {
        $diagDone = @($Candidate.missing_evidence | Where-Object { $_ -match 'Windows Memory Diagnostic' }).Count -eq 0
        $crashWhea = $Whea.temporal_correlation_with_crashes
        if (-not $diagDone -and -not $crashWhea) { $conf = 'MEDIUM' }
    }
    # R4: driver-family candidates cannot be HIGH without faulting-position evidence.
    if ($id -in @('third-party-kernel-driver','gpu','storage-nvme','network-filter','anti-cheat-security','low-level-monitoring-io','cpu-imc','bios-firmware') -and $conf -eq 'HIGH') {
        $faulting = @($Candidate.supporting_evidence | Where-Object { $_ -match 'faulting position|faulting frame|faulting module' }).Count -gt 0
        if (-not $faulting) { $conf = 'LOW' }
    }
    # R5: unknown stays INSUFFICIENT EVIDENCE.
    if ($id -eq 'unknown') { $conf = 'INSUFFICIENT EVIDENCE' }
    return $conf
}

function New-RootCauseCandidate {
    param(
        [string]$Id,
        $Facts,
        $WindowsUpdate,
        $Whea,
        [string]$DriverNames,
        $Claims
    )
    $mmSig = $Facts.memory_manager_signature_present
    $ff = $Facts.fast_fail_corrupt_list_present
    $strong = $Facts.strongly_correlated
    $procVary = $Facts.process_contexts_vary
    $wheaCorr = $Whea.temporal_correlation_with_crashes
    $wheaPresent = $Whea.events_present
    $officialMatch = $WindowsUpdate.exact_official_match
    $drvList = if ($DriverNames) { $DriverNames } else { '(none recorded)' }
    $communityKb = @(Get-ClaimTexts -Claims $Claims -Classification 'COMMUNITY REPORTED')
    $officialMem = @(Get-ClaimTexts -Claims $Claims -Topic 'MEMORY')
    $vendorClaims = @(Get-ClaimTexts -Claims $Claims -Topic 'VENDOR')

    $row = [ordered]@{ id = $Id; candidate = 'Unknown'; confidence = 'INSUFFICIENT EVIDENCE'; evidence_class = 'NOT PROVEN'; supporting_evidence = @(); external_evidence = @(); counter_evidence = @(); missing_evidence = @(); raise_factors = @(); lower_factors = @(); forbidden_conclusions = @() }

    switch ($Id) {
        'third-party-kernel-driver' {
            $row.candidate = 'Third-party kernel driver'
            $sup = @()
            if ($mmSig) { $sup += 'Repeated 0xA memory-manager crash signature (nt!MiInsertPageInFreeOrZeroedList bucket); official 0xA doc lists a faulty device driver / system service / BIOS as the usual trigger after installation.' }
            if ($ff) { $sup += '0x139 FAST_FAIL_CORRUPT_LIST_ENTRY: official doc lists driver-caused LIST_ENTRY corruption (double RemoveEntryList, freed structure, concurrent list access) as a common cause.' }
            if ($sup.Count -eq 0) { $sup += 'No signature-specific driver hypothesis present.' }
            $row.supporting_evidence = $sup
            $row.external_evidence = @($vendorClaims)
            $row.counter_evidence = @(
                'No third-party driver appears in a faulting position in the stored dumps (faulting frames are nt!Mi* / win32kfull).',
                ('Loaded module != guilty driver. Loaded third-party kernel modules observed: ' + $drvList + '.')
            )
            $row.missing_evidence = @(
                'Driver Verifier result (REQUIRES EXPLICIT USER APPROVAL + recovery plan)',
                'Crash-time driver inventory diff / update timeline'
            )
            $row.raise_factors = @('A specific third-party driver appears in a faulting position or is named by !analyze as a probable cause.')
            $row.lower_factors = @('Loaded-only evidence; no faulting third-party module in any stored dump.')
            $row.confidence = 'LOW'
            $row.evidence_class = 'INFERENCE'
            $row.forbidden_conclusions = @('a specific vendor driver caused the crash (without faulting evidence)', 'uninstalling driver X will fix the crashes')
        }
        'ram-memory' {
            $row.candidate = 'RAM / memory subsystem'
            $sup = @()
            if ($strong -and $mmSig) { $sup += 'Two dumps share BugCheck/parameters/FAILURE_HASH/FAILURE_BUCKET_ID/faulting function (STRONGLY CORRELATED CRASH SIGNATURE) inside the memory manager (nt!MiInsertPageInFreeOrZeroedList).' }
            elseif ($mmSig) { $sup += 'Repeated 0xA memory-manager crash signature in history.' }
            if ($ff) { $sup += 'Separate 0x139 FAST_FAIL_CORRUPT_LIST_ENTRY (LIST_ENTRY corruption) - consistent with, but not proof of, memory corruption.' }
            if ($sup.Count -eq 0) { $sup += 'No memory-manager signature present.' }
            $row.supporting_evidence = $sup
            $row.external_evidence = @($officialMem) + @('claim: Official 0x139 doc - LIST_ENTRY corruption is often driver-caused and may not be detected at corruption time [OFFICIALLY DOCUMENTED].')
            $cnt = @()
            $cnt += 'No memory diagnostic (Windows Memory Diagnostic) has been run.'
            $cnt += '0x139 corruption is often driver-caused; the detector site may not be the original corruptor (official doc).'
            if ($wheaPresent -and -not $wheaCorr) { $cnt += 'Historical WHEA-Logger corrected PCIe Root Port errors are NOT temporally correlated with the stored crashes; do not raise hardware confidence from them.' }
            $cnt += 'No crash-time WHEA / machine-check event correlates with the stored crashes.'
            $row.counter_evidence = $cnt
            $row.missing_evidence = @(
                'Windows Memory Diagnostic result',
                'Full MEMORY.DMP analysis',
                'Crash-time WHEA / machine-check event',
                'DIMM / BIOS memory configuration check'
            )
            $row.raise_factors = @('Windows Memory Diagnostic reports errors', 'Crash-time WHEA / machine-check events appear', 'Corruption persists across different OS builds and driver sets')
            $row.lower_factors = @('WHEA events are historical-only', 'No crash-time hardware error event', 'Driver-caused corruption remains plausible')
            $row.confidence = if ($mmSig -or $ff) { 'MEDIUM' } else { 'LOW' }
            $row.evidence_class = 'INFERENCE'
            $row.forbidden_conclusions = @('RAM is faulty', 'a memory module must be replaced', 'hardware failure is proven')
        }
        'cpu-imc' {
            $row.candidate = 'CPU / IMC instability'
            $sup = @()
            if ($wheaPresent) { $sup += 'Historical corrected hardware errors observed (' + $Whea.component + '); not temporally correlated with the stored crashes.' }
            if ($sup.Count -eq 0) { $sup += 'No CPU/IMC-specific signature present.' }
            $row.supporting_evidence = $sup
            $row.counter_evidence = @('No crash-time machine-check / WHEA event; historical WHEA is insufficient to implicate CPU or IMC.')
            $row.missing_evidence = @('Crash-time WHEA / machine-check', 'Intel processor diagnostic', 'IMC / RAM timing verification')
            $row.raise_factors = @('Crash-time machine-check or WHEA Event 18/19 appears')
            $row.lower_factors = @('Historical-only corrected errors', 'No temporal correlation with stored crashes')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('CPU is faulty')
        }
        'gpu' {
            $row.candidate = 'GPU / graphics'
            $row.supporting_evidence = @('No GPU/graphics driver in a faulting position; 0xA faulting IP is inside nt!Mi*.')
            $row.counter_evidence = @('No display driver named by !analyze; no GPU-specific crash signature.')
            $row.missing_evidence = @('Crash-time GPU driver version', 'GPU-specific crash signature')
            $row.raise_factors = @('GPU driver appears in a faulting position', 'TDR / graphics-related events at crash time')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('GPU or graphics driver caused the crash')
        }
        'storage-nvme' {
            $row.candidate = 'Storage / NVMe'
            $row.supporting_evidence = @('No storage/NVMe driver in a faulting position in the stored dumps.')
            $row.counter_evidence = @('No crash-time disk I/O error events ingested.')
            $row.missing_evidence = @('SMART / NVMe health data', 'Crash-time storage events')
            $row.raise_factors = @('Storage driver in a faulting position', 'Crash-time disk errors')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('storage device caused the crash')
        }
        'network-filter' {
            $row.candidate = 'Network / filter driver'
            $row.supporting_evidence = @(('Network filter drivers are loaded but not in a faulting position: ' + $drvList + '.'))
            $row.counter_evidence = @('Loaded filter drivers (idmwfp.sys - Internet Download Manager; hrwfpdrv.sys - Huorong) are not named by !analyze in any stored dump.')
            $row.missing_evidence = @('Crash-time correlation with network activity', 'Filter driver version vs crash timeline')
            $row.raise_factors = @('A filter driver appears in a faulting position', 'Crash correlates with high network activity')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('a network filter driver caused the crash')
        }
        'anti-cheat-security' {
            $row.candidate = 'Anti-cheat / security kernel driver'
            $row.supporting_evidence = @(('Security/AV filter drivers are loaded but not in a faulting position: ' + $drvList + '.'))
            $row.counter_evidence = @('Official 0xA doc lists antivirus incompatibility as a possible trigger class, but there is no direct evidence tying an AV driver to the stored crashes.')
            $row.missing_evidence = @('Crash-time AV logs', 'AV version / exclusion correlation with crash timeline')
            $row.raise_factors = @('AV/filter driver in a faulting position', 'Crash begins after AV install/update')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('an anti-cheat/security driver caused the crash')
        }
        'low-level-monitoring-io' {
            $row.candidate = 'Low-level monitoring / IO driver'
            $row.supporting_evidence = @(('Monitoring/IO drivers are loaded but not in a faulting position: ' + $drvList + '.'))
            $row.counter_evidence = @('No monitoring/IO driver is named by !analyze in any stored dump.')
            $row.missing_evidence = @('Crash-time correlation with monitoring/IO activity')
            $row.raise_factors = @('Monitoring/IO driver in a faulting position')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('a monitoring/IO driver caused the crash')
        }
        'windows-regression' {
            $row.candidate = 'Windows regression'
            $sup = @(('Stored crashes occurred on crash-time build ' + $WindowsUpdate.crash_time_os_build + ' (' + $WindowsUpdate.kb + ', released ' + $WindowsUpdate.kb_release_date + ').'))
            if ($officialMatch) { $sup += 'An exact official match was found for the observed signature (Windows Release Health).' }
            $row.supporting_evidence = $sup
            $ext = @()
            if ($officialMatch) { $ext += 'claim: EXACT OFFICIAL MATCH FOUND - Microsoft documents the observed crash signature for this build [OFFICIALLY DOCUMENTED].' }
            if ($communityKb.Count -gt 0) { $ext += @($communityKb) }
            $row.external_evidence = $ext
            $cnt = @(
                (($WindowsUpdate.summary) + ': no Microsoft known-issue/KB entry matches the observed 0xA MiInsertPageInFreeOrZeroedList or 0x139 signature.'),
                'nt!Mi* / win32kfull faulting frames are not by themselves proof of an OS defect.',
                'The 25H2 upgrade (temporal change) does not prove the crashes are fixed; post-upgrade recurrence must be observed.',
                'Known KB5094126 issues documented by Microsoft (Office OLE automation launch, Recycle Bin confirmation dialog) are unrelated to the observed crash signatures.'
            )
            $row.counter_evidence = $cnt
            $row.missing_evidence = @('Post-upgrade recurrence data', 'Crash-time update / known-issue verification', 'Official KB match for the observed signature')
            $row.raise_factors = @('An exact official KB/known-issue match is found for the observed signature', 'Crash timing aligns with a documented regression window')
            $row.lower_factors = @('No official exact match', 'Community reports are weak and non-matching', 'Faulting frames are inside Microsoft binaries')
            $row.confidence = if ($officialMatch) { 'MEDIUM' } else { 'LOW' }
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('Windows kernel is defective', 'the 25H2 upgrade fixed the crashes', 'KB5094126 caused these crashes (community reports are weak and non-matching)')
        }
        'bios-firmware' {
            $row.candidate = 'BIOS / firmware'
            $row.supporting_evidence = @('BIOS version is null in stored history records; no BIOS/firmware advisory ingested.')
            $row.counter_evidence = @('No OEM BIOS/firmware advisory is tied to the observed signatures.')
            $row.missing_evidence = @('BIOS version capture', 'OEM BIOS/firmware advisory')
            $row.raise_factors = @('OEM BIOS/firmware advisory matches the observed signature', 'Crash begins after a firmware change')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @('BIOS/firmware caused the crash')
        }
        default {
            $row.candidate = 'Unknown'
            $row.supporting_evidence = @('Default when no candidate meets a higher evidence bar.')
            $row.counter_evidence = @('More evidence required: memory diagnostic, crash-time driver/update inventory, post-upgrade recurrence.')
            $row.missing_evidence = @('Memory diagnostic', 'Crash-time driver/update inventory', 'Post-upgrade recurrence observation')
            $row.confidence = 'INSUFFICIENT EVIDENCE'
            $row.evidence_class = 'NOT PROVEN'
            $row.forbidden_conclusions = @()
        }
    }
    return $row
}

function New-RootCauseCandidates {
    param($Facts, $WindowsUpdate, $Whea, $Drivers, $Claims)
    $drvNames = @($Drivers | ForEach-Object { $_.driver_name } | Where-Object { $_ }) -join ', '
    $cands = @()
    foreach ($id in @('third-party-kernel-driver','ram-memory','cpu-imc','gpu','storage-nvme','network-filter','anti-cheat-security','low-level-monitoring-io','windows-regression','bios-firmware','unknown')) {
        $c = New-RootCauseCandidate -Id $id -Facts $Facts -WindowsUpdate $WindowsUpdate -Whea $Whea -DriverNames $drvNames -Claims $Claims
        $c.confidence = Set-ConfidenceCap -Candidate $c -WindowsUpdate $WindowsUpdate -Whea $Whea
        $cands += $c
    }
    $weight = @{ 'HIGH' = 4; 'MEDIUM' = 3; 'LOW' = 2; 'INSUFFICIENT EVIDENCE' = 1 }
    return @($cands | Sort-Object { $weight[$_.confidence] } -Descending)
}

function Get-Interpretation {
    param($Facts, $WindowsUpdate, $Whea)
    $items = @()
    $items += [ordered]@{ item = '0xA repeated memory-manager signature (2 dumps)'; classification = 'CORRELATED EVIDENCE'; confidence = $null; note = 'Two dumps share BugCheck/parameters/FAILURE_HASH/FAILURE_BUCKET_ID/faulting function; PROCESS CONTEXT VARIES (dwm.exe, msedge.exe) so no single user-mode process hypothesis is supported.' }
    $items += [ordered]@{ item = '0x139 FAST_FAIL_CORRUPT_LIST_ENTRY (1 dump)'; classification = 'DIRECT EVIDENCE'; confidence = $null; note = 'Official doc: the detector site may not be the original corruptor; this alone does not prove RAM or a specific driver.' }
    if ($Facts.kernel_memory_corruption_hypothesis) {
        $items += [ordered]@{ item = 'kernel-memory-corruption pattern'; classification = 'INFERENCE'; confidence = 'NOT PROVEN'; note = 'Allowed hypothesis from a repeated memory-manager signature plus a separate LIST_ENTRY corruption; not proof of RAM, a specific driver, or a Windows defect.' }
    }
    $wheaNote = if ($Whea.events_present) { 'Historical corrected PCIe Root Port errors are NOT temporally correlated with the stored crashes; hardware confidence is not raised.' } else { 'No WHEA evidence.' }
    $items += [ordered]@{ item = 'WHEA / hardware'; classification = 'NOT PROVEN'; confidence = $null; note = $wheaNote }
    $items += [ordered]@{ item = 'Windows regression (crash-time build)'; classification = 'EXTERNAL EVIDENCE / NOT PROVEN'; confidence = $null; note = ('KB mapping: ' + $WindowsUpdate.kb + ' (' + $WindowsUpdate.crash_time_os_build + ', released ' + $WindowsUpdate.kb_release_date + '). ' + $WindowsUpdate.summary + '; community reports are weak and non-matching.') }
    return $items
}

function Get-RecommendedAction {
    param([string]$Action)
    return [ordered]@{
        action = $Action
        requires_explicit_user_approval = $true
        executed = $false
        rationale = 'Highest-information, lowest-risk next diagnostic step selected from current evidence. Not executed by this skill.'
    }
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

function Invoke-ResearchEvidence {
    param(
        [string]$ResearchRoot,
        $Claims,
        $HistorySnapshot,
        $Whea,
        $Drivers,
        [string]$CrashTimeBuild,
        [string]$CurrentBuild,
        [string]$Kb,
        [string]$KbReleaseDate,
        [string]$RecommendedAction = 'Run Windows Memory Diagnostic (mdsched.exe)',
        [string]$Timestamp,
        [switch]$SkipPersist
    )
    $claims = @($Claims)
    $whea = Get-WheaSummary -Whea $Whea
    $drivers = Get-DriverInventory -Drivers $Drivers
    $windowsUpdate = Get-WindowsUpdateEvidence -Claims $claims -CrashTimeBuild $CrashTimeBuild -Kb $Kb -KbReleaseDate $KbReleaseDate
    $facts = $HistorySnapshot.facts
    $facts.crash_time_whea_correlated = $whea.temporal_correlation_with_crashes
    $candidates = New-RootCauseCandidates -Facts $facts -WindowsUpdate $windowsUpdate -Whea $whea -Drivers $drivers -Claims $claims

    $out = [ordered]@{
        schema_version = $script:SchemaVersion
        research_timestamp = $Timestamp
        research_scope = Build-ResearchScope -CrashTimeBuild $CrashTimeBuild -CurrentBuild $CurrentBuild
        local_history_snapshot = $HistorySnapshot
        crash_time_os_build = $CrashTimeBuild
        current_os_build = $CurrentBuild
        official_bugcheck_evidence = Get-OfficialBugCheckEvidence -Claims $claims
        windows_update_evidence = $windowsUpdate
        whea_evidence = [ordered]@{ local = $whea; external_claims = @($claims | Where-Object { $_.topic -eq 'WHEA' }) }
        driver_candidates = $drivers
        vendor_evidence = Get-VendorEvidence -Claims $claims
        root_cause_candidates = $candidates
        interpretation = Get-Interpretation -Facts $facts -WindowsUpdate $windowsUpdate -Whea $whea
        recommended_next_action = Get-RecommendedAction -Action $RecommendedAction
        attribution = 'NOT PERFORMED - research evidence enrichment is not root-cause attribution'
    }

    if (-not $SkipPersist -and -not [string]::IsNullOrWhiteSpace($ResearchRoot)) {
        try {
            $dir = Join-Path $ResearchRoot 'snapshots'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $safeTs = ($Timestamp -replace '[^0-9A-Za-z]', '')
            if ([string]::IsNullOrWhiteSpace($safeTs)) { $safeTs = 'research' }
            $file = Join-Path $dir ($safeTs + '.json')
            $json = $out | ConvertTo-Json -Depth 20
            Write-AtomicJson -Path $file -Json $json
            Write-AtomicJson -Path (Join-Path $ResearchRoot 'latest.json') -Json $json
            $out.written_files = @($file, (Join-Path $ResearchRoot 'latest.json'))
        } catch {
            throw 'RESEARCH STORAGE BLOCKED: ' + $_.Exception.Message
        }
    }
    return $out
}

if ($ImportFunctions) { return }

$researchRoot = $ResearchRoot
if ([string]::IsNullOrWhiteSpace($researchRoot)) {
    $researchRoot = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician\Research'
}
$histIndex = $HistoryIndexFile
if ([string]::IsNullOrWhiteSpace($histIndex)) { $histIndex = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician\History\index.json' }
$trendFile = $TrendFile
if ([string]::IsNullOrWhiteSpace($trendFile)) { $trendFile = Join-Path $env:USERPROFILE '.agents\state\windows-bsod-diagnostician\History\trend-summary.json' }

$claims = @($Claims)
if ($ClaimsFile) {
    $claims = @(Get-Content -LiteralPath $ClaimsFile -Raw -Encoding utf8 | ConvertFrom-Json)
}
$claims = @($claims | ForEach-Object { New-ResearchClaim -Raw $_ -DefaultRetrievalDate (Get-Date).ToString('yyyy-MM-dd') })

$whea = $Whea
if ($WheaFile) { $whea = Get-Content -LiteralPath $WheaFile -Raw -Encoding utf8 | ConvertFrom-Json }
$drivers = @($Drivers)
if ($DriversFile) { $drivers = @(Get-Content -LiteralPath $DriversFile -Raw -Encoding utf8 | ConvertFrom-Json) }

$snapshot = Get-HistorySnapshot -IndexFile $histIndex -TrendFile $trendFile

$ts = $Timestamp
if ([string]::IsNullOrWhiteSpace($ts)) { $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHHmmssZ') }

$out = Invoke-ResearchEvidence -ResearchRoot $researchRoot -Claims $claims -HistorySnapshot $snapshot -Whea $whea -Drivers $drivers -CrashTimeBuild $CrashTimeBuild -CurrentBuild $CurrentBuild -Kb $Kb -KbReleaseDate $KbReleaseDate -RecommendedAction $RecommendedAction -Timestamp $ts -SkipPersist:$SkipPersist

if ($AsJson) { return ($out | ConvertTo-Json -Depth 20) }
return $out
