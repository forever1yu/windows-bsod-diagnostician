<#
.SYNOPSIS
  Minimal Elevated Evidence Collector (Phase 3B1).

  PURPOSE (only):
    protected BSOD evidence -> READ -> COPY -> user-owned staging -> audit result -> exit.

  It does NOT analyze dumps, does NOT invoke a debugger, does NOT repair Windows,
  does NOT stay elevated, and does NOT elevate itself.

  Elevation is decided by the CALLER (future Phase 3B2, user-approved UAC only).
  If this process is not elevated, it returns COLLECTOR_STATUS: NEEDS_ELEVATION and
  makes no copy attempt. There is no self-elevation mechanism in this script.

  STRICT SOURCE ALLOWLIST (Phase 3B1):
    A. C:\Windows\Minidump\<name>.dmp   (class Minidump)
    B. C:\Windows\MEMORY.DMP            (class MemoryDump, if present)
  Additional evidence classes are deliberately not enabled in this phase.

  DESTINATION POLICY:
    Caller supplies -StagingRoot (e.g. %LOCALAPPDATA%\BSOD-Diagnostician).
    Collector writes only: <StagingRoot>\Dumps\<original filename> (or a
    collision-safe variant). Destination must not be under C:\Windows,
    Program Files, ProgramData, the Skill directory, UNC or device paths.
#>
[CmdletBinding()]
param(
    [string]$SourcePath,
    [string]$StagingRoot,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

function Test-IsElevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-SourceAllowlist {
    param([string]$Path)
    $r = @{ Allowed = $false; Class = $null; Reason = $null; ResolvedPath = $null }
    if ([string]::IsNullOrWhiteSpace($Path)) { $r.Reason = 'EMPTY'; return $r }
    if ($Path -match '[*?\[\]]') { $r.Reason = 'WILDCARD'; return $r }
    if ($Path -match '[\x00-\x1f]') { $r.Reason = 'CONTROL_CHARS'; return $r }
    if ($Path -match '/') { $r.Reason = 'ALT_SEPARATOR'; return $r }
    if (-not [System.IO.Path]::IsPathRooted($Path)) { $r.Reason = 'NOT_ABSOLUTE'; return $r }
    if ($Path -match '^\\\\') { $r.Reason = 'UNC_OR_DEVICE'; return $r }
    if ($Path -match '\\\.\\') { $r.Reason = 'DEVICE_PATH'; return $r }
    $full = [System.IO.Path]::GetFullPath($Path)
    $mem = [System.IO.Path]::GetFullPath('C:\Windows\MEMORY.DMP')
    if ($full -ieq $mem) { $r.Allowed = $true; $r.Class = 'MemoryDump'; $r.ResolvedPath = $full; return $r }
    $md = [System.IO.Path]::GetFullPath('C:\Windows\Minidump')
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if ($null -ne $dir -and $dir -ieq $md -and [System.IO.Path]::GetExtension($full) -ieq '.dmp') {
        $r.Allowed = $true; $r.Class = 'Minidump'; $r.ResolvedPath = $full; return $r
    }
    $r.Reason = 'NOT_ALLOWLISTED'
    return $r
}

function Test-DestinationRoot {
    param([string]$Root, [string]$SkillRoot)
    $r = @{ Allowed = $false; Reason = $null; ResolvedRoot = $null }
    if ([string]::IsNullOrWhiteSpace($Root)) { $r.Reason = 'EMPTY'; return $r }
    if ($Root -match '/') { $r.Reason = 'ALT_SEPARATOR'; return $r }
    if (-not [System.IO.Path]::IsPathRooted($Root)) { $r.Reason = 'NOT_ABSOLUTE'; return $r }
    if ($Root -match '^\\\\') { $r.Reason = 'UNC_OR_DEVICE'; return $r }
    $full = [System.IO.Path]::GetFullPath($Root)
    $forbidden = @('C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData')
    foreach ($b in $forbidden) {
        $bf = [System.IO.Path]::GetFullPath($b)
        if ($full -ieq $bf -or $full.StartsWith($bf + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $r.Reason = 'FORBIDDEN_ROOT'; return $r
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($SkillRoot)) {
        $sf = [System.IO.Path]::GetFullPath($SkillRoot)
        if ($full -ieq $sf -or $full.StartsWith($sf + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $r.Reason = 'SKILL_DIR'; return $r
        }
    }
    $r.Allowed = $true
    $r.ResolvedRoot = $full
    return $r
}

function Get-FileHashSha256 {
    param([string]$Path)
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $h = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($h) -replace '-', '').ToLowerInvariant()
        } finally { $fs.Close() }
    } catch { return $null }
}

function Copy-Evidence {
    param([string]$Source, [string]$StagingRoot, [string]$SkillRoot)
    $dr = Test-DestinationRoot -Root $StagingRoot -SkillRoot $SkillRoot
    if (-not $dr.Allowed) {
        return [ordered]@{
            COLLECTOR_STATUS = 'DESTINATION_REJECTED'; ELEVATED = (Test-IsElevated)
            SOURCE_PATH = $Source; SOURCE_CLASS = $null; SOURCE_SIZE = $null; SOURCE_SHA256 = $null
            DESTINATION_PATH = $null; DESTINATION_SIZE = $null; DESTINATION_SHA256 = $null
            COPY_STATUS = 'NOT_ATTEMPTED'; VERIFY_STATUS = 'NOT_ATTEMPTED'; ERROR = $dr.Reason
        }
    }
    $srcSize = (Get-Item -LiteralPath $Source -Force).Length
    $srcHash = Get-FileHashSha256 -Path $Source
    $destDir = Join-Path $dr.ResolvedRoot 'Dumps'
    try { New-Item -ItemType Directory -Path $destDir -Force | Out-Null } catch {
        return [ordered]@{ COLLECTOR_STATUS = 'COPY_FAILED'; ELEVATED = (Test-IsElevated); SOURCE_PATH = $Source; SOURCE_CLASS = $null; SOURCE_SIZE = $srcSize; SOURCE_SHA256 = $srcHash; DESTINATION_PATH = $destDir; DESTINATION_SIZE = $null; DESTINATION_SHA256 = $null; COPY_STATUS = 'COPY_FAILED'; VERIFY_STATUS = 'NOT_ATTEMPTED'; ERROR = 'DEST_DIR_CREATE_FAILED' }
    }
    $name = [System.IO.Path]::GetFileName($Source)
    $dest = Join-Path $destDir $name
    $destPath = $dest
    $destSize = $null
    $destHash = $null
    $status = 'SUCCESS'
    $copyStatus = 'SUCCESS'
    $verify = 'NOT_ATTEMPTED'
    $err = $null

    if (Test-Path -LiteralPath $dest) {
        $dSize = (Get-Item -LiteralPath $dest -Force).Length
        $dHash = Get-FileHashSha256 -Path $dest
        if ($dSize -eq $srcSize -and $null -ne $dHash -and $dHash -eq $srcHash) {
            $status = 'ALREADY_COLLECTED_IDENTICAL'; $copyStatus = 'ALREADY_COLLECTED_IDENTICAL'
            $destSize = $dSize; $destHash = $dHash; $verify = 'PASS'
        } else {
            $suffix = if ($srcHash) { $srcHash.Substring(0, 8) } else { [guid]::NewGuid().ToString('N').Substring(0, 8) }
            $newName = [System.IO.Path]::GetFileNameWithoutExtension($name) + '_' + $suffix + [System.IO.Path]::GetExtension($name)
            $dest = Join-Path $destDir $newName
            $destPath = $dest
            if (Test-Path -LiteralPath $dest) {
                $d2Size = (Get-Item -LiteralPath $dest -Force).Length
                $d2Hash = Get-FileHashSha256 -Path $dest
                if ($d2Size -eq $srcSize -and $null -ne $d2Hash -and $d2Hash -eq $srcHash) {
                    $status = 'ALREADY_COLLECTED_IDENTICAL'; $copyStatus = 'ALREADY_COLLECTED_IDENTICAL'
                    $destSize = $d2Size; $destHash = $d2Hash; $verify = 'PASS'
                } else {
                    $status = 'COPY_FAILED'; $copyStatus = 'COPY_FAILED'; $err = 'DESTINATION_CONFLICT'
                }
            } else {
                try { Copy-Item -LiteralPath $Source -Destination $dest } catch { $status = 'COPY_FAILED'; $copyStatus = 'COPY_FAILED'; $err = $_.Exception.Message }
            }
        }
    } else {
        try { Copy-Item -LiteralPath $Source -Destination $dest } catch { $status = 'COPY_FAILED'; $copyStatus = 'COPY_FAILED'; $err = $_.Exception.Message }
    }

    if ($copyStatus -eq 'SUCCESS') {
        $destSize = (Get-Item -LiteralPath $dest -Force).Length
        $destHash = Get-FileHashSha256 -Path $dest
        if ($destSize -eq $srcSize -and $null -ne $destHash -and $destHash -eq $srcHash) {
            $verify = 'PASS'; $status = 'SUCCESS'
        } else {
            $verify = 'FAILED'; $status = 'VERIFY_FAILED'
        }
    }

    return [ordered]@{
        COLLECTOR_STATUS = $status
        ELEVATED = (Test-IsElevated)
        SOURCE_PATH = $Source
        SOURCE_CLASS = $null
        SOURCE_SIZE = $srcSize
        SOURCE_SHA256 = $srcHash
        DESTINATION_PATH = $destPath
        DESTINATION_SIZE = $destSize
        DESTINATION_SHA256 = $destHash
        COPY_STATUS = $copyStatus
        VERIFY_STATUS = $verify
        ERROR = $err
    }
}

if ($ImportFunctions) { return }

$isElevated = Test-IsElevated
$result = [ordered]@{
    COLLECTOR_STATUS = 'UNKNOWN'; ELEVATED = $isElevated
    SOURCE_PATH = $SourcePath; SOURCE_CLASS = $null; SOURCE_SIZE = $null; SOURCE_SHA256 = $null
    DESTINATION_PATH = $null; DESTINATION_SIZE = $null; DESTINATION_SHA256 = $null
    COPY_STATUS = 'NOT_ATTEMPTED'; VERIFY_STATUS = 'NOT_ATTEMPTED'; ERROR = $null
}

if (-not $isElevated) {
    $result.COLLECTOR_STATUS = 'NEEDS_ELEVATION'
    $result.ERROR = 'NOT_ELEVATED'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}
if ([string]::IsNullOrWhiteSpace($SourcePath)) {
    $result.COLLECTOR_STATUS = 'SOURCE_NOT_FOUND'
    $result.ERROR = 'SOURCE_PATH_REQUIRED'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}
if ([string]::IsNullOrWhiteSpace($StagingRoot)) {
    $result.COLLECTOR_STATUS = 'DESTINATION_REJECTED'
    $result.ERROR = 'STAGING_ROOT_REQUIRED'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

$al = Test-SourceAllowlist -Path $SourcePath
if (-not $al.Allowed) {
    $result.COLLECTOR_STATUS = 'SOURCE_REJECTED_NOT_ALLOWLISTED'
    $result.SOURCE_CLASS = $al.Class
    $result.ERROR = $al.Reason
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}
if (-not (Test-Path -LiteralPath $al.ResolvedPath)) {
    $result.COLLECTOR_STATUS = 'SOURCE_NOT_FOUND'
    $result.SOURCE_CLASS = $al.Class
    $result.ERROR = 'FILE_NOT_FOUND'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}
try {
    $item = Get-Item -LiteralPath $al.ResolvedPath -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        $result.COLLECTOR_STATUS = 'SOURCE_REJECTED_NOT_ALLOWLISTED'
        $result.SOURCE_CLASS = $al.Class
        $result.ERROR = 'REPARSE_POINT'
        if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
        return $result
    }
} catch {
    $result.COLLECTOR_STATUS = 'SOURCE_REJECTED_NOT_ALLOWLISTED'
    $result.ERROR = 'ITEM_INSPECT_FAILED'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

$skillRoot = Split-Path -Parent $PSScriptRoot
$dr = Test-DestinationRoot -Root $StagingRoot -SkillRoot $skillRoot
if (-not $dr.Allowed) {
    $result.COLLECTOR_STATUS = 'DESTINATION_REJECTED'
    $result.ERROR = $dr.Reason
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

$result = Copy-Evidence -Source $al.ResolvedPath -StagingRoot $dr.ResolvedRoot -SkillRoot $skillRoot
$result.SOURCE_CLASS = $al.Class
if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
return $result
