<#
.SYNOPSIS
  HOST-side helper: locate the installed WinDbg/cdb and (optionally) run a deterministic
  dump analysis, capturing machine-readable text output. Designed to run on the real Host
  user session. Must NOT assume it can run from the Codex sandbox.

.STATUS
  HOST INSTALLED != SANDBOX INVOCABLE. A CreateProcess ACCESS_DENIED for a packaged
  WindowsApps debugger is reported as SANDBOX INVOCATION: BLOCKED (never NOT INSTALLED).
#>
[CmdletBinding()]
param(
    [string]$DumpPath,
    [string]$OutputDir,
    [switch]$DetectOnly,
    [switch]$ProbeLaunch,
    [string]$ForceDebuggerPath,
    [int]$TimeoutSeconds = 300,
    [switch]$AsJson,
    [switch]$ImportFunctions
)

# ---------- helpers ----------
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

function Get-DumpReadStatus {
    param([string]$DumpPath)
    if ([string]::IsNullOrWhiteSpace($DumpPath)) { return @{ Readable = $false; Reason = 'NOT_FOUND'; NeedsElevation = $false } }
$exists = $false
try { $exists = Test-Path -LiteralPath $DumpPath -ErrorAction Stop } catch [System.UnauthorizedAccessException] { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } } catch [System.ComponentModel.Win32Exception] { if ($_.Exception.NativeErrorCode -eq 5) { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } } } catch {}
if (-not $exists) { return @{ Readable = $false; Reason = 'NOT_FOUND'; NeedsElevation = $false } }
    try {
        $fs = [System.IO.File]::OpenRead($DumpPath)
        try { $buf = New-Object byte[] 1; $null = $fs.Read($buf, 0, 1) } finally { $fs.Close() }
        return @{ Readable = $true; Reason = 'OK'; NeedsElevation = $false }
    } catch [System.UnauthorizedAccessException] {
        return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true }
    } catch [System.ComponentModel.Win32Exception] {
        $code = $_.Exception.NativeErrorCode
        if ($code -eq 5) { return @{ Readable = $false; Reason = 'ACCESS_DENIED'; NeedsElevation = $true } }
        return @{ Readable = $false; Reason = ('WIN32_' + $code); NeedsElevation = $false }
    } catch {
        return @{ Readable = $false; Reason = 'ERROR'; NeedsElevation = $false; Detail = $_.Exception.Message }
    }
}

# ---------- detection ----------
function Find-CdbPath {
    # Deterministic detection order (no hard-coded version):
    # 1. cdbX64.exe execution alias
    # 2. registered Microsoft.WinDbg package metadata (Get-AppxPackage, current user)
    # 3. amd64\cdb.exe under the discovered package InstallLocation
    # 4. running-process evidence (DbgX.Shell/WinDbg/cdb) -> derive package root -> amd64\cdb.exe
    # 5. classic Debugging Tools for Windows locations
    $result = @{ DebuggerFound = $false; Path = $null; Method = $null; PackageFullName = $null; PackageInstallLocation = $null; Notes = @() }

    # 1. execution alias
    try {
        $aliasCmd = Get-Command 'cdbX64.exe' -ErrorAction SilentlyContinue
        if ($aliasCmd -and $aliasCmd.Source) {
            try { if (Test-Path -LiteralPath $aliasCmd.Source) { $result.Path = $aliasCmd.Source; $result.Method = 'ALIAS'; $result.DebuggerFound = $true; return $result } } catch {}
        }
    } catch {}

    # 2+3. registered package metadata
    try {
        $pkg = Get-AppxPackage -Name 'Microsoft.WinDbg' -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $pkg) { try { $pkg = Get-AppxPackage -Name 'Microsoft.WinDbg' -AllUsers -ErrorAction SilentlyContinue | Select-Object -First 1 } catch {} }
        if ($pkg) {
            $result.PackageFullName = $pkg.PackageFullName
            $result.PackageInstallLocation = $pkg.InstallLocation
            $cand = Join-Path $pkg.InstallLocation 'amd64\cdb.exe'
            if (Test-Path -LiteralPath $cand) { $result.Path = $cand; $result.Method = 'PACKAGE'; $result.DebuggerFound = $true; return $result }
        }
    } catch { $result.Notes += 'Package detection failed: ' + $_.Exception.Message }

    # 4. running-process evidence (works even when package registration is not visible to the caller)
    try {
        $proc = Get-Process -Name 'DbgX.Shell','WinDbg','WinDbgX','cdb','cdbX64' -ErrorAction SilentlyContinue |
                Where-Object { $_.Path } | Select-Object -First 1
        if ($proc -and $proc.Path) {
            $packageRoot = Split-Path -Parent $proc.Path
            $cand = Join-Path $packageRoot 'amd64\cdb.exe'
            if (Test-Path -LiteralPath $cand) {
                $result.Path = $cand
                $result.Method = 'PROCESS_DERIVED'
                $result.PackageInstallLocation = $packageRoot
                $result.DebuggerFound = $true
                return $result
            }
        }
    } catch {}

    # 5. classic Debugging Tools for Windows
    $classic = @(
        'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
        'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe',
        'C:\Program Files (x86)\Debugging Tools for Windows (x64)\cdb.exe'
    )
    foreach ($c in $classic) {
        if (Test-Path -LiteralPath $c) { $result.Path = $c; $result.Method = 'CLASSIC'; $result.DebuggerFound = $true; return $result }
    }

    return $result
}

function Receive-ProcessOutput {
    param([System.Diagnostics.Process]$Process, [int]$TimeoutMilliseconds)
    # Drain both pipes concurrently; synchronous reads can block before timeout handling.
    $stdoutTask = $Process.StandardOutput.ReadToEndAsync()
    $stderrTask = $Process.StandardError.ReadToEndAsync()
    try {
        $timedOut = -not $Process.WaitForExit($TimeoutMilliseconds)
        if ($timedOut) {
            try { $Process.Kill($true) } catch { try { $Process.Kill() } catch {} }
            try { $null = $Process.WaitForExit(2000) } catch {}
        }
        # Descendant processes can retain pipe handles, so draining is also bounded.
        try { $null = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($stdoutTask, $stderrTask), 2000) } catch {}
        $stdout = if ($stdoutTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $stdoutTask.Result } else { '' }
        $stderr = if ($stderrTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $stderrTask.Result } else { '' }
        $exitCode = if (-not $timedOut -and $Process.HasExited) { $Process.ExitCode } else { $null }
        return @{ TimedOut = $timedOut; ExitCode = $exitCode; StdOut = $stdout; StdErr = $stderr }
    } finally {
        $Process.Dispose()
    }
}

function Test-DebuggerLaunch {
    param([string]$CdbPath)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $CdbPath
    $psi.Arguments = '-version'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        $null = $p.Start()
    } catch [System.ComponentModel.Win32Exception] {
        $code = $_.Exception.NativeErrorCode
        return @{ LaunchOk = $false; ErrorKind = if ($code -eq 5) { 'CREATE_PROCESS_ACCESS_DENIED' } elseif ($code -eq 2) { 'FILE_NOT_FOUND' } else { 'LAUNCH_ERROR' }; NativeErrorCode = $code; Message = $_.Exception.Message }
    } catch {
        return @{ LaunchOk = $false; ErrorKind = 'LAUNCH_ERROR'; NativeErrorCode = 0; Message = $_.Exception.Message }
    }
    $output = Receive-ProcessOutput -Process $p -TimeoutMilliseconds 20000
    $so = $output.StdOut
    $se = $output.StdErr
    if ($output.TimedOut) {
        return @{ LaunchOk = $true; TimedOut = $true; ExitCode = $null; StdOut = $so; StdErr = $se; ErrorKind = 'TIMEOUT' }
    }
    return @{ LaunchOk = $true; TimedOut = $false; ExitCode = $output.ExitCode; StdOut = $so; StdErr = $se; ErrorKind = 'OK' }
}

function Invoke-CdbAnalysis {
    param([string]$CdbPath, [string]$DumpPath, [string]$OutDir, [int]$TimeoutSec)
    $dumpBase = [System.IO.Path]::GetFileNameWithoutExtension($DumpPath)
    $logPath = Join-Path $OutDir ('analysis_' + $dumpBase + '.txt')

    # dump accessibility gate (no elevation here)
    $acc = Get-DumpReadStatus -DumpPath $DumpPath
    if (-not $acc.Readable) {
        return @{
            DEBUGGER_FOUND = $true; DEBUGGER_PATH = $CdbPath; DUMP_PATH = $DumpPath;
            DUMP_ACCESS = if ($acc.NeedsElevation) { 'NEEDS ELEVATION' } else { $acc.Reason };
            EXIT_CODE = $null; OUTPUT_PATH = $logPath; SYMBOL_STATUS = 'N/A'; ANALYSIS_STATUS = 'NOT_ATTEMPTED';
            SANDBOX_INVOCATION = 'N/A'; ERROR = $acc.Reason
        }
    }

    # deterministic symbol path when not already configured
    if (-not $env:_NT_SYMBOL_PATH) {
        $env:_NT_SYMBOL_PATH = 'srv*' + (Join-Path $OutDir 'Symbols') + '*https://msdl.microsoft.com/download/symbols'
    }

    $commands = '.symfix; .reload; !analyze -v; lm t n; q'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $CdbPath
    $psi.Arguments = '-z "' + $DumpPath + '" -c "' + $commands + '" -logo "' + $logPath + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi

    try { $null = $p.Start() }
    catch [System.ComponentModel.Win32Exception] {
        $code = $_.Exception.NativeErrorCode
        $kind = if ($code -eq 5) { 'CREATE_PROCESS_ACCESS_DENIED' } elseif ($code -eq 2) { 'FILE_NOT_FOUND' } else { 'LAUNCH_ERROR' }
        return @{
            DEBUGGER_FOUND = $true; DEBUGGER_PATH = $CdbPath; DUMP_PATH = $DumpPath; DUMP_ACCESS = 'OK';
            EXIT_CODE = $null; OUTPUT_PATH = $logPath; SYMBOL_STATUS = 'N/A'; ANALYSIS_STATUS = 'LAUNCH_FAILED';
            SANDBOX_INVOCATION = if ($kind -eq 'CREATE_PROCESS_ACCESS_DENIED') { 'BLOCKED' } else { 'N/A' };
            ERROR = $kind
        }
    } catch {
        return @{ DEBUGGER_FOUND = $true; DEBUGGER_PATH = $CdbPath; DUMP_PATH = $DumpPath; DUMP_ACCESS = 'OK';
                  EXIT_CODE = $null; OUTPUT_PATH = $logPath; SYMBOL_STATUS = 'N/A'; ANALYSIS_STATUS = 'LAUNCH_FAILED';
                  SANDBOX_INVOCATION = 'N/A'; ERROR = 'LAUNCH_ERROR: ' + $_.Exception.Message }
    }

    $output = Receive-ProcessOutput -Process $p -TimeoutMilliseconds ($TimeoutSec * 1000)
    $so = $output.StdOut
    $se = $output.StdErr
    if ($output.TimedOut) {
        return @{ DEBUGGER_FOUND = $true; DEBUGGER_PATH = $CdbPath; DUMP_PATH = $DumpPath; DUMP_ACCESS = 'OK';
                  EXIT_CODE = $null; OUTPUT_PATH = $logPath; SYMBOL_STATUS = 'UNKNOWN'; ANALYSIS_STATUS = 'TIMEOUT';
                  SANDBOX_INVOCATION = 'N/A'; ERROR = 'TIMEOUT' }
    }

    # ensure an output artifact exists on disk
    $combined = ($so + "`n" + $se)
    if (-not (Test-Path -LiteralPath $logPath)) {
        try { Set-Content -LiteralPath $logPath -Value $combined -Encoding utf8 } catch {}
    } elseif ($combined.Length -gt 0 -and (Get-Item -LiteralPath $logPath).Length -eq 0) {
        try { Set-Content -LiteralPath $logPath -Value $combined -Encoding utf8 } catch {}
    }

    $symbolStatus = 'UNKNOWN'
    if ($combined -match 'Cannot find or open the file|Debugger cannot|Unable to get') { $symbolStatus = 'ERROR' }
    elseif ($combined -match 'Unable to verify timestamp|Unable to load image|WARNING: Unable') { $symbolStatus = 'PARTIAL' }
    elseif ($combined -match 'BugCheck') { $symbolStatus = 'OK' }

    $analysisStatus = 'NO_ANALYSIS_OUTPUT'
    if ($combined -match 'BugCheck') { $analysisStatus = 'ANALYZED' }

    return @{
        DEBUGGER_FOUND = $true; DEBUGGER_PATH = $CdbPath; DUMP_PATH = $DumpPath; DUMP_ACCESS = 'OK';
        EXIT_CODE = $output.ExitCode; OUTPUT_PATH = $logPath; SYMBOL_STATUS = $symbolStatus;
        ANALYSIS_STATUS = $analysisStatus; SANDBOX_INVOCATION = 'N/A'; ERROR = $null
    }
}

# ---------- main ----------
if ($ImportFunctions) { return }

$detect = if ($ForceDebuggerPath) {
    @{ DebuggerFound = $true; Path = $ForceDebuggerPath; Method = 'OVERRIDE'; PackageFullName = $null; PackageInstallLocation = $null; Notes = @('ForceDebuggerPath override (test-only)') }
} else {
    Find-CdbPath
}
$result = [ordered]@{
    GeneratedAt = (Get-Date).ToString('o')
    HOST_WINDBG = if ($detect.DebuggerFound) { 'DETECTED' } else { 'NOT_FOUND' }
    DEBUGGER_FOUND = $detect.DebuggerFound
    DEBUGGER_PATH = $detect.Path
    DETECTION_METHOD = $detect.Method
    PACKAGE_FULL_NAME = $detect.PackageFullName
    PACKAGE_INSTALL_LOCATION = $detect.PackageInstallLocation
    SANDBOX_INVOCATION = 'N/A'
    DUMP_PATH = if ($DumpPath) { $DumpPath } else { $null }
    DUMP_ACCESS = 'N/A'
    EXIT_CODE = $null
    OUTPUT_PATH = $null
    SYMBOL_STATUS = 'N/A'
    ANALYSIS_STATUS = 'NOT_ATTEMPTED'
    ERROR = $null
}

if (-not $detect.DebuggerFound) {
    $result.ERROR = 'DEBUGGER_NOT_FOUND'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

if ($DetectOnly) {
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

if ($ProbeLaunch) {
    $probe = Test-DebuggerLaunch -CdbPath $detect.Path
    $result.SANDBOX_INVOCATION = if ($probe.LaunchOk) { 'ALLOWED' } else { 'BLOCKED' }
    $result.EXIT_CODE = $probe.ExitCode
    $result.ERROR = if (-not $probe.LaunchOk) { $probe.ErrorKind } else { $null }
    if ($probe.ErrorKind -eq 'CREATE_PROCESS_ACCESS_DENIED') { $result.ERROR = 'CREATE_PROCESS_ACCESS_DENIED' }
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}

# full analysis path (host side)
if ([string]::IsNullOrWhiteSpace($DumpPath) -or [string]::IsNullOrWhiteSpace($OutputDir)) {
    $result.ERROR = 'DUMP_PATH_AND_OUTPUT_DIR_REQUIRED'
    if ($AsJson) { return ($result | ConvertTo-Json -Depth 5) }
    return $result
}
if (-not (Test-Path -LiteralPath $OutputDir)) {
    try { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null } catch {}
}
$full = Invoke-CdbAnalysis -CdbPath $detect.Path -DumpPath $DumpPath -OutDir $OutputDir -TimeoutSec $TimeoutSeconds
if ($AsJson) { return ($full | ConvertTo-Json -Depth 5) }
return $full
