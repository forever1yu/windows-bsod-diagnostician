# Privilege Policy

## Principle

Privilege-separated architecture. Codex does not run as Administrator for analysis, and never
permanently elevates.

- **Normal-user Analyzer**: discovery, event parsing, WinDbg/cdb output parsing, correlation,
  web research, reasoning, report generation. Runs with an ordinary token.
- **Minimal Elevated Collector** (implemented: `scripts/collect_evidence_elevated.ps1`): a tiny,
  audited helper that only READS and COPIES allowlisted protected evidence
  (`C:\Windows\Minidump\*.dmp`, `C:\Windows\MEMORY.DMP`) to a user-owned staging root, verifies
  size+SHA-256, writes an audit result, and exits. It never analyzes, never runs WinDbg, never
  self-elevates, and never stays elevated. Invoking it requires `REQUIRES EXPLICIT USER APPROVAL`;
  the UAC caller ships in Phase 3B2. Staging layout: `<root>\Dumps`, `<root>\Collection`,
  `<root>\Reports`.

## `NEEDS ELEVATION` semantics

When an operation fails with `ACCESS_DENIED` (e.g., reading `C:\Windows\Minidump\<file>.dmp`):

1. Record the exact reason.
2. Do NOT modify ACL, do NOT take ownership, do NOT use `icacls`, do NOT bypass UAC.
3. Do NOT relaunch Codex as Administrator.
4. Stop only the dump-acquisition step and continue with what is accessible.
5. Tell the user how to proceed: make a user-accessible dump copy, run the Host bridge on the
   Host user session, or approve the Minimal Elevated Collector (`scripts/collect_evidence_elevated.ps1`,
   `REQUIRES EXPLICIT USER APPROVAL`) to copy allowlisted evidence to a user-owned staging root;
   analysis then resumes with normal unelevated privileges.

## Known access profile (current host/sandbox)

- `C:\Windows\Minidump`: enumerable by Users; file reads typically `ACCESS_DENIED` -> NEEDS ELEVATION.
- `C:\Windows\MEMORY.DMP`: absent or protected.
- `C:\Windows\LiveKernelReports`: `ACCESS_DENIED`.
- System / Application / Setup event logs: readable.
- WER `ReportArchive`: directory names enumerable; contents may be restricted.

## Staging (Phase 3 design)

`%LOCALAPPDATA%\BSOD-Diagnostician\{Dumps,Events,System,History,Reports,Symbols}`.
Writability must be probed; if `%LOCALAPPDATA%` is not writable by the current token, fall back to
`$env:TEMP` or the user workspace and record the choice.

## Never (any phase)

ACL change, takeown, icacls, registry mutation, scheduled task creation, driver change,
BIOS/firmware change, UAC bypass, persistent elevation, SFC/DISM/CHKDSK/Driver Verifier execution.
