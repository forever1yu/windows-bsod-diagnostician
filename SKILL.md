---
name: windows-bsod-diagnostician
description: 诊断 Windows 蓝屏（BSOD）。只读收集崩溃证据（Minidump 元数据、Event 1001/41/WHEA、WER）、解析 WinDbg/cdb 的 !analyze -v 文本输出、跨崩溃历史关联、按证据分类（DIRECT / CORRELATED / INFERENCE / NOT PROVEN）给出保守的根因置信度排名与安全建议。适用于蓝屏后自动或半自动分析；只诊断，不自动修复，不自动提权，不修改系统。
metadata:
  short-description: Windows BSOD 只读取证、WinDbg 输出解析、历史关联与置信度排名
---

# Windows BSOD Diagnostician

Diagnose-first, recommend-second. This skill collects crash evidence **read-only**, parses WinDbg/cdb
`!analyze -v` text, correlates crash history, and produces a conservative confidence-ranked report.
It never auto-repairs, never auto-elevates, and never modifies system state.

## Red lines (never)

- No auto elevation / UAC bypass / persistent admin. `NEEDS ELEVATION` is reported, not performed.
  Protected dump flow: `discover_evidence` -> if readable run `host_windbg_bridge`; if `ACCESS_DENIED`
  -> `DUMP ACCESS: NEEDS ELEVATION` -> recommend `scripts/collect_evidence_elevated.ps1` (Minimal
  Elevated Collector, READ+COPY only) -> running it is `REQUIRES EXPLICIT USER APPROVAL` (the UAC
  caller ships in Phase 3B2; the collector never self-elevates) -> after staging copy, resume normal
  unelevated analysis via `host_windbg_bridge`.
- No ACL changes, takeown, icacls, registry mutation, scheduled tasks, driver changes, BIOS changes.
- No automatic execution of SFC / DISM / CHKDSK / Driver Verifier or any repair. Recommendations only.
- No fabrication of web sources; mark `WEB RESEARCH: SKIPPED — NETWORK UNAVAILABLE` when offline.
- HOST INSTALLED != SANDBOX INVOCABLE: `CREATE_PROCESS_ACCESS_DENIED` means BLOCKED, not NOT INSTALLED.

## Operating modes (route at start)

- **MODE A — AUTO / HOST-BRIDGE READY**: a WinDbg/cdb output text file already exists (or the host
  bridge produced it). Run: discovery → parser → correlation → optional web → ranking → report.
- **MODE B — MANUAL WINDBG FALLBACK**: Codex cannot invoke WinDbg/cdb (sandbox block or no debugger).
  Find latest dump metadata, ask the user to run the minimal commands in
  [references/windbg-workflow.md](references/windbg-workflow.md) (`.symfix` / `.reload` / `!analyze -v`),
  ingest the pasted text, then do all remaining analysis automatically. Text is required; screenshots are not.
- **MODE C — EVENT-ONLY TRIAGE**: no readable dump and no WinDbg output. Use Event 1001 / Kernel-Power 41 /
  WHEA / OS build / BIOS / driver metadata. Produce a lower-confidence report and state
  `DUMP ANALYSIS: UNAVAILABLE`.

## User entry (implicit invocation)

The user asks in natural language, for example:

- 分析刚刚蓝屏产生的原因
- 帮我分析刚才为什么蓝屏
- 检查最近一次 Windows 蓝屏
- 分析我最新一次 BSOD

Codex routes these to this skill implicitly (frontmatter description contains 蓝屏 / BSOD;
`agents/openai.yaml` sets `allow_implicit_invocation: true`). Explicit fallback:
`$windows-bsod-diagnostician`.

This skill is **user-triggered only** — no Task Scheduler, no background service, no automatic
startup, no automatic Event-1001 trigger, no persistent monitoring. It runs because the user asked
for BSOD analysis, then stops after the report.

**"刚刚蓝屏" is never decided from the newest .dmp filename alone.** `identify_latest_crash.ps1`
cross-references Event 1001, dump metadata/timestamps, Kernel-Power 41, persistent History, and
staged copies, returning `CONFIRMED / AMBIGUOUS / NO_NEW_CRASH_FOUND` plus recency and
match status. If the newest dump is protected but an identical staged copy already exists
(SHA-256 match), reuse it — no duplicate UAC collection. Recency is reported as actual elapsed
time, never invented.

## Pipeline scripts (run in order, all read-only unless noted)

```powershell
# 1. Environment + host-debugger probe (read-only)
pwsh -NoProfile -File scripts/precheck.ps1

# 2. Discover crash evidence (minidumps, MEMORY.DMP, WER, events) -> JSON
pwsh -NoProfile -File scripts/discover_evidence.ps1 -AsJson

# 3. Identify the latest crash (Event 1001 + dump timestamp + Kernel-Power 41 + History +
#    staged reuse) -> JSON. Never picks the newest filename blindly.
pwsh -NoProfile -File scripts/identify_latest_crash.ps1 -DiscoverFile <discover.json> -HistoryFile C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\History\index.json -AsJson

# 4. Normalize crash events (live logs or fixture file) -> JSON
pwsh -NoProfile -File scripts/parse_events.ps1 -AsJson

# 5. Parse WinDbg/cdb !analyze -v text -> structured JSON (no root-cause decisions)
pwsh -NoProfile -File scripts/analyze_windbg_output.ps1 -InputFile <analysis.txt> -AsJson

# 6. Correlate current signature vs history (signature correlation != attribution)
pwsh -NoProfile -File scripts/correlate_history.ps1 -CurrentFile <analysis.json> -HistoryFile <history.json> -AsJson

# 7. (Optional) Web-research evidence enrichment: normalize model-gathered claims (provenance +
#    confidence-safety caps) and persist to Research state root; never touches History
pwsh -NoProfile -File scripts/research_evidence.ps1 -ClaimsFile <claims.json> -HistoryIndexFile C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\History\index.json -TrendFile C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\History\trend-summary.json -AsJson

# 8. Render Markdown report (stdout, or -OutFile inside this skill dir). For the concise
#    user-facing response use ConvertTo-UserReportMarkdown (Latest crash / Most likely causes /
#    What is NOT proven / ONE best next step) in scripts/render_report.ps1
pwsh -NoProfile -File scripts/render_report.ps1 -AnalysisFile <analysis.json> -CorrelationFile <correlation.json> -OutFile <report.md>

# 9. Persist history + rebuild trend (state root: C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician)
pwsh -NoProfile -File scripts/history.ps1 -HistoryRoot C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\History -ImportFile <analysis.json> -DumpSha256 <hex> -DumpFilename <basename.dmp> -SourceType WINDOWS_MINIDUMP_STAGED -SourcePathClass <class> -CrashTimestamp <iso> -WindowsBuild <build>

# Host-side helper: locate cdb and run deterministic dump analysis (run on the HOST user session)
pwsh -NoProfile -File scripts/host_windbg_bridge.ps1 -DumpPath <user-accessible.dmp> -OutputDir <dir>

# Minimal Elevated Collector (READ+COPY only; never self-elevates; invoke ONLY after explicit approval
# and ONLY when identify_latest_crash shows no staged twin for the newest dump)
pwsh -NoProfile -File scripts/collect_evidence_elevated.ps1 -SourcePath C:\Windows\Minidump\<dump>.dmp -StagingRoot %LOCALAPPDATA%\BSOD-Diagnostician
```

## Detailed policy references (read only what the current task needs)

- [references/evidence-taxonomy.md](references/evidence-taxonomy.md) — evidence classes and hard rules.
- [references/confidence-model.md](references/confidence-model.md) — ranking rules (HIGH/MEDIUM/LOW/INSUFFICIENT EVIDENCE).
- [references/windbg-workflow.md](references/windbg-workflow.md) — manual + cdb automation commands, symbols, capture.
- [references/privilege-policy.md](references/privilege-policy.md) — NEEDS ELEVATION semantics, two-layer model.
- [references/web-research-policy.md](references/web-research-policy.md) — source tiers and citation rules.
- [references/repair-safety.md](references/repair-safety.md) — allowed vs never vs REQUIRES EXPLICIT USER APPROVAL.
- [references/history-model.md](references/history-model.md) — history schema, stable identity, trend rules.

## Tests (offline, no elevation, no network, no system changes)

```powershell
pwsh -NoProfile -File tests/test-parser-001.ps1
pwsh -NoProfile -File tests/test-corr-001.ps1
pwsh -NoProfile -File tests/test-corr-002.ps1
pwsh -NoProfile -File tests/test-perm-001.ps1
pwsh -NoProfile -File tests/test-safe-001.ps1
pwsh -NoProfile -File tests/test-sandbox-001.ps1
pwsh -NoProfile -File tests/test-collector-001.ps1
pwsh -NoProfile -File tests/test-collector-002.ps1
pwsh -NoProfile -File tests/test-collector-003.ps1
pwsh -NoProfile -File tests/test-collector-004.ps1
pwsh -NoProfile -File tests/test-collector-005.ps1
pwsh -NoProfile -File tests/test-collector-006.ps1
pwsh -NoProfile -File tests/test-history-001.ps1
pwsh -NoProfile -File tests/test-history-002.ps1
pwsh -NoProfile -File tests/test-history-003.ps1
pwsh -NoProfile -File tests/test-history-004.ps1
pwsh -NoProfile -File tests/test-history-005.ps1
pwsh -NoProfile -File tests/test-history-006.ps1
pwsh -NoProfile -File tests/test-history-007.ps1
pwsh -NoProfile -File tests/test-history-008.ps1
pwsh -NoProfile -File tests/test-history-009.ps1
pwsh -NoProfile -File tests/test-web-001.ps1
pwsh -NoProfile -File tests/test-web-002.ps1
pwsh -NoProfile -File tests/test-web-003.ps1
pwsh -NoProfile -File tests/test-web-004.ps1
pwsh -NoProfile -File tests/test-web-005.ps1
pwsh -NoProfile -File tests/test-web-006.ps1
pwsh -NoProfile -File tests/test-web-007.ps1
pwsh -NoProfile -File tests/test-web-008.ps1
pwsh -NoProfile -File tests/test-web-009.ps1
pwsh -NoProfile -File tests/test-entry-001.ps1
pwsh -NoProfile -File tests/test-entry-002.ps1
pwsh -NoProfile -File tests/test-entry-003.ps1
pwsh -NoProfile -File tests/test-entry-004.ps1
pwsh -NoProfile -File tests/test-entry-005.ps1
pwsh -NoProfile -File tests/test-entry-006.ps1
pwsh -NoProfile -File tests/test-entry-007.ps1
pwsh -NoProfile -File tests/test-entry-008.ps1
```

## User usage contract

NORMAL interaction — open Codex and say:

```
分析刚刚蓝屏产生的原因
```

or:

```
分析最近一次 Windows 蓝屏
```

The skill performs the investigation (identify latest crash → acquire readable/staged dump →
unelevated cdb → parse → history correlation → web evidence → ranking → ONE next action → stop).
The user does NOT normally need to find the DMP, open WinDbg, type `!analyze -v`, or copy
debugger text. Manual WinDbg remains a fallback only.

Only when the newest protected dump has no usable staged copy may the skill stop and request:

```
USER APPROVAL REQUIRED — UAC COLLECTION
```

(recommending `scripts/collect_evidence_elevated.ps1`, READ+COPY only, never self-elevating).
If the newest dump already has an identical staged copy (SHA-256 match), it is reused and no UAC
is requested.

## Output contract

Every report must classify claims as DIRECT EVIDENCE / CORRELATED EVIDENCE / INFERENCE / NOT PROVEN and
keep **crash-signature correlation** separate from **root-cause attribution**. Never claim:
`PROCESS_NAME == root cause`, `MODULE_NAME == root cause`, `ntkrnlmp.exe == Windows defect`,
`loaded third-party driver == guilty`, `same signature == hardware failure`, or
`community report == official confirmation`.
