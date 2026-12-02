# Windows BSOD Diagnostician

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Experimental diagnostic assistance for Windows; not an automatic repair tool or a definitive root-cause verdict.**

PowerShell scripts and an Agent Skill for parsing WinDbg text, correlating crash signatures and producing evidence-bounded reports.
The repository includes sanitized fixtures, not real crash dumps, host event exports or personal diagnostic history.

## Requirements

- Windows with PowerShell 7 (`pwsh`) for the documented workflow and tests.
- WinDbg/cdb installed separately if you want to analyze a real dump. The debugger is not bundled or automatically installed.
- Offline text parsing does not require WinDbg or administrator rights.

## Try the sanitized fixture

Run from the repository root:

```powershell
pwsh -NoProfile -File scripts/analyze_windbg_output.ps1 -InputFile tests/fixtures/analyze_0xA_fixture_a.txt -AsJson
```

This parses the provided example; it does not inspect or repair your computer.
See `references/windbg-workflow.md` and `SKILL.md` for optional real-dump workflows.

## Offline regression checks

```powershell
pwsh -NoProfile -File tests/test-parser-001.ps1
pwsh -NoProfile -File tests/test-corr-001.ps1
pwsh -NoProfile -File tests/test-corr-002.ps1
pwsh -NoProfile -File tests/test-process-output.ps1
```

The process-output tests use synthetic child processes to check large stdout/stderr output and bounded timeout handling.
Other historical tests can depend on host permissions or local state; they are not a portable all-tests command.

## Privileges, output and limitations

- Scripts do not self-elevate or automatically run Windows repair commands.
- Optional `collect_evidence_elevated.ps1` needs a deliberately started administrator session to copy allowlisted protected evidence. It is not part of the offline quick start.
- Collection, debugger output and history features write local artifacts. Read-only diagnosis does not mean that no output files are created.
- Dumps, event exports and debugger reports can expose usernames, local paths, driver inventory and other sensitive data. They are not automatically anonymized; do not attach them to public issues.
- Symbol availability, debugger versions and Windows builds affect results. Recurring signatures or loaded drivers do not prove a root cause.
- Some candidate-ranking heuristics were developed around particular signatures. Validate conclusions independently; this project has not been broadly validated across machines or debugger versions.

Paths containing `ExampleUser` are fictitious examples. Keep generated output outside the checkout.
See [SECURITY.md](SECURITY.md) before reporting sensitive problems.

## License

MIT — see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
