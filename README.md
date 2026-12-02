# Windows BSOD Diagnostician

A PowerShell-based diagnostic toolkit and Agent Skill for Windows crash evidence.
It parses WinDbg text, correlates crash signatures, and renders evidence-bounded reports.
The included fixtures are sanitized test examples. No real crash dumps, host event exports, computer inventory or personal history are included.

## Offline checks

Run in PowerShell 7 on Windows:

```powershell
pwsh -NoProfile -File tests/test-parser-001.ps1
pwsh -NoProfile -File tests/test-corr-001.ps1
pwsh -NoProfile -File tests/test-corr-002.ps1
```

Read `SKILL.md` before using the diagnostic scripts on a real computer. There is no automatic elevation or repair.
Paths containing `ExampleUser` are fictitious examples and must be adapted locally.
Never commit actual dumps, diagnostic output or history generated on your computer.
