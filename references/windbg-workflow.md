# WinDbg Workflow (manual + automation)

## Background

- Host has Microsoft.WinDbg (new DbgX engine) installed; `amd64\cdb.exe` (console engine) ships inside the package.
- HOST INSTALLED != SANDBOX INVOCABLE: a CreateProcess `ACCESS_DENIED` from the Codex sandbox means
  `SANDBOX INVOCATION: BLOCKED`, never "not installed".
- Use `scripts/host_windbg_bridge.ps1` on the real Host user session to locate cdb and run analysis.

## MODE B — manual commands (give these to the user)

```
.symfix
.reload
!analyze -v
```

Ask for the **text** output (no screenshots required). Paste it into `scripts/analyze_windbg_output.ps1`.

## MODE A — cdb automation (host side)

```
cdb -z "<dump>" -c ".symfix; .reload; !analyze -v; lm t n; q" -logo "<out>.txt"
```

- `-z` open dump; `-c` commands; `-logo` native session log; `q` clean exit.
- Symbols: `_NT_SYMBOL_PATH=srv*<cache>*https://msdl.microsoft.com/download/symbols` (first run needs network; later cached).
- The bridge sets this automatically under `<OutputDir>\Symbols`.

## BASE command set (every dump)

`.symfix` / `.reload` / `!analyze -v` / `lm t n` / `q`

## CONDITIONAL commands (only when relevant)

| Command | When |
| --- | --- |
| `.ecxr` | Most crashes: switch to the exception context |
| `.trap` | When `TRAP_FRAME` is reported |
| `.exr <addr>` | When an `EXCEPTION_RECORD` address is available |
| `kb` / `kv` | Stack backtrace (kv = verbose) |
| `lmvm <driver>` | Verify metadata of a suspected third-party driver |
| `!blackboxbsd` / `!blackboxntfs` / `!blackboxpnp` | Respectively when BSOD blackbox, NTFS, or PnP is implicated |

Do not run every conditional command on every dump.

## Parsing

`scripts/analyze_windbg_output.ps1` extracts BUGCHECK_CODE / P1-P4 / PROCESS_NAME / FAILURE_BUCKET_ID /
FAILURE_HASH / SYMBOL_NAME / MODULE_NAME / IMAGE_NAME / STACK_TEXT / TRAP_FRAME / EXCEPTION_RECORD /
DUMP_FILE_ATTRIBUTES / BLACKBOX indicators etc. It tolerates missing symbols and localized text, and
never makes root-cause decisions.
