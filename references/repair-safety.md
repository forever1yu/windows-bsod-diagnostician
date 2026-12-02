# Repair Safety

## Positioning

**Diagnose first, recommend second.** This skill never executes repair actions.

## Allowed automatically (read-only)

- Read accessible crash metadata and Event Logs.
- Parse WinDbg/cdb output.
- Historical correlation.
- Web research.
- Report generation inside the skill/test workspace.

## Never executed automatically

- Driver Verifier
- SFC
- DISM
- CHKDSK
- driver install / update / uninstall
- device disable
- registry mutation
- BIOS / firmware update
- XMP / overclock / undervolt changes
- Windows reset / reinstall
- ACL changes
- scheduled task creation

## Labeling

Any recommendation that changes system state or can destabilize the machine must be labelled:

```
REQUIRES EXPLICIT USER APPROVAL
```

and, for risky tools (e.g., Driver Verifier), must also state:
- the risk (e.g., repeat crash/reboot loop),
- that it will not be run automatically,
- a recovery plan requirement (e.g., boot to Safe Mode to disable it).

## Report footer

Every report ends with: "Diagnostic only. No repair action was executed by this report."
