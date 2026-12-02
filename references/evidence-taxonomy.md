# Evidence Taxonomy

Every diagnostic conclusion in a report must be classified into exactly one of:

| Class | Meaning | Example |
| --- | --- | --- |
| `DIRECT EVIDENCE` | Proven directly by dump / event log / system state | "BugCheck = 0xA, parameters = (0x10, 0x2, 0x0, 0xfffff801e38c9fab)" (from dump), "Event 1001 at 2026-08-20T04:04:04 recorded the same bugcheck" (from event log) |
| `CORRELATED EVIDENCE` | A signature repeated across multiple crashes | "Two dumps share BugCheck, parameters, FAILURE_HASH, FAILURE_BUCKET_ID and faulting function" |
| `INFERENCE` | A reasonable hypothesis built from evidence | "Repeated memory-manager crashes plus FAST_FAIL_CORRUPT_LIST_ENTRY may indicate kernel memory corruption" |
| `NOT PROVEN` | Not supported by current evidence | "RAM is faulty", "NVIDIA driver caused the crash", "Windows kernel is defective" (unless extra evidence supports them) |

## Hard rules (never violate)

1. `PROCESS_NAME` is not the root cause. A user-mode process is usually the victim, not the cause.
2. `MODULE_NAME` is not automatically the root cause. A module being named in a bucket is a lead, not a verdict.
3. `ntkrnlmp.exe` being in the faulting frame is not automatically a Windows defect.
4. A third-party driver merely being in the loaded-module list is not a guilty driver.
5. The same crash signature recurring is not proof of hardware failure.
6. A community report is not official confirmation.

## How to classify during analysis

- Start from dump/event facts -> `DIRECT EVIDENCE`.
- Compare with history -> any repeated signature -> `CORRELATED EVIDENCE`.
- Explain a pattern -> `INFERENCE`, always labelled as such.
- Anything not supported -> `NOT PROVEN`; never upgrade `NOT PROVEN` to a conclusion because it "sounds plausible".

## Output requirement

Each candidate in the confidence ranking lists `SUPPORTING EVIDENCE` and `COUNTER-EVIDENCE / LIMITATIONS`, with each claim carrying one of the four classes.
