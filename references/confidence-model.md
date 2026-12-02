# Confidence Model

Conservative, evidence-based ranking. Root-cause categories:

- third-party kernel driver
- RAM / memory subsystem
- CPU / IMC instability
- GPU / graphics
- storage / NVMe
- network/filter driver
- anti-cheat / security kernel driver
- low-level monitoring/IO driver
- Windows regression
- BIOS / firmware
- unknown

## Confidence levels

| Level | Criteria (all must be considered) |
| --- | --- |
| `HIGH` | Direct faulting evidence + strong recurring correlation + corroborating events (WHEA/disk/display) + timing vs software change + official vendor/KB documentation match. **Phase 2 never auto-assigns HIGH** without an ingested official source. |
| `MEDIUM` | Strong recurring signature or a concrete faulting module/function plus supporting context, with clearly stated counter-evidence. |
| `LOW` | A plausible candidate with partial evidence (e.g., a signature repeated, but no hardware diagnostic and no specific driver in the faulting position). |
| `INSUFFICIENT EVIDENCE` | Default when evidence does not meet any higher bar (e.g., event-only triage, single crash, no dump). |

## Forbidden shortcuts

- Never produce a HIGH-confidence culprit solely from PROCESS_NAME, MODULE_NAME, or one generic BugCheck.
- Never produce HIGH for "RAM failed" from a memory-manager bucket alone.
- Never produce HIGH for a vendor driver from "driver X is loaded" alone.
- Every non-UNKNOWN candidate must include `SUPPORTING EVIDENCE` and `COUNTER-EVIDENCE / LIMITATIONS`.

## Phase 2 behaviour

- Without an official source ingested, the maximum auto-assigned level is `MEDIUM` (and usually `LOW`).
- `Unknown -> INSUFFICIENT EVIDENCE` is always an acceptable and often the correct output.
