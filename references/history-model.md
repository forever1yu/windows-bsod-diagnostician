# History Model (Phase 3C)

Persistent cross-crash history lives ONLY under the approved state root:

    C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\History

## Layout

    History\
    ├─ records\<record_id>.json     # source of truth (one file per physical crash)
    ├─ index.json                   # derived, rebuildable
    └─ trend-summary.json           # derived, rebuildable

## Stable identity

- STRONG identity = full dump SHA-256 (record_id `sha256_<hex>`).
  The same dump copied across Minidump / WER staging / LocalAppData staging is
  recognized as the same physical crash (idempotent; never inflates count).
- WEAK identity (event-only, no readable dump bytes) = `event_<sha256(composite)>`,
  explicitly labelled `identity_strength: WEAK`; never treated as equal to a dump identity.

## Record schema (schema_version 1)

record_id, identity_strength, dump_sha256, dump_filename (basename only),
source_type (WINDOWS_MINIDUMP_STAGED / WER_USER_READABLE / USER_PROVIDED / EVENT_ONLY),
source_path_class, crash_timestamp, analysis_timestamp, windows_version, windows_build,
bios_version, bugcheck_code, bugcheck_name, bugcheck_parameters, process_name,
failure_bucket_id, failure_hash, symbol_name, module_name, image_name, image_version,
faulting_function, fast_fail_code, stack_functions, stack_signature, blackbox_available,
symbol_status, analysis_status, evidence_quality, correlation_tags.

## Rules

- Records are the source of truth; index.json and trend-summary.json are rebuildable.
- Malformed record files are reported (never silently counted, never destroyed).
- Atomic writes: .tmp in the same dir, validated, then moved into place.
- PROCESS_NAME is never part of signature identity.
- 0x139 CORRUPT_LIST_ENTRY stays a distinct signature; a kernel-memory-corruption
  hypothesis may only be emitted as INFERENCE / NOT PROVEN.
- No absolute user paths, emails, tokens, environment dumps, raw DMP bytes,
  or raw debugger transcripts are persisted.
