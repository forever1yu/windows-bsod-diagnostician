# Changelog

## Open-source preview — 2026-12-02

- Publish the curated diagnostic scripts and sanitized fixtures under MIT.
- Read debugger stdout/stderr asynchronously before waiting, avoiding sequential-pipe deadlocks.
- Bound the execution wait and pipe-drain wait; terminate timed-out child processes.
- Add synthetic process-output and timeout regression tests.
- Document administrator-only collection, generated-data privacy and experimental diagnostic limits.
