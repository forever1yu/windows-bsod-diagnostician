# Web Research Policy

Source tiering for Phase 3D+ web-research enrichment. Web retrieval is performed by the model with
Codex-native research tools (search / open_page); the offline normalization and attribution layer is
`scripts/research_evidence.ps1`. This policy defines which sources may be used and how strongly they
may influence confidence.

## Source tiers (high -> low)

| Tier | Source class | Examples | Weight |
| --- | --- | --- | --- |
| 1 | Microsoft official | Microsoft Learn (bug check reference, driver docs), Microsoft Support KB articles, Windows Release Health (known/resolved issues), Windows Update KB release notes | Strongest; may support MEDIUM/HIGH only with direct local evidence |
| 2 | Vendor / OEM official | Official NVIDIA / AMD / Intel / MSI / OEM documentation and advisories | Strong for vendor-specific claims; never HIGH alone without local faulting evidence |
| 3 | Official project / issue tracker | Official GitHub repositories and issue trackers of the relevant vendor/project | Strong for project-specific claims |
| 4 | Microsoft Q&A and equivalent | learn.microsoft.com/answers, TechNet forums, StackOverflow | Weak; corroboration only |
| 5 | Community | General forums, Reddit, news/aggregator sites, blogs | Weak supporting signal only; can never independently justify HIGH confidence |

## Classification tags (required on every external claim)

- `OFFICIALLY DOCUMENTED` — Tier 1 or official Tier 3 source.
- `VENDOR DOCUMENTED` — Tier 2 (or Tier 3 vendor project) source.
- `COMMUNITY REPORTED` — Tier 4-5; weak, needs corroboration.
- `INFERENCE` — our own reasoning; never presented as a fact.

## Provenance requirement (every persisted claim)

Each research claim persisted by `research_evidence.ps1` must carry:

- `source_tier` (TIER_1 .. TIER_5)
- `publisher`, `title`, `retrieval_date`
- `url` (required for every non-INFERENCE claim)
- `claim` text, `classification`, `claim_role` (EXACT_MATCH / RELATED / BUILD_MAPPING / GENERAL / CONTEXT)

A claim missing provenance is marked `provenance_complete = false` and is never used to raise confidence.

## Rules

- Never use SEO repair sites, "one-click BSOD fixer" pages, driver-download aggregators, or unsourced
  forum conclusions as primary evidence (banned source classes).
- No exact official match (Tier 1/2) for the observed signature => report
  `NO OFFICIAL EXACT MATCH FOUND`; do NOT claim "Windows bug confirmed" from community reports.
- A community report alone can never raise a candidate above LOW confidence.
- A loaded driver, PROCESS_NAME, or MODULE_NAME alone is never a root-cause verdict, regardless of source tier.
- Every claim cites its source and tier; do not fabricate sources or URLs.
- If network is unavailable: `WEB RESEARCH: SKIPPED - NETWORK UNAVAILABLE`.

## Research storage

Normalized research snapshots are persisted under
`C:\Users\ExampleUser\.agents\state\windows-bsod-diagnostician\Research\{snapshots\<ts>.json, latest.json}`.
History records are the read-only source of truth and are never overwritten by research.

## Useful lookups

- BugCheck official definitions (Microsoft Learn "Bug Check Code Reference").
- Windows build / KB release notes (Windows Update KB + Windows Release Health).
- Known and resolved issues for the crash-time OS build.
- Driver release notes / vendor compatibility advisories.
- BIOS / firmware advisories.
