# R0.3 evidence ledger

R0.3 reconciles R0.2 reports against an independently prepared explicit scope
containing only repository identifiers and full Git commit SHAs (not local paths).
Every requested repository must appear exactly once at the pinned revision,
including unavailable records. Strict schema, status and count consistency checks
reject malformed evidence. Coverage distinguishes accounting from actual source
access; neither proves deployment security.

## Local usage

Create a private expected-scope JSON with schema 1 and repositories containing
id and commit fields only. Use the R0.2 census report as the second input.

    python -m keyshield.ledger append expected-scope.json census-report.json --observed-at 2026-12-01T19:00:00Z --collector-commit FULL_SHA > ledger-new.json
    python -m keyshield.ledger verify ledger-new.json

Replace FULL_SHA and time with the actual collector revision and observation time.
Record the verified head in a separately protected location. To add another entry:

    python -m keyshield.ledger append expected-scope.json census-report.json --observed-at 2026-12-02T19:00:00Z --collector-commit FULL_SHA --ledger ledger-new.json --expected-head PREVIOUS_HEAD > ledger-next.json
    python -m keyshield.ledger verify ledger-next.json --expected-head NEW_HEAD

Use the actual independently stored previous head and independently trusted new
head. Never redirect into the input ledger. The CLI emits a new document rather
than mutating files; operator handles durable storage and atomic publication.

## Security boundaries

Each entry commits to canonical JSON, sequence, previous digest, normalized
scope, report, coverage, caller-provided observation timestamp and collector
revision. SHA-256 detects inconsistencies; an external trusted head can detect
rewrites and truncation. A local hash chain alone does not establish authenticity,
trusted time, freshness, repository ownership or collector execution. Neither
timestamps nor collector revision are independently attested here. This release
does not sign, remotely anchor, persist atomically or automatically collect data.
A party that controls both the ledger and anchor can rewrite history.

The report schema is limited to the historical R0.2 advisory snapshot. No
deployment clearance or workflow permission approval can enter the ledger.
Unknowns remain visible. Repository names and counts are sensitive operational
metadata; keep reports private and review them before sharing. No raw lockfile
content, absolute paths, arbitrary strings, credential values or provider calls
are required. Inputs are bounded at 16 MiB, 100 entries and 1,000 repositories
per entry. This is a prototype, not a production append-only store.
