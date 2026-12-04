# R1.0C — CycloneDX crypto dependency inventory

This is a CBOM precursor, not a complete cryptographic asset inventory.
It exports observed lockfile package evidence as CycloneDX 1.6 library
components. It never creates cryptographic-asset records from names or
lexical hints, invents dependency edges, asserts package origin, or claims
runtime algorithm use. All compositions are incomplete.

## Offline use

    python -m keyshield.crypto_census scope.json --structured > crypto-report.json
    python -m keyshield.crypto_cbom crypto-report.json > crypto-dependencies.cdx.json

The first command normally exits 1 (advisory review required); the second
exits 0 on successful serialization only, 2 on invalid/oversized input.
Never redirect into the input file. Review outputs before sharing.

## Evidence

A component identifies a repository, pinned commit, lock blob, lock format,
allowlisted package name and observed bounded numeric version (or absent
version). Identical evidence is deduplicated; distinct repository/lock
evidence is kept separate. Deterministic bom-ref values are derived from
that tuple. No purl, registry URL, package hash, installation state,
algorithm or authenticity claim is invented. Git blob IDs identify reported
objects, not library artifact hashes. Reports are untrusted input; validation
checks consumed fields and counts, not authenticity or collector execution.

Private metadata properties preserve each requested scope record, including
unavailable repositories, aggregate lexical hints, candidate accounting, and
each inspected file's status; file paths,
raw source and arbitrary package strings are not exported. Property names
use the project-local phi:keyshield namespace. Repository identifiers and
blob IDs remain sensitive operational metadata.

Input is capped at 8 MiB, 1,000 repositories, 128 inspected files per repo,
8,192 file records and 8,192 components total; exceeding limits rejects the
export instead of silently truncating it. R1.0B findings and parsing limits
are preserved. No runtime/network operations or repository modifications
occur. Existing census and ledger behavior is unchanged.

## Format verification

Target: CycloneDX 1.6 JSON
https://cyclonedx.org/docs/1.6/json/
https://cyclonedx.org/schema/bom-1.6.schema.json

Local acceptance tests check evidence semantics, deterministic serialization,
redaction, explicit incomplete scope, input validation, and a real temporary
Git fixture. Independent full-schema validation is a separate acceptance
step; do not describe this export as certified CycloneDX conformance until
that evidence exists. No production clearance or migration authority.

Next: authorized pinned pilot census and independent coverage reconciliation,
followed by verified source/config algorithm evidence and true crypto asset
records. No live fleet assessment performed by this increment.
