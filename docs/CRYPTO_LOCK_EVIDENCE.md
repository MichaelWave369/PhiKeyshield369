# R1.0B — structured cryptographic lock evidence

Opt-in: python -m keyshield.crypto_census scope.json --structured

The existing R1.0A default report remains unchanged. The opt-in assessment
uses a distinct assessment label, crypto_structured_reconnaissance, and
adds structured_files and structured_coverage to each repository record.
No clearance or migration authority is conferred; CLI exit 1 remains advisory.

Supported formats: npm package-lock v2/v3; Cargo.lock v3/v4; uv.lock v1;
Poetry lock 2.0/2.1. TOML formats require Python 3.11+ standard library
tomllib; Python 3.10 reports parser_unavailable. Other metadata formats
remain lexical only and report unsupported in structured mode. Go, C/C++,
other JS/Python lock formats and source/config usage are deferred.

A finding means an allowlisted ecosystem-specific package identity appears
in a parsed lockfile entry, not an installed package, verified registry
origin, algorithm invocation, negotiated protocol or vulnerability. npm
aliases use explicit package name where present; link and non-install
entries are unresolved. Package identities may be spoofed; no authenticity
or dependency graph resolution is performed. Versions are bounded numeric
stable strings only; other version forms are null and require review.
Deduplicate identical package/version pairs within each file. Distinct
files may repeat the same evidence. Blob object IDs identify committed
evidence within the pinned repository; no paths, raw package strings outside
the allowlist, raw source, URL, or private key content are emitted. Keep
reports private; object IDs and repository IDs are operational metadata.

The existing R1.0A read budgets apply. Each parser caps package rows at
20,000 and distinct findings at 128 per file. Invalid and unsupported
formats, unresolved entries, truncation, missing parser, and inherited
coverage gaps yield partial coverage. Bounded coverage still does not
imply complete dependency discovery. No filesystem traversal outside
authorized local Git clones or network operations are added.

Next: independently validate a CBOM export carrying these evidence limits,
then run a pinned pilot census. No live repository scan is performed here.
