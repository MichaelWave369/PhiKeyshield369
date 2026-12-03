# Operation Quantum Independence — R1.0A reconnaissance

First bounded rung of the crypto inventory, separate from R0.2 source census
and R0.3 ledger schemas. Nothing in this release grants migration authority,
deployment clearance, or production readiness.

## Run

Use explicitly authorized, trusted local Git clones and a private scope JSON
with schema 1 and repositories containing id (owner/name), absolute path and
full commit SHA. No cloning, fetching, checkout, code execution, provider calls,
key generation, or configuration changes. Run:

    python -m keyshield.crypto_census scope.json

Exit 1 means advisory review remains necessary (including no leads);
exit 2 means invalid input. Preserve scope and output privately.

## Evidence model

Regular committed dependency metadata in a fixed filename allowlist is read
as UTF-8 text. Fixed-vocabulary lexical group hits count files, not instances,
resolved packages, algorithms, or actual usage. Comments and transitive
dependencies can cause false positives; aliases, alternate manifests, source
calls, build flags and runtime negotiation can cause false negatives.
Provider hits (including pycryptodome) do not establish any specific algorithm.
Boot/certificate path hints are filename metadata only. Key and certificate
files, symlinks, working tree files, and submodules are not opened. Manifests
may themselves contain secrets; the collector does not emit their contents.
Only fixed labels, counts, scope IDs and commit SHAs are reported.

Per repository: existing Git helper caps captured tree output at 8 MiB after
capture and applies a 30-second per-command timeout; tree entries capped at
50,000; candidate reads capped at first 128 candidate entries, 1 MiB per blob and
8 MiB cumulative. Size queries are restricted to those first 128 candidates. No global wall-clock limit; run smaller scopes first. Trusted local
Git and clones required; partial clone behavior must be independently checked.
No missing-match status implies safety. Coverage is bounded even when every
candidate is read. Source-level and runtime evidence remain unknown.

## Next rungs

1. Validate structured lock parsing and explicit dependency identities.
2. Add separately authorized source/config evidence with precise provenance.
3. Export validated CycloneDX CBOM without inventing algorithm identities.
4. Reconcile exact pilot fleet coverage with independent expected scope.
5. Prioritize native PhiKernel Ed25519 trust-root migration and recovery tests.
6. Evaluate reviewed Rust providers for hybrid TLS and ML-DSA/SLH-DSA.
7. Design policy epochs and independent trust-anchor recovery.
8. Exercise algorithm retirement, downgrade denial and interruption.
9. Require independent evidence before any production qualification.

Proposed pilot: PhiKernel, PhiOS, PhiKeyshield369, Vibe, Agentora, PhiGenesis,
PhiMemory9, GitPorch, PhiMadaPrime. No fleet run has been performed by this
increment. Existing readiness blockers and containment policies remain intact.
