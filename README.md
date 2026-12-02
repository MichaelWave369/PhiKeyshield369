# PhiKeyshield369

**R0.4 — scoped capability broker (prototype).**

PhiKeyshield369 coordinates credential-exposure prevention and containment across the PHI369 ecosystem. A compromised workload must not automatically become a compromised ecosystem.

## Quick start

Requires Python 3.10+; no third-party runtime dependencies.

    python -m unittest discover -s tests -v
    python -m keyshield examples/synthetic-inventory.json

The CLI evaluates explicitly supplied control metadata only. It does not discover hosts, read environment variables, access vaults, inspect actual credentials, contact providers, or modify resources. Reports contain only control identifiers and fixed reason codes. Exit 0 means all supplied records meet this limited policy; exit 1 means a control failed or is unknown; exit 2 means invalid input. It is not an attestation of real deployment security.

## Source census

Run `python -m keyshield.census scope.json` against explicitly authorized local clones. See [source census instructions](docs/SOURCE_CENSUS.md) for input, advisory snapshot, limitations and coverage semantics. No match is not a security attestation.

## Evidence ledger

Use `python -m keyshield.ledger` to reconcile census results with a pinned expected scope and maintain a hash chain. See [evidence ledger](docs/EVIDENCE_LEDGER.md). An external trusted anchor is required to detect whole-history rewrites; hashes alone do not prove authenticity.

## Capability broker

The in-process default-deny broker issues short-lived, exact-scope capabilities, supports revocation, and never stores provider credentials. See [credential broker](docs/CREDENTIAL_BROKER.md) for its trusted-host assumptions and limitations.

## Roadmap

1. R0.1: threat model, conservative control policy, synthetic tests.
2. R0.2: authorized read-only repository census and dependency advisory evidence.
3. R0.3: redacted evidence ledger and coverage tracking.
4. R0.4: scoped identity and credential broker interface.
5. R0.5: quota, egress, revocation and quarantine integration.
6. R0.6: independent containment and recovery exercises.

See [threat model](docs/THREAT_MODEL.md), [integration plan](docs/INTEGRATION.md), and [incident response](docs/INCIDENT_RESPONSE.md). No fleet assessment has been performed by R0.1. Never put actual credentials into this repository, including fixtures, issues, logs, or CI artifacts.
