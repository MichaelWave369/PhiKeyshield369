# PhiKeyshield369

**R0.9 — checkpoint and operational readiness (reference prototype).**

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

## Compute budget gate

The trusted-host budget gate reserves integer units against principal and global ceilings, rechecks capability authorization before one-time dispatch admission, and retains holds on uncertain outcomes. See [budget gate](docs/BUDGET_GATE.md) for limitations; it does not enforce actual provider billing.

## Durable containment

The SQLite-backed durable gate persists quarantine, budget holds, settlement and dispatch state across reopen. See [durable containment](docs/DURABLE_CONTAINMENT.md) for explicit initialization and recovery boundaries. No automatic replay or production provider enforcement.

## Integration contract

The versioned synthetic dispatcher composes scoped capabilities, durable budget admission and an exact route allowlist. See [integration v1](docs/INTEGRATION_V1.md). No network transport or external project integration is active.

## Containment exercises

Run the local process-crash and concurrent admission witnesses described in [BREAK THE SHIELD](docs/CONTAINMENT_EXERCISES.md). A negative witness explicitly demonstrates that stale database rollback remains unprotected. Passing tests do not establish production security.

## Operational readiness

The anchored gate checks a separately supplied checkpoint before every transaction. See [operational readiness](docs/OPERATIONAL_READINESS.md) for split-commit recovery and external trust requirements. Run `python -m keyshield.readiness` (intentionally exits 1). Production clearance is blocked.

## Roadmap

1. R0.1: threat model, conservative control policy, synthetic tests.
2. R0.2: authorized read-only repository census and dependency advisory evidence.
3. R0.3: redacted evidence ledger and coverage tracking.
4. R0.4: scoped identity and credential broker interface.
5. R0.5: budget admission and conservative usage accounting.
6. R0.6: durable quarantine, revocation and recovery.
7. R0.7: ecosystem integration and egress policy.
8. R0.8: independent containment exercises.
9. R0.9: operational readiness.

See [threat model](docs/THREAT_MODEL.md), [integration plan](docs/INTEGRATION.md), and [incident response](docs/INCIDENT_RESPONSE.md). No fleet assessment has been performed by R0.1. Never put actual credentials into this repository, including fixtures, issues, logs, or CI artifacts.
