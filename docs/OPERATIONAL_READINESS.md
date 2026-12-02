# R0.9 — SHIELD ASCENSION

Reference release only. Production clearance is explicitly blocked. Run
`python -m keyshield.readiness` for the unresolved external evidence list.
It exits 1 intentionally and cannot be overridden by self-reported pass flags.

## Checkpoint gate

AnchoredGate composes DurableGate with a synthetic, separately supplied
MemoryAnchor compare-and-swap authority. Initialize only with a new empty
authority and a new database. On reopen supply the independently retained
current digest, never derive it from the database being checked. The logical
digest includes schema, configuration, quarantine, requests and freeze state.
Every operation checks the previous digest and advances the anchor before
committing SQLite. A stale database, missing anchor, mismatched digest or
failed CAS denies the transaction.

This is a reference algorithm, not a production external checkpoint service.
MemoryAnchor is volatile, process-local, and must never be reconstructed from
an untrusted database. The authority and database must have independent trust
and persistence; restoring both to the same stale state defeats detection.
The legacy DurableGate remains unanchored by design; use AnchoredGate in
checkpoint exercises. Dispatcher supports both explicitly, so production
integration must separately require the anchored variant.

Anchor update and SQLite commit are not a distributed atomic transaction.
If interrupted between them, subsequent operations fail closed on mismatch.
A failed operation is not proof that nothing happened. Stop dispatchers,
preserve both histories and reconcile against independently trusted audit
records and verified provider usage before any operator-led repair. Never
reset the anchor to match a suspicious database, discard outstanding holds,
or automatically replay uncertain external operations. No automatic repair
is implemented. Actual durability, cross-host consensus, stale anchor
prevention, malicious host protection and power-loss behavior are unverified.

## Release boundary

Nine external blockers remain listed in the readiness module. Require
independent witnesses for each, not only green synthetic CI. No other
repositories are modified, no credentials are used and no provider or native
network enforcement is performed by this release. The previous R0.8 negative
witness remains valid for legacy DurableGate. The R0.9 positive witness
demonstrates denial by AnchoredGate when the independent checkpoint remains
current. These are separate claims.
