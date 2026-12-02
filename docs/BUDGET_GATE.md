# R0.5 compute budget admission prototype

The trusted host assigns integer accounting units, a global cumulative limit,
and per-principal cumulative limits for a single process lifetime. A budget is
not a price quote or a provider billing guarantee. Costs and authoritative
receipts must be supplied by a trusted dispatcher. No automatic replenishment.

A reservation binds a trusted unique request ID to an exact broker scope and
maximum. Both principal and global held-plus-spent amounts must fit. Duplicate
identical reservations do not charge twice; conflicting reuse is denied.
Dispatch rechecks authorization and transitions once. An equivalent valid
capability for the same authenticated principal and scope may be used.
Cancellation is possible only before dispatch. Ambiguous outcomes retain
the full hold until trusted settlement. Verified actual usage is charged
exactly once; conflicting settlement is rejected. An overrun records the real
amount and freezes all new admission and dispatch rather than hiding the loss.

The host must not interpret a reservation return as dispatch permission;
only the successful dispatch transition authorizes one attempt. It must
enforce the exact resource, operation and maximum at the provider boundary.
No transport, provider adapter, network egress enforcement, receipt
authentication, actual pricing, financial transactions or provider-side quota
is implemented. The broker and budget gate have distinct locks: a revocation
after the dispatch authorization check cannot undo admission or external
side effects. In-flight uncertainty is retained but cannot be resolved by
this library alone. The trusted caller must not retry ambiguous operations.

All state is in memory. Restart loses accounting and disabled identities;
do not restart and resume production without durable reconciliation and
authoritative quarantine state. The record table is bounded; terminal IDs
are retained to avoid reuse. When full, new requests are refused. A global
freeze has no in-process reset. Administrative cancellation, uncertainty and
settlement must be restricted to the trusted host, not exposed to agents.
Synthetic tests exercise integer arithmetic, concurrent admission and
dispatch, revocation, replay and conservative accounting. No real credentials
or provider calls are used.
