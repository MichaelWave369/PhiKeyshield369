# R0.6 durable containment prototype

DurableGate is an alternative to the R0.5 in-memory budget gate. It binds
admission and quarantine to a local SQLite database with explicit initialization,
full synchronous commits and immediate write transactions. Use a trusted local
filesystem with proper locking and durability, restrictive permissions and
protected backups. Initialization must be deliberate and exclusive; reopen
uses read/write mode without creating missing files. A failed initialization
may leave a file requiring operator inspection. Configuration must match on
reopen. This is not protection against a hostile database administrator or
rollback to a stale backup.

The trusted host uses DurableGate.issue and its reserve/dispatch methods;
direct Broker calls are not the production authority. Durable quarantine blocks
new issuance and admission even after a fresh Broker is created, and applies
to already issued capabilities at the gate. Quarantine is sticky, with no
automatic unquarantine. Individual broker tokens remain ephemeral. Dispatch
state is committed before returning permission for one attempt. A crash between
commit and actual dispatch is deliberately treated as potentially consumed.
Provider-side effects are not transactional with SQLite.

After stopping ALL dispatchers, an authorized operator may invoke
recover_inflight to mark dispatched requests uncertain. Holds remain until
trusted settlement; only never-dispatched reservations may be canceled.
No automatic replay. Verified settlement, terminal request identifiers,
overrun freezes and budget limits persist. Independent connections serialize
admissions against the same database; this is not distributed consensus.
No raw capability or provider secret is persisted. The database contains
operational identifiers and must not be published.

No authenticated transport, provider-side enforcement, receipt verification,
external database anchor, durable individual token revocation, or actual
provider integration is implemented. Revocation cannot undo an already
admitted external action. Never recreate a missing database to resume
production; reconcile usage and quarantine through independent trusted
records. Tests use temporary local databases, synthetic identities and
no external services.
