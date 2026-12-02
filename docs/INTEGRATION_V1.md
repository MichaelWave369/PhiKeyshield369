# R0.7 versioned integration and synthetic route policy

Contract: keyshield.dispatch.v1. The executable integration is confined to
this repository. No other project is connected, modified or certified.

| Component | Proposed trust boundary | Required external witness |
|---|---|---|
| PhiOS | Independently authenticated caller, trusted dispatcher | Native denial and isolation |
| PhiGenesis | Principal, audience and scoped operation | Authenticated agent identity |
| Agentora | Trusted quarantine and reconciliation control | Workload stop and recovery |
| PhiDote | Advisory signal only, no implicit admin authority | Authenticated provenance |
| ANC | Independent spending authority and verified receipt | Provider-side authorization |
| Parallax Watchtower | Aggregate status and coverage | Independent audit provenance |
| PhiMemory9 | No tokens in durable memory | Redaction and retention |
| PhiKernel | Kernel isolation and permission boundary | Native execution evidence |
| City369 | Public workloads without master credentials | Deployment-specific evidence |

A trusted host authenticates both principal and component outside this library.
It installs an immutable mapping from component and exact Scope to a synthetic
destination ID and maximum integer units. Untrusted request fields cannot supply
an endpoint, a budget or a provider adapter. A scope may have only one route in
a dispatcher. The host must keep the same route policy for outstanding requests;
policy changes require quiescence and reconciliation. The durable store binds
scope and maximum, not the full route configuration or component.

The synthetic Dispatcher reserves budget, commits one-time dispatch admission,
invokes a local fixture, and settles verified synthetic outcomes. Unknown
outcomes and adapter failures retain the hold. A cost overrun persists the
emergency freeze. Duplicate dispatch is denied. The summary contains aggregate
counts, not credentials or principal labels.

This is a reference contract, not an actual egress firewall. SyntheticAdapter
does not open sockets or call providers. It accepts named synthetic fixtures
only. Destination names are not resolved. No actual credential mediation,
authenticated transport, provider pricing, signed receipts, OS-level egress,
distributed consistency, authenticated component identities or external project
adapters exist here. Administrative functions and the durable database must
remain inaccessible to untrusted applications. The dispatcher and its policy
are trusted. Provider dispatch races, database rollback and actual provider
side effects remain unresolved. Do not expose this as a production service.

R0.8 will exercise adversarial and crash boundaries; native and provider
witnesses are still required for any operational security claim.
