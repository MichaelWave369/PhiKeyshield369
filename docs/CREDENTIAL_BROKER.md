# R0.4 capability broker prototype

The trusted host creates an immutable exact-match allowlist of principal,
audience, resource and action tuples. It authenticates the caller outside this
library and supplies that authenticated identity to issue and authorize.
The broker issues an opaque random 256-bit capability with a lifetime of
1–300 seconds, stores only its SHA-256 digest with grant metadata, and denies
mismatched, unknown, expired or revoked capabilities. No wildcard authority.
The local grant table is bounded and protected by a lock. Expired grants are
pruned; restart invalidates every token. A trusted operator can revoke one
grant or disable a principal and invalidate its grants.

```python
from keyshield.broker import Broker, Scope

scope = Scope("synthetic-agent", "inference", "model-small", "invoke")
broker = Broker([scope])
token = broker.issue("synthetic-agent", scope, 30)
assert broker.authorize(token, "synthetic-agent", "inference", "model-small", "invoke")
broker.revoke(token)
assert not broker.authorize(token, "synthetic-agent", "inference", "model-small", "invoke")
```

## Trust boundary and remaining work

This is an in-process authorization prototype, not an identity provider, vault,
network server or provider credential proxy. Caller identity must be
independently authenticated, never accepted from untrusted request fields.
Administrative methods must not be exposed to untrusted workloads. Tokens
are sensitive bearer material even though use additionally requires a trusted
principal assertion. Never log tokens or commit them.

The trusted dispatcher must bind authorization to the exact operation, enforce
budget and egress policy, and handle in-flight revocation races. An authorization
decision is not atomic with an external side effect and revocation cannot undo
an already dispatched operation. Tokens can be reused within their lifetime;
no one-time or replay-proof semantics are promised. Disable state is local
and not durable; a restart must reload authoritative quarantine policy before
serving production traffic. Host compromise, memory inspection, transport
security, persistence, multi-process consistency, authenticated administration,
rate limiting, provider mediation and external audit are not implemented.
The clock and policy are trusted inputs. Do not deploy this directly as a
security service. R0.5 will begin budget accounting and dispatch boundaries.
