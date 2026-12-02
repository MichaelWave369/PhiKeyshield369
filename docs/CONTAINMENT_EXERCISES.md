# R0.8 — BREAK THE SHIELD

Controlled local regression exercises, not an independent external audit,
penetration test, or production security certification. Run:

    python -m unittest discover -s tests -p test_containment.py -v
    python -m unittest discover -s tests -v

The harness creates temporary SQLite stores and synthetic identities. Child
processes use their own ephemeral brokers, commit or deliberately exit with
os._exit at specified boundaries, and never make network requests. Exit
before commit demonstrates rollback of the uncommitted SQLite transaction;
exits after reserve, dispatch, settlement and quarantine demonstrate committed
state survives abrupt process termination on the test filesystem. These are
not power-loss, disk-controller, filesystem corruption or host compromise tests.

| Witness | Expected observation |
|---|---|
| Uncommitted transaction terminated | No reservation persists |
| Reservation committed then process exits | Hold remains |
| Dispatch committed then process exits | Uncertain recovery, no second dispatch |
| Settlement committed then process exits | Reconciliation does not double charge |
| Quarantine committed then process exits | Fresh identity issuance blocked |
| Independent process contention | Six 10-unit reservations fit a 60-unit ceiling |
| Independent process duplicate dispatch | One admission, eleven denied |
| Fresh broker | Prior capability invalid |
| Uncertain outcome then quarantine | Hold retained, only trusted settlement releases |
| Store removed after opening | Fail closed without recreating file |
| Stale database backup replacement | **Known gap: rollback succeeds** |

The last witness deliberately demonstrates the absence of rollback protection.
A passing test for this negative witness does NOT mean the system resisted
rollback. Do not count it as a successful defensive control. A future
implementation must change the witness to require denial when independently
trusted state disagrees. Maintain an externally protected checkpoint and
reconcile before reopening after recovery; the current implementation does not
automate or enforce this check.

Earlier suites cover evidence-chain tampering, scope mismatches, expiration,
budget overruns, route policy and other in-process conditions. No independently
authenticated component identity, native OS egress enforcement, signed provider
receipts, actual provider cost ceiling, provider cancellation, external anchor
or power-loss guarantee has been demonstrated. Actual external dispatch is
still intentionally absent. No other repositories are modified. Production
deployment is blocked pending independent witnesses and operational review.
