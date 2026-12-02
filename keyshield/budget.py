"""Single-process admission and conservative accounting for abstract integer units."""
import threading
from dataclasses import dataclass, replace

from .broker import Broker, Scope, Denied, label, require

MAX_UNITS = 10**15


def units(value, *, zero=False):
    require(type(value) is int and (0 if zero else 1) <= value <= MAX_UNITS)
    return value


@dataclass(frozen=True)
class Reservation:
    scope: Scope
    maximum: int
    state: str = 'reserved'
    actual: int = 0


class BudgetGate:
    """Trusted dispatcher only; no external calls or actual billing enforcement."""

    def __init__(self, broker, limits, total_limit, *, capacity=10000):
        require(type(broker) is Broker)
        require(type(limits) is dict and 1 <= len(limits) <= 10000)
        require(type(capacity) is int and 1 <= capacity <= 100000)
        self._limits = {label(k): units(v) for k, v in limits.items()}
        self._total_limit = units(total_limit)
        self._broker = broker
        self._capacity = capacity
        self._records = {}
        self._held = dict.fromkeys(self._limits, 0)
        self._spent = dict.fromkeys(self._limits, 0)
        self._frozen = False
        self._lock = threading.Lock()

    def _authorized(self, token, scope, principal):
        require(type(scope) is Scope)
        scope.validate()
        require(principal == scope.principal)
        require(self._broker.authorize(token, principal, scope.audience,
                                      scope.resource, scope.action))

    def reserve(self, request_id, token, principal, scope, maximum):
        """Trusted request identifier, immutable exact-scope reservation."""
        label(request_id)
        units(maximum)
        with self._lock:
            self._authorized(token, scope, principal)
            require(not self._frozen and principal in self._limits)
            old = self._records.get(request_id)
            if old is not None:
                require(old.scope == scope and old.maximum == maximum)
                return old
            require(len(self._records) < self._capacity)
            require(self._held[principal] + self._spent[principal] + maximum
                    <= self._limits[principal])
            require(sum(self._held.values()) + sum(self._spent.values()) + maximum
                    <= self._total_limit)
            row = Reservation(scope, maximum)
            self._records[request_id] = row
            self._held[principal] += maximum
            return row

    def dispatch(self, request_id, token, principal):
        """Admit once; trusted caller still must constrain the external operation."""
        label(request_id)
        with self._lock:
            row = self._records.get(request_id)
            require(row is not None and row.state == 'reserved' and not self._frozen)
            self._authorized(token, row.scope, principal)
            self._records[request_id] = replace(row, state='dispatched')
            return self._records[request_id]

    def cancel(self, request_id):
        """Trusted operator: release only a never-dispatched reservation."""
        label(request_id)
        with self._lock:
            row = self._records.get(request_id)
            require(row is not None and row.state in ('reserved', 'canceled'))
            if row.state == 'reserved':
                self._held[row.scope.principal] -= row.maximum
                self._records[request_id] = replace(row, state='canceled')
            return self._records[request_id]

    def uncertain(self, request_id):
        """Timeout or ambiguous provider outcome: retain the entire hold."""
        label(request_id)
        with self._lock:
            row = self._records.get(request_id)
            require(row is not None and row.state in ('dispatched', 'uncertain'))
            self._records[request_id] = replace(row, state='uncertain')
            return self._records[request_id]

    def settle(self, request_id, actual):
        """Trusted verified usage only; record overruns and freeze new admissions."""
        label(request_id)
        units(actual, zero=True)
        with self._lock:
            row = self._records.get(request_id)
            require(row is not None and row.state in ('dispatched', 'uncertain', 'settled'))
            if row.state == 'settled':
                require(row.actual == actual)
                return row
            principal = row.scope.principal
            self._held[principal] -= row.maximum
            self._spent[principal] += actual
            if actual > row.maximum:
                self._frozen = True
            self._records[request_id] = replace(row, state='settled', actual=actual)
            return self._records[request_id]

    def snapshot(self):
        """Aggregate-only report; no token, request ID or scope is emitted."""
        with self._lock:
            held, spent = sum(self._held.values()), sum(self._spent.values())
            return {'limit': self._total_limit, 'held': held, 'spent': spent,
                    'remaining': max(0, self._total_limit - held - spent),
                    'frozen': self._frozen, 'records': len(self._records)}
