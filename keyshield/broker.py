"""In-process capability prototype; not an authenticated network service."""
import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass

LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}')
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
MAX_TTL = 300


class Denied(Exception):
    """Fixed denial message; never echo input."""


def require(condition):
    if not condition:
        raise Denied('authorization denied')


def label(value):
    require(type(value) is str and LABEL.fullmatch(value) is not None)
    return value


@dataclass(frozen=True)
class Scope:
    principal: str
    audience: str
    resource: str
    action: str

    def validate(self):
        for value in (self.principal, self.audience, self.resource, self.action):
            label(value)


@dataclass(frozen=True)
class _Grant:
    scope: Scope
    expires: float


class Broker:
    """Trusted host owns this object and authenticates every caller out of band.

    No provider credential is stored or returned. A grant only authorizes an
    exact operation; the trusted host must enforce the decision at dispatch.
    """

    def __init__(self, allowed, *, capacity=1024, clock=time.monotonic):
        require(type(capacity) is int and 1 <= capacity <= 10000)
        require(type(allowed) in (list, tuple, set, frozenset) and len(allowed) <= 10000)
        for scope in allowed:
            require(type(scope) is Scope)
            scope.validate()
        self._allowed = frozenset(allowed)
        self._capacity = capacity
        self._clock = clock
        self._grants = {}
        self._disabled = set()
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token):
        require(type(token) is str and TOKEN.fullmatch(token) is not None)
        return hashlib.sha256(token.encode('ascii')).digest()

    def _prune(self, now):
        for key in [key for key, grant in self._grants.items() if grant.expires <= now]:
            del self._grants[key]

    def issue(self, authenticated_principal, scope, ttl):
        label(authenticated_principal)
        require(type(scope) is Scope)
        scope.validate()
        require(type(ttl) is int and 1 <= ttl <= MAX_TTL)
        require(authenticated_principal == scope.principal)
        with self._lock:
            require(scope in self._allowed and scope.principal not in self._disabled)
            now = self._clock()
            self._prune(now)
            require(len(self._grants) < self._capacity)
            token = secrets.token_urlsafe(32)
            key = self._digest(token)
            require(key not in self._grants)
            self._grants[key] = _Grant(scope, now + ttl)
            return token

    def authorize(self, token, authenticated_principal, audience, resource, action):
        """Return False on invalid, expired, revoked or mismatched capabilities."""
        try:
            key = self._digest(token)
            scope = Scope(authenticated_principal, audience, resource, action)
            scope.validate()
            with self._lock:
                now = self._clock()
                self._prune(now)
                grant = self._grants.get(key)
                return (grant is not None and grant.scope == scope and
                        scope in self._allowed and scope.principal not in self._disabled)
        except Denied:
            return False

    def revoke(self, token):
        """Trusted operator only. Idempotent for an already absent valid token."""
        key = self._digest(token)
        with self._lock:
            return self._grants.pop(key, None) is not None

    def disable_principal(self, principal):
        """Trusted operator only. Prevent new issuance and invalidate existing grants."""
        label(principal)
        with self._lock:
            require(any(scope.principal == principal for scope in self._allowed))
            self._disabled.add(principal)
            keys = [key for key, grant in self._grants.items()
                    if grant.scope.principal == principal]
            for key in keys:
                del self._grants[key]
            return len(keys)
