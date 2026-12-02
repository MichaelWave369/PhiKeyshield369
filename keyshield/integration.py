"""R0.7 versioned, offline dispatch integration contract; no network transport."""
from dataclasses import dataclass
from types import MappingProxyType

from .broker import Scope, Denied, label, require
from .budget import units
from .durable import DurableGate
from .checkpoint import AnchoredGate

COMPONENTS = frozenset(('phios', 'phigenesis', 'agentora', 'phidote', 'anc',
                        'parallax-watchtower', 'phimemory9', 'phikernel', 'city369'))
CONTRACT = 'keyshield.dispatch.v1'


@dataclass(frozen=True)
class Route:
    component: str
    scope: Scope
    destination: str
    maximum: int

    def validate(self):
        require(type(self.component) is str and self.component in COMPONENTS)
        require(type(self.scope) is Scope)
        self.scope.validate()
        # Destination is an abstract adapter ID, not a URL or network address.
        require(type(self.destination) is str and self.destination.startswith('synthetic:'))
        label(self.destination)
        require(self.destination.count(':') == 1 and '/' not in self.destination)
        require(len(self.destination) > len('synthetic:'))
        units(self.maximum)


@dataclass(frozen=True)
class Request:
    version: str
    request_id: str
    component: str
    audience: str
    resource: str
    action: str


@dataclass(frozen=True)
class Result:
    status: str
    actual: int | None = None


class SyntheticAdapter:
    """Fixed local fixture; no payload, secrets, external effect or transport."""

    def __init__(self, outcomes):
        require(type(outcomes) is dict and 1 <= len(outcomes) <= 10000)
        clean = {}
        for key, outcome in outcomes.items():
            label(key)
            require(key.startswith('synthetic:'))
            require(type(outcome) is Result)
            require(outcome.status in ('settled', 'uncertain'))
            if outcome.status == 'settled':
                units(outcome.actual, zero=True)
            else:
                require(outcome.actual is None)
            clean[key] = outcome
        self._outcomes = MappingProxyType(clean)

    def supports(self, destination):
        return destination in self._outcomes

    def invoke(self, destination):
        require(self.supports(destination))
        return self._outcomes[destination]


class Dispatcher:
    """Trusted host supplies authenticated principal AND component independently.

    Route selection, maximum and destination come from immutable host policy.
    Request data cannot supply an endpoint, a maximum, or an adapter.
    """

    def __init__(self, gate, routes, adapter):
        require(type(gate) in (DurableGate, AnchoredGate) and type(adapter) is SyntheticAdapter)
        require(type(routes) in (list, tuple) and 1 <= len(routes) <= 10000)
        mapping = {}
        scopes = set()
        for route in routes:
            require(type(route) is Route)
            route.validate()
            key = (route.component, route.scope)
            # One exact scope has one destination across all components.
            require(key not in mapping and route.scope not in scopes)
            require(adapter.supports(route.destination))
            mapping[key] = route
            scopes.add(route.scope)
        self._routes = MappingProxyType(mapping)
        self._gate = gate
        self._adapter = adapter

    def _route(self, authenticated_principal, authenticated_component, request):
        label(authenticated_principal)
        require(type(authenticated_component) is str and authenticated_component in COMPONENTS)
        require(type(request) is Request and request.version == CONTRACT)
        label(request.request_id)
        require(request.component == authenticated_component)
        scope = Scope(authenticated_principal, request.audience, request.resource, request.action)
        scope.validate()
        route = self._routes.get((authenticated_component, scope))
        require(route is not None)
        return route

    def execute(self, authenticated_principal, authenticated_component, token, request):
        """Return fixed result; only dispatch transition permits an invocation."""
        route = self._route(authenticated_principal, authenticated_component, request)
        self._gate.reserve(request.request_id, token, authenticated_principal,
                           route.scope, route.maximum)
        self._gate.dispatch(request.request_id, token, authenticated_principal)
        try:
            outcome = self._adapter.invoke(route.destination)
            if outcome.status == 'uncertain':
                self._gate.uncertain(request.request_id)
                return Result('uncertain')
            self._gate.settle(request.request_id, outcome.actual)
            if outcome.actual > route.maximum:
                return Result('overrun', outcome.actual)
            return Result('settled', outcome.actual)
        except Exception:
            # After durable dispatch, a failure must never trigger a retry.
            # If the store is unavailable, the dispatched hold remains on disk.
            try:
                self._gate.uncertain(request.request_id)
            except Denied:
                pass
            return Result('uncertain')

    def summary(self):
        return {'contract': CONTRACT, 'mode': 'synthetic_only',
                'route_count': len(self._routes), 'budget': self._gate.snapshot(),
                'network_enforced': False, 'provider_enforced': False}
