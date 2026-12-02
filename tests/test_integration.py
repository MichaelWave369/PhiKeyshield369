import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from keyshield.broker import Broker, Denied, Scope
from keyshield.durable import DurableGate
from keyshield.integration import CONTRACT, Dispatcher, Request, Result, Route, SyntheticAdapter


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'gate.db'
        self.scope = Scope('agent-a', 'inference', 'small', 'invoke')
        self.other = Scope('agent-b', 'inference', 'small', 'invoke')
        self.broker = Broker([self.scope, self.other])
        self.gate = DurableGate(self.path, self.broker, {'agent-a': 60, 'agent-b': 60}, 100, initialize=True)
        self.token = self.gate.issue('agent-a', self.scope, 120)
        self.route = Route('phigenesis', self.scope, 'synthetic:inference', 30)
        self.request = Request(CONTRACT, 'r1', 'phigenesis', 'inference', 'small', 'invoke')

    def dispatcher(self, outcome=Result('settled', 12)):
        return Dispatcher(self.gate, [self.route], SyntheticAdapter({'synthetic:inference': outcome}))

    def execute(self, dispatcher=None, request=None, principal='agent-a', component='phigenesis', token=None):
        return (dispatcher or self.dispatcher()).execute(principal, component,
            self.token if token is None else token, request or self.request)

    def test_success_and_accounting(self):
        self.assertEqual(self.execute(), Result('settled', 12))
        self.assertEqual(self.gate.snapshot()['spent'], 12)
        self.assertEqual(self.gate.snapshot()['held'], 0)

    def test_unknown_version(self):
        with self.assertRaises(Denied):
            self.execute(request=replace(self.request, version='v2'))
        self.assertEqual(self.gate.snapshot()['records'], 0)

    def test_component_claim_mismatch(self):
        with self.assertRaises(Denied):
            self.execute(request=replace(self.request, component='anc'))

    def test_authenticated_component_mismatch(self):
        with self.assertRaises(Denied):
            self.execute(component='anc')

    def test_wrong_principal(self):
        with self.assertRaises(Denied):
            self.execute(principal='agent-b')

    def test_wrong_scope(self):
        for field, value in [('audience', 'payments'), ('resource', 'large'), ('action', 'delete')]:
            with self.subTest(field=field), self.assertRaises(Denied):
                self.execute(request=replace(self.request, **{field: value}))

    def test_bad_token(self):
        with self.assertRaises(Denied):
            self.execute(token='a'*43)

    def test_revocation_and_quarantine(self):
        self.gate.quarantine('agent-a')
        with self.assertRaises(Denied):
            self.execute()
        self.assertEqual(self.gate.snapshot()['records'], 0)

    def test_replay_denied(self):
        d = self.dispatcher()
        self.execute(d)
        with self.assertRaises(Denied):
            self.execute(d)
        self.assertEqual(self.gate.snapshot()['spent'], 12)

    def test_uncertainty_holds_budget(self):
        d = self.dispatcher(Result('uncertain'))
        self.assertEqual(self.execute(d), Result('uncertain'))
        self.assertEqual(self.gate.snapshot()['held'], 30)
        with self.assertRaises(Denied):
            self.execute(d)

    def test_adapter_failure_uncertain(self):
        d = self.dispatcher()
        with patch.object(SyntheticAdapter, 'invoke', side_effect=RuntimeError('SYNTHETIC_ONLY')):
            self.assertEqual(self.execute(d), Result('uncertain'))
        self.assertEqual(self.gate.snapshot()['states']['uncertain'], 1)
        self.assertEqual(self.gate.snapshot()['held'], 30)

    def test_overrun_freezes(self):
        d = self.dispatcher(Result('settled', 31))
        self.assertEqual(self.execute(d), Result('overrun', 31))
        self.assertTrue(self.gate.snapshot()['frozen'])
        with self.assertRaises(Denied):
            self.execute(d, replace(self.request, request_id='r2'))

    def test_route_cannot_be_url(self):
        for dest in ('https://example.invalid', 'synthetic:https://example.invalid', 'synthetic:'):
            with self.subTest(dest=dest), self.assertRaises(Denied):
                replace(self.route, destination=dest).validate()

    def test_duplicate_scope_across_components_denied(self):
        adapter = SyntheticAdapter({'synthetic:inference': Result('settled', 1)})
        with self.assertRaises(Denied):
            Dispatcher(self.gate, [self.route, replace(self.route, component='anc')], adapter)

    def test_unknown_adapter_destination_denied(self):
        with self.assertRaises(Denied):
            Dispatcher(self.gate, [self.route], SyntheticAdapter({'synthetic:other': Result('settled', 1)}))

    def test_host_route_policy_copied(self):
        routes = [self.route]
        d = Dispatcher(self.gate, routes, SyntheticAdapter({'synthetic:inference': Result('settled', 1)}))
        routes.clear()
        self.assertEqual(self.execute(d), Result('settled', 1))

    def test_summary_redacted_and_not_production(self):
        d = self.dispatcher()
        self.execute(d)
        summary = d.summary()
        self.assertFalse(summary['network_enforced'])
        self.assertFalse(summary['provider_enforced'])
        self.assertNotIn(self.token, repr(summary))
        self.assertNotIn('agent-a', repr(summary))

    def test_budget_denial_precedes_adapter(self):
        d = self.dispatcher(Result('uncertain'))
        self.execute(d)
        self.execute(d, replace(self.request, request_id='r2'))
        with patch.object(SyntheticAdapter, 'invoke') as invoke:
            with self.assertRaises(Denied):
                self.execute(d, replace(self.request, request_id='r3'))
            invoke.assert_not_called()


if __name__ == '__main__':
    unittest.main()
