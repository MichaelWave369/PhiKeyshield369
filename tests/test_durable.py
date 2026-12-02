import concurrent.futures
import tempfile
import unittest
from pathlib import Path

from keyshield.broker import Broker, Denied, Scope
from keyshield.durable import DurableGate


class DurableTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'budget.db'
        self.scope = Scope('a', 'inference', 'small', 'invoke')
        self.other = Scope('b', 'inference', 'small', 'invoke')
        self.broker = Broker([self.scope, self.other])
        self.gate = self.open(initialize=True)
        self.token = self.gate.issue('a', self.scope, 60)

    def open(self, **kwargs):
        return DurableGate(self.path, self.broker, {'a': 60, 'b': 60}, 100, **kwargs)

    def reserve(self, key='r1', amount=40):
        return self.gate.reserve(key, self.token, 'a', self.scope, amount)

    def test_no_implicit_initialization(self):
        missing = Path(self.temp.name) / 'missing.db'
        with self.assertRaises(Denied):
            DurableGate(missing, self.broker, {'a': 60}, 100)
        self.assertFalse(missing.exists())

    def test_no_overwrite(self):
        self.reserve()
        with self.assertRaises(Denied):
            self.open(initialize=True)
        self.assertEqual(self.open().snapshot()['held'], 40)

    def test_policy_mismatch(self):
        with self.assertRaises(Denied):
            DurableGate(self.path, self.broker, {'a': 61, 'b': 60}, 100)

    def test_hold_survives_restart(self):
        self.reserve()
        self.gate = self.open()
        self.assertEqual(self.gate.snapshot()['held'], 40)
        with self.assertRaises(Denied):
            self.reserve('r2', 21)

    def test_quarantine_survives_fresh_broker(self):
        self.reserve()
        self.gate.quarantine('a')
        self.broker = Broker([self.scope, self.other])
        self.gate = self.open()
        with self.assertRaises(Denied):
            self.gate.issue('a', self.scope, 60)
        # Even a capability issued outside the wrapper cannot pass the gate.
        self.token = self.broker.issue('a', self.scope, 60)
        with self.assertRaises(Denied):
            self.gate.dispatch('r1', self.token, 'a')
        with self.assertRaises(Denied):
            self.reserve('r2', 1)
        self.assertEqual(self.gate.snapshot()['held'], 40)
        self.assertIsInstance(self.gate.issue('b', self.other, 60), str)

    def test_recovery_retains_and_prevents_replay(self):
        self.reserve()
        self.gate.dispatch('r1', self.token, 'a')
        self.gate = self.open()
        self.assertEqual(self.gate.recover_inflight(), 1)
        self.assertEqual(self.gate.recover_inflight(), 0)
        self.assertEqual(self.gate.snapshot()['states']['uncertain'], 1)
        self.assertEqual(self.gate.snapshot()['held'], 40)
        with self.assertRaises(Denied):
            self.gate.dispatch('r1', self.token, 'a')
        with self.assertRaises(Denied):
            self.gate.cancel('r1')

    def test_settlement_survives_restart(self):
        self.reserve()
        self.gate.dispatch('r1', self.token, 'a')
        self.gate.recover_inflight()
        self.gate.settle('r1', 12)
        self.gate = self.open()
        self.gate.settle('r1', 12)
        self.assertEqual(self.gate.snapshot()['spent'], 12)
        with self.assertRaises(Denied):
            self.gate.settle('r1', 13)

    def test_overrun_freeze_survives_restart(self):
        self.reserve()
        self.gate.dispatch('r1', self.token, 'a')
        self.gate.settle('r1', 120)
        self.gate = self.open()
        self.assertTrue(self.gate.snapshot()['frozen'])
        self.assertEqual(self.gate.snapshot()['spent'], 120)
        with self.assertRaises(Denied):
            self.reserve('r2', 1)
        with self.assertRaises(Denied):
            self.gate.issue('b', self.other, 60)

    def test_idempotency_and_conflict(self):
        self.reserve()
        self.gate = self.open()
        self.assertEqual(self.reserve().maximum, 40)
        with self.assertRaises(Denied):
            self.reserve(amount=39)
        self.assertEqual(self.gate.snapshot()['held'], 40)

    def test_cancel_releases_but_keeps_id(self):
        self.reserve()
        self.gate.cancel('r1')
        self.gate = self.open()
        self.assertEqual(self.reserve().state, 'canceled')
        self.assertEqual(self.gate.snapshot()['held'], 0)
        with self.assertRaises(Denied):
            self.gate.dispatch('r1', self.token, 'a')

    def test_revoke_before_dispatch(self):
        self.reserve()
        self.broker.revoke(self.token)
        with self.assertRaises(Denied):
            self.gate.dispatch('r1', self.token, 'a')

    def test_concurrent_independent_connections(self):
        def attempt(i):
            try:
                gate = self.open()
                gate.reserve('r'+str(i), self.token, 'a', self.scope, 10)
                return True
            except Denied:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(16)))
        self.assertEqual(sum(results), 6)
        self.assertEqual(self.gate.snapshot()['held'], 60)

    def test_concurrent_dispatch_once(self):
        self.reserve()
        def attempt(_):
            try:
                self.open().dispatch('r1', self.token, 'a')
                return True
            except Denied:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(12))), 1)

    def test_corrupt_database_fails_closed(self):
        self.path.write_bytes(b'not a database')
        with self.assertRaises(Denied):
            self.open()

    def test_raw_token_not_persisted(self):
        self.reserve()
        self.assertNotIn(self.token.encode(), self.path.read_bytes())
        self.assertNotIn(self.token, repr(self.gate.snapshot()))

    def test_global_limit_across_principals(self):
        self.reserve(amount=60)
        token = self.gate.issue('b', self.other, 60)
        with self.assertRaises(Denied):
            self.gate.reserve('b1', token, 'b', self.other, 41)
        self.gate.reserve('b1', token, 'b', self.other, 40)
        self.assertEqual(self.gate.snapshot()['remaining'], 0)


if __name__ == '__main__':
    unittest.main()
