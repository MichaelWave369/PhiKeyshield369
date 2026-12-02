import concurrent.futures
import unittest

from keyshield.broker import Broker, Denied, Scope
from keyshield.budget import BudgetGate


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.a = Scope('a', 'inference', 'small', 'invoke')
        self.b = Scope('b', 'inference', 'small', 'invoke')
        self.broker = Broker([self.a, self.b], clock=lambda: self.now)
        self.ta = self.broker.issue('a', self.a, 30)
        self.tb = self.broker.issue('b', self.b, 30)
        self.gate = BudgetGate(self.broker, {'a': 60, 'b': 60}, 100)

    def reserve(self, key='r1', amount=40):
        return self.gate.reserve(key, self.ta, 'a', self.a, amount)

    def dispatch(self, key='r1'):
        return self.gate.dispatch(key, self.ta, 'a')

    def test_reservation_charges_hold(self):
        self.reserve()
        self.assertEqual(self.gate.snapshot()['held'], 40)
        self.assertEqual(self.gate.snapshot()['remaining'], 60)

    def test_principal_ceiling(self):
        self.reserve()
        with self.assertRaises(Denied):
            self.reserve('r2', 21)

    def test_global_ceiling(self):
        self.reserve(amount=60)
        with self.assertRaises(Denied):
            self.gate.reserve('b1', self.tb, 'b', self.b, 41)
        self.gate.reserve('b1', self.tb, 'b', self.b, 40)
        self.assertEqual(self.gate.snapshot()['remaining'], 0)

    def test_exact_idempotency(self):
        self.assertEqual(self.reserve(), self.reserve())
        self.assertEqual(self.gate.snapshot()['held'], 40)

    def test_conflicting_replay_denied(self):
        self.reserve()
        with self.assertRaises(Denied):
            self.reserve(amount=39)
        with self.assertRaises(Denied):
            self.gate.reserve('r1', self.tb, 'b', self.b, 40)

    def test_unknown_token_denied(self):
        with self.assertRaises(Denied):
            self.gate.reserve('r1', 'a'*43, 'a', self.a, 1)

    def test_wrong_principal_denied(self):
        with self.assertRaises(Denied):
            self.gate.reserve('r1', self.tb, 'b', self.a, 1)

    def test_one_dispatch(self):
        self.reserve()
        self.assertEqual(self.dispatch().state, 'dispatched')
        with self.assertRaises(Denied):
            self.dispatch()

    def test_revoke_before_dispatch(self):
        self.reserve()
        self.broker.revoke(self.ta)
        with self.assertRaises(Denied):
            self.dispatch()
        self.assertEqual(self.gate.snapshot()['held'], 40)

    def test_expire_before_dispatch(self):
        self.reserve()
        self.now += 30
        with self.assertRaises(Denied):
            self.dispatch()

    def test_wrong_dispatch_principal(self):
        self.reserve()
        with self.assertRaises(Denied):
            self.gate.dispatch('r1', self.tb, 'b')

    def test_cancel_only_before_dispatch(self):
        self.reserve()
        self.gate.cancel('r1')
        self.gate.cancel('r1')
        self.assertEqual(self.gate.snapshot()['held'], 0)
        with self.assertRaises(Denied):
            self.dispatch()

    def test_cancel_after_dispatch_denied(self):
        self.reserve()
        self.dispatch()
        with self.assertRaises(Denied):
            self.gate.cancel('r1')

    def test_uncertain_retains_full_hold(self):
        self.reserve()
        self.dispatch()
        self.gate.uncertain('r1')
        self.gate.uncertain('r1')
        self.assertEqual(self.gate.snapshot()['held'], 40)
        with self.assertRaises(Denied):
            self.gate.cancel('r1')

    def test_settle_releases_unused_units(self):
        self.reserve()
        self.dispatch()
        self.gate.uncertain('r1')
        self.gate.settle('r1', 12)
        result = self.gate.snapshot()
        self.assertEqual((result['held'], result['spent'], result['remaining']), (0, 12, 88))

    def test_settle_idempotent_and_conflicts_denied(self):
        self.reserve()
        self.dispatch()
        self.gate.settle('r1', 10)
        self.gate.settle('r1', 10)
        self.assertEqual(self.gate.snapshot()['spent'], 10)
        with self.assertRaises(Denied):
            self.gate.settle('r1', 11)

    def test_settle_before_dispatch_denied(self):
        self.reserve()
        with self.assertRaises(Denied):
            self.gate.settle('r1', 0)

    def test_overrun_freezes_and_records_real_usage(self):
        self.reserve()
        self.reserve('r2', 10)
        self.dispatch()
        self.gate.settle('r1', 120)
        result = self.gate.snapshot()
        self.assertTrue(result['frozen'])
        self.assertEqual((result['spent'], result['remaining']), (120, 0))
        with self.assertRaises(Denied):
            self.reserve('r3', 1)
        with self.assertRaises(Denied):
            self.dispatch('r2')
        self.gate.cancel('r2')

    def test_invalid_amounts(self):
        for value in (0, -1, True, 1.5, 10**16):
            with self.subTest(value=value), self.assertRaises(Denied):
                self.reserve(amount=value)

    def test_capacity_keeps_terminal_ids(self):
        gate = BudgetGate(self.broker, {'a': 60}, 60, capacity=1)
        gate.reserve('r1', self.ta, 'a', self.a, 1)
        gate.cancel('r1')
        with self.assertRaises(Denied):
            gate.reserve('r2', self.ta, 'a', self.a, 1)

    def test_concurrent_reservations(self):
        def attempt(i):
            try:
                self.reserve(f'r{i}', 10)
                return True
            except Denied:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            accepted = list(pool.map(attempt, range(20)))
        self.assertEqual(sum(accepted), 6)
        self.assertEqual(self.gate.snapshot()['held'], 60)

    def test_concurrent_dispatch(self):
        self.reserve()
        def attempt(_):
            try:
                self.dispatch()
                return True
            except Denied:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(20))), 1)

    def test_snapshot_no_tokens_or_request_ids(self):
        self.reserve('synthetic-request')
        report = repr(self.gate.snapshot())
        self.assertNotIn(self.ta, report)
        self.assertNotIn('synthetic-request', report)


if __name__ == '__main__':
    unittest.main()
