import concurrent.futures
import unittest

from keyshield.broker import Broker, Denied, Scope


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.scope = Scope('agent-a', 'inference', 'model-small', 'invoke')
        self.other = Scope('agent-b', 'inference', 'model-small', 'invoke')
        self.broker = Broker([self.scope, self.other], capacity=2, clock=lambda: self.now)

    def issue(self, ttl=30):
        return self.broker.issue('agent-a', self.scope, ttl)

    def check(self, token, principal='agent-a', audience='inference',
              resource='model-small', action='invoke'):
        return self.broker.authorize(token, principal, audience, resource, action)

    def test_exact_scope(self):
        self.assertTrue(self.check(self.issue()))

    def test_unknown_scope_denied(self):
        with self.assertRaises(Denied):
            self.broker.issue('agent-a', Scope('agent-a', 'inference', 'model-large', 'invoke'), 10)

    def test_impersonation_denied(self):
        with self.assertRaises(Denied):
            self.broker.issue('agent-b', self.scope, 10)

    def test_each_binding(self):
        token = self.issue()
        for kwargs in ({'principal':'agent-b'}, {'audience':'payments'},
                       {'resource':'model-large'}, {'action':'delete'}):
            with self.subTest(kwargs=kwargs):
                self.assertFalse(self.check(token, **kwargs))

    def test_expiry_boundary(self):
        token = self.issue(10)
        self.now = 109
        self.assertTrue(self.check(token))
        self.now = 110
        self.assertFalse(self.check(token))

    def test_ttl_bounds(self):
        for ttl in (0, -1, 301, True, 1.5):
            with self.subTest(ttl=ttl), self.assertRaises(Denied):
                self.issue(ttl)

    def test_max_ttl(self):
        self.assertTrue(self.check(self.issue(300)))

    def test_invalid_tokens(self):
        for token in ('', 'a'*43, None, b'x', 'a'*1000):
            with self.subTest(token=token):
                self.assertFalse(self.check(token))

    def test_revoke(self):
        token = self.issue()
        self.assertTrue(self.broker.revoke(token))
        self.assertFalse(self.check(token))
        self.assertFalse(self.broker.revoke(token))

    def test_disable_is_scoped(self):
        a = self.issue()
        b = self.broker.issue('agent-b', self.other, 10)
        self.assertEqual(self.broker.disable_principal('agent-a'), 1)
        self.assertFalse(self.check(a))
        self.assertTrue(self.check(b, principal='agent-b'))
        with self.assertRaises(Denied):
            self.issue()

    def test_capacity_prunes_expired(self):
        self.issue(1)
        self.issue(1)
        with self.assertRaises(Denied):
            self.issue()
        self.now += 1
        self.assertTrue(self.check(self.issue()))

    def test_random_tokens_distinct(self):
        self.assertNotEqual(self.issue(), self.issue())

    def test_raw_token_not_stored(self):
        token = self.issue()
        self.assertNotIn(token, repr(self.broker._grants))

    def test_restart_invalidates(self):
        token = self.issue()
        fresh = Broker([self.scope])
        self.assertFalse(fresh.authorize(token, 'agent-a', 'inference', 'model-small', 'invoke'))

    def test_default_deny_empty_policy(self):
        broker = Broker([])
        with self.assertRaises(Denied):
            broker.issue('agent-a', self.scope, 1)

    def test_invalid_label_no_echo(self):
        with self.assertRaisesRegex(Denied, '^authorization denied$'):
            self.broker.issue('secret value SYNTHETIC_ONLY', self.scope, 1)

    def test_concurrent_capacity(self):
        def attempt(_):
            try:
                return self.issue()
            except Denied:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            issued = list(pool.map(attempt, range(20)))
        self.assertEqual(sum(t is not None for t in issued), 2)

    def test_policy_input_mutation(self):
        policy = [self.scope]
        broker = Broker(policy)
        policy.append(self.other)
        with self.assertRaises(Denied):
            broker.issue('agent-b', self.other, 1)


if __name__ == '__main__':
    unittest.main()
