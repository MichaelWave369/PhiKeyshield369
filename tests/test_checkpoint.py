import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keyshield.broker import Broker, Denied, Scope
from keyshield.checkpoint import AnchoredGate, MemoryAnchor
from keyshield.integration import CONTRACT, Dispatcher, Request, Result, Route, SyntheticAdapter
from keyshield.readiness import EXTERNAL_BLOCKERS, report


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'gate.db'
        self.scope = Scope('a', 'inference', 'small', 'invoke')
        self.broker = Broker([self.scope])
        self.anchor = MemoryAnchor()
        self.gate = self.open(initialize=True)

    def open(self, **kwargs):
        return AnchoredGate(self.path, self.broker, {'a': 60}, 60,
                            anchor=self.anchor, **kwargs)

    def test_bootstrap_records_head(self):
        self.assertRegex(self.anchor.head(), r'^[0-9a-f]{64}$')

    def test_mutation_advances_head(self):
        first = self.anchor.head()
        self.gate.quarantine('a')
        self.assertNotEqual(first, self.anchor.head())
        self.assertEqual(self.open().snapshot()['quarantined'], 1)

    def test_stale_restore_denied(self):
        backup = self.path.with_name('old.db')
        shutil.copyfile(self.path, backup)
        self.gate.quarantine('a')
        shutil.copyfile(backup, self.path)
        with self.assertRaises(Denied):
            self.open()
        with self.assertRaises(Denied):
            self.gate.issue('a', self.scope, 30)

    def test_missing_anchor_denied_on_reopen(self):
        self.anchor = MemoryAnchor()
        with self.assertRaises(Denied):
            self.open()

    def test_wrong_anchor_denied(self):
        self.anchor = MemoryAnchor('a'*64)
        with self.assertRaises(Denied):
            self.open()

    def test_reopen_with_independently_retained_head(self):
        self.gate.quarantine('a')
        self.anchor = MemoryAnchor(self.anchor.head())
        self.broker = Broker([self.scope])
        self.assertEqual(self.open().snapshot()['quarantined'], 1)
        with self.assertRaises(Denied):
            self.open().issue('a', self.scope, 30)

    def test_no_reinitialize_existing_authority(self):
        with self.assertRaises(Denied):
            self.open(initialize=True)

    def test_failed_operation_preserves_head(self):
        head = self.anchor.head()
        with self.assertRaises(Denied):
            self.gate.cancel('unknown')
        self.assertEqual(self.anchor.head(), head)

    def test_read_only_head_stable(self):
        head = self.anchor.head()
        self.gate.snapshot()
        self.assertEqual(self.anchor.head(), head)

    def test_anchor_rejects_compare_and_swap_conflict(self):
        with self.assertRaises(Denied):
            self.anchor.advance('a'*64, 'b'*64)

    def test_anchor_outage_rolls_back_database(self):
        head = self.anchor.head()
        with patch.object(MemoryAnchor, 'advance', side_effect=Denied('authorization denied')):
            with self.assertRaises(Denied):
                self.gate.quarantine('a')
        self.assertEqual(self.anchor.head(), head)
        self.assertEqual(self.open().snapshot()['quarantined'], 0)

    def test_interrupted_split_commit_fails_closed(self):
        original = self.anchor.advance
        def advance_then_interrupt(previous, current):
            original(previous, current)
            raise Denied('authorization denied')
        with patch.object(self.anchor, 'advance', side_effect=advance_then_interrupt):
            with self.assertRaises(Denied):
                self.gate.quarantine('a')
        with self.assertRaises(Denied):
            self.open()

    def test_budget_dispatch_and_settle_anchored(self):
        token = self.gate.issue('a', self.scope, 30)
        self.gate.reserve('r1', token, 'a', self.scope, 20)
        self.gate.dispatch('r1', token, 'a')
        self.gate.settle('r1', 7)
        self.assertEqual(self.open().snapshot()['spent'], 7)

    def test_dispatcher_uses_anchored_gate(self):
        token = self.gate.issue('a', self.scope, 30)
        route = Route('phigenesis', self.scope, 'synthetic:small', 20)
        d = Dispatcher(self.gate, [route], SyntheticAdapter({'synthetic:small': Result('settled', 7)}))
        request = Request(CONTRACT, 'r1', 'phigenesis', 'inference', 'small', 'invoke')
        self.assertEqual(d.execute('a', 'phigenesis', token, request), Result('settled', 7))
        self.assertEqual(self.open().snapshot()['spent'], 7)

    def test_readiness_never_grants_production_clearance(self):
        result = report()
        self.assertFalse(result['production_ready'])
        self.assertFalse(result['deployment_clearance'])
        self.assertEqual(len(result['blockers']), len(EXTERNAL_BLOCKERS))
        self.assertTrue(all(x['status'] == 'unverified' for x in result['blockers']))

    def test_readiness_cli_nonzero(self):
        result = subprocess.run([sys.executable, '-m', 'keyshield.readiness'],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertIn('"production_ready": false', result.stdout)


if __name__ == '__main__':
    unittest.main()
