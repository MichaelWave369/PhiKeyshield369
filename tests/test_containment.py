"""Controlled local containment witnesses. No real accounts or network."""
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from keyshield.broker import Broker, Denied, Scope
from keyshield.durable import DurableGate
from keyshield.integration import CONTRACT, Dispatcher, Request, Result, Route, SyntheticAdapter

# Child creates its own broker and capability; no token crosses process arguments.
WORKER = r"""
import os
import sys
from keyshield.broker import Broker, Denied, Scope
from keyshield.durable import DurableGate

path, mode, key = sys.argv[1:]
scope = Scope('a', 'inference', 'small', 'invoke')
broker = Broker([scope])
gate = DurableGate(path, broker, {'a': 60, 'b': 60}, 100)
try:
    if mode == 'quarantine':
        gate.quarantine('a')
        os._exit(23)
    token = gate.issue('a', scope, 120)
    if mode == 'uncommitted':
        with gate._tx() as db:
            db.execute('INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)',
                       (key, 'a', 'inference', 'small', 'invoke', 10, 'reserved', 0))
            os._exit(23)
    gate.reserve(key, token, 'a', scope, 10)
    if mode == 'reserve':
        os._exit(0)
    if mode == 'crash_reserved':
        os._exit(23)
    gate.dispatch(key, token, 'a')
    if mode == 'crash_dispatched':
        os._exit(23)
    if mode == 'crash_settled':
        gate.settle(key, 4)
        os._exit(23)
    if mode == 'dispatch':
        os._exit(0)
except Denied:
    os._exit(1)
os._exit(2)
"""


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'gate.db'
        self.scope = Scope('a', 'inference', 'small', 'invoke')
        self.other = Scope('b', 'inference', 'small', 'invoke')
        self.broker = Broker([self.scope, self.other])
        self.gate = self.open(initialize=True)

    def open(self, **kwargs):
        return DurableGate(self.path, self.broker, {'a': 60, 'b': 60}, 100, **kwargs)

    def child(self, mode, key):
        result = subprocess.run([sys.executable, '-c', WORKER, str(self.path), mode, key],
                                capture_output=True, timeout=30)
        self.assertIn(result.returncode, (0, 1, 23))
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, b'')
        return result.returncode

    def test_crash_uncommitted_rolls_back(self):
        self.assertEqual(self.child('uncommitted', 'r1'), 23)
        self.assertEqual(self.open().snapshot()['records'], 0)

    def test_crash_reserved_preserves_hold(self):
        self.assertEqual(self.child('crash_reserved', 'r1'), 23)
        snap = self.open().snapshot()
        self.assertEqual((snap['held'], snap['states']['reserved']), (10, 1))
        self.assertEqual(self.open().recover_inflight(), 0)

    def test_crash_dispatched_is_uncertain_and_never_replayed(self):
        self.assertEqual(self.child('crash_dispatched', 'r1'), 23)
        gate = self.open()
        self.assertEqual(gate.recover_inflight(), 1)
        self.assertEqual(gate.recover_inflight(), 0)
        self.assertEqual(gate.snapshot()['held'], 10)
        self.assertEqual(gate.snapshot()['states']['uncertain'], 1)
        self.assertEqual(self.child('dispatch', 'r1'), 1)

    def test_crash_after_settlement_does_not_charge_twice(self):
        self.assertEqual(self.child('crash_settled', 'r1'), 23)
        gate = self.open()
        gate.settle('r1', 4)
        self.assertEqual((gate.snapshot()['held'], gate.snapshot()['spent']), (0, 4))
        self.assertEqual(self.child('dispatch', 'r1'), 1)

    def test_quarantine_commit_survives_process_exit(self):
        self.assertEqual(self.child('quarantine', 'unused'), 23)
        self.assertEqual(self.child('reserve', 'r1'), 1)
        self.assertEqual(self.open().snapshot()['quarantined'], 1)
        self.assertIsInstance(self.open().issue('b', self.other, 30), str)

    def test_independent_process_budget_contention(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda i: self.child('reserve', f'r{i}'), range(16)))
        self.assertEqual(results.count(0), 6)
        self.assertEqual(results.count(1), 10)
        self.assertEqual(self.open().snapshot()['held'], 60)

    def test_independent_process_duplicate_dispatch(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: self.child('dispatch', 'same'), range(12)))
        self.assertEqual(results.count(0), 1)
        self.assertEqual(results.count(1), 11)
        snap = self.open().snapshot()
        self.assertEqual((snap['held'], snap['states']['dispatched']), (10, 1))

    def test_capability_cannot_cross_fresh_broker(self):
        token = self.gate.issue('a', self.scope, 30)
        self.broker = Broker([self.scope, self.other])
        with self.assertRaises(Denied):
            self.open().reserve('r1', token, 'a', self.scope, 10)

    def test_timeout_and_quarantine_keep_outstanding_hold(self):
        token = self.gate.issue('a', self.scope, 30)
        route = Route('phigenesis', self.scope, 'synthetic:small', 30)
        d = Dispatcher(self.gate, [route], SyntheticAdapter({'synthetic:small': Result('uncertain')}))
        request = Request(CONTRACT, 'r1', 'phigenesis', 'inference', 'small', 'invoke')
        self.assertEqual(d.execute('a', 'phigenesis', token, request), Result('uncertain'))
        self.gate.quarantine('a')
        self.assertEqual(self.open().snapshot()['held'], 30)
        with self.assertRaises(Denied):
            self.open().cancel('r1')
        self.open().settle('r1', 7)
        self.assertEqual(self.open().snapshot()['spent'], 7)

    def test_missing_database_after_start_denies(self):
        self.path.unlink()
        with self.assertRaises(Denied):
            self.gate.snapshot()
        self.assertFalse(self.path.exists())

    def test_stale_backup_is_known_unprotected_boundary(self):
        # Negative witness, NOT a successful rollback defense: an administrator
        # who replaces the entire trusted DB can erase later quarantine state.
        backup = self.path.with_name('old.db')
        shutil.copyfile(self.path, backup)
        self.gate.quarantine('a')
        self.assertEqual(self.gate.snapshot()['quarantined'], 1)
        shutil.copyfile(backup, self.path)
        self.assertEqual(self.open().snapshot()['quarantined'], 0)
        # Keep this documented until independently anchored rollback defense lands.


if __name__ == '__main__':
    unittest.main()
