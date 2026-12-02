import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from keyshield.ledger import append, reconcile, verify, digest, COUNTS

NOW = '2026-12-01T00:00:00Z'
LATER = '2026-12-02T00:00:00Z'
COLLECTOR = 'c' * 40


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.scope = {'schema': 1, 'repositories': [
            {'id': 'test/one', 'commit': 'a'*40},
            {'id': 'test/two', 'commit': 'b'*40}]}
        counts = dict.fromkeys(COUNTS, 0)
        counts.update(npm_locks=1, inspected_locks=1)
        self.report = {'schema': 1, 'assessment': 'source_only', 'scope_count': 2,
            'inspected_count': 1, 'advisory_snapshot': 'react-2026-01-26',
            'deployment_clearance': False, 'records': [
                {**self.scope['repositories'][0], 'status': 'no_listed_match',
                 'deployment': 'unknown', 'workflow_permissions': 'not_reviewed',
                 'counts': counts},
                {**self.scope['repositories'][1], 'status': 'unavailable',
                 'deployment': 'unknown', 'workflow_permissions': 'not_reviewed'}]}

    def seal(self):
        return append(self.scope, self.report, NOW, COLLECTOR)

    def test_coverage_retains_unavailable(self):
        result = reconcile(self.scope, self.report)
        self.assertTrue(result['all_scope_accounted'])
        self.assertFalse(result['all_source_accessible'])
        self.assertEqual(result['status_counts']['unavailable'], 1)
        self.assertFalse(result['deployment_clearance'])

    def test_missing_and_extra_records(self):
        self.report['records'].pop()
        with self.assertRaises(ValueError):
            self.seal()

    def test_duplicate_record(self):
        self.report['records'][1] = self.report['records'][0]
        with self.assertRaises(ValueError):
            self.seal()

    def test_wrong_commit(self):
        self.report['records'][0]['commit'] = 'd'*40
        with self.assertRaises(ValueError):
            self.seal()

    def test_false_inspected_count(self):
        self.report['inspected_count'] = 2
        with self.assertRaises(ValueError):
            self.seal()

    def test_false_clearance(self):
        self.report['deployment_clearance'] = True
        with self.assertRaises(ValueError):
            self.seal()

    def test_status_mismatch(self):
        self.report['records'][0]['counts']['rce'] = 1
        self.report['records'][0]['counts']['followup'] = 1
        with self.assertRaises(ValueError):
            self.seal()

    def test_count_inconsistent(self):
        self.report['records'][0]['counts']['lock_errors'] = 1
        with self.assertRaises(ValueError):
            self.seal()

    def test_extra_data_rejected(self):
        self.report['records'][0]['secret'] = 'SYNTHETIC_ONLY'
        with self.assertRaises(ValueError):
            self.seal()

    def test_scope_paths_rejected(self):
        self.scope['repositories'][0]['path'] = '/local/private'
        with self.assertRaises(ValueError):
            self.seal()

    def test_reordered_inputs_deterministic(self):
        before = self.seal()
        self.scope['repositories'].reverse()
        self.report['records'].reverse()
        self.assertEqual(before, self.seal())

    def test_valid_chain(self):
        first = self.seal()
        anchor = verify(first)['head']
        second = append(self.scope, self.report, LATER, COLLECTOR, first, anchor)
        checked = verify(second, second['entries'][-1]['hash'])
        self.assertEqual(checked['entries'], 2)
        self.assertTrue(checked['anchor_matched'])
        self.assertFalse(checked['authenticity_proven'])
        self.assertEqual(len(first['entries']), 1)

    def test_append_requires_anchor(self):
        with self.assertRaises(ValueError):
            append(self.scope, self.report, LATER, COLLECTOR, self.seal())

    def test_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            append(self.scope, self.report, '2026-02-30T00:00:00Z', COLLECTOR)

    def test_backward_timestamp(self):
        first = append(self.scope, self.report, LATER, COLLECTOR)
        with self.assertRaises(ValueError):
            append(self.scope, self.report, NOW, COLLECTOR, first, verify(first)['head'])

    def test_tamper_rejected(self):
        ledger = self.seal()
        ledger['entries'][0]['evidence']['collector_commit'] = 'd'*40
        with self.assertRaises(ValueError):
            verify(ledger)

    def test_rehash_detected_by_anchor(self):
        ledger = self.seal()
        old = verify(ledger)['head']
        row = ledger['entries'][0]
        row['evidence']['collector_commit'] = 'd'*40
        row['hash'] = digest({k:v for k,v in row.items() if k != 'hash'})
        self.assertFalse(verify(ledger)['anchor_matched'])
        with self.assertRaises(ValueError):
            verify(ledger, old)

    def test_truncation_detected_by_anchor(self):
        first = self.seal()
        second = append(self.scope, self.report, LATER, COLLECTOR, first, verify(first)['head'])
        with self.assertRaises(ValueError):
            verify(first, verify(second)['head'])

    def test_cli_bad_input_no_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'ledger.json'
            path.write_text('{"schema":1,"entries":[],"secret":"SYNTHETIC_ONLY"}')
            result = subprocess.run([sys.executable, '-m', 'keyshield.ledger', 'verify', str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('SYNTHETIC_ONLY', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
