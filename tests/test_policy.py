import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from keyshield.policy import CONTROLS, evaluate


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.clean = {'schema': 1, 'records': [dict.fromkeys(CONTROLS, 'pass')]}

    def test_pass(self):
        self.assertEqual(evaluate(self.clean)['status'], 'pass')

    def test_each_failed_control_blocks(self):
        for control in CONTROLS:
            with self.subTest(control=control):
                data = copy.deepcopy(self.clean)
                data['records'][0][control] = 'fail'
                report = evaluate(data)
                self.assertEqual(report['status'], 'blocked')
                self.assertEqual(report['records'][0]['findings'],
                                 [{'control': control, 'reason': 'control_failed'}])

    def test_each_missing_control_blocks(self):
        for control in CONTROLS:
            with self.subTest(control=control):
                data = copy.deepcopy(self.clean)
                del data['records'][0][control]
                self.assertEqual(evaluate(data)['records'][0]['findings'],
                                 [{'control': control, 'reason': 'evidence_unknown'}])

    def test_empty_control_set_blocks(self):
        report = evaluate({'schema': 1, 'records': [{}]})
        self.assertEqual(len(report['records'][0]['findings']), 9)

    def test_unknown_blocks(self):
        self.clean['records'][0]['compute_budget'] = 'unknown'
        self.assertEqual(evaluate(self.clean)['status'], 'blocked')

    def test_one_bad_record_blocks_fleet(self):
        self.clean['records'].append({})
        self.assertEqual(evaluate(self.clean)['status'], 'blocked')

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({'schema': 1, 'records': []})

    def test_bad_schema_rejected(self):
        for version in (True, 2, '1'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                evaluate({'schema': version, 'records': [{}]})

    def test_unexpected_fields_rejected(self):
        self.clean['records'][0]['secret'] = 'SYNTHETIC_ONLY'
        with self.assertRaises(ValueError):
            evaluate(self.clean)

    def test_invalid_states_rejected(self):
        for value in (True, None, [], 'SYNTHETIC_ONLY'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                evaluate({'schema': 1, 'records': [{'compute_budget': value}]})

    def test_deterministic_and_nonmutating(self):
        original = copy.deepcopy(self.clean)
        self.assertEqual(evaluate(self.clean), evaluate(self.clean))
        self.assertEqual(original, self.clean)

    def run_cli(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_text(raw, encoding='utf-8')
            return subprocess.run([sys.executable, '-m', 'keyshield', str(path)],
                                  capture_output=True, text=True)

    def test_cli_pass(self):
        result = self.run_cli(json.dumps(self.clean))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)['status'], 'pass')

    def test_cli_block(self):
        result = self.run_cli('{"schema":1,"records":[{}]}')
        self.assertEqual(result.returncode, 1)

    def test_cli_duplicate_rejected(self):
        result = self.run_cli('{"schema":1,"schema":1,"records":[{}]}')
        self.assertEqual(result.returncode, 2)

    def test_cli_does_not_echo_invalid_data(self):
        result = self.run_cli('{"schema":1,"records":[{"secret":"SYNTHETIC_ONLY"}]}')
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('SYNTHETIC_ONLY', result.stdout + result.stderr)

    def test_cli_oversized_rejected(self):
        result = self.run_cli(' ' * 1048577)
        self.assertEqual(result.returncode, 2)


if __name__ == '__main__':
    unittest.main()
