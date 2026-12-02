import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from keyshield.census import census, inspect_lock, scan, AFFECTED, FOLLOWUP


def lock(packages):
    return json.dumps({'lockfileVersion': 3, 'packages': {'': {}, **packages}}).encode()


class LockTests(unittest.TestCase):
    def test_all_listed_rce_versions(self):
        for version in AFFECTED:
            with self.subTest(version=version):
                result = inspect_lock(lock({'node_modules/react-server-dom-webpack': {'version': version}}))
                self.assertEqual(result['rce'], 1)

    def test_followup_versions(self):
        for version in FOLLOWUP:
            with self.subTest(version=version):
                result = inspect_lock(lock({'node_modules/react-server-dom-parcel': {'version': version}}))
                self.assertEqual(result['followup'], 1)

    def test_nested_and_alias(self):
        data = lock({'node_modules/next': {'version': '16.0.0'},
                     'node_modules/x/node_modules/alias': {'name': 'react-server-dom-turbopack', 'version': '19.2.0'}})
        result = inspect_lock(data)
        self.assertEqual((result['rce'], result['framework']), (1, 1))

    def test_patched_specific_snapshot(self):
        result = inspect_lock(lock({'node_modules/react-server-dom-webpack': {'version': '19.2.4'}}))
        self.assertEqual((result['rce'], result['followup']), (0, 0))

    def test_prerelease_unknown(self):
        result = inspect_lock(lock({'node_modules/react-server-dom-webpack': {'version': '19.2.0-canary'}}))
        self.assertEqual(result['unresolved_rsc'], 1)

    def test_unsupported_lock(self):
        with self.assertRaises(ValueError):
            inspect_lock(b'{"lockfileVersion":1}')

    def test_duplicate_lock_key(self):
        with self.assertRaises(ValueError):
            inspect_lock(b'{"lockfileVersion":3,"lockfileVersion":2,"packages":{}}')


class GitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'synthetic@example.invalid')
        self.git('config', 'user.name', 'Synthetic Fixture')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], stderr=subprocess.DEVNULL).decode().strip()

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def test_pinned_not_worktree(self):
        (self.root / 'package.json').write_text('{}')
        p = self.root / 'package-lock.json'
        p.write_bytes(lock({'node_modules/react-server-dom-webpack': {'version': '19.2.0'}}))
        sha = self.commit()
        p.write_bytes(lock({}))
        report = scan(self.root, sha)
        self.assertEqual(report['status'], 'advisory_match')
        self.assertEqual(report['deployment'], 'unknown')

    def test_missing_lock_unknown(self):
        (self.root / 'package.json').write_text('{}')
        self.assertEqual(scan(self.root, self.commit())['status'], 'review_required')

    def test_other_lock_unknown(self):
        (self.root / 'yarn.lock').write_text('SYNTHETIC_ONLY')
        self.assertEqual(scan(self.root, self.commit())['status'], 'review_required')

    def test_framework_requires_review(self):
        (self.root / 'package-lock.json').write_bytes(lock({'node_modules/next': {'version': '16.0.0'}}))
        self.assertEqual(scan(self.root, self.commit())['status'], 'review_required')

    def test_non_js_not_cleared(self):
        (self.root / 'README').write_text('fixture')
        self.assertEqual(scan(self.root, self.commit())['status'], 'no_supported_lock_evidence')

    def test_bad_lock_not_echoed(self):
        (self.root / 'package-lock.json').write_text('SYNTHETIC_ONLY')
        report = scan(self.root, self.commit())
        self.assertEqual(report['counts']['lock_errors'], 1)
        self.assertNotIn('SYNTHETIC_ONLY', json.dumps(report))

    def test_coverage_includes_unavailable(self):
        (self.root / 'package-lock.json').write_bytes(lock({}))
        sha = self.commit()
        report = census({'schema': 1, 'repositories': [
            {'id': 'test/one', 'path': str(self.root), 'commit': sha},
            {'id': 'test/two', 'path': str(self.root / 'missing'), 'commit': sha}]})
        self.assertEqual((report['scope_count'], report['inspected_count']), (2, 1))
        self.assertEqual(report['records'][1]['status'], 'unavailable')
        self.assertFalse(report['deployment_clearance'])
        self.assertNotIn(str(self.root), json.dumps(report))

    def test_duplicate_scope_rejected(self):
        repo = {'id': 'test/one', 'path': str(self.root), 'commit': 'a'*40}
        with self.assertRaises(ValueError):
            census({'schema': 1, 'repositories': [repo, dict(repo, id='TEST/ONE')]})

    def test_no_listed_match_not_clearance(self):
        (self.root / 'package-lock.json').write_bytes(lock({}))
        report = scan(self.root, self.commit())
        self.assertEqual(report['status'], 'no_listed_match')
        self.assertEqual(report['workflow_permissions'], 'not_reviewed')


if __name__ == '__main__':
    unittest.main()
