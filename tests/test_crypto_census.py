import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keyshield.crypto_census import census, classify, scan


class CryptoCensusTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Fixture')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args],
                                       stderr=subprocess.DEVNULL).decode().strip()

    def write(self, path, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding='utf-8')

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'synthetic fixture')
        return self.git('rev-parse', 'HEAD')

    def test_fixed_vocabulary(self):
        hits = classify(b'ed25519-dalek = "2"\nml-kem = "0.2"\nrustls = "0.23"')
        self.assertEqual(hits['ed25519'], 1)
        self.assertEqual(hits['ml_kem'], 1)
        self.assertEqual(hits['provider'], 1)
        self.assertEqual(classify(b'not-ed25519')['ed25519'], 0)

    def test_pinned_redacted(self):
        self.write('Cargo.toml', 'ed25519-dalek = "2"\n# SYNTHETIC_MARKER')
        self.write('boot/dev.key', 'SYNTHETIC_KEY')
        self.write('main.rs', 'ml-dsa')
        self.write('secrets/requirements.txt', 'ml-kem')
        sha = self.commit()
        self.write('Cargo.toml', 'ml-kem')
        report = scan(self.root, sha)
        self.assertEqual(report['file_hits']['ed25519'], 1)
        self.assertEqual(report['file_hits']['ml_kem'], 0)
        self.assertEqual(report['file_hits']['ml_dsa'], 0)
        self.assertEqual(report['counts']['trust_path_hints'], 1)
        self.assertEqual(report['counts']['skipped'], 1)
        self.assertEqual(report['metadata_coverage'], 'partial')
        output = json.dumps(report)
        for marker in ('SYNTHETIC', 'dev.key', 'Cargo.toml', str(self.root)):
            self.assertNotIn(marker, output)

    def test_no_leads_not_clearance(self):
        self.write('package.json', '{}')
        sha = self.commit()
        report = census({'schema': 1, 'repositories': [
            {'id': 'test/one', 'path': str(self.root), 'commit': sha},
            {'id': 'test/two', 'path': str(self.root / 'absent'), 'commit': sha}]})
        self.assertEqual(report['inspected_count'], 1)
        self.assertEqual(report['records'][0]['status'], 'no_lexical_leads')
        self.assertEqual(report['records'][1]['status'], 'unavailable')
        self.assertFalse(report['deployment_clearance'])
        self.assertEqual(report['migration_authority'], 'none')

    def test_duplicate_rejected(self):
        r = {'id': 'test/one', 'path': str(self.root), 'commit': 'a'*40}
        with self.assertRaises(ValueError):
            census({'schema': 1, 'repositories': [r, dict(r, id='TEST/ONE')]})

    def test_oversize_not_read(self):
        self.write('Cargo.lock', 'ed25519')
        sha = self.commit()
        with patch('keyshield.crypto_census.MAX_BLOB', 2):
            r = scan(self.root, sha)
        self.assertEqual(r['counts']['skipped'], 1)
        self.assertEqual(r['file_hits']['ed25519'], 0)

    @unittest.skipUnless(os.name == 'posix', 'symlink fixture')
    def test_symlink_not_followed(self):
        self.write('fixture', 'ml-kem')
        (self.root / 'Cargo.toml').symlink_to('fixture')
        r = scan(self.root, self.commit())
        self.assertEqual(r['counts']['skipped'], 1)
        self.assertEqual(r['file_hits']['ml_kem'], 0)

    def test_invalid_utf8(self):
        with self.assertRaises(ValueError):
            classify(b'\xff')

    def test_unsupported_no_evidence(self):
        self.write('main.c', 'RSA')
        self.assertEqual(scan(self.root, self.commit())['status'], 'no_metadata_evidence')


if __name__ == '__main__':
    unittest.main()
