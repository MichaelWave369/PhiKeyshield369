import json
import unittest
from unittest.mock import patch

from keyshield import crypto_lock_evidence as locks
import test_crypto_census as fixtures


def npm(packages):
    return json.dumps({'lockfileVersion': 3, 'packages': {'': {}, **packages}}).encode()


class StructuredLockTests(unittest.TestCase):
    def test_npm_exact_name_alias_and_dedup(self):
        r = locks.inspect(b'package-lock.json', npm({
            'node_modules/ssh2': {'version': '1.16.0'},
            'node_modules/a/node_modules/ssh2': {'version': '1.16.0'},
            'node_modules/alias': {'name': '@noble/post-quantum', 'version': '0.5.2'},
            'node_modules/elliptic': {'name': 'unrelated', 'version': '1.0.0'},
            'node_modules/unknown': {'version': '1.0.0', 'description': 'ssh2'},
        }))
        self.assertEqual(r['status'], 'parsed')
        self.assertEqual([(f['package'], f['version']) for f in r['findings']],
                         [('@noble/post-quantum', '0.5.2'), ('ssh2', '1.16.0')])

    def test_npm_redaction_and_links(self):
        r = locks.inspect(b'package-lock.json', npm({
            'node_modules/ssh2': {'version': 'git+https://SECRET.invalid'},
            'node_modules/elliptic': {'link': True, 'resolved': 'SECRET'},
            'node_modules/other': {'version': 'SECRET'},
        }))
        self.assertEqual(r['status'], 'partial')
        self.assertIsNone(r['findings'][0]['version'])
        self.assertNotIn('SECRET', json.dumps(r))

    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError):
            locks.inspect(b'package-lock.json', b'{"lockfileVersion":3,"lockfileVersion":2}')

    def test_unknown_format(self):
        self.assertEqual(locks.inspect(b'go.sum', b'SECRET')['status'], 'unsupported')

    def test_unavailable_toml_parser(self):
        with patch.object(locks, 'tomllib', None):
            self.assertEqual(locks.inspect(b'Cargo.lock', b'')["status"], 'parser_unavailable')

    @unittest.skipIf(locks.tomllib is None, 'requires Python 3.11 TOML parser')
    def test_cargo_and_python(self):
        cargo = b'version = 4\n[[package]]\nname="ed25519-dalek"\nversion="2.1.1"\n'
        uv = b'version = 1\n[[package]]\nname="PyNaCl"\nversion="1.5.0"\n'
        poetry = b'[[package]]\nname="cryptography"\nversion="45.0.0"\n[metadata]\nlock-version="2.1"\n'
        for name, raw, expected in ((b'Cargo.lock', cargo, 'ed25519-dalek'),
                                     (b'uv.lock', uv, 'pynacl'),
                                     (b'poetry.lock', poetry, 'cryptography')):
            with self.subTest(name=name):
                self.assertEqual(locks.inspect(name, raw)['findings'][0]['package'], expected)

    def test_finding_cap(self):
        with patch.object(locks, 'MAX_FINDINGS', 1):
            r = locks.inspect(b'package-lock.json', npm({
                'node_modules/ssh2': {'version': '1.0.0'},
                'node_modules/elliptic': {'version': '2.0.0'},
            }))
        self.assertTrue(r['findings_truncated'])
        self.assertEqual(r['status'], 'partial')


class StructuredGitTests(unittest.TestCase):
    setUp = fixtures.CryptoCensusTests.setUp
    git = fixtures.CryptoCensusTests.git
    write = fixtures.CryptoCensusTests.write
    commit = fixtures.CryptoCensusTests.commit

    def test_pinned_structured_opt_in(self):
        from keyshield.crypto_census import census
        self.write('package-lock.json', npm({'node_modules/ssh2': {'version': '1.0.0'}}).decode())
        self.write('requirements.txt', 'cryptography==45.0.0')
        sha = self.commit()
        self.write('package-lock.json', npm({}).decode())
        scope = {'schema': 1, 'repositories': [
            {'id': 'test/one', 'path': str(self.root), 'commit': sha}]}
        old = census(scope)
        self.assertNotIn('structured_files', old['records'][0])
        new = census(scope, structured=True)
        record = new['records'][0]
        self.assertEqual(new['assessment'], 'crypto_structured_reconnaissance')
        self.assertEqual(record['structured_coverage'], 'partial')
        self.assertEqual(record['algorithm_usage'], 'unknown')
        self.assertFalse(new['deployment_clearance'])
        parsed = next(f for f in record['structured_files'] if f['format'] == 'npm')
        self.assertEqual(parsed['findings'][0]['package'], 'ssh2')
        self.assertRegex(parsed['blob'], r'^[0-9a-f]{40,64}$')
        self.assertNotIn(str(self.root), json.dumps(new))

    def test_invalid_structured_file_preserves_lexical(self):
        from keyshield.crypto_census import scan
        self.write('package-lock.json', 'ssh2 invalid JSON')
        r = scan(self.root, self.commit(), structured=True)
        self.assertEqual(r['file_hits']['transport'], 1)
        self.assertEqual(r['structured_files'][0]['status'], 'invalid')
        self.assertEqual(r['structured_coverage'], 'partial')


if __name__ == '__main__':
    unittest.main()
