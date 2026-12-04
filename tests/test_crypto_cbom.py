import copy
import json
import unittest
from unittest.mock import patch

from keyshield import crypto_cbom
from keyshield.crypto_census import census, TOKENS
from keyshield.crypto_lock_evidence import inspect
import test_crypto_census as fixtures


def report():
    file = inspect(b'package-lock.json', json.dumps({
        'lockfileVersion': 3, 'packages': {'': {},
        'node_modules/ssh2': {'version': '1.16.0'},
        'node_modules/elliptic': {'version': 'SECRET-UNSAFE'}}}).encode())
    file['blob'] = 'b'*40
    return {'schema': 1, 'assessment': 'crypto_structured_reconnaissance',
            'scope_count': 2, 'inspected_count': 1, 'deployment_clearance': False,
            'migration_authority': 'none', 'records': [
                {'id': 'test/one', 'commit': 'a'*40, 'status': 'leads_found',
                 'metadata_coverage': 'bounded', 'structured_coverage': 'partial',
                 'algorithm_usage': 'unknown', 'deployment': 'unknown',
                 'counts': {'tree_entries': 1, 'candidates': 1, 'inspected': 1,
                            'skipped': 0, 'errors': 0, 'submodules': 0, 'trust_path_hints': 0},
                 'file_hits': {k: int(k == 'transport') for k in TOKENS},
                 'structured_files': [file]},
                {'id': 'test/two', 'commit': 'c'*40, 'status': 'unavailable',
                 'metadata_coverage': 'unknown', 'structured_coverage': 'unknown',
                 'algorithm_usage': 'unknown', 'deployment': 'unknown',
                 'structured_files': []}]}


class CBOMTests(unittest.TestCase):
    def test_partial_no_algorithm_invention(self):
        bom = crypto_cbom.export(report())
        self.assertEqual(bom['specVersion'], '1.6')
        self.assertEqual(bom['compositions'], [{'aggregate': 'incomplete'}])
        self.assertNotIn('dependencies', bom)
        by_name = {c['name']: c for c in bom['components']}
        self.assertEqual(set(by_name), {'ssh2', 'elliptic'})
        self.assertEqual(by_name['ssh2']['version'], '1.16.0')
        self.assertNotIn('version', by_name['elliptic'])
        for c in by_name.values():
            self.assertEqual(c['type'], 'library')
            self.assertNotIn('cryptoProperties', c)
            self.assertNotIn('purl', c)
        text = json.dumps(bom)
        self.assertIn('test/two', text)
        self.assertIn('unavailable', text)
        self.assertNotIn('SECRET', text)

    def test_deterministic_order(self):
        r = report()
        expected = crypto_cbom.export(r)
        r['records'][0]['structured_files'][0]['findings'].reverse()
        r['records'].reverse()
        self.assertEqual(crypto_cbom.export(r), expected)

    def test_distinct_repository_provenance(self):
        r = report()
        second = copy.deepcopy(r['records'][0])
        second['id'] = 'test/three'
        r['records'].append(second)
        r['scope_count'] = 3
        r['inspected_count'] = 2
        refs = [c['bom-ref'] for c in crypto_cbom.export(r)['components']]
        self.assertEqual(len(refs), 4)
        self.assertEqual(len(set(refs)), 4)

    def test_duplicate_blob_evidence_deduped(self):
        r = report()
        record = r['records'][0]
        record['structured_files'] *= 2
        for key in ('tree_entries', 'candidates', 'inspected'):
            record['counts'][key] = 2
        self.assertEqual(len(crypto_cbom.export(r)['components']), 2)

    def test_reject_forged_package_and_version(self):
        for key, value in [('package', 'SECRET'), ('version', 'https://SECRET')]:
            r = report()
            r['records'][0]['structured_files'][0]['findings'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                crypto_cbom.export(r)

    def test_reject_clearance_and_nonstructured(self):
        for key, value in [('deployment_clearance', True), ('migration_authority', 'write'),
                           ('assessment', 'crypto_metadata_reconnaissance')]:
            r = report()
            r[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                crypto_cbom.export(r)

    def test_reject_coverage_mismatch(self):
        r = report()
        r['records'][0]['structured_coverage'] = 'bounded'
        with self.assertRaises(ValueError):
            crypto_cbom.export(r)

    def test_reject_scope_mismatch(self):
        r = report()
        r['inspected_count'] = 2
        with self.assertRaises(ValueError):
            crypto_cbom.export(r)

    def test_reject_component_cap(self):
        with patch.object(crypto_cbom, 'MAX_COMPONENTS', 1):
            with self.assertRaises(ValueError):
                crypto_cbom.export(report())

    def test_empty_inventory_is_incomplete(self):
        r = report()
        r['records'] = r['records'][1:]
        r['scope_count'] = 1
        r['inspected_count'] = 0
        bom = crypto_cbom.export(r)
        self.assertEqual(bom['components'], [])
        self.assertEqual(bom['compositions'][0]['aggregate'], 'incomplete')


class GitCBOMTests(unittest.TestCase):
    setUp = fixtures.CryptoCensusTests.setUp
    git = fixtures.CryptoCensusTests.git
    write = fixtures.CryptoCensusTests.write
    commit = fixtures.CryptoCensusTests.commit

    def test_real_pinned_census_to_bom(self):
        self.write('package-lock.json', json.dumps({'lockfileVersion': 3,
                   'packages': {'': {}, 'node_modules/ssh2': {'version': '1.16.0'}}}))
        self.write('go.sum', 'SECRET')
        sha = self.commit()
        self.write('package-lock.json', '{}')
        r = census({'schema': 1, 'repositories': [
            {'id': 'test/one', 'path': str(self.root), 'commit': sha}]}, structured=True)
        bom = crypto_cbom.export(r)
        self.assertEqual(bom['components'][0]['name'], 'ssh2')
        self.assertIn(sha, json.dumps(bom))
        self.assertIn('unsupported', json.dumps(bom))
        self.assertNotIn('SECRET', json.dumps(bom))
        self.assertNotIn(str(self.root), json.dumps(bom))


if __name__ == '__main__':
    unittest.main()
