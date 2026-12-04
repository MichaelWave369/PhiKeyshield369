"""Bounded offline cryptographic dependency reconnaissance, never clearance."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from .census import ID, SHA, LIMIT, decode, git
from . import crypto_lock_evidence

# Fixed vocabulary only. Lexical hits are leads, not resolved dependencies.
TOKENS = {
    'ed25519': ('ed25519', 'ed25519-dalek', 'ed25519_dalek'),
    'x25519': ('x25519', 'x25519-dalek', 'x25519_dalek'),
    'rsa': ('rsa', 'node-rsa'),
    'ecc': ('ecdsa', 'p256', 'p384', 'elliptic', 'secp256k1'),
    'ml_kem': ('ml-kem', 'ml_kem', 'mlkem', 'kyber', 'x25519mlkem768'),
    'ml_dsa': ('ml-dsa', 'ml_dsa', 'mldsa', 'dilithium'),
    'slh_dsa': ('slh-dsa', 'slh_dsa', 'sphincsplus'),
    'provider': ('cryptography', 'openssl', 'rustls', 'ring', 'aws-lc-rs',
                 'aws-lc-sys', 'liboqs', 'oqs', 'pqcrypto', 'boringssl',
                 'libsodium', 'pycryptodome', 'pynacl', 'webcrypto', 'node-forge'),
    'transport': ('ssh2', 'paramiko', 'asyncssh', 'russh', 'libssh',
                  'native-tls', 'tokio-rustls', 'pyopenssl', 'golang.org/x/crypto'),
}
# Restrict reads to dependency metadata; never open key/cert/config/source files.
MANIFESTS = frozenset((
    b'Cargo.toml', b'Cargo.lock', b'package.json', b'package-lock.json',
    b'pyproject.toml', b'poetry.lock', b'uv.lock', b'Pipfile', b'Pipfile.lock',
    b'requirements.txt', b'go.mod', b'go.sum', b'vcpkg.json', b'conanfile.txt',
    b'CMakeLists.txt', b'yarn.lock', b'pnpm-lock.yaml', b'composer.json',
    b'composer.lock', b'Gemfile', b'Gemfile.lock', b'pom.xml',
))
# CMake may execute code when built; here it is only read as text.
PATTERNS = {group: re.compile(rb'(?<![a-z0-9_.-])(?:' +
    b'|'.join(re.escape(x.encode()) for x in names) + rb')(?![a-z0-9_.-])', re.I)
    for group, names in TOKENS.items()}
MAX_BLOB = 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_FILES = 128
MAX_TREE_ENTRIES = 50000
MAX_REPOS = 1000
SENSITIVE_PARTS = {b'.ssh', b'.gnupg', b'secrets', b'credentials', b'private', b'keys'}


def classify(raw):
    # Validate text without returning its contents. No raw tokens in reports.
    raw.decode('utf-8', errors='strict')
    if b'\0' in raw:
        raise ValueError('binary metadata')
    return {group: int(bool(pattern.search(raw))) for group, pattern in PATTERNS.items()}


def scan(root, commit, structured=False):
    if not SHA.fullmatch(commit) or git(root, 'cat-file', '-t', commit).strip() != b'commit':
        raise ValueError('not a pinned commit')
    tree = git(root, 'ls-tree', '-r', '-z', '--full-tree', commit)
    rows = tree.split(b'\0')
    if len(rows) - 1 > MAX_TREE_ENTRIES:
        raise ValueError('tree limit')
    counts = dict(tree_entries=0, candidates=0, inspected=0, skipped=0,
                  errors=0, submodules=0, trust_path_hints=0)
    hits = dict.fromkeys(TOKENS, 0)
    total = 0
    structured_files = []
    for row in rows:
        if not row:
            continue
        meta, path = row.split(b'\t', 1)
        mode, kind, oid = meta.split(b' ')
        counts['tree_entries'] += 1
        parts = path.lower().split(b'/')
        name = path.rsplit(b'/', 1)[-1]
        if kind == b'commit':
            counts['submodules'] += 1
        # Metadata-only hints. Names and paths are never included in output.
        if parts[-1].endswith((b'.pem', b'.crt', b'.cer', b'.p12', b'.pfx', b'.key')) or any(
                p in (b'boot', b'firmware', b'uefi', b'pki', b'certs') for p in parts):
            counts['trust_path_hints'] += 1
        if name not in MANIFESTS:
            continue
        counts['candidates'] += 1
        if (mode not in (b'100644', b'100755') or kind != b'blob'
                or SENSITIVE_PARTS.intersection(parts)
                or counts['candidates'] > MAX_FILES):
            counts['skipped'] += 1
            continue
        try:
            blob = oid.decode('ascii')
            if not SHA.fullmatch(blob):
                raise ValueError('invalid object')
            size = int(git(root, 'cat-file', '-s', blob))
            if not 0 <= size <= MAX_BLOB or total + size > MAX_TOTAL:
                counts['skipped'] += 1
                continue
            total += size
            raw = git(root, 'cat-file', 'blob', blob)
            if len(raw) != size:
                raise ValueError('object size mismatch')
            found = classify(raw)
        except (ValueError, TypeError, OSError, subprocess.SubprocessError):
            counts['errors'] += 1
            continue
        counts['inspected'] += 1
        if structured:
            try:
                evidence = crypto_lock_evidence.inspect(name, raw)
            except (ValueError, TypeError, RecursionError):
                evidence = {'format': crypto_lock_evidence.FORMATS.get(name, 'unsupported'),
                            'status': 'invalid'}
            structured_files.append({'blob': blob, **evidence})
        for group, hit in found.items():
            hits[group] += hit
    partial = bool(counts['skipped'] or counts['errors'] or counts['submodules'])
    result = {'status': 'leads_found' if any(hits.values()) or counts['trust_path_hints']
            else 'no_lexical_leads' if counts['inspected'] else 'no_metadata_evidence',
            'metadata_coverage': 'partial' if partial else 'bounded',
            'counts': counts, 'file_hits': hits, 'algorithm_usage': 'unknown',
            'deployment': 'unknown'}
    if structured:
        result['structured_files'] = structured_files
        result['structured_coverage'] = ('partial' if partial or not structured_files or any(
            x['status'] != 'parsed' for x in structured_files) else 'bounded')
    return result


def census(scope, structured=False):
    if (type(scope) is not dict or set(scope) != {'schema', 'repositories'}
            or type(scope['schema']) is not int or scope['schema'] != 1):
        raise ValueError('invalid scope')
    repos = scope['repositories']
    if type(repos) is not list or not 1 <= len(repos) <= MAX_REPOS:
        raise ValueError('invalid scope')
    seen = set()
    for repo in repos:
        if (type(repo) is not dict or set(repo) != {'id', 'path', 'commit'}
                or any(type(v) is not str for v in repo.values())
                or not ID.fullmatch(repo['id']) or not SHA.fullmatch(repo['commit'])
                or not repo['path'] or repo['id'].lower() in seen):
            raise ValueError('invalid repository')
        seen.add(repo['id'].lower())
    records = []
    for repo in repos:
        try:
            root = Path(repo['path'])
            if not root.is_absolute() or not root.is_dir():
                raise ValueError('invalid clone')
            result = scan(root, repo['commit'], structured=structured)
        except (ValueError, TypeError, OSError, subprocess.SubprocessError):
            result = {'status': 'unavailable', 'metadata_coverage': 'unknown',
                      'algorithm_usage': 'unknown', 'deployment': 'unknown'}
        if structured and result['status'] == 'unavailable':
            result['structured_coverage'] = 'unknown'
            result['structured_files'] = []
        records.append({'id': repo['id'], 'commit': repo['commit'], **result})
    return {'schema': 1, 'assessment': ('crypto_structured_reconnaissance' if structured
                           else 'crypto_metadata_reconnaissance'),
            'scope_count': len(repos), 'inspected_count': sum(
                r['status'] != 'unavailable' for r in records),
            'records': records, 'deployment_clearance': False,
            'migration_authority': 'none'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scope')
    parser.add_argument('--structured', action='store_true', help='include lockfile evidence')
    args = parser.parse_args()
    try:
        with open(args.scope, 'rb') as source:
            raw = source.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError('scope limit')
        report = census(decode(raw), structured=args.structured)
    except (ValueError, TypeError, RecursionError, OSError):
        print('invalid scope', file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    # Every result is advisory and needs review, even with no leads.
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
