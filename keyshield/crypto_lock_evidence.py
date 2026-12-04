"""Structured lockfile evidence; package identities are not algorithm usage."""
import re

from .census import decode

try:
    import tomllib
except ImportError:  # Python 3.10 remains supported for npm.
    tomllib = None

FORMATS = {
    b'package-lock.json': 'npm',
    b'Cargo.lock': 'cargo',
    b'poetry.lock': 'poetry',
    b'uv.lock': 'uv',
}
# Ecosystem-specific allowlist, not a generic crypto classifier.
CARGO = frozenset(('ed25519-dalek', 'x25519-dalek', 'rsa', 'p256', 'p384',
                   'k256', 'ecdsa', 'ml-kem', 'ml-dsa', 'slh-dsa', 'rustls',
                   'ring', 'aws-lc-rs', 'aws-lc-sys', 'openssl', 'openssl-sys',
                   'oqs', 'pqcrypto-kyber', 'pqcrypto-dilithium',
                   'tokio-rustls', 'native-tls', 'russh', 'ssh2'))
NPM = frozenset(('node-rsa', 'elliptic', 'node-forge', 'tweetnacl',
                 'libsodium-wrappers', 'ssh2', '@noble/curves',
                 '@noble/post-quantum', '@noble/hashes', 'jose'))
PYTHON = frozenset(('cryptography', 'pycryptodome', 'pycryptodomex', 'pynacl',
                    'pyopenssl', 'paramiko', 'asyncssh', 'pqcrypto', 'rsa'))
# Only bounded stable numeric versions are emitted. Never emit URLs, source
# identifiers, arbitrary package names, prerelease text or dependency strings.
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){1,3}')
MAX_PACKAGES = 20000
MAX_FINDINGS = 128


def _npm_rows(raw):
    obj = decode(raw)
    if (type(obj) is not dict or type(obj.get('lockfileVersion')) is not int
            or obj['lockfileVersion'] not in (2, 3)):
        raise ValueError('unsupported npm lock')
    packages = obj.get('packages')
    if type(packages) is not dict or '' not in packages or len(packages) > MAX_PACKAGES:
        raise ValueError('invalid npm packages')
    for path, entry in packages.items():
        if type(entry) is not dict:
            raise ValueError('invalid npm entry')
        if not path:
            continue
        if 'node_modules/' not in path or not (
                path.startswith('node_modules/') or '/node_modules/' in path):
            yield None
            continue
        if 'link' in entry and type(entry['link']) is not bool:
            raise ValueError('invalid npm link flag')
        if entry.get('link', False):
            yield None
            continue
        installed = path.rsplit('node_modules/', 1)[-1]
        if not re.fullmatch(r'(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+', installed):
            yield None
            continue
        # The explicit name identifies aliases; installation path alone does not.
        name = entry.get('name', installed)
        if type(name) is not str:
            raise ValueError('invalid npm name')
        yield name, entry.get('version')


def _toml_rows(raw, fmt):
    obj = tomllib.loads(raw.decode('utf-8'))
    if fmt == 'cargo' and (type(obj.get('version')) is not int
                           or obj['version'] not in (3, 4)):
        raise ValueError('unsupported cargo lock')
    if fmt == 'uv' and (type(obj.get('version')) is not int or obj['version'] != 1):
        raise ValueError('unsupported uv lock')
    if fmt == 'poetry':
        meta = obj.get('metadata')
        if type(meta) is not dict or meta.get('lock-version') not in ('2.0', '2.1'):
            raise ValueError('unsupported poetry lock')
    packages = obj.get('package')
    if type(packages) is not list or len(packages) > MAX_PACKAGES:
        raise ValueError('invalid TOML packages')
    for entry in packages:
        if type(entry) is not dict or type(entry.get('name')) is not str:
            raise ValueError('invalid TOML entry')
        name = entry['name']
        if fmt != 'cargo':
            name = re.sub(r'[-_.]+', '-', name).lower()
            # Allowlist uses canonical Python names.
        yield name, entry.get('version')


def inspect(name, raw):
    fmt = FORMATS.get(name)
    if fmt is None:
        return {'format': 'unsupported', 'status': 'unsupported'}
    if fmt != 'npm' and tomllib is None:
        return {'format': fmt, 'status': 'parser_unavailable'}
    allowed = NPM if fmt == 'npm' else CARGO if fmt == 'cargo' else PYTHON
    rows = _npm_rows(raw) if fmt == 'npm' else _toml_rows(raw, fmt)
    found = set()
    unresolved = 0
    count = 0
    truncated = False
    for row in rows:
        count += 1
        if row is None:
            unresolved += 1
            continue
        package, version = row
        if package not in allowed:
            continue
        safe_version = version if type(version) is str and VERSION.fullmatch(version) else None
        if safe_version is None:
            unresolved += 1
        item = (package, safe_version)
        if item not in found:
            if len(found) >= MAX_FINDINGS:
                truncated = True
            else:
                found.add(item)
    return {'format': fmt, 'status': 'partial' if truncated or unresolved else 'parsed',
            'package_entries': count, 'unresolved_entries': unresolved,
            'findings_truncated': truncated,
            'findings': [{'package': p, 'version': v, 'kind': 'lockfile_package_entry'}
                         for p, v in sorted(found, key=lambda x: (x[0], x[1] or ''))]}
