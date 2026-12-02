"""Offline, commit-pinned, read-only source census. Never a deployment attestation."""
import argparse
import json
import os
import re
import subprocess
from pathlib import Path

RSC = frozenset(('react-server-dom-webpack', 'react-server-dom-parcel',
                 'react-server-dom-turbopack'))
FRAMEWORKS = frozenset(('next', 'react-router', 'waku', '@parcel/rsc',
                        '@vitejs/plugin-rsc', 'rwsdk'))
AFFECTED = frozenset(('19.0.0', '19.1.0', '19.1.1', '19.2.0'))
FOLLOWUP = frozenset(
    [f'19.0.{i}' for i in range(4)] +
    [f'19.1.{i}' for i in range(5)] +
    [f'19.2.{i}' for i in range(4)])
OTHER_LOCKS = frozenset(('pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb',
                        'npm-shrinkwrap.json'))
LIMIT = 8 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
VERSION = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)')
ID = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}')


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def inspect_lock(raw):
    lock = decode(raw)
    if type(lock) is not dict or type(lock.get('lockfileVersion')) is not int or lock['lockfileVersion'] not in (2, 3):
        raise ValueError('unsupported lock')
    packages = lock.get('packages')
    if type(packages) is not dict or '' not in packages:
        raise ValueError('invalid packages')
    counts = dict(rce=0, followup=0, unresolved_rsc=0, framework=0)
    for path, entry in packages.items():
        if type(entry) is not dict:
            raise ValueError('invalid package')
        # Check both installation name and explicitly supplied package name (aliases).
        installed = path.rsplit('node_modules/', 1)[-1] if 'node_modules/' in path else ''
        declared = entry.get('name', installed)
        if type(declared) is not str:
            raise ValueError('invalid package name')
        names = {installed, declared}
        if names & FRAMEWORKS:
            counts['framework'] += 1
        if names & RSC:
            v = entry.get('version')
            if type(v) is not str or not VERSION.fullmatch(v) or entry.get('link'):
                counts['unresolved_rsc'] += 1
                continue
            counts['rce'] += int(v in AFFECTED)
            counts['followup'] += int(v in FOLLOWUP)
    return counts


def git(root, *args):
    # Strip inherited Git overrides; forbid prompts and lazy object fetching.
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0',
               GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS='1')
    out = subprocess.run(['git', '-C', str(root), *args], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         check=True, timeout=30).stdout
    if len(out) > LIMIT:
        raise ValueError('output limit')
    return out


def scan(root, commit):
    if not SHA.fullmatch(commit):
        raise ValueError('commit must be full SHA')
    if git(root, 'cat-file', '-t', commit).strip() != b'commit':
        raise ValueError('not a commit')
    raw = git(root, 'ls-tree', '-r', '-z', '--full-tree', commit)
    counts = dict(manifests=0, npm_locks=0, inspected_locks=0, unsupported_locks=0,
                  lock_errors=0, manifests_without_npm_lock=0, workflows=0,
                  submodules=0, rce=0, followup=0, unresolved_rsc=0, framework=0)
    manifests, locks = set(), set()
    for line in raw.split(b'\0'):
        if not line:
            continue
        meta, path = line.split(b'\t', 1)
        mode, kind, oid = meta.split(b' ')
        name = path.rsplit(b'/', 1)[-1]
        directory = path.rpartition(b'/')[0]
        if kind == b'commit':
            counts['submodules'] += 1
        if path.startswith(b'.github/workflows/') and name.endswith((b'.yml', b'.yaml')):
            counts['workflows'] += 1
        if name == b'package.json':
            manifests.add(directory)
        if name in {x.encode() for x in OTHER_LOCKS}:
            counts['unsupported_locks'] += 1
        if name != b'package-lock.json':
            continue
        counts['npm_locks'] += 1
        if mode not in (b'100644', b'100755') or kind != b'blob':
            counts['lock_errors'] += 1
            continue
        try:
            blob = oid.decode('ascii')
            if int(git(root, 'cat-file', '-s', blob)) > LIMIT:
                raise ValueError('lock too large')
            found = inspect_lock(git(root, 'cat-file', 'blob', blob))
        except (ValueError, TypeError, RecursionError, OSError, subprocess.SubprocessError):
            counts['lock_errors'] += 1
            continue
        locks.add(directory)
        counts['inspected_locks'] += 1
        for key, value in found.items():
            counts[key] += value
    counts['manifests'] = len(manifests)
    counts['manifests_without_npm_lock'] = len(manifests - locks)
    if counts['rce'] or counts['followup']:
        status = 'advisory_match'
    elif any(counts[k] for k in ('unsupported_locks', 'lock_errors',
              'manifests_without_npm_lock', 'submodules', 'unresolved_rsc', 'framework')):
        status = 'review_required'
    elif counts['inspected_locks']:
        status = 'no_listed_match'
    else:
        status = 'no_supported_lock_evidence'
    return {'status': status, 'counts': counts, 'deployment': 'unknown',
            'workflow_permissions': 'not_reviewed'}


def census(scope):
    if type(scope) is not dict or set(scope) != {'schema', 'repositories'} or type(scope['schema']) is not int or scope['schema'] != 1:
        raise ValueError('invalid scope')
    repos = scope['repositories']
    if type(repos) is not list or not 1 <= len(repos) <= 1000:
        raise ValueError('invalid scope')
    seen = set()
    for repo in repos:
        if type(repo) is not dict or set(repo) != {'id', 'path', 'commit'}:
            raise ValueError('invalid record')
        if any(type(v) is not str for v in repo.values()):
            raise ValueError('invalid record')
        if not ID.fullmatch(repo['id']) or repo['id'].lower() in seen or not SHA.fullmatch(repo['commit']):
            raise ValueError('invalid record')
        seen.add(repo['id'].lower())
    records = []
    for repo in repos:
        try:
            result = scan(Path(repo['path']), repo['commit'])
        except (ValueError, TypeError, RecursionError, OSError, subprocess.SubprocessError):
            result = {'status': 'unavailable', 'deployment': 'unknown',
                      'workflow_permissions': 'not_reviewed'}
        records.append({'id': repo['id'], 'commit': repo['commit'], **result})
    return {'schema': 1, 'assessment': 'source_only', 'scope_count': len(repos),
            'inspected_count': sum(r['status'] != 'unavailable' for r in records),
            'records': records, 'advisory_snapshot': 'react-2026-01-26',
            'deployment_clearance': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scope', help='explicit local clone inventory JSON')
    args = parser.parse_args()
    try:
        with open(args.scope, 'rb') as source:
            raw = source.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError('scope too large')
        report = census(decode(raw))
    except (ValueError, TypeError, RecursionError, OSError):
        print('invalid scope', file=__import__('sys').stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    # No listed match is NOT proof of safety; other statuses are nonzero.
    return int(any(r['status'] != 'no_listed_match' for r in report['records']))


if __name__ == '__main__':
    raise SystemExit(main())
