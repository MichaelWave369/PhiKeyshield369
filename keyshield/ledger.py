"""Strict, offline evidence reconciliation and hash-chain verification."""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone

from .census import ID, SHA, decode

MAX_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 100
ZERO = '0' * 64
HEX = re.compile(r'[0-9a-f]{64}')
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
COUNTS = frozenset(('manifests', 'npm_locks', 'inspected_locks',
    'unsupported_locks', 'lock_errors', 'manifests_without_npm_lock',
    'workflows', 'submodules', 'rce', 'followup', 'unresolved_rsc', 'framework'))
REVIEW = ('unsupported_locks', 'lock_errors', 'manifests_without_npm_lock',
          'submodules', 'unresolved_rsc', 'framework')
SNAPSHOT = 'react-2026-01-26'


def require(condition):
    if not condition:
        raise ValueError('invalid evidence')


def shape(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def timestamp(value):
    require(type(value) is str and STAMP.fullmatch(value))
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def identity(record):
    require(type(record['id']) is str and ID.fullmatch(record['id']))
    require(type(record['commit']) is str and SHA.fullmatch(record['commit']))
    return record['id'].lower(), record['commit']


def expected_scope(scope):
    shape(scope, ('schema', 'repositories'))
    require(type(scope['schema']) is int and scope['schema'] == 1)
    require(type(scope['repositories']) is list and 1 <= len(scope['repositories']) <= 1000)
    result = {}
    for row in scope['repositories']:
        shape(row, ('id', 'commit'))
        name, commit = identity(row)
        require(name not in result)
        result[name] = commit
    return result


def record_status(counts):
    if counts['rce'] or counts['followup']:
        return 'advisory_match'
    if any(counts[k] for k in REVIEW):
        return 'review_required'
    if counts['inspected_locks']:
        return 'no_listed_match'
    return 'no_supported_lock_evidence'


def reconcile(scope, report):
    expected = expected_scope(scope)
    shape(report, ('schema', 'assessment', 'scope_count', 'inspected_count',
                   'records', 'advisory_snapshot', 'deployment_clearance'))
    require(type(report['schema']) is int and report['schema'] == 1)
    require(report['assessment'] == 'source_only')
    require(report['advisory_snapshot'] == SNAPSHOT)
    require(report['deployment_clearance'] is False)
    require(type(report['scope_count']) is int and report['scope_count'] == len(expected))
    require(type(report['records']) is list and len(report['records']) == len(expected))
    counts = dict(advisory_match=0, review_required=0, no_listed_match=0,
                  no_supported_lock_evidence=0, unavailable=0)
    seen = set()
    for row in report['records']:
        require(type(row) is dict)
        base = ('id', 'commit', 'status', 'deployment', 'workflow_permissions')
        status = row.get('status')
        require(type(status) is str and status in counts)
        shape(row, base if status == 'unavailable' else (*base, 'counts'))
        name, commit = identity(row)
        require(name not in seen and expected.get(name) == commit)
        seen.add(name)
        require(row['deployment'] == 'unknown' and row['workflow_permissions'] == 'not_reviewed')
        if status != 'unavailable':
            c = row['counts']
            shape(c, COUNTS)
            require(all(type(v) is int and 0 <= v <= 10**8 for v in c.values()))
            require(c['inspected_locks'] + c['lock_errors'] == c['npm_locks'])
            require(c['manifests_without_npm_lock'] <= c['manifests'])
            require(c['rce'] <= c['followup'])
            require(c['inspected_locks'] or not any(c[k] for k in
                    ('rce', 'followup', 'unresolved_rsc', 'framework')))
            require(record_status(c) == status)
        counts[status] += 1
    require(seen == set(expected))
    inspected = len(expected) - counts['unavailable']
    require(type(report['inspected_count']) is int and report['inspected_count'] == inspected)
    return {'expected': len(expected), 'inspected': inspected,
            'all_scope_accounted': True, 'status_counts': counts,
            'all_source_accessible': inspected == len(expected),
            'deployment_clearance': False}


def evidence(scope, report, observed_at, collector_commit):
    timestamp(observed_at)
    require(type(collector_commit) is str and SHA.fullmatch(collector_commit))
    summary = reconcile(scope, report)
    # Rebuild normalized structures, not arbitrary fields or filesystem paths.
    return {'observed_at': observed_at, 'collector_commit': collector_commit,
            'scope': sorted(scope['repositories'], key=lambda r: r['id'].lower()),
            'report': {**report, 'records': sorted(report['records'], key=lambda r: r['id'].lower())},
            'coverage': summary}


def verify(ledger, expected_head=None):
    shape(ledger, ('schema', 'entries'))
    require(type(ledger['schema']) is int and ledger['schema'] == 1)
    entries = ledger['entries']
    require(type(entries) is list and 1 <= len(entries) <= MAX_ENTRIES)
    previous = ZERO
    last = None
    for i, row in enumerate(entries, 1):
        shape(row, ('sequence', 'previous', 'evidence', 'hash'))
        require(type(row['sequence']) is int and row['sequence'] == i)
        require(row['previous'] == previous)
        e = row['evidence']
        shape(e, ('observed_at', 'collector_commit', 'scope', 'report', 'coverage'))
        rebuilt = evidence({'schema': 1, 'repositories': e['scope']}, e['report'],
                           e['observed_at'], e['collector_commit'])
        require(canonical(rebuilt) == canonical(e))
        when = timestamp(e['observed_at'])
        require(last is None or when >= last)
        last = when
        calculated = digest({k: v for k, v in row.items() if k != 'hash'})
        require(row['hash'] == calculated)
        previous = calculated
    if expected_head is not None:
        require(type(expected_head) is str and HEX.fullmatch(expected_head))
        require(expected_head == previous)
    return {'entries': len(entries), 'head': previous, 'chain_consistent': True,
            'anchor_matched': expected_head is not None, 'authenticity_proven': False}


def append(scope, report, observed_at, collector_commit, ledger=None, expected_head=None):
    if ledger is None:
        require(expected_head is None)
        entries = []
        previous = ZERO
    else:
        require(expected_head is not None)
        previous = verify(ledger, expected_head)['head']
        entries = ledger['entries']
    require(len(entries) < MAX_ENTRIES)
    e = evidence(scope, report, observed_at, collector_commit)
    if entries:
        require(timestamp(observed_at) >= timestamp(entries[-1]['evidence']['observed_at']))
    row = {'sequence': len(entries) + 1, 'previous': previous, 'evidence': e}
    result = {'schema': 1, 'entries': [*entries, {**row, 'hash': digest(row)}]}
    require(len(canonical(result)) <= MAX_BYTES)
    return result


def load(path):
    with open(path, 'rb') as source:
        raw = source.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES)
    return decode(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    create = commands.add_parser('append')
    create.add_argument('scope')
    create.add_argument('report')
    create.add_argument('--observed-at', required=True)
    create.add_argument('--collector-commit', required=True)
    create.add_argument('--ledger')
    create.add_argument('--expected-head')
    check = commands.add_parser('verify')
    check.add_argument('ledger')
    check.add_argument('--expected-head')
    args = parser.parse_args()
    try:
        if args.action == 'append':
            result = append(load(args.scope), load(args.report), args.observed_at,
                            args.collector_commit, load(args.ledger) if args.ledger else None,
                            args.expected_head)
        else:
            result = verify(load(args.ledger), args.expected_head)
        sys.stdout.buffer.write(canonical(result) + b'\n')
    except (ValueError, TypeError, KeyError, RecursionError, OSError, OverflowError):
        print('invalid or inconsistent evidence', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
