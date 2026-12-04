"""Offline CycloneDX 1.6 export of observed crypto-related lock entries.

This is a partial component inventory, NOT verified cryptographic usage.
"""
import argparse
import hashlib
import json
import sys

from .census import ID, SHA, LIMIT, decode
from .crypto_census import MAX_FILES, MAX_REPOS, MAX_TREE_ENTRIES, TOKENS
from .crypto_lock_evidence import CARGO, NPM, PYTHON, VERSION, MAX_FINDINGS, MAX_PACKAGES

ALLOW = {'npm': NPM, 'cargo': CARGO, 'poetry': PYTHON, 'uv': PYTHON}
COVERAGE = {'bounded', 'partial', 'unknown'}
COUNT_KEYS = {'tree_entries', 'candidates', 'inspected', 'skipped', 'errors',
              'submodules', 'trust_path_hints'}
REPO_STATUS = {'leads_found', 'no_lexical_leads', 'no_metadata_evidence', 'unavailable'}
FILE_STATUS = {'parsed', 'partial', 'invalid', 'unsupported', 'parser_unavailable'}
MAX_COMPONENTS = 8192
MAX_FILE_RECORDS = 8192


def require(condition):
    if not condition:
        raise ValueError('invalid structured reconnaissance report')


def uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def enum(value, allowed):
    return type(value) is str and value in allowed


def match(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def prop(name, value):
    return {'name': 'phi:keyshield:' + name, 'value': value}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def file_evidence(entry):
    require(type(entry) is dict)
    blob, fmt, status = entry.get('blob'), entry.get('format'), entry.get('status')
    require(match(blob, SHA) and enum(status, FILE_STATUS) and
            enum(fmt, set(ALLOW) | {'unsupported'}))
    parsed = status in ('parsed', 'partial')
    common = {'blob', 'format', 'status'}
    if not parsed:
        require(set(entry) == common)
        require((status == 'unsupported') == (fmt == 'unsupported'))
        require(status != 'parser_unavailable' or fmt in ('cargo', 'poetry', 'uv'))
        return blob, fmt, status, []
    require(fmt in ALLOW and set(entry) == common | {
        'package_entries', 'unresolved_entries', 'findings_truncated', 'findings'})
    count, unresolved = entry['package_entries'], entry['unresolved_entries']
    truncated, findings = entry['findings_truncated'], entry['findings']
    require(uint(count, MAX_PACKAGES) and uint(unresolved, count)
            and type(truncated) is bool and type(findings) is list
            and len(findings) <= min(count, MAX_FINDINGS))
    require((status == 'partial') == bool(unresolved or truncated))
    seen = set()
    for finding in findings:
        require(type(finding) is dict and set(finding) == {'package', 'version', 'kind'})
        package, version = finding['package'], finding['version']
        require(enum(package, ALLOW[fmt]) and
                (version is None or match(version, VERSION)) and
                finding['kind'] == 'lockfile_package_entry')
        require((package, version) not in seen)
        seen.add((package, version))
    require(sum(v is None for _, v in seen) <= unresolved)
    return blob, fmt, status, sorted(seen, key=lambda x: (x[0], x[1] or ''))


def export(report):
    require(type(report) is dict and set(report) == {
        'schema', 'assessment', 'scope_count', 'inspected_count', 'records',
        'deployment_clearance', 'migration_authority'})
    require(type(report['schema']) is int and report['schema'] == 1 and
            report['assessment'] == 'crypto_structured_reconnaissance' and
            report['deployment_clearance'] is False and report['migration_authority'] == 'none')
    records = report['records']
    require(type(records) is list and uint(report['scope_count'], MAX_REPOS)
            and 1 <= len(records) == report['scope_count']
            and uint(report['inspected_count'], len(records)))
    scopes = {}
    components = {}
    file_count = 0
    observed = 0
    for record in records:
        require(type(record) is dict)
        rid, commit, status = record.get('id'), record.get('commit'), record.get('status')
        coverage = record.get('structured_coverage')
        files = record.get('structured_files')
        require(match(rid, ID) and match(commit, SHA) and enum(status, REPO_STATUS)
                and enum(coverage, COVERAGE) and type(files) is list
                and len(files) <= MAX_FILES and rid.lower() not in scopes
                and record.get('algorithm_usage') == 'unknown'
                and record.get('deployment') == 'unknown')
        file_count += len(files)
        require(file_count <= MAX_FILE_RECORDS)
        counts, hits = None, None
        if status == 'unavailable':
            require(set(record) == {'id', 'commit', 'status', 'metadata_coverage',
                    'structured_coverage', 'algorithm_usage', 'deployment', 'structured_files'})
            require(not files and coverage == 'unknown' and
                    record.get('metadata_coverage') == 'unknown')
        else:
            observed += 1
            require(set(record) == {'id', 'commit', 'status', 'metadata_coverage',
                    'structured_coverage', 'algorithm_usage', 'deployment', 'structured_files',
                    'counts', 'file_hits'})
            counts, hits = record.get('counts'), record.get('file_hits')
            metadata_coverage = record.get('metadata_coverage')
            require(type(counts) is dict and enum(metadata_coverage, {'partial', 'bounded'})
                    and uint(counts.get('inspected'), MAX_FILES)
                    and counts['inspected'] == len(files))
            require(coverage != 'unknown' and set(counts) == COUNT_KEYS and
                    all(uint(v, MAX_TREE_ENTRIES) for v in counts.values()) and
                    counts['candidates'] == counts['inspected'] + counts['skipped'] + counts['errors'] and
                    counts['candidates'] <= counts['tree_entries'] and
                    counts['submodules'] <= counts['tree_entries'] and
                    counts['trust_path_hints'] <= counts['tree_entries'] and
                    type(hits) is dict and set(hits) == set(TOKENS) and
                    all(uint(v, counts['inspected']) for v in hits.values()))
            expected_metadata = 'partial' if any(counts[k] for k in ('skipped', 'errors', 'submodules')) else 'bounded'
            expected_status = ('leads_found' if any(hits.values()) or counts['trust_path_hints']
                               else 'no_lexical_leads' if counts['inspected'] else 'no_metadata_evidence')
            require(metadata_coverage == expected_metadata and status == expected_status)
        file_statuses = []
        for entry in files:
            blob, fmt, fstatus, findings = file_evidence(entry)
            file_statuses.append({'blob': blob, 'format': fmt, 'status': fstatus,
                                  'finding_count': len(findings)})
            for package, version in findings:
                # Dedup only identical evidence, never collapse distinct repositories,
                # blobs or lock formats. No package origin is assumed.
                identity = [rid, commit, blob, fmt, package, version]
                ref = 'phi-lock-' + hashlib.sha256(canonical(identity).encode()).hexdigest()
                if ref in components:
                    continue
                require(len(components) < MAX_COMPONENTS)
                component = {'type': 'library', 'name': package, 'bom-ref': ref,
                             'properties': [
                                 prop('repository', rid), prop('commit', commit),
                                 prop('blob', blob), prop('lock-format', fmt),
                                 prop('evidence-kind', 'lockfile_package_entry'),
                                 prop('algorithm-usage', 'unknown'),
                                 prop('registry-origin', 'unverified'),
                                 prop('version-status', 'observed' if version else 'unknown')]}
                if version is not None:
                    component['version'] = version
                components[ref] = component
        if status != 'unavailable':
            expected = 'partial' if (record['metadata_coverage'] == 'partial' or
                         not files or any(f['status'] != 'parsed' for f in file_statuses)) else 'bounded'
            require(coverage == expected)
        scopes[rid.lower()] = {'repository': rid, 'commit': commit, 'status': status,
                              'metadata_coverage': record['metadata_coverage'],
                              'structured_coverage': coverage,
                              'counts': counts, 'lexical_file_hits': hits,
                              'files': sorted(file_statuses, key=canonical)}
    require(observed == report['inspected_count'])
    properties = [
        prop('assessment', 'partial_crypto_dependency_inventory'),
        prop('deployment-clearance', 'false'), prop('migration-authority', 'none'),
        prop('algorithm-usage', 'unknown'), prop('dependency-graph', 'unknown'),
        prop('scope-count', str(len(records))), prop('inspected-count', str(observed)),
        prop('source-report-authenticity', 'unverified')]
    for i, key in enumerate(sorted(scopes)):
        properties.append(prop('scope:' + str(i), canonical(scopes[key])))
    return {'$schema': 'http://cyclonedx.org/schema/bom-1.6.schema.json',
            'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'metadata': {'properties': properties},
            'components': [components[k] for k in sorted(components)],
            'compositions': [{'aggregate': 'incomplete'}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', help='private structured census report JSON')
    args = parser.parse_args()
    try:
        with open(args.report, 'rb') as source:
            raw = source.read(LIMIT + 1)
        require(len(raw) <= LIMIT)
        bom = export(decode(raw))
        output = json.dumps(bom, indent=2, sort_keys=True)
    except (ValueError, TypeError, RecursionError, OSError):
        print('invalid or oversized structured report', file=sys.stderr)
        return 2
    print(output)
    return 0  # serialization success ONLY, not security clearance


if __name__ == '__main__':
    raise SystemExit(main())
