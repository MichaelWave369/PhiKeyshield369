"""Pure policy evaluation; no secret values, networking or enforcement."""

CONTROLS = (
    'dependency_review',
    'credential_isolation',
    'scoped_authorization',
    'execution_isolation',
    'egress_restriction',
    'compute_budget',
    'persistence_review',
    'revocation_ready',
    'containment_test',
)
STATES = ('pass', 'fail', 'unknown')


def evaluate(inventory):
    """Return fixed reason codes and indexed records, never user-supplied strings."""
    if type(inventory) is not dict or set(inventory) != {'schema', 'records'}:
        raise ValueError('invalid inventory')
    if type(inventory['schema']) is not int or inventory['schema'] != 1:
        raise ValueError('invalid schema')
    records = inventory['records']
    if type(records) is not list or not 1 <= len(records) <= 1000:
        raise ValueError('invalid records')
    results = []
    for index, record in enumerate(records):
        if type(record) is not dict or not set(record).issubset(CONTROLS):
            raise ValueError('invalid controls')
        findings = []
        for control in CONTROLS:
            state = record.get(control, 'unknown')
            if type(state) is not str or state not in STATES:
                raise ValueError('invalid state')
            if state != 'pass':
                findings.append({'control': control, 'reason': (
                    'control_failed' if state == 'fail' else 'evidence_unknown'
                )})
        results.append({'record_index': index, 'status': (
            'blocked' if findings else 'pass'
        ), 'findings': findings})
    return {'schema': 1, 'assessment': 'metadata_only',
            'status': 'blocked' if any(r['findings'] for r in results) else 'pass',
            'records': results}
