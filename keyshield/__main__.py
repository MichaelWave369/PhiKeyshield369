import json
import sys
from pathlib import Path

from .policy import evaluate


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print('usage: python -m keyshield INVENTORY.json', file=sys.stderr)
        return 2
    try:
        with Path(argv[0]).open('rb') as source:
            raw = source.read(1048577)
        if len(raw) > 1048576:
            raise ValueError('size limit')
        def unique_keys(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate key')
                result[key] = value
            return result
        report = evaluate(json.loads(raw, object_pairs_hook=unique_keys))
    except (OSError, ValueError, TypeError, RecursionError):
        print('invalid inventory', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report['status'] == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
