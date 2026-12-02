"""R0.9 rollback detection with a separately trusted checkpoint (synthetic authority)."""
import hashlib
import json
import re
import threading
from contextlib import contextmanager

from .broker import Denied, require
from .durable import DurableGate

HEX = re.compile(r'[0-9a-f]{64}')


class MemoryAnchor:
    """Synthetic CAS authority only. Host must protect and persist real anchors."""

    def __init__(self, expected=None):
        require(expected is None or (type(expected) is str and HEX.fullmatch(expected)))
        self._head = expected
        self._lock = threading.Lock()

    def head(self):
        with self._lock:
            return self._head

    def advance(self, previous, next_head):
        require(type(next_head) is str and HEX.fullmatch(next_head))
        with self._lock:
            require(self._head == previous)
            self._head = next_head


def state_digest(db):
    """Canonical digest of schema and all logical rows, not physical page layout."""
    h = hashlib.sha256(b'keyshield.sqlite.state.v1\n')
    queries = (
        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name",
        "SELECT id,value FROM config ORDER BY id",
        "SELECT principal FROM quarantine ORDER BY principal",
        "SELECT id,principal,audience,resource,action,maximum,state,actual FROM requests ORDER BY id",
        "SELECT id FROM freeze ORDER BY id",
    )
    for query in queries:
        h.update(query.encode('ascii') + b'\n')
        for row in db.execute(query):
            h.update(json.dumps(row, ensure_ascii=True, separators=(',', ':'),
                                allow_nan=False).encode('ascii') + b'\n')
    return h.hexdigest()


class AnchoredGate(DurableGate):
    """Every gate transaction compares the independently supplied current head.

    Anchor advancement precedes SQLite commit. An interrupted split commit
    blocks the gate rather than guessing which state is correct.
    """

    def __init__(self, path, broker, limits, total_limit, *, anchor,
                 capacity=10000, initialize=False):
        require(type(anchor) is MemoryAnchor)
        require(type(initialize) is bool)
        require((anchor.head() is None) == initialize)
        self._anchor = anchor
        self._bootstrap = initialize
        super().__init__(path, broker, limits, total_limit, capacity=capacity,
                         initialize=initialize)
        self._bootstrap = False

    @contextmanager
    def _tx(self, *, check=True):
        with super()._tx(check=check) as db:
            previous = self._anchor.head()
            if self._bootstrap:
                require(previous is None)
            else:
                require(previous is not None and state_digest(db) == previous)
            yield db
            current = state_digest(db)
            # CAS even for read-only operations, so a concurrent anchor change
            # cannot be ignored at this boundary.
            self._anchor.advance(previous, current)
            # Parent commits after this point. No automatic anchor rollback.
