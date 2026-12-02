"""Durable trusted-host admission prototype using local SQLite transactions."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .broker import Broker, Denied, Scope, label, require
from .budget import Reservation, units

SCHEMA = (
    "CREATE TABLE config (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)",
    "CREATE TABLE quarantine (principal TEXT PRIMARY KEY)",
    """CREATE TABLE requests (
        id TEXT PRIMARY KEY, principal TEXT NOT NULL, audience TEXT NOT NULL,
        resource TEXT NOT NULL, action TEXT NOT NULL,
        maximum INTEGER NOT NULL CHECK(maximum>0),
        state TEXT NOT NULL CHECK(state IN ('reserved','dispatched','uncertain','settled','canceled')),
        actual INTEGER NOT NULL CHECK(actual>=0))""",
    "CREATE TABLE freeze (id INTEGER PRIMARY KEY CHECK(id=1))",
)


class DurableGate:
    """Trusted host only. Explicit initialization; never auto-create on reopen."""

    def __init__(self, path, broker, limits, total_limit, *, capacity=10000, initialize=False):
        require(type(broker) is Broker)
        require(type(limits) is dict and 1 <= len(limits) <= 10000)
        require(type(capacity) is int and 1 <= capacity <= 100000)
        require(type(initialize) is bool)
        self._limits = {label(k): units(v) for k, v in limits.items()}
        self._total = units(total_limit)
        self._capacity = capacity
        self._broker = broker
        self._path = Path(path).absolute()
        self._config = json.dumps({'schema': 1, 'limits': self._limits,
                                  'total': self._total, 'capacity': capacity},
                                 sort_keys=True, separators=(',', ':'))
        if initialize:
            # Exclusive file creation prevents accidentally overwriting an existing ledger.
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            except OSError:
                raise Denied('authorization denied') from None
        with self._tx(check=False) as db:
            if initialize:
                for statement in SCHEMA:
                    db.execute(statement)
                db.execute('INSERT INTO config VALUES (1,?)', (self._config,))
            require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)])
            self._check(db)

    @contextmanager
    def _tx(self, *, check=True):
        db = None
        try:
            db = sqlite3.connect(self._path.as_uri() + '?mode=rw', uri=True,
                                 isolation_level=None, timeout=5)
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            if check:
                self._check(db)
            yield db
            db.execute('COMMIT')
        except sqlite3.Error:
            raise Denied('authorization denied') from None
        finally:
            # Closing an uncommitted transaction rolls it back.
            if db is not None:
                db.close()

    def _check(self, db):
        require(db.execute('SELECT value FROM config WHERE id=1').fetchone() == (self._config,))
        require(db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
                == [('config',), ('freeze',), ('quarantine',), ('requests',)])

    def _active(self, db, principal):
        require(principal in self._limits)
        require(db.execute('SELECT 1 FROM quarantine WHERE principal=?', (principal,)).fetchone() is None)
        require(db.execute('SELECT 1 FROM freeze').fetchone() is None)

    def _authorize(self, db, token, principal, scope):
        require(type(scope) is Scope)
        scope.validate()
        require(principal == scope.principal)
        self._active(db, principal)
        require(self._broker.authorize(token, principal, scope.audience, scope.resource, scope.action))

    def issue(self, principal, scope, ttl):
        """Use this wrapper, not direct broker issuance, on the trusted boundary."""
        label(principal)
        with self._tx() as db:
            self._active(db, principal)
            token = self._broker.issue(principal, scope, ttl)
        return token

    def quarantine(self, principal):
        """Trusted operator; sticky across restarts. Outstanding holds remain."""
        label(principal)
        require(principal in self._limits)
        with self._tx() as db:
            db.execute('INSERT OR IGNORE INTO quarantine VALUES (?)', (principal,))

    def _get(self, db, request_id):
        row = db.execute('SELECT principal,audience,resource,action,maximum,state,actual FROM requests WHERE id=?',
                         (request_id,)).fetchone()
        return None if row is None else Reservation(Scope(*row[:4]), *row[4:])

    def _totals(self, db, principal=None):
        # Python integer sums avoid SQLite SUM overflow even on recorded overruns.
        query = 'SELECT maximum,state,actual FROM requests'
        args = ()
        if principal is not None:
            query += ' WHERE principal=?'
            args = (principal,)
        held = spent = count = 0
        for maximum, state, actual in db.execute(query, args):
            count += 1
            if state in ('reserved', 'dispatched', 'uncertain'):
                held += maximum
            elif state == 'settled':
                spent += actual
        return held, spent, count

    def reserve(self, request_id, token, principal, scope, maximum):
        label(request_id)
        units(maximum)
        with self._tx() as db:
            self._authorize(db, token, principal, scope)
            old = self._get(db, request_id)
            if old is not None:
                require(old.scope == scope and old.maximum == maximum)
                return old
            held, spent, count = self._totals(db)
            ph, ps, _ = self._totals(db, principal)
            require(count < self._capacity and held + spent + maximum <= self._total)
            require(ph + ps + maximum <= self._limits[principal])
            db.execute('INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)',
                       (request_id, scope.principal, scope.audience, scope.resource,
                        scope.action, maximum, 'reserved', 0))
            return self._get(db, request_id)

    def dispatch(self, request_id, token, principal):
        label(request_id)
        with self._tx() as db:
            row = self._get(db, request_id)
            require(row is not None and row.state == 'reserved')
            self._authorize(db, token, principal, row.scope)
            db.execute("UPDATE requests SET state='dispatched' WHERE id=?", (request_id,))
            return self._get(db, request_id)

    def cancel(self, request_id):
        label(request_id)
        with self._tx() as db:
            row = self._get(db, request_id)
            require(row is not None and row.state in ('reserved', 'canceled'))
            db.execute("UPDATE requests SET state='canceled' WHERE id=?", (request_id,))
            return self._get(db, request_id)

    def uncertain(self, request_id):
        label(request_id)
        with self._tx() as db:
            row = self._get(db, request_id)
            require(row is not None and row.state in ('dispatched', 'uncertain'))
            db.execute("UPDATE requests SET state='uncertain' WHERE id=?", (request_id,))
            return self._get(db, request_id)

    def recover_inflight(self):
        """Operator recovery after ALL dispatchers stopped; never replay attempts."""
        with self._tx() as db:
            return db.execute("UPDATE requests SET state='uncertain' WHERE state='dispatched'").rowcount

    def settle(self, request_id, actual):
        label(request_id)
        units(actual, zero=True)
        with self._tx() as db:
            row = self._get(db, request_id)
            require(row is not None and row.state in ('dispatched', 'uncertain', 'settled'))
            if row.state == 'settled':
                require(row.actual == actual)
                return row
            db.execute("UPDATE requests SET state='settled',actual=? WHERE id=?", (actual, request_id))
            if actual > row.maximum:
                db.execute('INSERT OR IGNORE INTO freeze VALUES (1)')
            return self._get(db, request_id)

    def snapshot(self):
        with self._tx() as db:
            held, spent, count = self._totals(db)
            states = dict(db.execute('SELECT state,COUNT(*) FROM requests GROUP BY state'))
            return {'limit': self._total, 'held': held, 'spent': spent,
                    'remaining': max(0, self._total - held - spent), 'records': count,
                    'frozen': db.execute('SELECT 1 FROM freeze').fetchone() is not None,
                    'quarantined': db.execute('SELECT COUNT(*) FROM quarantine').fetchone()[0],
                    'states': {key: states.get(key, 0) for key in
                               ('reserved', 'dispatched', 'uncertain', 'settled', 'canceled')}}
