"""Durable measurement admission and versioned reduction receipts."""
from contextlib import closing, contextmanager
from collections import namedtuple
import hashlib
import hmac
import json
import re
import secrets
import sqlite3


class Conflict(ValueError):
    pass


class NotFound(ValueError):
    pass


def reduce_values(version, samples):
    if version == 0:
        return sum(samples)
    if version == 1:
        return sum(value * value for value in samples)
    raise ValueError('unsupported reduction version')


AUDIT_ID_RE = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,40}\Z')
LIMIT_RE = re.compile(r'[0-9]+\Z')
AUDIT_LIMIT_DEFAULT = 128
AUDIT_LIMIT_MAX = 128

# One page of frozen audit records.  ``body`` is the exact NDJSON response
# entity; ``next_after`` is the last name of the page when more rows exist.
AuditPage = namedtuple('AuditPage', ('body', 'next_after'))


def render_audit_line(name, samples_text, version, result):
    """Render one frozen record as a single deterministic NDJSON line."""
    return json.dumps(
        {'name': name,
         'samples': json.loads(samples_text),
         'version': version,
         'result': result},
        separators=(',', ':'),
        ensure_ascii=False,
    ) + '\n'


def render_audit_bytes(rows):
    """Concatenate rendered lines for ordered ``(name, samples, version, result)`` rows."""
    return ''.join(render_audit_line(*row) for row in rows).encode('utf-8')


class Store:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db:
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
                raise RuntimeError('requires SQLite WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER);
                INSERT OR IGNORE INTO policy VALUES(1,0);
                CREATE TABLE IF NOT EXISTS blocks(name TEXT PRIMARY KEY, samples TEXT NOT NULL,
                    version INTEGER NOT NULL, result INTEGER);
                CREATE TABLE IF NOT EXISTS audit_credentials(
                    id TEXT PRIMARY KEY,
                    retired INTEGER NOT NULL DEFAULT 0,
                    retired_digest TEXT);
                CREATE TABLE IF NOT EXISTS audit_records(
                    credential_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    samples TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    result INTEGER,
                    PRIMARY KEY(credential_id, name));
            ''')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute('PRAGMA synchronous=FULL')
        return db

    @contextmanager
    def transaction(self, write=False):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    @staticmethod
    def row(db, name):
        if not isinstance(name, str) or not re.fullmatch('[A-Za-z0-9_-]{1,40}', name):
            raise ValueError('invalid block ID')
        row = db.execute('SELECT samples,version,result FROM blocks WHERE name=?', (name,)).fetchone()
        if row is None:
            raise KeyError(name)
        return {'samples': json.loads(row[0]), 'version': row[1], 'result': row[2]}

    def admit(self, name, samples):
        if not isinstance(samples, list) or not 1 <= len(samples) <= 128 or any(
                type(n) is not int or not -32768 <= n <= 32767 for n in samples):
            raise ValueError('expected signed 16-bit samples')
        with self.transaction(True) as db:
            try:
                existing = self.row(db, name)
            except KeyError:
                version, = db.execute('SELECT version FROM policy').fetchone()
                db.execute('INSERT INTO blocks VALUES (?,?,?,NULL)', (name, json.dumps(samples), version))
                return self.row(db, name)
            if existing['samples'] != samples:
                raise Conflict('conflicting sample replay')
            return existing

    def switch(self, expected):
        with self.transaction(True) as db:
            current, = db.execute('SELECT version FROM policy').fetchone()
            if type(expected) is not int or expected != current or current != 0:
                raise Conflict('stale or already completed cutover')
            db.execute('UPDATE policy SET version=1')
            return {'version': 1}

    def get(self, name):
        with self.transaction() as db:
            return self.row(db, name)

    def summary(self):
        """Return separate totals and completeness for the two measurement units."""
        with self.transaction() as db:
            return [{'version': version, 'admitted': admitted, 'completed': completed,
                     'total': total} for version, admitted, completed, total in db.execute(
                         'SELECT version,count(*),count(result),coalesce(sum(result),0) '
                         'FROM blocks GROUP BY version ORDER BY version')]

    def finish(self, name, version, result):
        with self.transaction(True) as db:
            item = self.row(db, name)
            if (type(version) is not int or type(result) is not int or version != item['version']
                    or result != reduce_values(version, item['samples'])):
                raise Conflict('result does not match frozen reduction')
            db.execute('UPDATE blocks SET result=? WHERE name=?', (result, name))
            return self.row(db, name)

    def audit_create(self):
        """Freeze all version-0 blocks at one point in time.

        The snapshot is materialized in the same durable database and the
        previous credential (if any) is replaced, so at most one credential
        is retained per station.
        """
        with self.transaction(True) as db:
            current_version, = db.execute('SELECT version FROM policy').fetchone()
            if current_version != 1:
                raise Conflict('cutover_pending')
            audit_id = 'aud-' + secrets.token_hex(16)
            while db.execute('SELECT 1 FROM audit_credentials WHERE id=?', (audit_id,)).fetchone():
                audit_id = 'aud-' + secrets.token_hex(16)
            # Replacement: the old credential and its frozen bytes are no longer valid.
            db.execute('DELETE FROM audit_records')
            db.execute('DELETE FROM audit_credentials')
            db.execute('INSERT INTO audit_credentials(id, retired, retired_digest) VALUES(?,0,NULL)',
                       (audit_id,))
            frozen = db.execute(
                'SELECT name, samples, version, result FROM blocks '
                'WHERE version=0 ORDER BY name ASC').fetchall()
            db.executemany(
                'INSERT INTO audit_records(credential_id, name, samples, version, result) '
                'VALUES(?,?,?,?,?)',
                [(audit_id, name, samples, version, result)
                 for name, samples, version, result in frozen])
        return {'id': audit_id}

    @staticmethod
    def parse_page_params(after, limit):
        if after is not None and (not isinstance(after, str) or not NAME_RE.fullmatch(after)):
            raise ValueError('invalid after name')
        if limit is None:
            page_limit = AUDIT_LIMIT_DEFAULT
        else:
            if not isinstance(limit, str) or not LIMIT_RE.fullmatch(limit):
                raise ValueError('invalid limit')
            page_limit = int(limit)
            if not 1 <= page_limit <= AUDIT_LIMIT_MAX:
                raise ValueError('limit must be between 1 and 128')
        return after, page_limit

    def audit_page(self, audit_id, after=None, limit=None):
        """Return one ordered NDJSON page of a frozen credential."""
        if not isinstance(audit_id, str) or not AUDIT_ID_RE.fullmatch(audit_id):
            raise NotFound('audit credential not found')
        after, page_limit = self.parse_page_params(after, limit)
        with self.transaction() as db:
            if db.execute('SELECT 1 FROM audit_credentials WHERE id=?', (audit_id,)).fetchone() is None:
                raise NotFound('audit credential not found')
            if after is None:
                rows = db.execute(
                    'SELECT name, samples, version, result FROM audit_records '
                    'WHERE credential_id=? ORDER BY name ASC LIMIT ?',
                    (audit_id, page_limit + 1)).fetchall()
            else:
                rows = db.execute(
                    'SELECT name, samples, version, result FROM audit_records '
                    'WHERE credential_id=? AND name > ? ORDER BY name ASC LIMIT ?',
                    (audit_id, after, page_limit + 1)).fetchall()
            has_next = len(rows) > page_limit
            page_rows = rows[:page_limit]
            body = render_audit_bytes(page_rows)
            next_after = page_rows[-1][0] if has_next else None
        return AuditPage(body, next_after)

    def audit_digest(self, db, audit_id):
        rows = db.execute(
            'SELECT name, samples, version, result FROM audit_records '
            'WHERE credential_id=? ORDER BY name ASC', (audit_id,)).fetchall()
        return hashlib.sha256(render_audit_bytes(rows)).hexdigest()

    def retire(self, audit_id, digest):
        """Validate a completed frozen review and record the retirement."""
        if not isinstance(audit_id, str) or not AUDIT_ID_RE.fullmatch(audit_id):
            raise NotFound('audit credential not found')
        with self.transaction(True) as db:
            credential = db.execute(
                'SELECT retired FROM audit_credentials WHERE id=?', (audit_id,)).fetchone()
            if credential is None:
                raise NotFound('audit credential not found')
            pending = db.execute(
                'SELECT COUNT(*) FROM audit_records WHERE credential_id=? AND result IS NULL',
                (audit_id,)).fetchone()[0]
            if pending:
                raise Conflict('audit_incomplete')
            expected = self.audit_digest(db, audit_id)
            if not isinstance(digest, str) or not hmac.compare_digest(expected, digest):
                raise Conflict('digest_mismatch')
            db.execute(
                'UPDATE audit_credentials SET retired=1, retired_digest=? WHERE id=?',
                (digest, audit_id))
        return {'retired': True}
