"""Durable measurement admission and versioned reduction receipts."""
from contextlib import closing, contextmanager
from collections import namedtuple
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen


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

# Rows of the post-seal change stream fetched per round trip.  With at most 32
# first-admission/first-completion events in a migration, the whole tail (plus
# probes and retries) stays a small constant number of small JSON bodies.
CATCHUP_PAGE = 256

# Station roles.  ``standby`` rejects every production write; ``sealed`` keeps
# reads but rejects every mutating request forever; ``active`` is the normal
# production role (and the role of every pre-existing data directory).
ROLE_ACTIVE = 'active'
ROLE_STANDBY = 'standby'
ROLE_SEALED = 'sealed'
WRITE_ROLE_REJECTIONS = {
    ROLE_STANDBY: Conflict('standby'),
    ROLE_SEALED: Conflict('sealed'),
}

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
    def __init__(self, path, standby=False):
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
                CREATE TABLE IF NOT EXISTS station_role(
                    id INTEGER PRIMARY KEY CHECK(id=1), role TEXT NOT NULL,
                    move_id TEXT);
                CREATE TABLE IF NOT EXISTS moves(
                    id TEXT PRIMARY KEY,
                    side TEXT NOT NULL,
                    state TEXT NOT NULL,
                    source TEXT,
                    token TEXT,
                    block_cursor INTEGER,
                    audit_cursor INTEGER);
                CREATE TABLE IF NOT EXISTS move_changes(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    name TEXT,
                    credential_id TEXT);
                CREATE TRIGGER IF NOT EXISTS blocks_log_ai AFTER INSERT ON blocks
                BEGIN
                    INSERT INTO move_changes(kind, name) VALUES('block', NEW.name);
                END;
                CREATE TRIGGER IF NOT EXISTS blocks_log_au AFTER UPDATE ON blocks
                BEGIN
                    INSERT INTO move_changes(kind, name) VALUES('block', NEW.name);
                END;
                CREATE TRIGGER IF NOT EXISTS policy_log_au AFTER UPDATE ON policy
                BEGIN
                    INSERT INTO move_changes(kind) VALUES('policy');
                END;
                CREATE TRIGGER IF NOT EXISTS audit_cred_log_ai AFTER INSERT ON audit_credentials
                BEGIN
                    INSERT INTO move_changes(kind, credential_id)
                        VALUES('audit_cred', NEW.id);
                END;
                CREATE TRIGGER IF NOT EXISTS audit_cred_log_au AFTER UPDATE ON audit_credentials
                BEGIN
                    INSERT INTO move_changes(kind, credential_id)
                        VALUES('audit_cred', NEW.id);
                END;
                CREATE TRIGGER IF NOT EXISTS audit_cred_log_ad AFTER DELETE ON audit_credentials
                BEGIN
                    INSERT INTO move_changes(kind, credential_id)
                        VALUES('audit_cred_del', OLD.id);
                END;
                CREATE TRIGGER IF NOT EXISTS audit_rec_log_ai AFTER INSERT ON audit_records
                BEGIN
                    INSERT INTO move_changes(kind, name, credential_id)
                        VALUES('audit_rec', NEW.name, NEW.credential_id);
                END;
                CREATE TRIGGER IF NOT EXISTS audit_rec_log_ad AFTER DELETE ON audit_records
                BEGIN
                    INSERT INTO move_changes(kind, name, credential_id)
                        VALUES('audit_rec_del', OLD.name, OLD.credential_id);
                END;
            ''')
            if db.execute('SELECT 1 FROM station_role').fetchone() is None:
                role = ROLE_STANDBY if standby else ROLE_ACTIVE
                db.execute('INSERT INTO station_role(id, role, move_id) VALUES(1,?,NULL)',
                           (role,))
            db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute('PRAGMA synchronous=FULL')
        return db

    @property
    def migration(self):
        return Migration(self)

    def station_role(self):
        with self.transaction() as db:
            return db.execute('SELECT role FROM station_role WHERE id=1').fetchone()[0]

    @contextmanager
    def transaction(self, write=False):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    @staticmethod
    def require_writable(db):
        """Reject production writes while the station is standby or sealed."""
        role, = db.execute('SELECT role FROM station_role WHERE id=1').fetchone()
        if role in WRITE_ROLE_REJECTIONS:
            raise WRITE_ROLE_REJECTIONS[role]
        return role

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
            self.require_writable(db)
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
            self.require_writable(db)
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
            self.require_writable(db)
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
            self.require_writable(db)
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
            self.require_writable(db)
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


def _http_json(address, route, body=None, timeout=8):
    """GET JSON from, or POST JSON to, another trusted internal station.

    A dropped keep-alive connection is retried once so that an interrupted
    takeover never leaves a stale socket masquerading as an outage.  Only the
    GET (safe) migration fetches are retried, and only for connection-level
    failures — a server that answered (HTTPError) is never retried blindly.
    """
    from urllib.error import HTTPError
    data = None if body is None else json.dumps(body).encode()
    request = Request('http://' + address + route, data=data)
    if data is not None:
        with urlopen(request, timeout=timeout) as reply:
            return json.load(reply)
    try:
        with urlopen(request, timeout=timeout) as reply:
            return json.load(reply)
    except HTTPError:
        raise
    except (ConnectionError, OSError):
        with urlopen(Request('http://' + address + route),
                     timeout=timeout) as reply:
            return json.load(reply)


def _check_move_id(move_id):
    # Migration ids reuse the block-name value rule.
    if not isinstance(move_id, str) or not NAME_RE.fullmatch(move_id):
        raise ValueError('invalid migration id')
    return move_id


def _check_source(source):
    """Validate a trusted internal ``host:port`` station address."""
    if not isinstance(source, str) or len(source) > 255:
        raise ValueError('invalid source address')
    if source.startswith('['):
        # Bracketed IPv6 literal, e.g. [::1]:8080.
        match = re.fullmatch(r'\[([0-9a-fA-F:]{2,45})\]:([0-9]{1,5})', source)
        if not match:
            raise ValueError('invalid source address')
        host, port = match.group(1), int(match.group(2))
    else:
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}:[0-9]{1,5}', source):
            raise ValueError('invalid source address')
        host, port = source.rsplit(':', 1)
        port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError('invalid source address')
    parts = urlsplit('http://' + source)
    if not parts.hostname or parts.path not in ('', '/') or parts.query or parts.fragment:
        raise ValueError('invalid source address')
    return source


class Migration:
    """Online station migration: standby prepare, source seal, standby activate."""

    def __init__(self, store):
        self.store = store

    # -- shared helpers -----------------------------------------------------

    @staticmethod
    def _role(db):
        return db.execute('SELECT role FROM station_role WHERE id=1').fetchone()[0]

    @staticmethod
    def _move(db, move_id):
        return db.execute(
            'SELECT side,state,source,token,block_cursor,audit_cursor FROM moves WHERE id=?',
            (move_id,)).fetchone()

    @staticmethod
    def _has_other_move(db, move_id):
        return db.execute('SELECT 1 FROM moves WHERE id<>? LIMIT 1', (move_id,)).fetchone() is not None

    # -- source station -----------------------------------------------------

    def probe(self, move_id, token):
        """First contact registers the migration; an unsealed source answers
        with the durable ``source_open`` conflict (raised after commit so the
        registration survives), a sealed source returns its transfer token."""
        _check_move_id(move_id)
        if token is not None and not isinstance(token, str):
            raise ValueError('invalid migration token')
        with self.store.transaction(True) as db:
            role = self._role(db)
            if role == ROLE_STANDBY:
                raise Conflict('standby')
            row = self._move(db, move_id)
            if row is None:
                if self._has_other_move(db, move_id):
                    raise Conflict('move_conflict')
                token_value = secrets.token_hex(16)
                db.execute(
                    "INSERT INTO moves(id,side,state,source,token,block_cursor,audit_cursor) "
                    "VALUES(?,?, 'sealing', NULL, ?, 0, 0)",
                    (move_id, 'source', token_value))
                sealed = False
                saved_token = token_value
            else:
                side, state, _, saved_token, _, _ = row
                if side != 'source':
                    raise Conflict('move_conflict')
                sealed = state == 'sealed'
                if sealed and token and not hmac.compare_digest(token, saved_token or ''):
                    raise Conflict('bad migration token')
        # Raised after the transaction commits so any registration above is
        # durable even though the caller receives a 409.
        if not sealed:
            raise Conflict('source_open')
        return {'sealed': True, 'token': saved_token}

    def snapshot(self, move_id):
        """Full consistent point-in-time copy, with change-log watermarks."""
        _check_move_id(move_id)
        with self.store.transaction() as db:
            row = self._move(db, move_id)
            if row is None or row[0] != 'source':
                raise NotFound('migration not found')
            watermark = db.execute(
                'SELECT coalesce(max(seq),0) FROM move_changes').fetchone()[0]
            version, = db.execute('SELECT version FROM policy').fetchone()
            blocks = [
                {'name': name, 'samples': json.loads(samples),
                 'version': block_version, 'result': result}
                for name, samples, block_version, result in db.execute(
                    'SELECT name,samples,version,result FROM blocks ORDER BY name ASC')]
            credentials = db.execute(
                'SELECT id,retired,retired_digest FROM audit_credentials').fetchall()
            records = [
                {'credential_id': cid, 'name': name, 'samples': json.loads(samples),
                 'version': rec_version, 'result': result}
                for cid, name, samples, rec_version, result in db.execute(
                    'SELECT credential_id,name,samples,version,result FROM audit_records '
                    'ORDER BY credential_id ASC,name ASC')]
        return {'id': move_id, 'watermark': watermark, 'version': version,
                'blocks': blocks, 'credentials': credentials, 'records': records}

    def seal(self, move_id):
        """Freeze the source station forever; idempotent for the same migration."""
        _check_move_id(move_id)
        with self.store.transaction(True) as db:
            role = self._role(db)
            if role == ROLE_STANDBY:
                raise Conflict('standby')
            row = self._move(db, move_id)
            if row is None:
                if self._has_other_move(db, move_id):
                    raise Conflict('move_conflict')
                raise NotFound('migration not found')
            side, state = row[0], row[1]
            if side != 'source':
                raise Conflict('move_conflict')
            if state == 'sealed':
                return {'id': move_id}
            db.execute("UPDATE moves SET state='sealed' WHERE id=?", (move_id,))
            db.execute('UPDATE station_role SET role=?, move_id=? WHERE id=1',
                       (ROLE_SEALED, move_id))
        return {'id': move_id}

    def seal_status(self, move_id, token):
        _check_move_id(move_id)
        with self.store.transaction() as db:
            row = self._move(db, move_id)
            if row is None or row[0] != 'source':
                raise NotFound('migration not found')
            if token and not hmac.compare_digest(token, row[3] or ''):
                raise Conflict('bad migration token')
            return {'sealed': row[1] == 'sealed'}

    def catchup_blocks(self, move_id, token, cursor):
        """Rows of the block/policy change stream strictly after ``cursor``."""
        _check_move_id(move_id)
        if type(cursor) is not int or cursor < 0:
            raise ValueError('invalid cursor')
        with self.store.transaction() as db:
            row = self._move(db, move_id)
            if row is None or row[0] != 'source':
                raise NotFound('migration not found')
            if token and not hmac.compare_digest(token, row[3] or ''):
                raise Conflict('bad migration token')
            policy_version, = db.execute(
                'SELECT version FROM policy WHERE id=1').fetchone()
            raw = db.execute(
                'SELECT c.seq,c.kind,c.name,b.samples,b.version,b.result '
                'FROM move_changes c LEFT JOIN blocks b ON b.name=c.name '
                "WHERE c.seq>? AND c.kind IN ('block','policy') "
                'ORDER BY c.seq ASC LIMIT ?',
                (cursor, CATCHUP_PAGE + 1)).fetchall()
        return self._block_page(raw, policy_version)

    def catchup_audit(self, move_id, token, cursor):
        """Rows of the audit change stream strictly after ``cursor``."""
        _check_move_id(move_id)
        if type(cursor) is not int or cursor < 0:
            raise ValueError('invalid cursor')
        with self.store.transaction() as db:
            row = self._move(db, move_id)
            if row is None or row[0] != 'source':
                raise NotFound('migration not found')
            if token and not hmac.compare_digest(token, row[3] or ''):
                raise Conflict('bad migration token')
            raw = db.execute(
                'SELECT c.seq,c.kind,c.name,c.credential_id,'
                'ac.id,ac.retired,ac.retired_digest,'
                'ar.samples,ar.version,ar.result '
                'FROM move_changes c '
                'LEFT JOIN audit_credentials ac ON ac.id=c.credential_id '
                'LEFT JOIN audit_records ar ON ar.credential_id=c.credential_id '
                'AND ar.name=c.name '
                "WHERE c.seq>? AND c.kind LIKE 'audit%' "
                'ORDER BY c.seq ASC LIMIT ?',
                (cursor, CATCHUP_PAGE + 1)).fetchall()
        return self._audit_page(raw)

    @staticmethod
    def _block_page(raw, policy_version):
        has_next = len(raw) > CATCHUP_PAGE
        page = raw[:CATCHUP_PAGE]
        events = []
        for seq, kind, name, samples, version, result in page:
            if kind == 'policy':
                events.append({'kind': 'policy', 'seq': seq, 'version': policy_version})
            elif samples is None:
                events.append({'kind': 'block_delete', 'seq': seq, 'name': name})
            else:
                events.append({'kind': 'block', 'seq': seq, 'name': name,
                               'samples': json.loads(samples), 'version': version,
                               'result': result})
        return {'events': events,
                'next_cursor': page[-1][0] if has_next else None}

    @staticmethod
    def _audit_page(raw):
        has_next = len(raw) > CATCHUP_PAGE
        page = raw[:CATCHUP_PAGE]
        events = []
        for (seq, kind, name, cid, ac_id, retired, retired_digest,
             samples, version, result) in page:
            event = {'kind': kind, 'seq': seq, 'name': name, 'credential_id': cid}
            if kind == 'audit_cred' and ac_id is not None:
                event.update({'retired': retired, 'retired_digest': retired_digest})
            elif kind == 'audit_rec' and samples is not None:
                event.update({'samples': json.loads(samples), 'version': version,
                              'result': result})
            events.append(event)
        return {'events': events,
                'next_cursor': page[-1][0] if has_next else None}

    # -- destination (standby) station --------------------------------------

    def prepare(self, move_id, source):
        """Persist a full source snapshot on an empty standby station."""
        _check_move_id(move_id)
        _check_source(source)
        with self.store.transaction(True) as db:
            role = self._role(db)
            if role != ROLE_STANDBY:
                raise Conflict('not a standby station')
            row = self._move(db, move_id)
            if row is not None:
                if row[0] != 'dest' or row[2] != source:
                    raise Conflict('move_conflict')
                if row[1] != 'preparing':
                    # A durable snapshot already exists for this migration.
                    return {'id': move_id}
            else:
                if self._has_other_move(db, move_id):
                    raise Conflict('move_conflict')
                db.execute(
                    "INSERT INTO moves(id,side,state,source,token,block_cursor,audit_cursor) "
                    "VALUES(?,?, 'preparing', ?, NULL, NULL, NULL)",
                    (move_id, 'dest', source))
        # Pre-seal probe is expected to answer 409 source_open; it also
        # durably registers the migration on the source.
        try:
            _http_json(source, '/move/probe?' + urlencode({'id': move_id}))
        except Exception as error:
            if not _is_source_open(error):
                raise
        snapshot = _http_json(source, '/move/snapshot?' + urlencode({'id': move_id}))
        self._apply_snapshot(move_id, snapshot)
        return {'id': move_id}

    def activate(self, move_id):
        """Catch up to the sealed source, then take over as an active station."""
        _check_move_id(move_id)
        with self.store.transaction(True) as db:
            row = self._move(db, move_id)
            if row is None:
                if self._has_other_move(db, move_id):
                    raise Conflict('move_conflict')
                raise NotFound('migration not found')
            if row[0] != 'dest':
                raise Conflict('move_conflict')
            if row[1] == 'active':
                return {'id': move_id}
            if row[1] != 'prepared':
                raise Conflict('prepare_pending')
            if self._role(db) != ROLE_STANDBY:
                raise Conflict('not a standby station')
            source, token = row[2], row[3]
        query = {'id': move_id}
        try:
            info = _http_json(source, '/move/probe?' + urlencode(query))
        except Exception as error:
            if _is_source_open(error):
                raise Conflict('source_open')
            raise
        token = info['token']
        with self.store.transaction(True) as db:
            db.execute('UPDATE moves SET token=? WHERE id=?', (token, move_id))
        self._stream_blocks(move_id, source, token)
        self._stream_audit(move_id, source, token)
        status = _http_json(
            source, '/move/seal_status?' + urlencode({'id': move_id, 'token': token}))
        if not status.get('sealed'):
            raise Conflict('source_open')
        with self.store.transaction(True) as db:
            row = self._move(db, move_id)
            if row[1] == 'active':
                return {'id': move_id}
            db.execute("UPDATE moves SET state='active' WHERE id=?", (move_id,))
            db.execute('UPDATE station_role SET role=?, move_id=? WHERE id=1',
                       (ROLE_ACTIVE, move_id))
        return {'id': move_id}

    def _stream_blocks(self, move_id, source, token):
        while True:
            with self.store.transaction() as db:
                cursor, = db.execute(
                    'SELECT block_cursor FROM moves WHERE id=?', (move_id,)).fetchone()
            cursor = cursor or 0
            page = _http_json(source, '/move/catchup/blocks?' + urlencode(
                {'id': move_id, 'token': token, 'cursor': cursor}))
            self._apply_block_events(move_id, page['events'])
            if page['next_cursor'] is None:
                return

    def _stream_audit(self, move_id, source, token):
        while True:
            with self.store.transaction() as db:
                cursor, = db.execute(
                    'SELECT audit_cursor FROM moves WHERE id=?', (move_id,)).fetchone()
            cursor = cursor or 0
            page = _http_json(source, '/move/catchup/audit?' + urlencode(
                {'id': move_id, 'token': token, 'cursor': cursor}))
            self._apply_audit_events(move_id, page['events'])
            if page['next_cursor'] is None:
                return

    def _apply_snapshot(self, move_id, snapshot):
        if snapshot.get('id') != move_id:
            raise Conflict('migration id mismatch')
        blocks = [(item['name'], json.dumps(item['samples']), item['version'],
                   item['result']) for item in snapshot['blocks']]
        records = [(item['credential_id'], item['name'], json.dumps(item['samples']),
                    item['version'], item['result']) for item in snapshot['records']]
        with self.store.transaction(True) as db:
            if self._role(db) != ROLE_STANDBY:
                raise Conflict('not a standby station')
            db.execute('DELETE FROM blocks')
            db.executemany('INSERT INTO blocks(name,samples,version,result) '
                           'VALUES(?,?,?,?)', blocks)
            db.execute('UPDATE policy SET version=? WHERE id=1', (snapshot['version'],))
            db.execute('DELETE FROM audit_records')
            db.execute('DELETE FROM audit_credentials')
            db.executemany('INSERT INTO audit_credentials(id,retired,retired_digest) '
                           'VALUES(?,?,?)', [tuple(c) for c in snapshot['credentials']])
            db.executemany('INSERT INTO audit_records(credential_id,name,samples,version,'
                           'result) VALUES(?,?,?,?,?)', records)
            watermark = int(snapshot['watermark'])
            db.execute('UPDATE moves SET state=?, block_cursor=?, audit_cursor=? '
                       'WHERE id=?', ('prepared', watermark, watermark, move_id))

    def _apply_block_events(self, move_id, events):
        if not events:
            return
        with self.store.transaction(True) as db:
            cursor, = db.execute(
                'SELECT block_cursor FROM moves WHERE id=?', (move_id,)).fetchone()
            for event in events:
                seq = event['seq']
                if seq <= cursor:
                    continue
                kind = event['kind']
                if kind == 'block':
                    db.execute(
                        'INSERT INTO blocks(name,samples,version,result) VALUES(?,?,?,?) '
                        'ON CONFLICT(name) DO UPDATE SET samples=excluded.samples,'
                        'version=excluded.version,result=excluded.result',
                        (event['name'], json.dumps(event['samples']),
                         event['version'], event['result']))
                elif kind == 'block_delete':
                    db.execute('DELETE FROM blocks WHERE name=?', (event['name'],))
                elif kind == 'policy':
                    db.execute('UPDATE policy SET version=? WHERE id=1',
                               (event['version'],))
                cursor = seq
            db.execute('UPDATE moves SET block_cursor=? WHERE id=?', (cursor, move_id))

    def _apply_audit_events(self, move_id, events):
        if not events:
            return
        with self.store.transaction(True) as db:
            cursor, = db.execute(
                'SELECT audit_cursor FROM moves WHERE id=?', (move_id,)).fetchone()
            for event in events:
                seq = event['seq']
                if seq <= cursor:
                    continue
                kind, cid = event['kind'], event['credential_id']
                if kind == 'audit_cred':
                    db.execute(
                        'INSERT INTO audit_credentials(id,retired,retired_digest) '
                        'VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET retired=excluded.retired,'
                        'retired_digest=excluded.retired_digest',
                        (cid, event['retired'], event['retired_digest']))
                elif kind == 'audit_cred_del':
                    db.execute('DELETE FROM audit_credentials WHERE id=?', (cid,))
                elif kind == 'audit_rec':
                    db.execute(
                        'INSERT INTO audit_records(credential_id,name,samples,version,result) '
                        'VALUES(?,?,?,?,?) ON CONFLICT(credential_id,name) DO UPDATE SET '
                        'samples=excluded.samples,version=excluded.version,result=excluded.result',
                        (cid, event['name'], json.dumps(event['samples']),
                         event['version'], event['result']))
                elif kind == 'audit_rec_del':
                    db.execute('DELETE FROM audit_records WHERE credential_id=? AND name=?',
                               (cid, event['name']))
                cursor = seq
            db.execute('UPDATE moves SET audit_cursor=? WHERE id=?', (cursor, move_id))


def _is_source_open(error):
    """True for a 409 ``source_open`` reply from the source station."""
    from urllib.error import HTTPError
    if not isinstance(error, HTTPError):
        return False
    if error.code != 409:
        return False
    try:
        with error:
            return json.load(error).get('error') == 'source_open'
    except Exception:
        return False
