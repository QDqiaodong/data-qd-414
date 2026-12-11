"""Durable measurement admission and versioned reduction receipts."""
from contextlib import closing, contextmanager
import json
import re
import sqlite3


class Conflict(ValueError):
    pass


def reduce_values(version, samples):
    if version == 0:
        return sum(samples)
    if version == 1:
        return sum(value * value for value in samples)
    raise ValueError('unsupported reduction version')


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
