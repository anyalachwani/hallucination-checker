"""Stores saved checks and training results in one SQLite file on this computer.

Three tables:
  checks         one row for each text that was checked
  claims         one row for each claim found in a text (belongs to a check)
  training_runs  one row for each time the learning agent was trained
"""
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

DEFAULT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'history.db')
PAGE_SIZE = 20
RATINGS = ('right', 'wrong')

TABLES = '''
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created TEXT NOT NULL,
    title TEXT NOT NULL,
    text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id INTEGER NOT NULL REFERENCES checks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    url TEXT NOT NULL,
    spans TEXT NOT NULL,
    rating TEXT CHECK (rating IN ('right', 'wrong')));
CREATE INDEX IF NOT EXISTS claims_by_check ON claims(check_id);
CREATE TABLE IF NOT EXISTS training_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created TEXT NOT NULL,
    points REAL NOT NULL,
    fakes_trusted REAL NOT NULL,
    reals_flagged REAL NOT NULL);
'''


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def make_title(text):
    """The first real line of the text. Skips blank lines and notes that are entirely in [brackets]."""
    lines = (' '.join(x.split()) for x in text.splitlines() if x.strip(' #*`-') and not re.fullmatch(r'\s*\[.*\]\s*', x))
    line = next(lines, 'Untitled').strip('#*` ')
    return line if len(line) <= 70 else line[:69].rstrip() + '…'


class Database:
    def __init__(self, path=DEFAULT_FILE):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))   # only this user of the computer can read it
        with self.connect() as db:
            db.executescript(TABLES)

    @contextmanager
    def connect(self):
        """A connection for one job. Saves everything at the end, or nothing if something fails."""
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        db.execute('PRAGMA secure_delete = ON')   # deleted text is overwritten, not just hidden
        try:
            with db:
                yield db
        finally:
            db.close()

    # Values always go in through "?" marks, never by building SQL out of text.

    def save_check(self, text, claims):
        with self.connect() as db:
            check_id = db.execute('INSERT INTO checks (created, title, text) VALUES (?, ?, ?)', (now(), make_title(text), text)).lastrowid
            db.executemany('INSERT INTO claims (check_id, kind, title, verdict, reason, url, spans) VALUES (?, ?, ?, ?, ?, ?, ?)',
                           [(check_id, c['kind'], c['title'], c['verdict'], c['reason'], c['url'], json.dumps(c['spans'])) for c in claims])
        return check_id

    def get_check(self, check_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM checks WHERE id = ?', (check_id,)).fetchone()
            if row is None:
                return None
            claims = [dict(c) for c in db.execute('SELECT * FROM claims WHERE check_id = ? ORDER BY id', (check_id,))]
        for c in claims:
            c['spans'] = json.loads(c['spans'])
        return dict(row, claims=claims)

    def list_checks(self, search='', page=1):
        """One page of saved checks, newest first, and how many there are in total."""
        like = '%' + search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where = "FROM checks WHERE title LIKE :like ESCAPE '\\' OR text LIKE :like ESCAPE '\\'"
        with self.connect() as db:
            total = db.execute('SELECT COUNT(*) ' + where, {'like': like}).fetchone()[0]
            rows = [dict(r) for r in db.execute('SELECT id, created, title %s ORDER BY id DESC LIMIT :size OFFSET :skip' % where,
                                                {'like': like, 'size': PAGE_SIZE, 'skip': (page - 1) * PAGE_SIZE})]
            for r in rows:
                r['verdicts'] = dict(db.execute('SELECT verdict, COUNT(*) FROM claims WHERE check_id = ? GROUP BY verdict', (r['id'],)).fetchall())
        return rows, total

    def rate_claim(self, claim_id, rating):
        """Remember whether the user thinks the checker got this claim right. Returns the check it belongs to."""
        with self.connect() as db:
            db.execute('UPDATE claims SET rating = ? WHERE id = ?', (rating if rating in RATINGS else None, claim_id))
            row = db.execute('SELECT check_id FROM claims WHERE id = ?', (claim_id,)).fetchone()
        return row and row[0]

    def delete_check(self, check_id):
        with self.connect() as db:
            return db.execute('DELETE FROM checks WHERE id = ?', (check_id,)).rowcount > 0

    def delete_all_checks(self):
        with self.connect() as db:
            db.execute('DELETE FROM checks')

    def save_run(self, result):
        with self.connect() as db:
            db.execute('INSERT INTO training_runs (created, points, fakes_trusted, reals_flagged) VALUES (?, ?, ?, ?)',
                       (now(), result['points'], result['fakes_trusted'], result['reals_flagged']))

    def stats(self):
        with self.connect() as db:
            return {
                'checks': db.execute('SELECT COUNT(*) FROM checks').fetchone()[0],
                'claims': db.execute('SELECT COUNT(*) FROM claims').fetchone()[0],
                'verdicts': dict(db.execute('SELECT verdict, COUNT(*) FROM claims GROUP BY verdict').fetchall()),
                'ratings': dict(db.execute('SELECT rating, COUNT(*) FROM claims WHERE rating IS NOT NULL GROUP BY rating').fetchall()),
                'not_found': [dict(r) for r in db.execute(
                    "SELECT title, COUNT(DISTINCT check_id) AS texts FROM claims WHERE verdict = 'not found' GROUP BY title ORDER BY texts DESC, title LIMIT 10")],
                'training_runs': [dict(r) for r in db.execute('SELECT * FROM training_runs ORDER BY id DESC LIMIT 10')]}
