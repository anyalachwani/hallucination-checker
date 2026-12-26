#!/usr/bin/env python3
"""Tests the database, the server and the JSON API. Works offline and never touches your saved checks.

Run: python3 tests/test_app.py
"""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app  # noqa: E402
import checker  # noqa: E402
from database import Database, make_title  # noqa: E402

NASTY = '<script>alert(1)</script>\'); DROP TABLE checks;-- 100%_é😀'


def fake_check(text):
    """Stands in for the live lookups: every install command is "not found"."""
    claims = [c for c in checker.extract(text) if c['spans']]
    for c in claims:
        checker.settle(c, checker.NOT_FOUND, 'No such record <b>.', 'https://example.org/x')
    return claims


class AppTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.db = app.Handler.db = Database(os.path.join(self.folder.name, 'test.db'))
        self.real_check, checker.check = checker.check, fake_check
        self.server = app.ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        checker.check = self.real_check
        self.folder.cleanup()

    def ask(self, method, path, body=None, headers=None):
        c = HTTPConnection('127.0.0.1', self.port, timeout=20)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        answer = r.status, r.read().decode(), r.getheader('Location')
        c.close()
        return answer

    def form(self, path, **fields):
        return self.ask('POST', path, urlencode(fields), {'Content-Type': 'application/x-www-form-urlencoded'})

    def test_save_open_and_delete(self):
        status, _, where = self.form('/checker', text='First line\npip install made-up-thing', save='yes')
        self.assertEqual((status, where), (303, '/history/1#results'))
        html = self.ask('GET', '/history/1')[1]
        self.assertIn('made-up-thing', html)
        self.assertIn('Was the checker right?', html)
        self.assertIn('First line', self.ask('GET', '/history')[1])
        self.assertEqual(self.form('/history/1/delete')[2], '/history')
        self.assertEqual(self.ask('GET', '/history/1')[0], 404)
        self.assertEqual(self.db.stats()['claims'], 0)   # its claims went with it

    def test_unticked_box_saves_nothing(self):
        status, html, _ = self.form('/checker', text='pip install made-up-thing')
        self.assertEqual(status, 200)
        self.assertIn('Not saved', html)
        self.assertEqual(self.db.stats()['checks'], 0)

    def test_nasty_text_is_stored_and_shown_safely(self):
        self.form('/checker', text=NASTY + '\npip install made-up-thing', save='yes')
        self.assertTrue(self.db.get_check(1)['text'].startswith(NASTY))
        for path in ('/history', '/history/1', '/stats', '/history?' + urlencode({'q': NASTY})):
            html = self.ask('GET', path)[1]
            self.assertNotIn('<script>', html)
            self.assertNotIn('record <b>', html)

    def test_search_and_pages(self):
        for i in range(25):
            self.db.save_check('text number %d' % i, [])
        self.db.save_check('100% sure', [])
        self.assertEqual(self.db.list_checks('%')[1], 1)   # % is an ordinary character here
        self.assertEqual(self.db.list_checks('_')[1], 0)
        self.assertEqual(self.db.list_checks('NUMBER 24')[1], 1)
        self.assertEqual([len(self.db.list_checks('', p)[0]) for p in (1, 2, 3)], [20, 6, 0])
        self.assertIn('Older', self.ask('GET', '/history')[1])
        for bad in ('0', '-1', 'x', '9' * 40, '9' * 15):
            self.assertEqual(self.ask('GET', '/history?page=' + bad)[0], 200)

    def test_rating(self):
        self.db.save_check('pip install made-up-thing', fake_check('pip install made-up-thing'))
        self.assertEqual(self.form('/claims/1/rate', rating='wrong')[0], 303)
        self.assertEqual(self.db.stats()['ratings'], {'wrong': 1})
        self.form('/claims/1/rate', rating='')
        self.assertEqual(self.db.stats()['ratings'], {})
        self.assertEqual(self.form('/claims/99/rate', rating='right')[0], 404)

    def test_api(self):
        status, body, _ = self.ask('POST', '/api/checks', json.dumps({'text': 'pip install made-up-thing \ud800'}))
        made = json.loads(body)
        self.assertEqual((status, made['id'], made['claims'][0]['verdict']), (201, 1, 'not found'))
        self.assertEqual(json.loads(self.ask('GET', '/api/checks/1')[1]), made)
        self.assertEqual(json.loads(self.ask('GET', '/api/checks')[1])['total'], 1)
        self.assertEqual(json.loads(self.ask('GET', '/api/stats')[1])['verdicts'], {'not found': 1})
        self.assertEqual(self.ask('DELETE', '/api/checks/1')[0], 200)
        self.assertEqual(self.ask('DELETE', '/api/checks/1')[0], 404)
        for bad in ('', 'hello', '[]', '{}', '{"text": 5}', '{"text": " "}'):
            self.assertEqual(self.ask('POST', '/api/checks', bad)[0], 400)

    def test_other_websites_are_refused(self):
        self.db.save_check('private words', [])
        for headers in ({'Origin': 'https://evil.example'}, {'Origin': 'null'}, {'Host': 'evil.example'}):
            for method, path in (('GET', '/api/checks/1'), ('GET', '/history/1'), ('POST', '/history/delete-all'), ('DELETE', '/api/checks/1')):
                status, body, _ = self.ask(method, path, '' if method == 'POST' else None, headers)
                self.assertEqual(status, 403)
                self.assertNotIn('private words', body)
        self.assertEqual(self.db.stats()['checks'], 1)

    def test_too_long_is_refused(self):
        self.assertEqual(self.ask('POST', '/api/checks', '', {'Content-Length': '99999999'})[0], 413)

    def test_broken_database_still_shows_results(self):
        self.db.path = self.folder.name   # a folder can't be opened as a database
        status, html, _ = self.form('/checker', text='pip install made-up-thing', save='yes')
        self.assertEqual(status, 200)
        self.assertIn('could not be saved', html)
        self.assertEqual(self.ask('GET', '/history')[0], 500)

    def test_data_survives_a_restart(self):
        self.db.save_check('keep me', [])
        self.db.save_run({'points': -0.2, 'fakes_trusted': 0.3, 'reals_flagged': 0.2})
        again = Database(self.db.path)
        self.assertEqual(again.get_check(1)['text'], 'keep me')
        self.assertEqual(len(again.stats()['training_runs']), 1)

    def test_many_saves_at_once(self):
        jobs = [threading.Thread(target=self.db.save_check, args=('text %d' % i, fake_check('pip install aaa-bbb'))) for i in range(30)]
        [j.start() for j in jobs]
        [j.join() for j in jobs]
        self.assertEqual((self.db.stats()['checks'], self.db.stats()['claims']), (30, 30))

    def test_titles(self):
        self.assertEqual(make_title('\n\n## Security  report\nmore'), 'Security report')
        self.assertEqual(make_title('***'), 'Untitled')
        self.assertEqual(make_title('[a note]\nReal line'), 'Real line')
        self.assertEqual(len(make_title('x' * 500)), 70)


if __name__ == '__main__':
    unittest.main()
