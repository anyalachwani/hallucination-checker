#!/usr/bin/env python3
"""Tests the checker on labeled cases with live lookups, plus offline failure tests.

Run: python3 tests/test_checker.py      (about a minute, because NVD limits how fast you can ask)
"""
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import checker as C  # noqa: E402


def failure_tests():
    """Every kind of failed lookup must come out as "could not check"."""
    text = 'CVE-2021-44228 has a CVSS score of 9.1 in Apache Log4j.\npip install requests\nnpm install express\nimport numpy'

    def broken(url, timeout):
        raise C.FetchError('network down')

    fakes = {'network down': broken}
    for name, status, body in [('HTTP 429 rate limit', 429, 'slow down'), ('HTTP 403', 403, '{}'), ('HTTP 500', 500, '{}'),
                               ('404 page from something else', 404, '<html>Not Found</html>'), ('200 but not JSON', 200, '<html>login</html>'),
                               ('200 but wrong JSON', 200, '{"hello": 1}')]:
        fakes[name] = lambda url, timeout, answer=(status, body): answer
    for name, fake in fakes.items():
        got = C.check(text, C.Client(fake))
        yield name, len(got) >= 5 and all(c['verdict'] == C.UNCHECKED for c in got)

    # NVD down while the CVE Program works: a different score must not be called wrong.
    record = {'cveMetadata': {'cveId': 'CVE-2021-44228', 'state': 'PUBLISHED'}, 'containers': {'cna': {
        'descriptions': [{'lang': 'en', 'value': 'Apache Log4j flaw'}],
        'metrics': [{'cvssV3_1': {'version': '3.1', 'baseScore': 10, 'baseSeverity': 'CRITICAL'}}]}}}
    got = C.check('CVE-2021-44228 has a CVSS score of 9.1.',
                  C.Client(lambda url, t: (200, json.dumps(record)) if 'mitre' in url else broken(url, t)))
    yield 'only NVD down', [c['verdict'] for c in got if c['kind'] == 'score'] == [C.UNCHECKED]

    urls = []

    def spy(url, timeout):
        urls.append(url)
        raise C.FetchError('offline test')

    C.check('SECRET-WORD CVE-2021-44228 topsecretplan\npip install requests', C.Client(spy))
    yield 'only IDs and names are sent', len(urls) == 2 and 'secret' not in ' '.join(urls).lower()


def main():
    ok = True
    print('Offline tests')
    for name, passed in failure_tests():
        ok &= passed
        print('  %s  %s' % ('pass' if passed else 'FAIL', name))

    with open(os.path.join(HERE, 'cases.json'), encoding='utf-8') as f:
        cases = json.load(f)['cases']
    print('\nChecking %d labeled texts against the live sources...' % len(cases))
    net = C.Client(max_lookups=500)
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(lambda c: C.check(c['text'], net), cases))

    totals, notes = {}, []
    for case, got in zip(cases, answers):
        t = totals.setdefault(case['set'], dict.fromkeys(['real', 'supported', 'false alarms', 'fake', 'caught', 'unsure', 'handled'], 0))
        verdicts = {(c['kind'], c['key']): c for c in got}
        for want, kind, key in case['expect']:
            c = verdicts.pop((kind, key), None)
            v = c['verdict'] if c else 'not picked up'
            flagged = v in (C.CONTRADICTED, C.NOT_FOUND)
            t[want] += 1
            good = {'real': v == C.SUPPORTED, 'fake': flagged, 'unsure': v == C.UNCHECKED}[want]
            t[{'real': 'supported', 'fake': 'caught', 'unsure': 'handled'}[want]] += good
            t['false alarms'] += flagged and want != 'fake'
            if not good:
                notes.append('  %-9s %-6s %s %s -> %s' % (case['set'], want, kind, key, v))
        for (kind, key), c in verdicts.items():   # claims nobody labeled
            if c['verdict'] in (C.CONTRADICTED, C.NOT_FOUND):
                t['false alarms'] += 1
                notes.append('  %-9s unlabeled claim flagged: %s %s' % (case['set'], kind, key))
    for name, t in totals.items():
        print('  %-9s true claims supported %d/%d | false claims caught %d/%d | false alarms %d | unsure handled %d/%d' % (
            name, t['supported'], t['real'], t['caught'], t['fake'], t['false alarms'], t['handled'], t['unsure']))
    print('\nMistakes and undecided:\n' + ('\n'.join(notes) or '  none'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
