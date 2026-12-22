#!/usr/bin/env python3
"""Builds ../rl-data.js: real and fake claims for the reinforcement learning agent.

Real claims: package names from npm's search, and CVE scores from NVD.
One-word names are left out: no fake is one word, so they would give the answer away.
Fake claims: made by this script. Package names are words from different real names
joined together, and kept as "fake" only if npm says the name does not exist.
CVE scores are swapped for another CVE's score in a different severity band.
Training and test claims come from separate names and separate months.
Only needs Python 3 and curl.   Run: python3 tools/collect_data.py
"""
import json, os, random, re, subprocess, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor

random.seed(7)
WORDS = ('auth security crypto jwt oauth csrf xss sanitize validator password hash session cors token '
         'encrypt firewall scanner audit express react http logger parser database cache queue email '
         'upload config cli test markdown image date router proxy websocket').split()
FLAWS = {'web': {79, 80, 352, 601}, 'inject': {89, 77, 78, 94, 434, 502}, 'memory': {119, 120, 121, 122, 125, 416, 476, 787, 190}}


def get(url):
    out = subprocess.run(['curl', '-s', '-m', '60', '-w', '\n%{http_code}', url], capture_output=True, text=True).stdout
    body, _, code = out.rpartition('\n')
    return int(code or 0), body


def search(word):
    for wait in (0, 5, 15, 30):   # npm limits how fast you can search
        time.sleep(wait)
        code, body = get('https://registry.npmjs.org/-/v1/search?size=100&text=' + word)
        if code == 200:
            return [o['package']['name'] for o in json.loads(body)['objects']]
    raise SystemExit('npm search kept failing for "%s" (HTTP %s). Try again later.' % (word, code))


def exists(name):
    """True, False, or None when npm did not give a clear answer."""
    code, body = get('https://registry.npmjs.org/' + urllib.parse.quote(name) + '/latest')
    if code == 200 or 'version not found' in body:
        return True
    return False if code == 404 and body.strip() == '"Not Found"' else None


def make_fakes(real, count, taken):
    parts = [n.split('-') for n in real]
    first = [p[0] for p in parts]
    rest = [w for p in parts for w in p[1:]]
    out = set()
    while len(out) < count:
        name = '-'.join([random.choice(first)] + random.sample(rest, random.choice([1, 1, 2, 2, 3])))
        if name not in taken and len(set(name.split('-'))) == len(name.split('-')):
            out.add(name)
    return sorted(out)


def band(s):
    return 'low' if s < 7 else 'high' if s < 9 else 'critical'


def cves(start, end):
    code, body = get('https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&pubStartDate=%sT00:00:00.000&pubEndDate=%sT23:59:59.000' % (start, end))
    rows = []
    for v in json.loads(body)['vulnerabilities'] if code == 200 else []:
        c = v['cve']
        score = [m['cvssData']['baseScore'] for m in c.get('metrics', {}).get('cvssMetricV31', []) if 'cvssData' in m]
        cwe = {int(x) for w in c.get('weaknesses', []) for d in w['description'] for x in re.findall(r'CWE-(\d+)', d['value'])}
        flaw = next((k for k, s in FLAWS.items() if cwe & s), 'other')
        if score and len({band(s) for s in score}) == 1:   # skip CVEs whose scorers disagree
            rows.append((c['id'], flaw, score[0]))
    random.shuffle(rows)
    half = len(rows[:1000]) // 2
    real = [{'k': 'cve', 'n': i, 'flaw': f, 'score': s, 'fake': 0} for i, f, s in rows[:half]]
    fake = []
    for i, f, s in rows[half:1000]:
        other = random.choice([r[2] for r in random.sample(rows, 60) if band(r[2]) != band(s)] or [None])
        if other is not None:
            fake.append({'k': 'cve', 'n': i, 'flaw': f, 'score': other, 'fake': 1, 'true': s})
    return real + fake


def main():
    with ThreadPoolExecutor(8) as pool, ThreadPoolExecutor(3) as searcher:
        # Four training months, one later test month. NVD allows 5 requests per 30 seconds, so this is the most in one go.
        months = [('2024-02-01', '2024-02-29'), ('2024-06-01', '2024-06-30'), ('2024-09-01', '2024-09-30'), ('2024-12-01', '2024-12-31'), ('2025-05-01', '2025-05-31')]
        found_cves = [pool.submit(cves, a, b) for a, b in months]
        names = sorted({n for found in searcher.map(search, WORDS) for n in found if re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)+', n)})
        random.shuffle(names)
        cut = len(names) * 6 // 10
        per_month = [f.result() for f in found_cves]
        print('cve claims per month', [len(x) for x in per_month])
        if not all(per_month):
            raise SystemExit('NVD did not answer every request. Wait 30 seconds and try again.')
        sets = {'train': [names[:cut], sum(per_month[:4], [])], 'test': [names[cut:], per_month[4]]}
        data, taken = {}, set(names)
        for key, (real, cve) in sets.items():
            tries = make_fakes(real, 420, taken)
            taken.update(tries)   # so no name lands in both sets
            state = list(pool.map(exists, tries))
            print(key, 'real names', len(real), '| made-up names tried', len(tries), 'missing on npm', state.count(False),
                  'already real', state.count(True), 'unclear (dropped)', state.count(None), '| cve claims', len(cve))
            data[key] = ([{'k': 'pkg', 'n': n, 'fake': 0} for n in real] +
                         [{'k': 'pkg', 'n': n, 'fake': 1} for n, s in zip(tries, state) if s is False] + cve)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rl-data.js')
    with open(path, 'w') as f:
        f.write('// Made by tools/collect_data.py. Claims with "fake":1 are FALSE ON PURPOSE. Do not reuse them as facts.\n')
        f.write('// Real claims: NVD API and npm public registry. Fake claims were made by the script, not by NVD or npm.\n'
                '// This product uses the NVD API but is not endorsed or certified by the NVD.\n')
        f.write('var RL_DATA = {\n' + ',\n'.join('%s: [\n%s\n]' % (k, ',\n'.join(json.dumps(c) for c in v)) for k, v in data.items()) + '\n};\n')


if __name__ == '__main__':
    main()
