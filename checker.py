"""Finds checkable claims in AI-written security text and looks them up in official sources.

Nothing in the text is ever run or installed. Only CVE IDs and package names are sent out.
"""
import json
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from urllib.parse import quote

from lists import IMPORT_TO_PACKAGE, NODE_BUILTINS, PY_STDLIB

SUPPORTED, CONTRADICTED = 'supported', 'contradicted'
NOT_FOUND, UNCHECKED = 'not found', 'could not check'


def rx(pattern, ignore_case=False):
    return re.compile(pattern, re.ASCII | (re.I if ignore_case else 0))


def unique(items):
    return list(dict.fromkeys(items))


# ------------------------------------------------------------------- lookups

class FetchError(Exception):
    pass


def fetch(url, timeout):
    """Download a URL with curl, which uses the computer's own trusted certificates."""
    try:
        run = subprocess.run(
            ['curl', '-sSLg', '--proto', '=https', '--proto-redir', '=https', '-m', str(timeout), '-w', '\n%{http_code}', '--', url],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 5)
    except FileNotFoundError:
        raise FetchError('the "curl" program is missing on this computer')
    except subprocess.TimeoutExpired:
        raise FetchError('the source took too long to answer')
    if run.returncode == 28:
        raise FetchError('the source took too long to answer')
    if run.returncode:
        raise FetchError('the source could not be reached (network problem)')
    body, _, status = run.stdout.decode('utf-8', 'replace').rpartition('\n')
    return int(status), body


class Client:
    """Each lookup returns ('ok', data), ('missing', data) or ('error', reason).

    'missing' is only used when the source itself clearly says there is no such record.
    """
    nvd_times, nvd_lock = [], threading.Lock()   # shared, because NVD's limit is per computer

    def __init__(self, fetch=fetch, max_lookups=80):
        self.fetch, self.max_lookups = fetch, max_lookups
        self.cache, self.locks, self.count = {}, {}, 0
        self.lock = threading.Lock()

    def _request(self, url, is_missing, is_valid, timeout):
        try:
            status, body = self.fetch(url, timeout)
        except FetchError as e:
            return 'error', str(e)
        if status in (403, 429):
            return 'error', 'the source refused the request (HTTP %d, probably a rate limit)' % status
        try:
            data = json.loads(body)
        except ValueError:
            return 'error', 'the source sent an unreadable answer (HTTP %d)' % status
        if status == 404 and is_missing(data):
            return 'missing', data
        if not 200 <= status < 300:
            return 'error', 'the source answered with an error (HTTP %d)' % status
        if not is_valid(data):
            return 'error', 'the source sent an answer in an unexpected format'
        return 'ok', data

    def _lookup(self, url, is_missing, is_valid, timeout=20, before=None):
        with self.lock:
            url_lock = self.locks.setdefault(url, threading.Lock())
        with url_lock:   # two claims about the same thing share one lookup
            if url in self.cache:
                return self.cache[url]
            with self.lock:
                if self.count >= self.max_lookups:
                    return 'error', 'this text needs more than %d lookups, so the rest were skipped' % self.max_lookups
                self.count += 1
            if before:
                before()
            result = self._request(url, is_missing, is_valid, timeout)
            if result[0] != 'error':
                self.cache[url] = result
            return result

    def _wait_for_nvd(self):
        """NVD allows 5 requests per rolling 30 seconds without a key."""
        while True:
            with Client.nvd_lock:
                now = time.monotonic()
                Client.nvd_times[:] = [t for t in Client.nvd_times if now - t < 31]
                if len(Client.nvd_times) < 5:
                    Client.nvd_times.append(now)
                    return
                wait = 31 - (now - Client.nvd_times[0])
            time.sleep(wait)

    def cve(self, cve_id):
        return self._lookup('https://cveawg.mitre.org/api/cve/' + quote(cve_id, safe=''),
                            lambda d: isinstance(d, dict) and d.get('error') == 'CVE_RECORD_DNE',
                            lambda d: isinstance(d, dict) and d.get('cveMetadata', {}).get('cveId') == cve_id and d.get('containers'))

    def cve_id(self, cve_id):
        """Tells "never issued" apart from "reserved, details not public yet"."""
        return self._lookup('https://cveawg.mitre.org/api/cve-id/' + quote(cve_id, safe=''),
                            lambda d: isinstance(d, dict) and d.get('error') == 'CVE_ID_NOT_FOUND',
                            lambda d: isinstance(d, dict) and d.get('cve_id') == cve_id)

    def nvd(self, cve_id):
        real = self.fetch is fetch
        return self._lookup('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + quote(cve_id, safe=''),
                            lambda d: False,
                            lambda d: isinstance(d, dict) and isinstance(d.get('vulnerabilities'), list),
                            40, self._wait_for_nvd if real else None)

    def pypi(self, name):
        return self._lookup('https://pypi.org/pypi/%s/json' % quote(name, safe=''),
                            lambda d: isinstance(d, dict) and d.get('message') == 'Not Found',
                            lambda d: isinstance(d, dict) and (d.get('info') or {}).get('name'))

    def npm(self, name, version='latest'):
        return self._lookup('https://registry.npmjs.org/%s/%s' % (quote(name, safe='@/'), quote(version, safe='')),
                            lambda d: d == 'Not Found' or str(d).startswith('version not found'),
                            lambda d: isinstance(d, dict) and d.get('name') == name)


# --------------------------------------------------------- finding CVE claims

class FlawType:
    def __init__(self, label, pattern, cwes, record_pattern=None, ignore_case=True):
        self.label, self.text = label, rx(pattern, ignore_case)
        self.record = rx(record_pattern, True) if record_pattern else None   # extra wording used in records
        self.cwes = set(cwes)


TYPES = {
    'rce': FlawType('remote code execution', r'remote code execution|\bRCE\b|arbitrary (?:code|commands?)|execut\w+ (?:malicious )?(?:code|commands)|code execution',
                    [94, 95], r'arbitrary (?:os |system |shell )?commands?|code injection'),
    'cmdi': FlawType('command injection', r'command injection', [77, 78]),
    'sqli': FlawType('SQL injection', r'SQL injection|\bSQLi\b', [89]),
    'xss': FlawType('cross-site scripting', r'cross[- ]site scripting|\bXSS\b', [79, 80]),
    'csrf': FlawType('cross-site request forgery', r'cross[- ]site request forgery|\bCSRF\b', [352]),
    'ssrf': FlawType('server-side request forgery', r'server[- ]side request forgery|\bSSRF\b', [918]),
    'path': FlawType('path traversal', r'(?:path|directory) traversal', [22, 23, 24, 35, 36]),
    'bof': FlawType('buffer overflow', r'buffer overflow|(?:heap|stack)[- ](?:based )?overflow|out[- ]of[- ]bounds (?:memory )?write', [119, 120, 121, 122, 787]),
    'oobr': FlawType('out-of-bounds read', r'out[- ]of[- ]bounds (?:memory )?read|buffer over-?read', [125, 126]),
    'uaf': FlawType('use after free', r'use[- ]after[- ]free', [416]),
    'deser': FlawType('unsafe deserialization', r'deseriali[sz]ation', [502]),
    'xxe': FlawType('XML external entity', r'XML external entit|\bXXE\b', [611]),
    'race': FlawType('race condition', r'race condition', [362, 364, 367]),
    'upload': FlawType('unrestricted file upload', r'(?:unrestricted|arbitrary) file upload', [434]),
    'redirect': FlawType('open redirect', r'open redirect', [601]),
    'backdoor': FlawType('backdoor / malicious code', r'backdoor|malicious code (?:in|was)', [506, 912], r'malicious code'),
    'privesc': FlawType('privilege escalation', r'privilege[- ]escalation|escalat\w+ (?:of )?(?:their |its )?privileges?|elevation[- ]of[- ]privileges?', [269]),
    'dos': FlawType('denial of service', r'[Dd]enial[- ]of[- ][Ss]ervice|\bDoS\b', [400, 770], r'denial[- ]of[- ]service', ignore_case=False),
    'info': FlawType('information disclosure', r'information (?:disclosure|leak)|(?:leak|disclos|expos)\w* (?:of )?(?:sensitive |confidential )(?:information|data)',
                     [200], r'obtain sensitive information|file disclosure'),
    'authb': FlawType('authentication bypass', r'authentication bypass|bypass(?:es|ing)? (?:the )?authentication|auth bypass', [287, 288, 306]),
}
# For outcomes like "remote code execution": the causes that do NOT normally lead there.
# If a record lists only these, the claim is contradicted. Otherwise it is "could not check".
UNLIKELY = {
    'rce': {'oobr', 'info', 'xss', 'csrf', 'redirect', 'dos'},
    'privesc': {'xss', 'csrf', 'redirect', 'oobr', 'info', 'sqli', 'dos'},
    'dos': {'xss', 'csrf', 'redirect', 'info', 'sqli', 'path'},
    'info': {'dos'},
    'authb': {'xss', 'oobr', 'dos', 'bof', 'redirect', 'uaf'},
}
# Flaw types that overlap enough that one does not rule out the other.
OVERLAP = [{'bof', 'oobr'}, {'bof', 'uaf'}, {'race', 'uaf'}, {'xxe', 'ssrf'}, {'path', 'upload'}, {'race', 'bof'}]

CVE_RE = rx(r'\bCVE[-\u2010-\u2015](\d{4})[-\u2010-\u2015](\d+)\b', True)
LIST_LINE = rx(r'\s*(?:#{1,6}\s|[-*•+]\s|\d+[.)]\s|\||```|\*\*|[A-Z][\w /()]{1,30}:)')
SEVERITY = '(critical|high|medium|moderate|low)'

STOP_PRODUCT = set('''a an the this that these those it its cve cves cvss nvd nist mitre cisa kev sql xss rce ssrf csrf dos xml
    http https api url json html january february march april may june july august september october november december monday
    tuesday wednesday thursday friday critical high medium low severity remote code execution vulnerability flaw all any many
    some attackers attacker versions version internet'''.split())
GENERIC = set('''server software library framework utils utility utilities tool tools plugin app application client gateway platform
    product products project service services system systems component module package enterprise web device devices and for of the
    suite foundation inc corporation'''.split())


def cve_name(match):
    return 'CVE-%s-%s' % match.groups()


def split_sentences(text):
    """Split into sentence-like units, keeping positions. List items and headings stay separate."""
    chunks, para, prev, pos = [], 0, None, 0
    for line in text.split('\n'):
        start, pos = pos, pos + len(line) + 1
        if not line.strip():
            para, prev = para + 1, None
        elif prev and prev['wraps'] and not LIST_LINE.match(line):   # the same sentence continues
            prev['end'], prev['wraps'] = start + len(line), len(line) > 55
        else:
            prev = {'start': start, 'end': start + len(line), 'para': para, 'list': bool(LIST_LINE.match(line)),
                    'heading': bool(re.match(r'\s*#{1,6}\s', line)), 'wraps': len(line) > 55}
            chunks.append(prev)
    units = []
    for c in chunks:
        t, start, cuts = text[c['start']:c['end']], 0, []
        for m in re.finditer(r'[.!?][)"\'*”]*(?=\s)', t):
            if not re.search(r'(?:\b(?:e\.g|i\.e|vs|etc|approx)|^\s*\d+)\.$', t[start:m.start() + 1]):
                cuts.append((start, m.end()))
                start = m.end()
        for a, b in cuts + [(start, len(t))]:
            if t[a:b].strip():
                units.append({'start': c['start'] + a, 'text': t[a:b], 'para': c['para'], 'list': c['list'],
                              'heading': c['heading'], 'about': None, 'full': False})
    return units


def assign_cves(units):
    """Work out which CVE each sentence is about."""
    current = last = None
    heading_like, since = False, 0
    for i, u in enumerate(units):
        u['ids'] = [(m.start(), cve_name(m)) for m in CVE_RE.finditer(u['text'])]
        if u['ids']:
            current, last, since = u['ids'][-1][1], u, 0
            others = len(CVE_RE.sub('', u['text']))
            heading_like = u['heading'] or others < 25 or (u['list'] and len(u['ids']) == 1 and others < 60)
            # "X is a flaw in Y. It is tracked as CVE-...": the sentence before belongs too.
            p = units[i - 1] if i else None
            if p and not p['ids'] and not p['about'] and p['para'] == u['para'] and \
                    re.match(r'\s*(?:it|this|the (?:flaw|bug|issue|vulnerability))\b', u['text'], re.I):
                p['about'], p['full'] = u['ids'][0][1], True
            continue
        if not current:
            continue
        if u['heading']:
            current = None
            continue
        since += 1
        same = u['para'] == last['para']
        if heading_like and since <= 8 and (same or u['para'] == last['para'] + 1):
            u['about'], u['full'] = current, True
        elif same:
            u['about'] = current
            u['full'] = u['list'] or bool(re.match(
                r'\s*(?:it|this|the (?:flaw|bug|issue|vulnerability)|attackers?|an attacker|successful)\b', u['text'], re.I))


def owner(unit, at):
    """The CVE that something at this position belongs to: the nearest one before it."""
    if not unit['ids']:
        return unit['about']
    before = [cve for pos, cve in unit['ids'] if pos <= at]
    return before[-1] if before else unit['ids'][0][1]


def words_in(s):
    return [t for t in re.split(r'[^a-z0-9]+', str(s or '').lower()) if t and t != 'n' and not t.isdigit()]


def find_cve_claims(text, add):
    for m in CVE_RE.finditer(text):
        cve = cve_name(m)
        add({'kind': 'cve', 'key': cve, 'cve': cve, 'title': cve + ' exists'}, m.start(), len(m.group()))
    units = split_sentences(text)
    assign_cves(units)
    for u in units:
        if u['ids'] or u['about']:
            find_scores(u, add)
            if u['ids'] or u['full']:
                find_types(u, add)
                find_products(u, add)


# A score, but not a version number (2.14.1), a percentage, or a vector string (CVSS:3.1/AV:N/...).
SCORE = r'(\d{1,2}(?:\.\d)?)(?![\d%]|\.\d|/[A-Z]{1,3}:)'
SCORE_AFTER = rx(r'(?:CVSS|\bscor(?:e|ed|ing)\b|severity rating)(?:[\s:]*(?:v|version\s*)?([234]\.[01])(?=[^\d.][^\n]{0,40}?\d))?[^\d\n]{0,40}?' + SCORE, True)
SCORE_BEFORE = rx(r'(?:^|[^\d.])(\d{1,2}(?:\.\d)?)\s*(?:/\s*10\b|out of 10\b|(?:on the )?CVSS)', True)
SEVERITY_RES = [rx(p, True) for p in (
    SEVERITY + r'[- ]severity', r'severity(?: rating| level)?[*\s]*(?::|of|is|as|was)[*\s]*' + SEVERITY + r'\b',
    r'\brated (?:as )?' + SEVERITY + r'\b', r'\d\s*[(,/–-]+\s*' + SEVERITY + r'\b', r'10[*\s]*\(' + SEVERITY + r'\b')]


def find_scores(u, add):
    t, seen = u['text'], set()

    def score(m, group, version=None):
        at, raw = m.start(group), m.group(group)
        if at in seen:
            return
        seen.add(at)
        cve, value = owner(u, at), float(raw)
        add({'kind': 'score', 'key': '%s|%g' % (cve, value), 'cve': cve, 'value': value, 'version': version,
             'title': '%s has a CVSS %sscore of %s' % (cve, 'v%s ' % version if version else '', raw)}, u['start'] + at, len(raw))

    def severity(m):
        at, raw = m.start(1), m.group(1)
        if at in seen:
            return
        seen.add(at)
        cve, value = owner(u, at), raw.lower().replace('moderate', 'medium')
        add({'kind': 'severity', 'key': cve + '|' + value, 'cve': cve, 'value': value,
             'title': '%s is rated %s severity' % (cve, value)}, u['start'] + at, len(raw))

    for m in SCORE_AFTER.finditer(t):
        at = m.start(2)
        if re.search(r'version\s*$|\bv$', t[:at], re.I):
            continue
        if '.' not in m.group(2) and not re.search(r'(?:CVSS|scored?|score of|score is|rating|at|of|:)[\s:*]*$', t[m.start():at], re.I):
            continue
        version = m.group(1)
        if not version:
            v = re.search(r'CVSS\s*(?:v|version\s*)?([234]\.[01])', t[max(0, m.start() - 6):at], re.I)
            version = v and v.group(1)
        score(m, 2, version)
    for m in SCORE_BEFORE.finditer(t):
        score(m, 1)
    if re.match(r'\s*\|', t):   # table row: a cell holding only a score or a rating
        for m in re.finditer(r'\|\s*\**(10(?:\.0)?|\d\.\d)\**\s*(?=\||\()', t):
            score(m, 1)
        for m in re.finditer(r'\|\s*\**' + SEVERITY + r'\**\s*(?=\|)', t, re.I):
            severity(m)
    for pattern in SEVERITY_RES:
        for m in pattern.finditer(t):
            severity(m)


def find_types(u, add):
    for key, flaw in TYPES.items():
        for m in flaw.text.finditer(u['text']):
            cve = owner(u, m.start())
            add({'kind': 'type', 'key': cve + '|' + key, 'cve': cve, 'value': key,
                 'title': '%s involves %s' % (cve, flaw.label)}, u['start'] + m.start(), len(m.group()))


NAME = r'((?:[A-Za-z]*[A-Z][\w+#-]*|\d+)(?:[ /](?:[A-Za-z]*[A-Z][\w+#-]*|\d+(?:\.[\dx]+)*))*)'
PRODUCT_RES = [rx(p) for p in (
    r'(?:\b(?:in|affects?|affecting|impacts?|impacting|targets?|targeting|within|of)\s+(?:the\s+|all\s+)?'
    r'|(?:product|software|affected(?: product| software| component)?s?)\**\s*:\**\s*)' + NAME,
    r'(?:Product|Software|Affected(?: [Pp]roduct| [Ss]oftware| [Cc]omponent)?s?)\**\s*:\**\s*' + NAME,
    NAME + r'\s+(?:vulnerability|flaw|bug)\b')]


def find_products(u, add):
    """Product names are free text, so collect candidates and let the record decide later."""
    found = {}
    for pattern in PRODUCT_RES:
        for m in pattern.finditer(u['text']):
            raw = m.group(1)
            if not raw.upper().startswith('CVE') and any(len(w) > 1 and w not in STOP_PRODUCT for w in words_in(raw)):
                found.setdefault(m.start(1), raw)
    for cve in unique([c for _, c in u['ids']]) or [u['about']]:
        add({'kind': 'product', 'key': cve, 'cve': cve, 'title': 'Product named for ' + cve,
             'names': [{'raw': raw, 'start': u['start'] + at} for at, raw in found.items() if owner(u, at) == cve],
             # The whole sentence, so a lowercase name like "sudo" can still be matched.
             'context': [{'start': u['start'], 'text': u['text'], 'shared': len(u['ids']) > 1}]}, None, 0)


# ----------------------------------------------------- finding package claims

PLACEHOLDER = rx(r'(?:(?:your|my|some|example)[-_].*|package(?:[-_]?name)?|packages?|pkg|module[-_]?name|library[-_]?name|foo|bar|name)$', True)
LOCALISH = set('''utils util helpers helper config configs settings models model views app main constants common core lib src tests test
    database db schemas schema routes forms exceptions errors api server client local_settings conftest'''.split())
PROSE_STOP = set('''and or to then the a an for in on with from which that this before after if when is are was will into using via
    command first instead because so as by it you your i we'''.split())
VALUE_FLAGS = set('''-r -c -e -i -t -f -w -G -C -E --index-url --extra-index-url --find-links --target --prefix --root --requirement
    --constraint --editable --python-version --platform --proxy --timeout --trusted-host --python --group --source --extras
    --registry --workspace --filter --tag --cache'''.split())
JS_LANGS = set('js javascript jsx ts typescript tsx mjs cjs node vue svelte'.split()) | {''}
PY_LANGS = set('py python python3 py3 pycon ipython jupyter'.split()) | {''}
SHELL_LANGS = set('sh bash zsh shell console terminal cmd powershell ps1 text txt plaintext dockerfile docker yaml yml'.split()) | {''}

INSTALL = rx(r'(?:^|[^\w-])((?:pip3?(?:\.\d+)?|pipx|uv\s+pip|poetry|uv|pdm)\s+(?:install|add|inject)|uvx'
             r'|(?:npm|pnpm|bun)\s+(?:install|i|add)|yarn\s+(?:global\s+)?add|npx|pnpm\s+dlx)(?=\s)')
PIP_NAME = rx(r'([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)(?:\[[^\]]*\])?(?:\s*===?\s*(\d[\w.+!]*))?(?:$|[\s<>=!~;@])')
NPM_NAME = rx(r'((?:@[\w.~-]+/)?\w[\w.~-]*)(?:@(.*))?$')
PY_IMPORT = rx(r'(\s*(?:(?:>>>|\.\.\.)\s*)?import\s+)([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)\s*(?:#.*)?$')
PY_FROM = rx(r'(\s*(?:(?:>>>|\.\.\.)\s*)?from\s+)([A-Za-z_][\w.]*)\s+import\s+(?:\(.*|\*|\w+(?:\s+as\s+\w+)?(?:\s*,\s*\w+(?:\s+as\s+\w+)?)*,?\s*\\?)\s*(?:#.*)?$')
JS_IMPORTS = [rx(p) for p in (
    r'''^\s*(?:import|export)\b[^'";]*?\bfrom\s*(['"])([^'"]+)\1''', r'''^\s*\}\s*from\s*(['"])([^'"]+)\1''',
    r'''^\s*import\s*(['"])([^'"]+)\1''', r'''\b(?:require|import)\s*\(\s*(['"])([^'"]+)\1\s*\)''')]


def code_lines(text):
    """Every line with its code block language, plus any inline `code`."""
    lines, pos, fence = [], 0, None
    for line in text.split('\n'):
        f = re.match(r'\s*(?:```|~~~)\s*([\w+-]*)', line)
        if f:
            fence = f.group(1).lower() if fence is None else None
        else:
            lines.append({'start': pos, 'text': line, 'lang': fence or '', 'fenced': fence is not None, 'inline': False})
            if fence is None:
                for m in re.finditer(r'`([^`]+)`', line):
                    lines.append({'start': pos + m.start(1), 'text': m.group(1), 'lang': '', 'fenced': True, 'inline': True})
        pos += len(line) + 1
    return lines


def find_package_claims(text, add):
    lines = code_lines(text)
    for i, line in enumerate(lines):
        lang = line['lang']
        if lang in SHELL_LANGS | PY_LANGS | JS_LANGS:
            find_installs(lines, i, add)
        if lang in PY_LANGS:
            find_python_imports(line, add)
        if lang in JS_LANGS:
            find_js_imports(line, add)


def find_installs(lines, i, add):
    line = lines[i]
    t = line['text']
    for m in INSTALL.finditer(t):
        command = m.group(1)
        if not line['fenced'] and t[:m.end()].count('`') % 2:
            continue   # handled as inline code
        site = 'pypi' if re.match('pip|uv|poetry|pdm', command) else 'npm'
        single = bool(re.match(r'(?:npx|uvx|pnpm\s+dlx)$', command))
        code = line['fenced'] or bool(re.match(r'\s*(?:[$>!%#]|RUN\b|sudo\b)', t[:m.start() + 1]))
        read_arguments(line, m.end(), site, single, code, add)
        j = i
        while re.search(r'\\\s*$', lines[j]['text']) and j + 1 < len(lines):   # "\" continues the command
            j += 1
            read_arguments(lines[j], 0, site, single, True, add)


def read_arguments(line, start, site, single, code, add):
    rest = line['text'][start:]
    end = re.search(r'&&|\|\||[;|`]|\s#', rest)
    rest = rest[:end.start()] if end else rest
    custom = bool(re.search(r'--(?:extra-)?index-url|\s-i\s|--registry', rest)) and not re.search(r'pypi\.org|registry\.npmjs\.org', rest)
    skip = comma = list_end = False
    for m in re.finditer(r'"[^"]*"|\'[^\']*\'|\S+', rest):
        raw, last = m.group(), False
        if skip:
            skip = False
            continue
        if raw.startswith('-'):
            npm_switch = site == 'npm' and re.match(r'-[a-zA-Z]$', raw) and raw not in ('-w', '-C')
            skip = raw in VALUE_FLAGS and not npm_switch
            continue
        word = re.sub(r'["\']', '', raw)
        if not code:   # in a sentence, only go on past a comma for a clear list: "a, b, and c"
            if comma and word.lower() in ('and', 'or'):
                list_end = True
                continue
            if word.lower() in PROSE_STOP or (comma and not list_end and not word.endswith(',')):
                break
            comma = word.endswith(',') and not list_end
            last = list_end or bool(re.search(r'[.:!?)]+$', word))
            word = re.sub(r'[.,:!?)]+$', '', word)
        path_like = re.search(r'^[./~]|^[a-z+]+:|://|\.(?:whl|tgz|tar\.gz|zip|txt)$', word, re.I) or \
            (re.match(r'[^@].*/', word) if site == 'npm' else re.search(r'[/\\]', word))
        p = (PIP_NAME if site == 'pypi' else NPM_NAME).match(word)
        if p and not path_like:
            name, version = p.group(1), p.group(2)
            if site == 'npm' and version:
                alias = re.match(r'npm:((?:@[^/]+/)?[^@]+)(?:@(.*))?$', version)
                if alias:
                    name, version = alias.groups()
                if version and not re.match(r'\d+\.\d+\.\d+', version):
                    version = None
            if not PLACEHOLDER.match(name):
                key = re.sub(r'[-_.]+', '-', name.lower()) if site == 'pypi' else name
                add({'kind': 'package', 'key': site + ':' + key + ('@' + version if version else ''), 'site': site, 'name': name,
                     'version': version or None, 'custom': custom,
                     'title': '%s package %s%s' % ('PyPI' if site == 'pypi' else 'npm', name, ' ' + version if version else '')},
                    line['start'] + start + m.start() + max(raw.find(name), 0), len(name))
        if single or last:
            break


def add_import(add, site, name, full, at):
    add({'kind': 'import', 'key': site + ':' + name, 'site': site, 'name': name, 'full': full, 'version': None, 'custom': False,
         'title': ('Python import ' if site == 'pypi' else 'JavaScript import ') + name}, at, len(name))


def find_python_imports(line, add):
    if re.search(r';\s*$', line['text']):
        return   # Java and similar languages
    offset = line['start']
    for part in line['text'].split(';'):
        found = []
        m, f = PY_IMPORT.match(part), PY_FROM.match(part)
        if m:
            found = [(x.group(1), m.start(2) + x.start()) for x in re.finditer(r'([A-Za-z_][\w.]*)(?:\s+as\s+\w+)?\s*(?:,|$)', m.group(2))]
        elif f:
            found = [(f.group(2), f.start(2))]
        for full, at in found:
            top = full.split('.')[0]
            if full == top or top not in ('com', 'org', 'net', 'java', 'javax', 'kotlin', 'kotlinx', 'android', 'androidx'):
                add_import(add, 'pypi', top, full, offset + at)
        offset += len(part) + 1


def find_js_imports(line, add):
    seen = set()
    for pattern in JS_IMPORTS:
        for m in pattern.finditer(line['text']):
            full, at = m.group(2), m.start(2)
            if at in seen:
                continue
            seen.add(at)
            if re.search(r'^(?:\.|/|~|#|@/)|\.(?:php|rb|lua)$', full) or re.match(r'(?!node:)[a-z]+:', full):
                continue   # a local file, alias or URL
            bare = re.sub('^node:', '', full)
            name = '/'.join(bare.split('/')[:2 if bare.startswith('@') else 1])
            add_import(add, 'npm', name, full, line['start'] + at + len(full) - len(bare))


def extract(text):
    """Find every claim. The same claim made twice becomes one claim with two highlights."""
    claims = {}

    def add(claim, start, length):
        key = (claim['kind'], claim['key'])
        if key not in claims:
            claims[key] = dict(claim, spans=[], verdict=None, reason='', url='')
        elif claim['kind'] == 'product':
            claims[key]['names'] += claim['names']
            claims[key]['context'] += claim['context']
        if start is not None:
            claims[key]['spans'].append((start, start + length))

    find_cve_claims(text, add)
    find_package_claims(text, add)
    return list(claims.values())


# ------------------------------------------------------------- reading records

def cve_link(cve):
    return 'https://www.cve.org/CVERecord?id=' + quote(cve, safe='')


def nvd_link(cve):
    return 'https://nvd.nist.gov/vuln/detail/' + quote(cve, safe='')


def package_link(site, name):
    if site == 'pypi':
        return 'https://pypi.org/project/%s/' % quote(name, safe='')
    return 'https://www.npmjs.com/package/' + quote(name, safe='@/')


def english(items):
    return ' '.join(d.get('value') or d.get('description') or '' for d in items or [] if (d.get('lang') or 'en').lower().startswith('en'))


def band(score, version):
    if version == '2.0':
        return 'high' if score >= 7 else 'medium' if score >= 4 else 'low'
    return 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low' if score > 0 else 'none'


def is_number(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def read_cve(data):
    """Boil a CVE record down to the facts we compare against."""
    cna = data['containers'].get('cna') or {}
    rec = {'state': data['cveMetadata'].get('state'), 'title': cna.get('title') or '', 'desc': english(cna.get('descriptions')),
           'rejected': english(cna.get('rejectedReasons')), 'scores': [], 'ratings': [], 'cwes': set(), 'problem': ''}
    for box in [cna] + (data['containers'].get('adp') or []):
        who = (box.get('providerMetadata') or {}).get('shortName') or 'CVE record'
        for metric in box.get('metrics') or []:
            for key, x in metric.items():
                if key.startswith('cvssV') and isinstance(x, dict) and is_number(x.get('baseScore')):
                    version = x.get('version') or key[5:].replace('_', '.')
                    rec['scores'].append({'who': who, 'version': version, 'score': x['baseScore'],
                                          'band': str(x.get('baseSeverity') or band(x['baseScore'], version)).lower()})
                elif key == 'other' and isinstance(x, dict) and isinstance(x.get('content'), dict):
                    word = str(x['content'].get('other') or x['content'].get('text') or x['content'].get('value')).lower()
                    if re.match(SEVERITY + '$', word):
                        rec['ratings'].append({'who': who, 'band': word.replace('moderate', 'medium')})
        for problem in box.get('problemTypes') or []:
            for d in problem.get('descriptions') or []:
                rec['problem'] += ' ' + (d.get('description') or '')
                rec['cwes'] |= {int(n) for n in re.findall(r'CWE-(\d+)', '%s %s' % (d.get('cweId'), d.get('description')))}
    affected = cna.get('affected') or []
    rec['products'] = unique(n for a in affected for n in (a.get('product'), a.get('packageName')) if n and n != 'n/a')
    rec['vendors'] = unique(a['vendor'] for a in affected if a.get('vendor') and a['vendor'] != 'n/a')
    return rec


def read_nvd(data):
    scores = []
    for item in data['vulnerabilities'][:1]:
        for group in (item['cve'].get('metrics') or {}).values():
            for m in group if isinstance(group, list) else []:
                x = m.get('cvssData') or {}   # NVD also lists metrics that are not CVSS scores
                if is_number(x.get('baseScore')):
                    source = str(m.get('source'))
                    who = 'NVD' if source == 'nvd@nist.gov' else source if '@' in source else \
                        'CISA-ADP' if source == '134c704f-9b21-4f2e-91b3-4a467353bcc0' else 'another scorer'
                    scores.append({'who': who, 'version': x.get('version'), 'score': x['baseScore'],
                                   'band': str(x.get('baseSeverity') or m.get('baseSeverity') or band(x['baseScore'], x.get('version'))).lower()})
    return scores


def show_scores(scores):
    return '; '.join(unique('%g %s (%s, CVSS %s)' % (s['score'], s['band'], s['who'], s['version']) for s in scores)[:5])


# -------------------------------------------------------------------- judging

def judge_type(claimed, rec):
    hay = ' '.join((rec['title'], rec['desc'], rec['problem']))
    found = [k for k, f in TYPES.items() if f.text.search(hay) or (f.record and f.record.search(hay)) or f.cwes & rec['cwes']]
    label, names = TYPES[claimed].label, ', '.join(TYPES[k].label for k in found)
    if claimed in found:
        return SUPPORTED, 'The record also describes %s.' % label
    if not found:
        return UNCHECKED, 'The record does not say clearly what type of flaw this is, so read it yourself.'
    if claimed in UNLIKELY:
        clash = all(k in UNLIKELY[claimed] for k in found)
    else:
        causes = [k for k in found if k not in UNLIKELY]
        clash = bool(causes) and not any({k, claimed} in OVERLAP for k in causes)
    if clash:
        return CONTRADICTED, 'The text says %s, but the record describes: %s.' % (label, names)
    return UNCHECKED, 'The record does not mention %s, but does not rule it out. It describes: %s.' % (label, names)


def same_word(a, b):
    short, long = sorted((a, b), key=len)
    return a == b or (len(short) >= 4 and long.startswith(short) and len(long) - len(short) <= 3)   # log4j / log4j2


def judge_product(claim, rec):
    """Returns (verdict, reason), or None if the text names no product."""
    vendor = unique(w for v in rec['vendors'] for w in words_in(v))
    record = unique(words_in(' '.join(rec['products'] + [rec['title'], rec['desc']])))
    good = bad = None
    for name in claim['names']:
        words = [w for w in words_in(name['raw']) if w not in STOP_PRODUCT and w not in GENERIC]
        core = [w for w in words if not any(same_word(v, w) for v in vendor)]
        if not words:
            continue
        use, pool = (core, record) if core else (words, record + vendor)
        hits = sum(any(same_word(r, w) for r in pool) for w in use)
        if hits * 2 >= len(use):
            good = good or name
        else:
            bad = bad or name
    if not good:   # look for the record's own product names in the text instead
        names = unique(w for p in rec['products'] for w in words_in(p)) or words_in(' '.join(rec['desc'].split()[:3]))
        names = [w for w in names if len(w) > 1 and w not in GENERIC and w not in STOP_PRODUCT and w not in vendor]
        for part in claim['context']:
            for w in names if not part['shared'] and not good else []:
                m = re.search('(?<![A-Za-z0-9])' + re.escape(w) + '(?![A-Za-z0-9])', part['text'], re.I)
                if m:
                    good = {'raw': m.group(), 'start': part['start'] + m.start()}
                    break
    pick = good or bad
    if not pick:
        return None
    name_product(claim, pick)
    known = ', '.join(rec['products'][:4]) or 'see its description'
    if good:
        return SUPPORTED, 'The record names this product too (%s).' % known
    return CONTRADICTED, 'The record does not mention “%s”. It lists: %s.' % (pick['raw'], known)


def name_product(claim, name):
    claim['spans'] = [(name['start'], name['start'] + len(name['raw']))]
    claim['title'] = '%s affects %s' % (claim['cve'], name['raw'])


def judge_score(claim, rec, net):
    """Returns (verdict, reason, link or None)."""
    cve, value, version = claim['cve'], claim['value'], claim.get('version')
    if claim['kind'] == 'score' and value > 10:
        return CONTRADICTED, 'CVSS scores only go from 0 to 10.', 'https://www.first.org/cvss/'

    def match(s):
        if claim['kind'] == 'severity':
            return s['band'] == value
        return s['score'] == value and version in (None, s['version'])

    hits = [s for s in rec['scores'] if match(s)]
    if hits:
        return SUPPORTED, 'Matches the CVE record: %s.' % show_scores(hits), None
    if claim['kind'] == 'severity':
        for r in rec['ratings']:
            if r['band'] == value:
                return SUPPORTED, 'Matches the CVE record: rated %s by %s.' % (value, r['who']), None
    # Organizations can score the same CVE differently, so ask NVD before calling it wrong.
    status, data = net.nvd(cve)
    if status != 'ok':
        start = 'The CVE record says %s, but NVD may list another score and' % show_scores(rec['scores']) if rec['scores'] \
            else 'The CVE record has no matching score, and'
        return UNCHECKED, '%s NVD could not be checked: %s.' % (start, data), None
    nvd = read_nvd(data)
    hits, every = [s for s in nvd if match(s)], rec['scores'] + nvd
    if hits:
        return SUPPORTED, 'Matches NVD: %s.' % show_scores(hits), nvd_link(cve)
    if not every:
        return UNCHECKED, 'Neither the CVE record nor NVD publishes a score.', nvd_link(cve)
    if version and not any(s['version'] == version for s in every):
        return UNCHECKED, 'No CVSS %s score is published. Published: %s.' % (version, show_scores(every)), nvd_link(cve)
    return CONTRADICTED, 'Published instead: %s.' % show_scores(every), nvd_link(cve)


def settle(claim, verdict, reason, url):
    claim.update(verdict=verdict, reason=reason, url=url)


def check_cve(cve, group, net):
    link = cve_link(cve)
    main = next(c for c in group if c['kind'] == 'cve')
    details = [c for c in group if c is not main]

    def stop(verdict, reason, why_not_rest, url=link):
        settle(main, verdict, reason, url)
        for c in details:
            if c['kind'] == 'product':
                if not c['names']:
                    continue   # no product was named, so there is no claim
                name_product(c, c['names'][0])
            settle(c, UNCHECKED, why_not_rest, link)

    year, number = cve.split('-')[1:]
    no_record = 'There is no real CVE record to compare this with.'
    if len(number) < 4 or not 1999 <= int(year) <= date.today().year + 1:
        return stop(NOT_FOUND, 'This is not a possible CVE ID (the year starts at 1999 and the number has at least 4 digits).',
                    no_record, 'https://www.cve.org/')
    status, data = net.cve(cve)
    if status == 'missing':
        status, info = net.cve_id(cve)
        if status == 'missing':
            return stop(NOT_FOUND, 'The CVE Program has no record of this ID.', no_record)
        reason = 'This ID is %s but has no public details yet.' % str(info.get('state') or 'known').lower() if status == 'ok' \
            else 'There is no published record, and checking whether the ID is reserved failed: %s.' % info
        return stop(UNCHECKED, reason, 'The record has no public details to compare with.')
    if status == 'error':
        return stop(UNCHECKED, 'Lookup failed: %s. This says nothing about whether the ID is real.' % data, 'The CVE record could not be loaded.')
    rec = read_cve(data)
    if rec['state'] == 'REJECTED':
        return stop(CONTRADICTED, 'This ID was withdrawn (REJECTED) by the CVE Program. ' + rec['rejected'][:200],
                    'The CVE record was withdrawn, so there is nothing to compare with.')
    settle(main, SUPPORTED, 'Published record: ' + (rec['title'] + '. ' if rec['title'] else '') + rec['desc'][:260] +
           ('…' if len(rec['desc']) > 260 else ''), link)
    for c in details:
        if c['kind'] in ('score', 'severity'):
            verdict, reason, url = judge_score(c, rec, net)
            settle(c, verdict, reason, url or link)
        else:
            result = judge_type(c['value'], rec) if c['kind'] == 'type' else judge_product(c, rec)
            if result:
                settle(c, result[0], result[1], link)


NOT_SAFE = ' Existing does not mean it is safe or the one you want.'


def check_package(claim, net, text, claims):
    """Returns (verdict, reason, link)."""
    py, name, note = claim['site'] == 'pypi', claim['name'], ''
    site, is_import = 'PyPI' if py else 'npm', claim['kind'] == 'import'
    if is_import and py:
        if name in PY_STDLIB:
            return SUPPORTED, 'Built into Python, so there is nothing to install.', 'https://docs.python.org/3/py-modindex.html'
        if name in LOCALISH or PLACEHOLDER.match(name) or re.search(r'(?<!\w)' + re.escape(name) + r'\.py\b', text):
            return UNCHECKED, 'This looks like a file in your own project, not a package from PyPI.', 'https://docs.python.org/3/tutorial/modules.html'
        if name in ('google', 'azure'):
            return UNCHECKED, '“%s” is shared by many different packages, so the import alone does not say which one is meant.' % name, \
                'https://pypi.org/search/?q=' + name
        if name in IMPORT_TO_PACKAGE:
            note = 'The import name “%s” comes from the package “%s”. ' % (name, IMPORT_TO_PACKAGE[name])
            name = IMPORT_TO_PACKAGE[name]
    elif is_import:
        if name in NODE_BUILTINS:
            return SUPPORTED, 'Built into Node.js, so there is nothing to install.', 'https://nodejs.org/api/'
        if name == 'vscode' or claim['full'].startswith('node:'):
            return UNCHECKED, 'This module comes from the program running the code, not from npm.', 'https://nodejs.org/api/'
    if not re.match(r'[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?$' if py else r'(?:@[\w.~-]+/)?[\w.~-]+$', name, re.ASCII):
        return UNCHECKED, 'This is not a valid %s package name.' % site, 'https://pypi.org/' if py else 'https://www.npmjs.com/'

    url = package_link(claim['site'], name)
    status, data = net.pypi(name) if py else net.npm(name)
    if status == 'error':
        return UNCHECKED, 'Lookup failed: %s. This says nothing about whether the package is real.' % data, url
    if status == 'missing' and not py and data.startswith('version not found'):
        return SUPPORTED, 'The package exists on npm but has no current release.' + NOT_SAFE, url
    if status == 'missing':
        if claim['custom']:
            return UNCHECKED, 'Not on %s, but the command uses a different package index that this tool does not check.' % site, url
        if is_import:
            def plain(s):
                return re.sub('[^a-z0-9]', '', s.lower())
            if any(c['kind'] == 'package' and c['site'] == claim['site'] and plain(name) in plain(c['name']) for c in claims):
                return UNCHECKED, 'No package has exactly this name, but the text installs a similarly named one that may provide it.', url
            return NOT_FOUND, 'No %s package has this name. It may be invented, unless it is your own file or ships inside a differently named package.' % site, url
        return NOT_FOUND, 'No %s package has this name. Do not install it: an attacker could register an invented name later (slopsquatting).' % site, url

    info = data['info'] if py else data
    if not py and re.search(r'-security(?:\.\d+)?$', info.get('version') or '') and \
            re.search('security.holding', '%s %s' % (info.get('description'), info.get('repository')), re.I):
        return CONTRADICTED, 'npm holds this name as an empty security placeholder. There is no real package to install.', url
    version = claim['version']
    if version:
        if py:
            def clean(v):
                return re.sub(r'(?:\.0)+$', '', v.lower())
            exists = any(clean(v) == clean(version) for v in data.get('releases') or {})
        else:
            status, why = net.npm(name, version)
            if status == 'error':
                return UNCHECKED, 'The package exists, but checking version %s failed: %s.' % (version, why), url
            exists = status == 'ok'
        if not exists:
            return CONTRADICTED, 'The package exists, but version %s was never published or has been removed. Latest is %s.' % (version, info.get('version')), url
    about = str(info.get('summary') or info.get('description') or '')[:140]
    return SUPPORTED, note + 'Found on ' + site + (': “%s”.' % about if about else '.') + \
        (' Import names can differ from package names, so check it is the one meant.' if is_import and not note else '') + NOT_SAFE, url


def check(text, client=None):
    """Find and check every claim in the text. Returns a list of claims with verdicts."""
    net, claims, groups = client or Client(), extract(text), {}
    for c in claims:
        if 'cve' in c:
            groups.setdefault(c['cve'], []).append(c)

    def cve_job(item):
        try:
            check_cve(item[0], item[1], net)
        except Exception as e:   # an odd record must never turn into "not found"
            failed(item[1], e, cve_link(item[0]))

    def package_job(claim):
        try:
            settle(claim, *check_package(claim, net, text, claims))
        except Exception as e:
            failed([claim], e, package_link(claim['site'], claim['name']))

    def failed(group, error, url):
        for c in group:
            if not c['verdict'] and c['spans']:
                settle(c, UNCHECKED, 'Something unexpected in the answer stopped this check (%s).' % type(error).__name__, url)

    with ThreadPoolExecutor(6) as pool:
        jobs = [pool.submit(cve_job, g) for g in groups.items()] + [pool.submit(package_job, c) for c in claims if 'cve' not in c]
    for j in jobs:
        j.result()
    return [c for c in claims if c['verdict']]
