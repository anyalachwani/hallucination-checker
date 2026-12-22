#!/usr/bin/env python3
"""Runs the project as web pages on your own computer.   Run: python3 app.py

Uses only Python's standard library. The pages contain no JavaScript.
"""
import argparse
import random
import threading
import webbrowser
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import agent as rl
import checker
from examples import EXAMPLES

MAX_TEXT = 50000
NVD_NOTICE = 'This product uses the NVD API but is not endorsed or certified by the NVD.'

STYLE = '''
:root { --bg:#f6f7f9; --card:#fff; --ink:#1b2430; --soft:#566173; --line:#d8dde5; --grid:#e6e9ee; --accent:#1f5fbf; --series:#257de0;
  --ok:#17693a; --ok-bg:#d9f2e2; --bad:#a3201d; --bad-bg:#fbdcda; --miss:#8a3f00; --miss-bg:#ffe3c7; --unk:#4b5563; --unk-bg:#e2e6ec; }
@media (prefers-color-scheme: dark) { :root { --bg:#12161c; --card:#191919; --ink:#e8ecf2; --soft:#a3aebd; --line:#343d4a; --grid:#2c323b;
  --accent:#85b4ff; --series:#338ced; --ok:#8fe0ae; --ok-bg:#173d28; --bad:#ffaca8; --bad-bg:#55201f; --miss:#ffc48c; --miss-bg:#51310f;
  --unk:#c5ccd7; --unk-bg:#343c48; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width:900px; margin:0 auto; padding:24px 18px 60px; }
nav { display:flex; gap:18px; margin-bottom:18px; } nav a[aria-current] { color:var(--ink); font-weight:600; text-decoration:none; }
h1 { font-size:1.6rem; line-height:1.25; margin:0 0 6px; } h2 { font-size:1.12rem; margin:30px 0 8px; }
p { margin:0 0 12px; } .soft { color:var(--soft); font-size:.92rem; } a { color:var(--accent); }
label { font-weight:600; display:block; margin:18px 0 6px; }
textarea { width:100%; min-height:190px; padding:12px; border:1px solid var(--line); border-radius:8px; background:var(--card); color:inherit;
  font:.92rem/1.5 ui-monospace,Menlo,Consolas,monospace; resize:vertical; }
button { font:inherit; border:1px solid var(--line); border-radius:8px; background:var(--card); color:inherit; padding:9px 16px; cursor:pointer; }
button.go { background:var(--accent); border-color:var(--accent); color:var(--bg); font-weight:600; }
:focus-visible { outline:3px solid var(--accent); outline-offset:2px; }
.row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin:10px 0; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; margin:0 0 9px; }
.card h3 { font-size:1rem; margin:0; overflow-wrap:anywhere; } .claim p { margin:5px 0 0; overflow-wrap:anywhere; font-size:.94rem; }
.claim:target { border-color:var(--accent); box-shadow:0 0 0 2px var(--accent); }
.big { font-size:1.12rem; font-weight:600; }
.scroll { overflow-x:auto; } table { border-collapse:collapse; width:100%; font-size:.94rem; }
th, td { text-align:left; padding:7px 10px 7px 0; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--soft); font-weight:600; } th.n, td.n { text-align:right; font-variant-numeric:tabular-nums; } td.n { white-space:nowrap; }
th:first-child, td:first-child { min-width:150px; overflow-wrap:anywhere; } tr.agent td { font-weight:700; }
.tag { display:inline-block; font-size:.85rem; font-weight:600; border-radius:5px; padding:1px 8px; white-space:nowrap; }
.ok { background:var(--ok-bg); color:var(--ok); } .bad { background:var(--bad-bg); color:var(--bad); }
.miss { background:var(--miss-bg); color:var(--miss); } .unk { background:var(--unk-bg); color:var(--unk); }
.marked { white-space:pre-wrap; overflow-wrap:anywhere; font:.92rem/1.75 ui-monospace,Menlo,Consolas,monospace; }
.marked a { border-radius:3px; padding:1px 3px; text-decoration:none; }
.marked a.bad, .marked a.miss { text-decoration:underline wavy; text-underline-offset:3px; }
.marked a.unk { text-decoration:underline dotted; text-underline-offset:3px; }
svg { display:block; width:100%; min-width:540px; height:auto; } svg text { fill:var(--soft); font-size:12px; }
'''


def page(title, current, body, refresh=False):
    def link(href, name):
        return '<a href="%s"%s>%s</a>' % (href, ' aria-current="page"' if href == current else '', name)
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            '%s<title>%s</title><style>%s</style></head><body><main><nav>%s%s</nav>%s<p class="soft">%s</p></main></body></html>') % (
        '<meta http-equiv="refresh" content="1">' if refresh else '', escape(title), STYLE,
        link('/', 'Learning agent'), link('/checker', 'Checker'), body, NVD_NOTICE)


def number(x, digits=2):
    return ('%.*f' % (digits, x)).replace('-', '−')


# --------------------------------------------------------- learning agent page

class Lab:
    """The agent being trained, and what is needed to draw its page."""

    def __init__(self):
        self.train_claims, test = rl.load_claims()
        self.rounds = rl.make_rounds(test, 5000)
        self.quick_rounds = self.rounds[:1000]   # for the chart
        self.test_pools = rl.make_pools(test)
        self.scores = {n: rl.evaluate(s, self.rounds) for n, s in rl.strategies(self.train_claims).items()}
        self.lock = threading.Lock()
        self.training, self.hand = False, None
        self.reset()

    def reset(self):
        self.agent = rl.Agent(self.train_claims, seed=random.randrange(10 ** 9))
        self.points, self.result = [], None
        self.measure()

    def measure(self):
        self.points.append((self.agent.done, rl.evaluate(self.agent.choose, self.quick_rounds)['points']))

    def start_training(self):
        with self.lock:
            if self.training:
                return
            self.training = True
        if self.agent.done:
            self.reset()
        self.hand = None
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            while self.agent.done < self.agent.total:
                self.agent.train(5000)
                self.measure()
            self.result = rl.evaluate(self.agent.choose, self.rounds)
        finally:
            self.training = False


def draw_chart(lab):
    W, H, left, right, top, bottom, low, high = 680, 270, 36, 14, 10, 28, -8.5, 1
    points = list(lab.points)

    def X(v):
        return left + v / lab.agent.total * (W - left - right)

    def Y(v):
        return top + (high - v) / (high - low) * (H - top - bottom)

    out = ['<svg viewBox="0 0 %d %d" role="img" aria-label="Line chart: the agent\'s average score as it trains">' % (W, H)]
    for v in (0, -2, -4, -6, -8):
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="var(--grid)"/><text x="%d" y="%.1f" text-anchor="end">%s</text>'
                   % (left, W - right, Y(v), Y(v), left - 6, Y(v) + 4, number(v, 0)))
    for share, anchor in ((0, 'start'), (0.5, 'middle'), (1, 'end')):
        out.append('<text x="%.1f" y="%d" text-anchor="%s">%s%s</text>' % (
            X(share * lab.agent.total), H - 6, anchor, format(int(share * lab.agent.total), ','), ' rounds' if share == 1 else ''))
    for name, label in ((rl.SIMPLE, 'Best simple strategy'), (rl.RANDOM, 'Random choices')):
        y = Y(lab.scores[name]['points'])
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="var(--soft)" stroke-dasharray="5 4"/>'
                   '<text x="%d" y="%.1f" text-anchor="end">%s %s</text>' % (left, W - right, y, y, W - right, y + 16, label, number(lab.scores[name]['points'], 1)))
    out.append('<polyline fill="none" stroke="var(--series)" stroke-width="2" stroke-linejoin="round" points="%s"/>'
               % ' '.join('%.1f,%.1f' % (X(x), Y(y)) for x, y in points))
    out.append('<circle cx="%.1f" cy="%.1f" r="5" fill="var(--series)" stroke="var(--card)" stroke-width="2"/>' % (X(points[-1][0]), Y(points[-1][1])))
    for x, y in points:   # invisible, larger targets that show the value on hover
        out.append('<circle cx="%.1f" cy="%.1f" r="11" fill="transparent"><title>After %s rounds: %s points</title></circle>'
                   % (X(x), Y(y), format(x, ','), number(y)))
    return ''.join(out) + '</svg>'


def compare_table(lab):
    rows = dict(lab.scores)
    if lab.result:
        rows['Q-learning agent'] = lab.result
    out = '<tr><th>Strategy</th><th class="n">Points per round</th><th class="n">Fakes trusted</th><th class="n">Real ones flagged</th></tr>'
    for name, r in sorted(rows.items(), key=lambda x: -x[1]['points']):
        out += '<tr%s><td>%s</td><td class="n">%s</td><td class="n">%.0f%%</td><td class="n">%.0f%%</td></tr>' % (
            ' class="agent"' if name == 'Q-learning agent' else '', name, number(r['points']), 100 * r['fakes_trusted'], 100 * r['reals_flagged'])
    return '<table>%s</table>' % out


def round_table(lab):
    lookups, total = rl.LOOKUPS, 0.0
    out = '<tr><th>Claim</th><th>Agent</th><th>Truth</th><th class="n">Points</th></tr>'
    for i, c in enumerate(lab.hand):
        action = lab.agent.choose(rl.clue(c), lookups, rl.CLAIMS - i)
        points = rl.reward(action, c['fake'])
        total += points
        look = action == rl.LOOK
        lookups -= look
        claim = 'npm package “%s” exists' % c['n'] if c['k'] == 'pkg' else '%s has a score of %s' % (c['n'], c['score'])
        truth = 'Real' if not c['fake'] else 'Fake: not on npm' if c['k'] == 'pkg' else 'Fake: real score is %s' % c['true']
        out += '<tr><td>%s</td><td><span class="tag %s">%s%s</span></td><td>%s</td><td class="n">%s%s</td></tr>' % (
            escape(claim), 'unk' if look else 'ok' if points > 0 else 'bad', '' if look else '✓ ' if points > 0 else '✗ ',
            rl.ACTIONS[action], escape(truth), '+' if points > 0 else '', number(points).replace('.00', ''))
    return '<p class="soft">%s points out of a possible 10.</p><div class="card scroll"><table>%s</table></div>' % (number(total), out)


def agent_page(lab):
    if lab.training:
        action = '<p class="big" role="status">Training: %s of %s rounds…</p>' % (format(lab.agent.done, ','), format(lab.agent.total, ','))
    else:
        done = bool(lab.agent.done)
        action = '<form method="post" action="/train" class="row"><button class="go">%s</button><span class="soft">%s</span></form>' % (
            'Train a new agent' if done else 'Train the agent',
            'Done. The agent played %s practice rounds.' % format(lab.agent.total, ',') if done else 'Takes about 10 seconds, on your own computer.')
    if lab.training or not lab.agent.done:
        watch = '<p class="soft">Train the agent first.</p>'
    else:
        watch = '<form method="post" action="/deal"><p><button>Deal 10 test claims</button></p></form>' + (round_table(lab) if lab.hand else '')
    return page('Teaching an agent to spot AI hallucinations', '/', '''
<h1>Teaching an agent to spot AI hallucinations</h1>
<p>Checking every claim an AI makes takes too long. This agent gets 10 claims but only 3 lookups. It learns by trial and error
(reinforcement learning) which claims to trust, which to flag as fake, and which to look up.</p>
<div class="card scroll"><table><tr><th>What the agent does</th><th class="n">Points</th></tr>
<tr><td>Trusts a real claim, or flags a fake one</td><td class="n">+1</td></tr>
<tr><td>Looks a claim up (always gets it right, but costs a lookup)</td><td class="n">+0.75</td></tr>
<tr><td>Flags a real claim as fake</td><td class="n">−2</td></tr><tr><td>Trusts a fake claim</td><td class="n">−5</td></tr></table></div>
%s
<h2>Score while learning</h2><p class="soft">Average points per round on test claims the agent never trains on.</p><div class="card scroll">%s</div>
<h2 id="compare">Compared with other strategies</h2><p class="soft">Every strategy plays the same 5,000 rounds of test claims. 30%% of claims are fake.</p>
<div class="card scroll">%s</div>
<h2 id="round">Watch it play one round</h2>%s
<h2>What to keep in mind</h2><p>The real claims come from npm and NVD, a US government database of security flaws. The fake ones were made by a
script, not by NVD or npm, so real AI mistakes may look different. The agent only sees simple clues, so it still trusts many fakes. Don’t use it
to decide what is safe to install. The rule-based <a href="/checker">checker</a> looks up every claim it finds.</p>
''' % (action, draw_chart(lab), compare_table(lab), watch), refresh=lab.training)


# ---------------------------------------------------------------- checker page

LOOK = {checker.CONTRADICTED: ('bad', '✗'), checker.NOT_FOUND: ('miss', '?'), checker.UNCHECKED: ('unk', '–'), checker.SUPPORTED: ('ok', '✓')}
ORDER = list(LOOK)


def tag(verdict, count=''):
    return '<span class="tag %s">%s %s%s</span>' % (LOOK[verdict][0], LOOK[verdict][1], count, verdict)


def marked_text(text, claims):
    spans = sorted((s, -e, i) for i, c in enumerate(claims) for s, e in c['spans'])
    out, pos = [], 0
    for start, end, i in spans:
        if start < pos:
            continue   # overlapping claims share the first highlight
        c = claims[i]
        out.append(escape(text[pos:start]))
        out.append('<a class="%s" href="#claim-%d" title="%s">%s</a>' % (
            LOOK[c['verdict']][0], i, escape('%s: %s' % (c['verdict'], c['title'])), escape(text[start:-end])))
        pos = -end
    return ''.join(out) + escape(text[pos:])


def results(text, claims):
    count = {v: sum(c['verdict'] == v for c in claims) for v in ORDER}
    bad, unsure, total = count[checker.CONTRADICTED] + count[checker.NOT_FOUND], count[checker.UNCHECKED], len(claims)
    if not total:
        headline = 'No CVE IDs or package names found, so nothing was checked.'
    elif bad:
        headline = '%d of %d claims look wrong or invented.' % (bad, total)
    elif unsure:
        headline = 'No false claims found, but %d of %d could not be checked.' % (unsure, total)
    else:
        headline = 'All %d claims found match the official sources.' % total
    cards = ''
    for i, c in sorted(enumerate(claims), key=lambda x: ORDER.index(x[1]['verdict'])):
        cards += ('<div class="card claim" id="claim-%d"><div class="row" style="margin:0">%s<h3>%s</h3></div><p>%s</p>'
                  '<p><a href="%s" target="_blank" rel="noopener noreferrer">Source: %s</a></p></div>') % (
            i, tag(c['verdict']), escape(c['title']), escape(c['reason']), escape(c['url']), escape(urlsplit(c['url']).hostname))
    return '''<h2 id="results">Summary</h2><div class="card"><div class="big">%s</div><div class="row">%s</div>
<p class="soft">Only highlighted parts were checked. Everything else in the text is unverified.</p></div>
<h2>Your text, marked up</h2><div class="card marked">%s</div>%s''' % (
        headline, ''.join(tag(v, '%d ' % count[v]) for v in ORDER) if total else '', marked_text(text, claims),
        '<h2>Each claim</h2>' + cards if total else '')


def checker_page(text='', claims=None, message=''):
    buttons = ''.join('<button name="example" value="%d">%s</button>' % (i, escape(name)) for i, (name, _) in enumerate(EXAMPLES))
    return page('Did the AI make that up?', '/checker', '''
<h1>Did the AI make that up?</h1>
<p>Paste security text written by an AI chatbot. This page finds the CVE IDs and package names in it and checks each one against the official source.</p>
<p class="soft"><strong>Privacy:</strong> your text stays on this computer. Only the CVE IDs and package names found in it are sent, to the CVE Program,
NVD, PyPI and npm. If the text names a private package, that name is sent too.</p>
<form method="post" action="/checker#results"><label for="text">Text to check</label>
<textarea id="text" name="text" maxlength="%d" spellcheck="false" placeholder="Paste a vulnerability summary, security advice, or code with install commands">
%s</textarea>
<div class="row"><button class="go">Check text</button><span class="soft" role="status">%s</span></div></form>
<form method="post" action="/checker#results" class="row"><span class="soft">Try made-up test text:</span>%s</form>
%s
<h2>Why fake package names are dangerous</h2>
<p>AI chatbots sometimes invent package names. Attackers can register those names with harmful code inside and wait for people to install them.
This is called <strong>slopsquatting</strong>. So “not found” means don’t install it, and “found” only means the name exists. It does
<strong>not</strong> mean the package is safe: check its author, age and source code first.</p>
''' % (MAX_TEXT, escape(text), escape(message) or 'Usually a few seconds. Up to a minute if many scores need checking.', buttons,
       results(text, claims) if claims is not None else ''))


# ---------------------------------------------------------------------- server

class Handler(BaseHTTPRequestHandler):
    lab = None

    def allowed(self):
        """Only accept requests made to this computer, from this page."""
        port = self.server.server_address[1]
        hosts = ('localhost:%d' % port, '127.0.0.1:%d' % port)
        origin = self.headers.get('Origin')
        if self.headers.get('Host') in hosts and (origin is None or origin in ['http://' + h for h in hosts]):
            return True
        self.reply(page('Not allowed', '', '<h1>Request not allowed</h1>'), 403)
        return False

    def reply(self, html, status=200):
        data = html.encode('utf-8', 'replace')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        # No scripts at all may run on these pages, and they may not load anything from elsewhere.
        self.send_header('Content-Security-Policy',
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, where):
        self.send_response(303)
        self.send_header('Location', where)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        if not self.allowed():
            return
        path = urlsplit(self.path).path
        if path == '/':
            self.reply(agent_page(self.lab))
        elif path == '/checker':
            self.reply(checker_page())
        else:
            self.reply(page('Not found', '', '<h1>Page not found</h1>'), 404)

    def do_POST(self):
        if not self.allowed():
            return
        size = self.headers.get('Content-Length') or ''
        if not size.isdigit() or int(size) > MAX_TEXT * 12:   # one character can take up to 12 bytes in a form
            self.close_connection = True
            return self.reply(page('Too long', '', '<h1>That text is too long</h1>'), 413)
        form = parse_qs(self.rfile.read(int(size)).decode('utf-8', 'replace'), keep_blank_values=True)
        path = urlsplit(self.path).path
        if path == '/train':
            self.lab.start_training()
            self.redirect('/')
        elif path == '/deal':
            if self.lab.agent.done and not self.lab.training:
                self.lab.hand = rl.deal(self.lab.test_pools, random)
            self.redirect('/#round')
        elif path == '/checker':
            text = form.get('text', [''])[0].replace('\r\n', '\n').replace('\r', '\n')[:MAX_TEXT]
            example = form.get('example', [''])[0]
            if example in [str(i) for i in range(len(EXAMPLES))]:
                text = EXAMPLES[int(example)][1]
            if not text.strip():
                return self.reply(checker_page(message='Paste some text first.'))
            self.reply(checker_page(text, checker.check(text), 'Done.'))
        else:
            self.reply(page('Not found', '', '<h1>Page not found</h1>'), 404)

    def log_message(self, *args):
        pass   # keep the terminal quiet, and never log pasted text


def main():
    parser = argparse.ArgumentParser(description='AI hallucination project')
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--no-browser', action='store_true', help='do not open the page automatically')
    options = parser.parse_args()
    try:
        server = ThreadingHTTPServer(('127.0.0.1', options.port), Handler)
    except OSError:
        raise SystemExit('Port %d is already in use. Try: python3 app.py --port %d' % (options.port, options.port + 1))
    Handler.lab = Lab()
    url = 'http://localhost:%d' % options.port
    print('Open %s in your browser. Press Control+C here to stop.' % url)
    if not options.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopped.')


if __name__ == '__main__':
    main()
