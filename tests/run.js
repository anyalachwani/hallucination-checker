'use strict';
(function () {
  function table(head, rows) {
    var t = document.createElement('table');
    [head].concat(rows).forEach(function (r, i) {
      var tr = t.insertRow();
      r.forEach(function (x) { var c = document.createElement(i ? 'td' : 'th'); c.textContent = x; tr.append(c); });
    });
    return t;
  }
  function h(t) { var e = document.createElement('h2'); e.textContent = t; return e; }
  var flagged = function (v) { return v === HC.CONTRADICTED || v === HC.NOT_FOUND; };

  // Offline: every kind of failure must come out as "could not check".
  async function failureTests() {
    var text = 'CVE-2021-44228 has a CVSS score of 9.1 in Apache Log4j.\npip install requests\nnpm install express\nimport numpy';
    var answer = function (status, body) { return function () { return Promise.resolve(new Response(body, { status: status })); }; };
    var fakes = {
      'network down': function () { return Promise.reject(new TypeError('Failed to fetch')); },
      'HTTP 429 rate limit': answer(429, 'slow down'), 'HTTP 403': answer(403, '{}'), 'HTTP 500': answer(500, '{}'),
      '404 web page from something else': answer(404, '<html>Not Found</html>'), '200 but not JSON': answer(200, '<html>login</html>'),
      '200 but wrong JSON': answer(200, '{"hello":1}')
    };
    var rows = [];
    for (var name of Object.keys(fakes)) {
      var got = await HC.check(text, { fetch: fakes[name] });
      rows.push([name, got.length >= 5 && got.every(function (c) { return c.verdict === HC.UNCHECKED; }) ? 'pass' : 'FAIL', got.map(function (c) { return c.verdict; }).join(', ')]);
    }
    // NVD down while the CVE Program works: a mismatching score must not be called wrong.
    var rec = { cveMetadata: { cveId: 'CVE-2021-44228', state: 'PUBLISHED' }, containers: { cna: { descriptions: [{ lang: 'en', value: 'Apache Log4j flaw' }], metrics: [{ cvssV3_1: { version: '3.1', baseScore: 10, baseSeverity: 'CRITICAL' } }] } } };
    var part = await HC.check('CVE-2021-44228 has a CVSS score of 9.1.', { fetch: function (u) { return /mitre/.test(u) ? answer(200, JSON.stringify(rec))() : Promise.reject(new TypeError('x')); } });
    var s = part.filter(function (c) { return c.kind === 'score'; })[0];
    rows.push(['only NVD down', s.verdict === HC.UNCHECKED ? 'pass' : 'FAIL', s.verdict]);
    // Only IDs and names may leave the page.
    var urls = [];
    await HC.check('SECRET-WORD CVE-2021-44228 topsecretplan\npip install requests', { fetch: function (u) { urls.push(u); return Promise.reject(new TypeError('x')); } });
    rows.push(['only IDs and names are sent', urls.length === 2 && !/secret/i.test(urls.join()) ? 'pass' : 'FAIL', urls.join(' ')]);
    return rows;
  }

  async function main() {
    var out = document.getElementById('out'), net = HC.createClient({ maxLookups: 500, onWait: function (m) { document.getElementById('status').textContent = m; } });
    var fail = failureTests();
    var got = await Promise.all(CASES.map(function (c) { return HC.check(c.text, { client: net }); }));
    var rows = [], sum = {};
    CASES.forEach(function (c, i) {
      var s = sum[c.set] = sum[c.set] || { real: 0, realOk: 0, falseAlarm: 0, realUndecided: 0, fake: 0, caught: 0, missed: 0, unsure: 0, unsureOk: 0, extraFlag: 0 };
      var used = [];
      c.expect.forEach(function (e) {
        var g = got[i].filter(function (x) { return x.kind === e.kind && x.key === e.key; })[0], v = g ? g.verdict : 'not extracted', res;
        if (g) used.push(g);
        s[e.want]++;
        if (e.want === 'real') { if (v === HC.SUPPORTED) { s.realOk++; res = 'ok'; } else if (flagged(v)) { s.falseAlarm++; res = 'FALSE ALARM'; } else { s.realUndecided++; res = 'UNDECIDED'; } }
        if (e.want === 'fake') { if (flagged(v)) { s.caught++; res = 'ok'; } else { s.missed++; res = 'MISS'; } }
        if (e.want === 'unsure') { if (v === HC.UNCHECKED) { s.unsureOk++; res = 'ok'; } else if (flagged(v)) { s.falseAlarm++; res = 'FALSE ALARM'; } else res = 'OVERCONFIDENT'; }
        rows.push([c.set, e.kind + ' ' + e.key, e.want, v, res, g ? g.title + ' — ' + g.reason : '']);
      });
      got[i].forEach(function (x) {
        if (used.indexOf(x) >= 0) return;
        if (flagged(x.verdict)) s.extraFlag++;
        rows.push([c.set, x.kind + ' ' + x.key, '(not labeled)', x.verdict, flagged(x.verdict) ? 'EXTRA FLAG' : 'extra', x.title + ' — ' + x.reason]);
      });
    });
    var failures = await fail;
    window.RESULTS = { summary: sum, rows: rows, failures: failures };
    out.append(h('Summary'), table(['Set', 'True claims supported', 'False alarms', 'True but undecided', 'False claims caught', 'Missed', '“Unsure” handled', 'Unlabeled flags'],
      Object.keys(sum).map(function (k) { var s = sum[k]; return [k, s.realOk + ' / ' + s.real, s.falseAlarm, s.realUndecided, s.caught + ' / ' + s.fake, s.missed, s.unsureOk + ' / ' + s.unsure, s.extraFlag]; })),
      h('Failure and privacy tests (offline)'), table(['Situation', 'Result', 'Detail'], failures),
      h('Every claim'), table(['Set', 'Claim', 'Label', 'Verdict', 'Result', 'Reason'], rows));
    document.getElementById('status').textContent = 'Finished ' + new Date().toLocaleString() + '.';
  }
  main().catch(function (e) { document.getElementById('status').textContent = 'Test run failed: ' + e.message; });
})();
