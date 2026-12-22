// Page behaviour. All pasted text and API answers are inserted with textContent, never as HTML.
'use strict';
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var LOOK = {};
  LOOK[HC.CONTRADICTED] = ['bad', '✗']; LOOK[HC.NOT_FOUND] = ['miss', '?'];
  LOOK[HC.UNCHECKED] = ['unk', '–']; LOOK[HC.SUPPORTED] = ['ok', '✓'];
  var ORDER = [HC.CONTRADICTED, HC.NOT_FOUND, HC.UNCHECKED, HC.SUPPORTED];
  var OFFICIAL = /^https:\/\/(?:www\.cve\.org|nvd\.nist\.gov|pypi\.org|www\.npmjs\.com|docs\.python\.org|nodejs\.org|www\.first\.org)\//;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function tag(verdict, extra) { return el('span', 'tag ' + LOOK[verdict][0], LOOK[verdict][1] + ' ' + (extra || '') + verdict); }

  function render(text, claims) {
    var n = {};
    ORDER.forEach(function (v) { n[v] = claims.filter(function (c) { return c.verdict === v; }).length; });
    var bad = n[HC.CONTRADICTED] + n[HC.NOT_FOUND];
    $('headline').textContent = !claims.length ? 'No CVE IDs or package names found, so nothing was checked.'
      : bad ? bad + ' of ' + claims.length + ' claims look wrong or invented.'
      : n[HC.UNCHECKED] ? 'No false claims found, but ' + n[HC.UNCHECKED] + ' of ' + claims.length + ' could not be checked.'
      : 'All ' + claims.length + ' claims found match the official sources.';
    $('counts').replaceChildren.apply($('counts'), claims.length ? ORDER.map(function (v) { return tag(v, n[v] + ' '); }) : []);

    var sorted = claims.map(function (c, i) { c.dom = 'claim-' + i; return c; })
      .sort(function (a, b) { return ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict); });
    $('claims').replaceChildren.apply($('claims'), sorted.map(function (c) {
      var card = el('div', 'card'), top = el('div', 'top');
      card.id = c.dom; card.tabIndex = -1;
      top.append(tag(c.verdict), el('h3', '', c.title));
      card.append(top, el('p', '', c.reason));
      if (OFFICIAL.test(c.url)) {
        var p = el('p'), a = el('a', '', 'Source: ' + new URL(c.url).hostname);
        a.href = c.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
        p.append(a); card.append(p);
      }
      return card;
    }));

    var spans = [];
    claims.forEach(function (c) { c.spans.forEach(function (s) { spans.push({ s: s.start, e: s.end, c: c }); }); });
    spans.sort(function (a, b) { return a.s - b.s || b.e - a.e; });
    var box = $('marked'), pos = 0;
    box.replaceChildren();
    spans.forEach(function (x) {
      if (x.s < pos) return; // overlapping claims share the first highlight
      box.append(text.slice(pos, x.s));
      var m = el('mark', LOOK[x.c.verdict][0], text.slice(x.s, x.e));
      m.title = x.c.verdict + ': ' + x.c.title; m.tabIndex = 0; m.setAttribute('role', 'button');
      m.setAttribute('aria-label', m.textContent + ', ' + x.c.verdict);
      m.onclick = function () { jump(x.c.dom); };
      m.onkeydown = function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); jump(x.c.dom); } };
      box.append(m); pos = x.e;
    });
    box.append(text.slice(pos));
    $('results').hidden = false;
  }

  function jump(id) {
    document.querySelectorAll('.hit').forEach(function (e) { e.classList.remove('hit'); });
    var card = $(id);
    card.classList.add('hit'); card.scrollIntoView({ block: 'center' }); card.focus({ preventScroll: true });
  }

  async function run() {
    var text = $('input').value.replace(/\r\n?/g, '\n');
    if (!text.trim()) { $('status').textContent = 'Paste some text first.'; return; }
    $('go').disabled = true; $('results').hidden = true;
    $('status').textContent = 'Looking up claims…';
    try {
      var claims = await HC.check(text, {
        onWait: function (m) { $('status').textContent = m; },
        onProgress: function (a, b) { $('status').textContent = 'Checked ' + a + ' of ' + b + '…'; }
      });
      render(text, claims);
      $('status').textContent = 'Done.';
    } catch (e) {
      $('status').textContent = 'Something went wrong, so nothing was checked: ' + e.message;
    } finally { $('go').disabled = false; }
  }

  $('go').onclick = run;
  EXAMPLES.forEach(function (x) {
    var b = el('button', '', x.name);
    b.onclick = function () { $('input').value = x.text; run(); };
    $('examples').append(b);
  });
})();
