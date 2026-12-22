// Page for the learning agent. Everything runs locally; nothing is sent anywhere.
'use strict';
(function () {
  var $ = function (id) { return document.getElementById(id); }, NS = 'http://www.w3.org/2000/svg';
  var agent = RL.createAgent(RL_DATA.train, { seed: Math.floor(Math.random() * 1e9) }), points = [], roundNo = 0;
  var plans = RL.strategies(RL_DATA.train, 0.3), scores = {}, testPools = RL.pools(RL_DATA.test);
  Object.keys(plans).forEach(function (n) { scores[n] = RL.evaluate(plans[n], RL_DATA.test); });
  var SIMPLE = 'Look up the first 3, then guess from clues', RANDOM = 'Random choices';

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function svg(tag, attrs, text) { var e = document.createElementNS(NS, tag); Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); }); if (text !== undefined) e.textContent = text; return e; }
  function num(x, d) { return x.toFixed(d).replace('-', '−'); }
  function pct(x) { return Math.round(100 * x) + '%'; }

  function measure() { points.push({ x: agent.rounds(), y: RL.evaluate(agent.policy, RL_DATA.test, { rounds: 2000 }).reward }); }

  function draw() {
    var box = $('plot'), W = Math.max(280, box.clientWidth - 28), H = 270, L = 34, B = 26, T = 10, R = 12, lo = -8, hi = 1;
    var X = function (v) { return L + v / agent.total * (W - L - R); }, Y = function (v) { return T + (hi - v) / (hi - lo) * (H - T - B); };
    var s = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, height: H, role: 'img', 'aria-label': 'Line chart of the agent’s average score as it trains' });
    [0, -2, -4, -6, -8].forEach(function (v) {
      s.append(svg('line', { x1: L, x2: W - R, y1: Y(v), y2: Y(v), stroke: 'var(--grid)' }), svg('text', { x: L - 6, y: Y(v) + 4, 'text-anchor': 'end' }, num(v, 0)));
    });
    [0, 0.5, 1].forEach(function (f) {
      s.append(svg('text', { x: X(f * agent.total), y: H - 6, 'text-anchor': f ? f === 1 ? 'end' : 'middle' : 'start' }, (f * agent.total).toLocaleString('en-US') + (f === 1 ? ' rounds' : '')));
    });
    [[SIMPLE, 'Best simple strategy'], [RANDOM, 'Random choices']].forEach(function (r) {
      var y = Y(scores[r[0]].reward);
      s.append(svg('line', { x1: L, x2: W - R, y1: y, y2: y, stroke: 'var(--soft)', 'stroke-dasharray': '5 4' }), svg('text', { x: W - R, y: y + 16, 'text-anchor': 'end' }, r[1] + ' ' + num(scores[r[0]].reward, 1)));
    });
    var tip = el('div'); tip.id = 'tip'; tip.hidden = true;
    if (points.length) {
      s.append(svg('polyline', { points: points.map(function (p) { return X(p.x) + ',' + Y(p.y); }).join(' '), fill: 'none', stroke: 'var(--series)', 'stroke-width': 2, 'stroke-linejoin': 'round' }));
      var hair = svg('line', { y1: T, y2: H - B, stroke: 'var(--soft)', visibility: 'hidden' });
      var dot = svg('circle', { r: 5, fill: 'var(--series)', stroke: 'var(--card)', 'stroke-width': 2 });
      var end = points[points.length - 1];
      dot.setAttribute('cx', X(end.x)); dot.setAttribute('cy', Y(end.y));
      s.append(hair, dot);
      s.addEventListener('pointermove', function (ev) {
        var r = s.getBoundingClientRect(), v = ((ev.clientX - r.left) / r.width * W - L) / (W - L - R) * agent.total;
        var p = points.reduce(function (a, b) { return Math.abs(b.x - v) < Math.abs(a.x - v) ? b : a; });
        hair.setAttribute('x1', X(p.x)); hair.setAttribute('x2', X(p.x)); hair.setAttribute('visibility', 'visible');
        dot.setAttribute('cx', X(p.x)); dot.setAttribute('cy', Y(p.y));
        tip.textContent = 'After ' + p.x.toLocaleString('en-US') + ' rounds: ' + num(p.y, 2);
        tip.hidden = false; tip.style.top = '14px';
        tip.style.left = Math.min(X(p.x) + 20, W - tip.offsetWidth) + 'px';
      });
      s.addEventListener('pointerleave', function () {
        tip.hidden = true; hair.setAttribute('visibility', 'hidden'); dot.setAttribute('cx', X(end.x)); dot.setAttribute('cy', Y(end.y));
      });
    }
    box.replaceChildren(s, tip);
  }

  function compare(final) {
    var t = $('compare'), rows = Object.keys(scores).map(function (n) { return [n, scores[n]]; });
    if (final) rows.push(['Q-learning agent', RL.evaluate(agent.policy, RL_DATA.test)]);
    rows.sort(function (a, b) { return b[1].reward - a[1].reward; });
    t.replaceChildren();
    var h = t.insertRow();
    ['Strategy', 'Points per round', 'Fakes trusted', 'Real ones flagged'].forEach(function (x, i) { h.append(el('th', i ? 'n' : '', x)); });
    rows.forEach(function (r) {
      var tr = t.insertRow(); if (r[0] === 'Q-learning agent') tr.className = 'agent';
      tr.append(el('td', '', r[0]), el('td', 'n', num(r[1].reward, 2)), el('td', 'n', pct(r[1].missed)), el('td', 'n', pct(r[1].falseAlarms)));
    });
  }

  function playRound() {
    var cards = RL.deal(testPools, RL.rng(Math.floor(Math.random() * 1e9)), 0.3), looks = RL.LOOKUPS, sum = 0, t = $('round');
    t.replaceChildren();
    var h = t.insertRow();
    ['Claim', 'Agent', 'Truth', 'Points'].forEach(function (x, i) { h.append(el('th', i === 3 ? 'n' : '', x)); });
    cards.forEach(function (c, i) {
      var a = agent.policy(RL.clue(c), looks, RL.CLAIMS - i), pts = RL.reward(a, c.fake), good = pts > 0;
      if (a === RL.LOOK) looks--;
      sum += pts;
      var truth = !c.fake ? 'Real' : c.k === 'pkg' ? 'Fake: not on npm' : 'Fake: real score is ' + c['true'];
      var tr = t.insertRow(), td = el('td'), p = el('td', 'n', (pts > 0 ? '+' : '') + num(pts, 2).replace('.00', ''));
      td.append(el('span', 'tag ' + (a === RL.LOOK ? 'unk' : good ? 'ok' : 'bad'), (a === RL.LOOK ? '' : good ? '✓ ' : '✗ ') + ['Trust', 'Flag', 'Look up'][a]));
      tr.append(el('td', '', c.k === 'pkg' ? 'npm package “' + c.n + '” exists' : c.n + ' has a score of ' + c.score), td, el('td', '', truth), p);
    });
    $('score').textContent = 'Round ' + (++roundNo) + ': ' + num(sum, 2) + ' points out of a possible 10.' + (agent.rounds() ? '' : ' The agent is untrained, so it trusts everything.');
    $('roundbox').hidden = false;
  }

  function train() {
    $('train').disabled = $('deal').disabled = true;
    (function step() {
      agent.train(4000); measure(); draw();
      $('status').textContent = 'Training: ' + agent.rounds().toLocaleString('en-US') + ' of ' + agent.total.toLocaleString('en-US') + ' rounds';
      if (agent.rounds() < agent.total) return setTimeout(step, 30);
      compare(true); $('deal').disabled = false; $('train').disabled = false; $('train').textContent = 'Train a new agent';
      $('status').textContent = 'Done. The agent played ' + agent.total.toLocaleString('en-US') + ' practice rounds.';
    })();
  }
  $('train').onclick = function () {
    if (agent.rounds()) { agent = RL.createAgent(RL_DATA.train, { seed: Math.floor(Math.random() * 1e9) }); points = []; measure(); }
    train();
  };
  $('deal').onclick = playRound;
  window.addEventListener('resize', draw);
  measure(); draw(); compare(false);
})();
