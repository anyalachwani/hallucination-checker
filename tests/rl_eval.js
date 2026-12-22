// Trains 10 agents and scores them on held-out test claims.   Run: node tests/rl_eval.js
'use strict';
var fs = require('fs'), path = require('path'), RL = require('../rl.js');
var DATA = new Function(fs.readFileSync(path.join(__dirname, '../rl-data.js'), 'utf8') + ';return RL_DATA;')();
var pct = function (x) { return (100 * x).toFixed(1) + '%'; }, mean = function (a) { return a.reduce(function (x, y) { return x + y; }, 0) / a.length; };
function names(k, v) { return new Set(DATA[k].filter(function (c) { return !v || c.k === v; }).map(function (c) { return c.n; })); }
var train = names('train'), shared = Array.from(names('test')).filter(function (n) { return train.has(n); });
console.log('train claims', DATA.train.length, '| test claims', DATA.test.length, '| names in both', shared.length);

var agents = [];
for (var s = 1; s <= 10; s++) { var a = RL.createAgent(DATA.train, { seed: s }); a.train(Infinity); agents.push(a); }
var untrained = RL.createAgent(DATA.train, { seed: 1 });
[['train', 0.3], ['test', 0.3], ['test', 0.1]].forEach(function (x) {
  var o = { rounds: 20000, fakeRate: x[1] }, claims = DATA[x[0]];
  console.log('\n' + x[0].toUpperCase() + ' claims, ' + pct(x[1]) + ' fake (score per round, max 10 | fakes trusted | real ones flagged | lookups)');
  function show(n, r) { console.log('  ' + (n + ' '.repeat(46)).slice(0, 46), r.reward.toFixed(2), '|', pct(r.missed), '|', pct(r.falseAlarms), '|', r.lookups.toFixed(2)); }
  show('Before training', RL.evaluate(untrained.policy, claims, o));
  var res = agents.map(function (a) { return RL.evaluate(a.policy, claims, o); });
  var st = RL.strategies(DATA.train, 0.3), rows = {};
  Object.keys(st).forEach(function (n) { rows[n] = RL.evaluate(st[n], claims, o); show(n, rows[n]); });
  show('Q-LEARNING AGENT (mean of 10)', { reward: mean(res.map(function (r) { return r.reward; })), missed: mean(res.map(function (r) { return r.missed; })), falseAlarms: mean(res.map(function (r) { return r.falseAlarms; })), lookups: mean(res.map(function (r) { return r.lookups; })) });
  console.log('  agents range', Math.min.apply(null, res.map(function (r) { return r.reward; })).toFixed(2), 'to', Math.max.apply(null, res.map(function (r) { return r.reward; })).toFixed(2));
  var g = rows['Look up the first 3, then guess from clues'].perRound, d = g.map(function (v, i) { return mean(res.map(function (r) { return r.perRound[i]; })) - v; });
  var m = mean(d), sd = Math.sqrt(mean(d.map(function (v) { return (v - m) * (v - m); })));
  console.log('  agent minus first-3-then-guess:', m.toFixed(2), '+/-', (1.96 * sd / Math.sqrt(d.length)).toFixed(2));
});
