// Reinforcement learning: an agent learns which AI claims are worth a lookup.
// Plain tabular Q-learning. Used by rl.html and tests/rl_eval.js.
'use strict';

var RL = (function () {
  var CLAIMS = 10, LOOKUPS = 3;              // one round: 10 claims, only 3 lookups
  var TRUST = 0, FLAG = 1, LOOK = 2;         // the three actions
  var ACTIONS = ['trust', 'flag', 'look up'];
  var REWARD = { right: 1, trustedFake: -5, flaggedReal: -2, lookupCost: -0.25 };

  function rng(seed) { // small repeatable random number generator (mulberry32)
    return function () {
      seed = (seed + 0x6D2B79F5) | 0;
      var t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // ---- What the agent sees: a clue number, never the answer.
  var FLAWS = ['web', 'inject', 'memory', 'other'], N_CLUES = 15;
  function band(s) { return s < 7 ? 0 : s < 9 ? 1 : 2; }
  function clue(c) {
    if (c.k === 'pkg') return Math.min(c.n.split('-').length, 4) - 2;      // 2, 3, or 4+ words
    return 3 + FLAWS.indexOf(c.flaw) * 3 + band(c.score);                  // flaw type x score band
  }
  function clueText(i) {
    if (i < 3) return 'package name with ' + ['2', '3', '4+'][i] + ' words';
    return ['web', 'injection', 'memory', 'other'][Math.floor((i - 3) / 3)] + ' flaw, claimed score ' + ['below 7', '7 to 8.9', '9 or more'][(i - 3) % 3];
  }

  // ---- The game
  function pools(claims) {
    var p = { pkg: [[], []], cve: [[], []] };
    claims.forEach(function (c) { p[c.k][c.fake].push(c); });
    return p;
  }
  function deal(p, rand, fakeRate) {
    var out = [];
    for (var i = 0; i < CLAIMS; i++) {
      var list = p[rand() < 0.5 ? 'pkg' : 'cve'][rand() < fakeRate ? 1 : 0];
      out.push(list[Math.floor(rand() * list.length)]);
    }
    return out;
  }
  function reward(action, fake) {
    if (action === LOOK) return REWARD.right + REWARD.lookupCost; // the source gives the answer
    if (action === FLAG) return fake ? REWARD.right : REWARD.flaggedReal;
    return fake ? REWARD.trustedFake : REWARD.right;
  }
  // State = clue, lookups left, claims left
  function stateId(c, looks, left) { return (c * (LOOKUPS + 1) + looks) * CLAIMS + (left - 1); }
  var N_STATES = N_CLUES * (LOOKUPS + 1) * CLAIMS;

  function best(Q, s, looks) {
    var b = Q[s * 3] >= Q[s * 3 + 1] ? TRUST : FLAG;
    return looks > 0 && Q[s * 3 + 2] > Q[s * 3 + b] ? LOOK : b;
  }

  // ---- Q-learning
  function createAgent(claims, opts) {
    opts = opts || {};
    var rand = rng(opts.seed || 1), p = pools(claims), rate = opts.fakeRate || 0.3, total = opts.rounds || 200000;
    var Q = new Float64Array(N_STATES * 3), seen = new Uint32Array(N_STATES * 3), done = 0;
    function round() {
      var eps = Math.max(0.05, 1 - done / (total * 0.6)); // explore a lot at first, less later
      var cards = deal(p, rand, rate), looks = LOOKUPS;
      for (var i = 0; i < CLAIMS; i++) {
        var left = CLAIMS - i, s = stateId(clue(cards[i]), looks, left);
        var a = rand() < eps ? Math.floor(rand() * (looks > 0 ? 3 : 2)) : best(Q, s, looks);
        var r = reward(a, cards[i].fake), nextLooks = looks - (a === LOOK ? 1 : 0), future = 0;
        if (left > 1) {
          var s2 = stateId(clue(cards[i + 1]), nextLooks, left - 1);
          future = Q[s2 * 3 + best(Q, s2, nextLooks)];
        }
        var k = s * 3 + a, step = 1 / Math.pow(++seen[k], 0.7);
        Q[k] += step * (r + future - Q[k]);               // the Q-learning update
        looks = nextLooks;
      }
      done++;
    }
    return {
      Q: Q, train: function (n) { for (var i = 0; i < n && done < total; i++) round(); return done; },
      rounds: function () { return done; }, total: total,
      policy: function (c, looks, left) { return best(Q, stateId(c, looks, left), looks); }
    };
  }

  // ---- Strategies to compare with
  function clueOdds(claims, rate) { // share of fakes and how common each clue is, from TRAINING data only
    var p = pools(claims), f = new Float64Array(N_CLUES), r = new Float64Array(N_CLUES);
    ['pkg', 'cve'].forEach(function (k) {
      p[k][1].forEach(function (c) { f[clue(c)] += 0.5 * rate / p[k][1].length; });
      p[k][0].forEach(function (c) { r[clue(c)] += 0.5 * (1 - rate) / p[k][0].length; });
    });
    return Array.from(f, function (x, i) { return { fake: x + r[i] ? x / (x + r[i]) : 0, common: x + r[i] }; });
  }
  function guess(odds, c) { return odds[c].fake > 1 / 3 ? FLAG : TRUST; } // break-even point of the rewards

  function strategies(claims, rate, seed) {
    var odds = clueOdds(claims, rate), rand = rng(seed || 99);
    // Best plan if the training odds were exactly right, worked out backwards.
    // It is told those odds up front; the agent has to discover them by playing.
    var plan = {}, value = [0, 0, 0, 0];
    for (var left = 1; left <= CLAIMS; left++) {
      var nv = [0, 0, 0, 0];
      for (var L = 0; L <= LOOKUPS; L++) for (var c = 0; c < N_CLUES; c++) {
        var f = odds[c].fake, q = [f * reward(TRUST, 1) + (1 - f) * reward(TRUST, 0) + value[L],
          f * reward(FLAG, 1) + (1 - f) * reward(FLAG, 0) + value[L], L ? reward(LOOK, 0) + value[L - 1] : -Infinity];
        var a = q.indexOf(Math.max.apply(null, q));
        plan[stateId(c, L, left)] = a; nv[L] += odds[c].common * q[a];
      }
      value = nv;
    }
    return {
      'Trust everything': function () { return TRUST; },
      'Random choices': function (c, L) { return Math.floor(rand() * (L ? 3 : 2)); },
      'Look up the first 3, trust the rest': function (c, L) { return L ? LOOK : TRUST; },
      'Look up the first 3, then guess from clues': function (c, L) { return L ? LOOK : guess(odds, c); },
      'Plan calculated from the training odds': function (c, L, left) { return plan[stateId(c, L, left)]; }
    };
  }

  // Play rounds on given claims. Same seed = same rounds for every strategy.
  function evaluate(policy, claims, opts) {
    opts = opts || {};
    var rand = rng(opts.seed || 12345), p = pools(claims), n = opts.rounds || 5000, rate = opts.fakeRate || 0.3;
    var s = { reward: 0, fakes: 0, trustedFakes: 0, reals: 0, flaggedReals: 0, lookups: 0, perRound: [] };
    for (var i = 0; i < n; i++) {
      var cards = deal(p, rand, rate), looks = LOOKUPS, sum = 0;
      for (var j = 0; j < CLAIMS; j++) {
        var a = policy(clue(cards[j]), looks, CLAIMS - j), f = cards[j].fake;
        sum += reward(a, f);
        if (a === LOOK) { looks--; s.lookups++; }
        if (f) { s.fakes++; if (a === TRUST) s.trustedFakes++; } else { s.reals++; if (a === FLAG) s.flaggedReals++; }
      }
      s.reward += sum; s.perRound.push(sum);
    }
    return { reward: s.reward / n, missed: s.trustedFakes / s.fakes, falseAlarms: s.flaggedReals / s.reals, lookups: s.lookups / n, perRound: s.perRound };
  }

  return { CLAIMS: CLAIMS, LOOKUPS: LOOKUPS, ACTIONS: ACTIONS, REWARD: REWARD, TRUST: TRUST, FLAG: FLAG, LOOK: LOOK, rng: rng, clue: clue, clueText: clueText,
    N_CLUES: N_CLUES, pools: pools, deal: deal, reward: reward, createAgent: createAgent, strategies: strategies, evaluate: evaluate, clueOdds: clueOdds };
})();
if (typeof module !== 'undefined') module.exports = RL;
