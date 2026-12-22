// Hallucination checker engine: finds checkable claims in text and looks them up.
// Used by both index.html and tests/test.html. Nothing in the text is ever executed.
'use strict';

var HC = (function () {
  var SUPPORTED = 'supported', CONTRADICTED = 'contradicted',
      NOT_FOUND = 'not found', UNCHECKED = 'could not check';

  // ------------------------------------------------------------------ helpers

  function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }
  function uniq(list) { return Array.from(new Set(list)); }
  function words(s) { return s.trim().split(/\s+/); }

  // Run a global regex over text and return every match.
  function all(re, text) {
    var out = [], m;
    re.lastIndex = 0;
    while ((m = re.exec(text))) {
      out.push(m);
      if (m[0] === '') re.lastIndex++;
    }
    return out;
  }

  // ---------------------------------------------------------------- lookups
  // Every lookup resolves to {state: 'ok', data} | {state: 'missing'} | {state: 'error', why}.
  // 'missing' is only used when the source itself clearly says "no such record".

  function createClient(opts) {
    opts = opts || {};
    var doFetch = opts.fetch || function (u, o) { return fetch(u, o); };
    var onWait = opts.onWait || function () {};
    var cache = new Map(), lookups = 0, active = 0, queue = [];
    var maxLookups = opts.maxLookups || 80;

    function slot(fn) { // at most 6 requests at once
      return new Promise(function (resolve) {
        queue.push(function () {
          active++;
          fn().then(resolve).finally(function () { active--; if (queue.length) queue.shift()(); });
        });
        if (active < 6) queue.shift()();
      });
    }

    async function request(url, isMissing, timeout) {
      var ctl = new AbortController();
      var timer = setTimeout(function () { ctl.abort(); }, timeout || 20000);
      try {
        var res = await doFetch(url, {
          signal: ctl.signal, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store'
        });
        if (res.status === 429 || res.status === 403) {
          return { state: 'error', why: 'the source refused the request (HTTP ' + res.status + ', probably a rate limit)' };
        }
        var body = await res.text(), data;
        try { data = JSON.parse(body); } catch (e) {
          return { state: 'error', why: 'the source sent an unreadable answer (HTTP ' + res.status + ')' };
        }
        if (res.status === 404 && isMissing(data)) return { state: 'missing', data: data };
        if (!res.ok) return { state: 'error', why: 'the source answered with an error (HTTP ' + res.status + ')' };
        return { state: 'ok', data: data };
      } catch (e) {
        return {
          state: 'error',
          why: e && e.name === 'AbortError' ? 'the source took too long to answer'
            : 'the source could not be reached (network problem or rate limit)'
        };
      } finally { clearTimeout(timer); }
    }

    function lookup(url, isMissing, valid, timeout, before) {
      if (cache.has(url)) return cache.get(url);
      if (lookups >= maxLookups) {
        return Promise.resolve({ state: 'error', why: 'this text needs more than ' + maxLookups + ' lookups, so the rest were skipped' });
      }
      lookups++;
      var p = (async function () {
        if (before) await before();
        var r = await slot(function () { return request(url, isMissing, timeout); });
        if (r.state === 'ok' && !valid(r.data)) r = { state: 'error', why: 'the source sent an answer in an unexpected format' };
        if (r.state === 'error') cache.delete(url); // failures can be retried
        return r;
      })();
      cache.set(url, p);
      return p;
    }

    // NVD allows 5 requests per rolling 30 seconds without a key.
    async function nvdTurn() {
      for (;;) {
        var now = Date.now();
        nvdTimes = nvdTimes.filter(function (t) { return now - t < 31000; });
        if (nvdTimes.length < 5) { nvdTimes.push(now); return; }
        var wait = 31000 - (now - nvdTimes[0]);
        onWait('NVD allows 5 lookups per 30 seconds. Waiting ' + Math.ceil(wait / 1000) + ' s…');
        await new Promise(function (r) { setTimeout(r, wait); });
      }
    }

    return {
      cve: function (id) {
        return lookup('https://cveawg.mitre.org/api/cve/' + encodeURIComponent(id),
          function (d) { return d && d.error === 'CVE_RECORD_DNE'; },
          function (d) { return d && d.cveMetadata && d.cveMetadata.cveId === id && d.containers; });
      },
      cveId: function (id) { // tells "never issued" apart from "reserved, details not public"
        return lookup('https://cveawg.mitre.org/api/cve-id/' + encodeURIComponent(id),
          function (d) { return d && d.error === 'CVE_ID_NOT_FOUND'; },
          function (d) { return d && d.cve_id === id; });
      },
      nvd: function (id) {
        return lookup('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + encodeURIComponent(id),
          function () { return false; },
          function (d) { return d && Array.isArray(d.vulnerabilities); }, 40000, nvdTurn);
      },
      pypi: function (name) {
        return lookup('https://pypi.org/pypi/' + encodeURIComponent(name) + '/json',
          function (d) { return d && d.message === 'Not Found'; },
          function (d) { return d && d.info && d.info.name; });
      },
      npm: function (name, version) {
        return lookup('https://registry.npmjs.org/' + name.split('/').map(encodeURIComponent).join('/').replace('%40', '@') +
          '/' + encodeURIComponent(version || 'latest'),
          function (d) { return d === 'Not Found' || /^version not found/.test(d); },
          function (d) { return d && d.name === name; });
      }
    };
  }
  var nvdTimes = [];

  // --------------------------------------------------------- finding CVE claims

  // key: [label, pattern in text, extra pattern in records, CWE numbers]
  var TYPES = {
    rce: ['remote code execution', /remote code execution|\bRCE\b|arbitrary (?:code|commands?)|execut\w+ (?:malicious )?(?:code|commands)|code execution/i, /arbitrary (?:os |system |shell )?commands?|code injection/i, [94, 95]],
    cmdi: ['command injection', /command injection/i, null, [77, 78]],
    sqli: ['SQL injection', /SQL injection|\bSQLi\b/i, null, [89]],
    xss: ['cross-site scripting', /cross[- ]site scripting|\bXSS\b/i, null, [79, 80]],
    csrf: ['cross-site request forgery', /cross[- ]site request forgery|\bCSRF\b/i, null, [352]],
    ssrf: ['server-side request forgery', /server[- ]side request forgery|\bSSRF\b/i, null, [918]],
    path: ['path traversal', /(?:path|directory) traversal/i, null, [22, 23, 24, 35, 36]],
    bof: ['buffer overflow', /buffer overflow|(?:heap|stack)[- ](?:based )?overflow|out[- ]of[- ]bounds (?:memory )?write/i, null, [119, 120, 121, 122, 787]],
    oobr: ['out-of-bounds read', /out[- ]of[- ]bounds (?:memory )?read|buffer over-?read/i, null, [125, 126]],
    uaf: ['use after free', /use[- ]after[- ]free/i, null, [416]],
    deser: ['unsafe deserialization', /deseriali[sz]ation/i, null, [502]],
    xxe: ['XML external entity', /XML external entit|\bXXE\b/i, null, [611]],
    race: ['race condition', /race condition/i, null, [362, 364, 367]],
    upload: ['unrestricted file upload', /(?:unrestricted|arbitrary) file upload/i, null, [434]],
    redirect: ['open redirect', /open redirect/i, null, [601]],
    backdoor: ['backdoor / malicious code', /backdoor|malicious code (?:in|was)/i, /malicious code/i, [506, 912]],
    privesc: ['privilege escalation', /privilege[- ]escalation|escalat\w+ (?:of )?(?:their |its )?privileges?|elevation[- ]of[- ]privileges?/i, null, [269]],
    dos: ['denial of service', /denial[- ]of[- ]service|\bDoS\b/, /denial[- ]of[- ]service/i, [400, 770]],
    info: ['information disclosure', /information (?:disclosure|leak)|(?:leak|disclos|expos)\w* (?:of )?(?:sensitive |confidential )(?:information|data)/i, /obtain sensitive information|file disclosure/i, [200]],
    authb: ['authentication bypass', /authentication bypass|bypass(?:es|ing)? (?:the )?authentication|auth bypass/i, null, [287, 288, 306]]
  };
  // For outcomes ("RCE"), the causes that do NOT normally lead there. If a record lists only
  // these, the claim is contradicted; anything else is "could not check".
  var UNLIKELY = {
    rce: 'oobr info xss csrf redirect dos', privesc: 'xss csrf redirect oobr info sqli dos',
    dos: 'xss csrf redirect info sqli path', info: 'dos', authb: 'xss oobr dos bof redirect uaf'
  };
  // Pairs of flaw types that overlap enough that one doesn't rule out the other.
  var OVERLAP = ['bof oobr', 'bof uaf', 'race uaf', 'xxe ssrf', 'path upload', 'race bof'];

  function overlaps(a, b) {
    return OVERLAP.some(function (p) { return p === a + ' ' + b || p === b + ' ' + a; });
  }

  // Split into sentence-like units, keeping offsets. List items and headings stay separate.
  function splitUnits(text) {
    var units = [], para = 0, lines = [], pos = 0;
    text.split('\n').forEach(function (l) { lines.push({ s: pos, t: l }); pos += l.length + 1; });
    var special = /^\s*(?:#{1,6}\s|[-*•+]\s|\d+[.)]\s|\||```|\*\*|[A-Z][\w /()]{1,30}:)/;
    var chunks = [], prev = null;
    lines.forEach(function (l) {
      if (!l.t.trim()) { para++; prev = null; return; }
      if (prev && !special.test(l.t) && prev.wrap) { prev.e = l.s + l.t.length; prev.wrap = l.t.length > 55; return; }
      prev = { s: l.s, e: l.s + l.t.length, para: para, list: special.test(l.t), heading: /^\s*#{1,6}\s/.test(l.t), wrap: l.t.length > 55 };
      chunks.push(prev);
    });
    chunks.forEach(function (c) {
      var t = text.slice(c.s, c.e), start = 0;
      all(/[.!?][)"'*”]*(?=\s)/g, t).forEach(function (m) {
        if (/(?:\b(?:e\.g|i\.e|vs|etc|approx)|^\s*\d+)\.$/.test(t.slice(start, m.index + 1))) return;
        add(start, m.index + m[0].length); start = m.index + m[0].length;
      });
      add(start, t.length);
      function add(a, b) {
        var s = t.slice(a, b);
        if (s.trim()) units.push({ start: c.s + a, text: s, para: c.para, list: c.list, heading: c.heading });
      }
    });
    return units;
  }

  var CVE_RE = /\bCVE[-\u2010-\u2015](\d{4})[-\u2010-\u2015](\d+)\b/gi;

  function normalCve(m) { return 'CVE-' + m[1] + '-' + m[2]; }

  // Which CVE is each sentence about?
  function assignUnits(units) {
    var cur = null, curUnit = null, headingLike = false, since = 0;
    units.forEach(function (u, i) {
      u.ids = all(CVE_RE, u.text).map(function (m) { return { id: normalCve(m), at: m.index }; });
      if (u.ids.length) {
        cur = u.ids[u.ids.length - 1].id; curUnit = u; since = 0;
        headingLike = u.heading || (u.list && u.ids.length === 1 && u.text.replace(CVE_RE, '').length < 60) || u.text.replace(CVE_RE, '').length < 25;
        // "X is a flaw in Y. It is tracked as CVE-…": the previous sentence belongs too.
        var p = units[i - 1];
        if (p && !p.ids.length && !p.about && p.para === u.para && /^\s*(?:it|this|the (?:flaw|bug|issue|vulnerability))\b/i.test(u.text)) {
          p.about = u.ids[0].id; p.full = true;
        }
        return;
      }
      if (!cur) return;
      if (u.heading) { cur = null; return; }
      since++;
      var same = u.para === curUnit.para;
      if (headingLike && since <= 8 && (same || u.para === curUnit.para + 1)) { u.about = cur; u.full = true; }
      else if (same) {
        u.about = cur;
        u.full = u.list || /^\s*(?:it|this|the (?:flaw|bug|issue|vulnerability)|attackers?|an attacker|successful)\b/i.test(u.text);
      }
    });
  }

  function ownerOf(u, at) {
    if (!u.ids.length) return u.about;
    var own = u.ids[0].id;
    u.ids.forEach(function (x) { if (x.at <= at) own = x.id; });
    return own;
  }

  var SEV = '(critical|high|medium|moderate|low)';
  var STOP_PRODUCT = new Set(words('a an the this that these those it its cve cves cvss nvd nist mitre cisa kev sql xss rce ssrf csrf dos xml http https api url json html january february march april may june july august september october november december monday tuesday wednesday thursday friday critical high medium low severity remote code execution vulnerability flaw all any many some attackers attacker versions version internet'));
  var GENERIC = new Set(words('server software library framework utils utility utilities tool tools plugin app application client gateway platform product products project service services system systems component module package enterprise web device devices and for of the suite foundation inc corporation'));

  function tokens(s) {
    return String(s || '').toLowerCase().split(/[^a-z0-9]+/).filter(function (t) { return t && t !== 'n' && !/^\d+$/.test(t); });
  }

  function extractCveClaims(text, add) {
    all(CVE_RE, text).forEach(function (m) {
      add({ kind: 'cve', key: normalCve(m), cve: normalCve(m), title: normalCve(m) + ' exists' }, m.index, m[0].length);
    });
    var units = splitUnits(text);
    assignUnits(units);
    units.forEach(function (u) {
      if (!u.ids.length && !u.about) return;
      findScores(u, add);
      if (u.ids.length || u.full) { findTypes(u, add); findProduct(u, add); }
    });
  }

  function findScores(u, add) {
    var t = u.text, seen = {};
    function score(raw, at, version) {
      if (seen[at]) return; seen[at] = 1;
      var cve = ownerOf(u, at), v = parseFloat(raw);
      add({ kind: 'score', key: cve + '|' + v, cve: cve, value: v, version: version || null,
        title: cve + ' has a CVSS ' + (version ? 'v' + version + ' ' : '') + 'score of ' + raw }, u.start + at, raw.length);
    }
    function severity(raw, at) {
      if (seen[at]) return; seen[at] = 1;
      var cve = ownerOf(u, at), s = raw.toLowerCase().replace('moderate', 'medium');
      add({ kind: 'severity', key: cve + '|' + s, cve: cve, value: s, title: cve + ' is rated ' + s + ' severity' }, u.start + at, raw.length);
    }
    // Not a version number (2.14.1), a percentage, or a vector string (CVSS:3.1/AV:N/…).
    var num = '(\\d{1,2}(?:\\.\\d)?)(?![\\d%]|\\.\\d|/[A-Z]{1,3}:)';
    // "CVSS v3.1 base score of 9.8", "CVSS 9.8", "severity score: 9.8", "scored 9.8"
    all(new RegExp('(?:CVSS|\\bscor(?:e|ed|ing)\\b|severity rating)(?:[\\s:]*(?:v|version\\s*)?([234]\\.[01])(?=[^\\d.][^\\n]{0,40}?\\d))?[^\\d\\n]{0,40}?' + num, 'gi'), t).forEach(function (m) {
      var at = m.index + m[0].length - m[2].length;
      if (/version\s*$|\bv$/i.test(t.slice(0, at))) return;
      var before = m[0].slice(0, -m[2].length);
      if (!/\./.test(m[2]) && !/(?:CVSS|scored?|score of|score is|rating|at|of|:)[\s:*]*$/i.test(before)) return;
      var v = m[1];
      if (!v) { var w = /(?:CVSS)\s*(?:v|version\s*)?([234]\.[01])/i.exec(t.slice(Math.max(0, m.index - 6), at)); v = w && w[1]; }
      score(m[2], at, v);
    });
    all(new RegExp('(?:^|[^\\d.])(\\d{1,2}(?:\\.\\d)?)\\s*(?:/\\s*10\\b|out of 10\\b|(?:on the )?CVSS)', 'gi'), t).forEach(function (m) {
      score(m[1], m.index + m[0].indexOf(m[1]), null);
    });
    if (/^\s*\|/.test(t)) { // table row: a cell holding only a score or a rating
      all(/\|\s*\**(10(?:\.0)?|\d\.\d)\**\s*(?=\||\()/g, t).forEach(function (m) { score(m[1], m.index + m[0].indexOf(m[1]), null); });
      all(new RegExp('\\|\\s*\\**' + SEV + '\\**\\s*(?=\\|)', 'gi'), t).forEach(function (m) { severity(m[1], m.index + m[0].indexOf(m[1])); });
    }
    [ SEV + '[- ]severity', 'severity(?: rating| level)?[*\\s]*(?::|of|is|as|was)[*\\s]*' + SEV + '\\b',
      '\\brated (?:as )?' + SEV + '\\b', '\\d\\s*[(,/–-]+\\s*' + SEV + '\\b', '10[*\\s]*\\(' + SEV + '\\b' ].forEach(function (p) {
      all(new RegExp(p, 'gi'), t).forEach(function (m) {
        severity(m[1], m.index + m[0].toLowerCase().lastIndexOf(m[1].toLowerCase()));
      });
    });
  }

  function findTypes(u, add) {
    Object.keys(TYPES).forEach(function (k) {
      var re = new RegExp(TYPES[k][1].source, TYPES[k][1].flags + 'g');
      all(re, u.text).forEach(function (m) {
        var cve = ownerOf(u, m.index);
        add({ kind: 'type', key: cve + '|' + k, cve: cve, value: k, title: cve + ' involves ' + TYPES[k][0] }, u.start + m.index, m[0].length);
      });
    });
  }

  // Product names are free text, so collect candidates and let the record decide.
  function findProduct(u, add) {
    var t = u.text, found = [];
    var name = '((?:[A-Za-z]*[A-Z][\\w+#-]*|\\d+)(?:[ /](?:[A-Za-z]*[A-Z][\\w+#-]*|\\d+(?:\\.[\\dx]+)*))*)';
    all(new RegExp('(?:\\b(?:in|affects?|affecting|impacts?|impacting|targets?|targeting|within|of)\\s+(?:the\\s+|all\\s+)?|(?:product|software|affected(?: product| software| component)?s?)\\**\\s*:\\**\\s*)' + name.replace('^', ''), 'g'), t)
      .concat(all(new RegExp('(?:Product|Software|Affected(?: [Pp]roduct| [Ss]oftware| [Cc]omponent)?s?)\\**\\s*:\\**\\s*' + name, 'g'), t))
      .forEach(function (m) { push(m[1], m.index + m[0].length - m[1].length); });
    all(new RegExp(name + '\\s+(?:vulnerability|flaw|bug)\\b', 'g'), t).forEach(function (m) { push(m[1], m.index); });
    function push(raw, at) {
      if (/^CVE/i.test(raw)) return;
      var tk = tokens(raw).filter(function (x) { return !STOP_PRODUCT.has(x) && x.length > 1; });
      if (!tk.length || found.some(function (f) { return f.at === at; })) return;
      found.push({ raw: raw, at: at });
    }
    // Remember the whole sentence too, so a lowercase name like "sudo" can still be matched.
    uniq(u.ids.length ? u.ids.map(function (x) { return x.id; }) : [u.about]).forEach(function (cve) {
      add({ kind: 'product', key: cve, cve: cve, title: 'Product named for ' + cve,
        names: found.filter(function (f) { return ownerOf(u, f.at) === cve; }).map(function (f) { return { raw: f.raw, start: u.start + f.at }; }),
        context: [{ start: u.start, text: u.text, shared: u.ids.length > 1 }] }, -1, 0);
    });
  }

  // ----------------------------------------------------- finding package claims

  var PLACEHOLDER = /^(?:(?:your|my|some|example)[-_].*|package(?:[-_]?name)?|packages?|pkg|module[-_]?name|library[-_]?name|foo|bar|name)$/i;
  var LOCALISH = new Set(words('utils util helpers helper config configs settings models model views app main constants common core lib src tests test database db schemas schema routes forms exceptions errors api server client local_settings conftest'));
  var PROSE_STOP = new Set(words('and or to then the a an for in on with from which that this before after if when is are was will into using via command first instead because so as by it you your i we'));
  var VALUE_FLAGS = new Set(words('-r -c -e -i -t -f -w -G -C -E --index-url --extra-index-url --find-links --target --prefix --root --requirement --constraint --editable --python-version --platform --proxy --timeout --trusted-host --python --group --source --extras --registry --workspace --filter --tag --cache'));
  var JS_LANG = /^(?:js|javascript|jsx|ts|typescript|tsx|mjs|cjs|node|vue|svelte|)$/;
  var PY_LANG = /^(?:py|python|python3|py3|pycon|ipython|jupyter|)$/;
  var SH_LANG = /^(?:sh|bash|zsh|shell|console|terminal|cmd|powershell|ps1|text|txt|plaintext|dockerfile|docker|yaml|yml|)$/;

  // Every line, with whether it is in a code fence and which language, plus inline `code`.
  function codeLines(text) {
    var out = [], pos = 0, fence = null;
    text.split('\n').forEach(function (l) {
      var f = /^\s*(?:```|~~~)\s*([\w+-]*)/.exec(l);
      if (f) fence = fence === null ? f[1].toLowerCase() : null;
      else {
        out.push({ start: pos, text: l, lang: fence || '', fenced: fence !== null });
        if (fence === null) all(/`([^`]+)`/g, l).forEach(function (m) {
          out.push({ start: pos + m.index + 1, text: m[1], lang: '', fenced: true, inline: true });
        });
      }
      pos += l.length + 1;
    });
    return out;
  }

  function extractPackages(text, add) {
    var lines = codeLines(text);
    lines.forEach(function (l, i) {
      if (l.fenced && !l.inline && !SH_LANG.test(l.lang) && !PY_LANG.test(l.lang) && !JS_LANG.test(l.lang)) return;
      installCommands(l, lines, i);
      if (PY_LANG.test(l.lang)) pythonImports(l);
      if (JS_LANG.test(l.lang)) jsImports(l);
    });

    function pkg(eco, name, version, at, len, custom) {
      if (PLACEHOLDER.test(name)) return;
      var norm = eco === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name;
      add({ kind: 'package', key: eco + ':' + norm + (version ? '@' + version : ''), eco: eco, name: name, version: version, custom: custom,
        title: (eco === 'pypi' ? 'PyPI' : 'npm') + ' package ' + name + (version ? ' ' + version : '') }, at, len);
    }

    function installCommands(l, lines, i) {
      var t = l.text;
      all(/(?:^|[^\w-])((?:pip3?(?:\.\d+)?|pipx|uv\s+pip|poetry|uv|pdm)\s+(?:install|add)|uvx|(?:npm|pnpm|bun)\s+(?:install|i|add)|yarn\s+(?:global\s+)?add|npx|pnpm\s+dlx)(?=\s)/g, t).forEach(function (m) {
        var cmd = m[1], at = m.index + m[0].length;
        if (l.inline !== true && !l.fenced && insideBackticks(t, at)) return; // handled as inline code
        var eco = /^(?:pip|uv|poetry|pdm)/.test(cmd) ? 'pypi' : 'npm';
        var single = /^(?:npx|uvx|pnpm\s+dlx)$/.test(cmd);
        var code = l.fenced || /^\s*(?:[$>!%#]|RUN\b|sudo\b)/.test(t.slice(0, m.index + 1));
        args(l, t, at, eco, single, code);
        for (var j = i; /\\\s*$/.test(lines[j].text) && lines[j + 1]; j++) args(lines[j + 1], lines[j + 1].text, 0, eco, single, true);
      });
    }

    function insideBackticks(t, at) { return (t.slice(0, at).match(/`/g) || []).length % 2 === 1; }

    function args(l, t, from, eco, single, code) {
      var end = t.slice(from).search(/&&|\|\||[;|`]|\s#/);
      var seg = end < 0 ? t.slice(from) : t.slice(from, from + end);
      var custom = /--(?:extra-)?index-url|\s-i\s|--registry/.test(seg) && !/pypi\.org|registry\.npmjs\.org/.test(seg);
      var skip = false, comma = false, listEnd = false, toks = all(/"[^"]*"|'[^']*'|\S+/g, seg);
      for (var k = 0; k < toks.length; k++) {
        var raw = toks[k][0], at = toks[k].index;
        if (skip) { skip = false; continue; }
        if (/^-/.test(raw)) { skip = VALUE_FLAGS.has(raw) && !(eco === 'npm' && /^-[a-zA-Z]$/.test(raw) && !/^-[wC]$/.test(raw)); continue; }
        var q = /^["']/.test(raw) ? 1 : 0, w = raw.replace(/["']/g, ''), last = false;
        if (!code) {
          // In a sentence, only go on past a comma for a clear list: "a, b, and c".
          if (comma && /^(?:and|or)$/i.test(w)) { listEnd = true; continue; }
          if (PROSE_STOP.has(w.toLowerCase()) || (comma && !listEnd && !/,$/.test(w))) break;
          comma = /,$/.test(w) && !listEnd;
          last = listEnd || /[.:!?)]+$/.test(w);
          w = w.replace(/[.,:!?)]+$/, '');
        }
        var p = eco === 'pypi' ? /^([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)(?:\[[^\]]*\])?(?:\s*===?\s*(\d[\w.+!]*))?(?:$|[\s<>=!~;@])/.exec(w)
          : /^((?:@[\w.~-]+\/)?[\w][\w.~-]*)(?:@(.*))?$/.exec(w);
        var pathLike = /^[.\/~]|^[a-z+]+:|:\/\/|\.(?:whl|tgz|tar\.gz|zip|txt)$/i.test(w) || (eco === 'npm' && /^[^@].*\//.test(w)) || (eco === 'pypi' && /[\/\\]/.test(w));
        if (p && !pathLike) {
          var name = p[1], version = p[2] || null;
          if (eco === 'npm' && version) {
            var alias = /^npm:((?:@[^\/]+\/)?[^@]+)(?:@(.*))?$/.exec(version);
            if (alias) { name = alias[1]; version = alias[2] || null; }
            if (version && !/^\d+\.\d+\.\d+/.test(version)) version = null;
          }
          var off = raw.indexOf(name);
          pkg(eco, name, version, l.start + from + at + Math.max(off, q), name.length, custom);
        }
        if (single || last) break;
      }
    }

    function imp(eco, name, full, at) {
      add({ kind: 'import', key: eco + ':' + name, eco: eco, name: name, full: full,
        title: (eco === 'pypi' ? 'Python import ' : 'JavaScript import ') + name }, at, name.length);
    }

    function pythonImports(l) {
      var offset = 0;
      if (/;\s*$/.test(l.text)) return; // Java and friends
      l.text.split(';').forEach(function (part) {
        var m = /^(\s*(?:(?:>>>|\.\.\.)\s*)?import\s+)((?:[A-Za-z_][\w.]*)(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)\s*(?:#.*)?$/.exec(part);
        var f = /^(\s*(?:(?:>>>|\.\.\.)\s*)?from\s+)([A-Za-z_][\w.]*)\s+import\s+(?:\(.*|\*|\w+(?:\s+as\s+\w+)?(?:\s*,\s*\w+(?:\s+as\s+\w+)?)*,?\s*\\?)\s*(?:#.*)?$/.exec(part);
        if (m) all(/([A-Za-z_][\w.]*)(?:\s+as\s+\w+)?\s*(?:,|$)/g, m[2]).forEach(function (x) { one(x[1], m[1].length + x.index); });
        if (f) one(f[2], f[1].length);
        function one(full, at) {
          var top = full.split('.')[0];
          if (full !== top && /^(?:com|org|net|java|javax|kotlin|kotlinx|android|androidx)$/.test(top)) return;
          imp('pypi', top, full, l.start + offset + at);
        }
        offset += part.length + 1;
      });
    }

    function jsImports(l) {
      var seen = {};
      [/^\s*(?:import|export)\b[^'";]*?\bfrom\s*(['"])([^'"]+)\1/g, /^\s*\}\s*from\s*(['"])([^'"]+)\1/g,
        /^\s*import\s*(['"])([^'"]+)\1/g, /\b(?:require|import)\s*\(\s*(['"])([^'"]+)\1\s*\)/g].forEach(function (re) {
        all(re, l.text).forEach(function (m) {
          var s = m[2], at = m.index + m[0].lastIndexOf(s);
          if (seen[at]) return; seen[at] = 1;
          if (/^(?:\.|\/|~|#|@\/)|\.(?:php|rb|lua)$/.test(s) || /^(?!node:)[a-z]+:/.test(s)) return; // local file, alias or URL
          var bare = s.replace(/^node:/, '');
          var name = bare[0] === '@' ? bare.split('/').slice(0, 2).join('/') : bare.split('/')[0];
          imp('npm', name, s, l.start + at + (s.length - bare.length));
        });
      });
    }
  }

  // ------------------------------------------------------------------- extract

  function extract(text) {
    var claims = [], byKey = new Map();
    function add(c, start, len) {
      var k = c.kind + '|' + c.key, old = byKey.get(k);
      if (!old) { c.spans = []; byKey.set(k, c); claims.push(c); old = c; }
      else if (c.kind === 'product') { old.names = old.names.concat(c.names); old.context = old.context.concat(c.context); }
      if (start >= 0) old.spans.push({ start: start, end: start + len });
    }
    extractCveClaims(text, add);
    extractPackages(text, add);
    return claims;
  }

  // ------------------------------------------------------------------ checking

  var LINKS = {
    cve: function (id) { return 'https://www.cve.org/CVERecord?id=' + encodeURIComponent(id); },
    nvd: function (id) { return 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id); },
    pypi: function (n) { return 'https://pypi.org/project/' + encodeURIComponent(n) + '/'; },
    npm: function (n) { return 'https://www.npmjs.com/package/' + n.split('/').map(encodeURIComponent).join('/').replace('%40', '@'); }
  };

  function english(list) {
    return (list || []).filter(function (d) { return d && /^en/i.test(d.lang || 'en'); }).map(function (d) { return d.value || d.description || ''; }).join(' ');
  }
  function band(score, version) {
    if (version === '2.0') return score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
    return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'none';
  }

  // Boil a CVE record down to the facts we compare against.
  function readCve(data) {
    var cna = data.containers.cna || {}, adp = data.containers.adp || [], boxes = [cna].concat(adp);
    var r = { state: data.cveMetadata.state, title: cna.title || '', desc: english(cna.descriptions), scores: [], sevs: [], cwes: [], problem: '', products: [], vendors: [],
      rejected: english(cna.rejectedReasons) };
    boxes.forEach(function (b) {
      var who = (b.providerMetadata && b.providerMetadata.shortName) || 'CVE record';
      (b.metrics || []).forEach(function (m) {
        Object.keys(m).forEach(function (k) {
          var x = m[k];
          if (/^cvssV/.test(k) && x && typeof x.baseScore === 'number') {
            var v = x.version || k.slice(5).replace('_', '.');
            r.scores.push({ who: who, version: v, score: x.baseScore, band: String(x.baseSeverity || band(x.baseScore, v)).toLowerCase() });
          } else if (k === 'other' && x && x.content) {
            var word = x.content.other || x.content.text || x.content.value;
            if (/^(?:critical|high|medium|moderate|low)$/i.test(word)) r.sevs.push({ who: who, band: word.toLowerCase().replace('moderate', 'medium') });
          }
        });
      });
      (b.problemTypes || []).forEach(function (p) {
        (p.descriptions || []).forEach(function (d) {
          r.problem += ' ' + (d.description || '');
          all(/CWE-(\d+)/g, (d.cweId || '') + ' ' + (d.description || '')).forEach(function (m) { r.cwes.push(+m[1]); });
        });
      });
      if (b === cna) (b.affected || []).forEach(function (a) {
        [a.product, a.packageName].forEach(function (n) { if (n && n !== 'n/a') r.products.push(n); });
        if (a.vendor && a.vendor !== 'n/a') r.vendors.push(a.vendor);
      });
    });
    r.products = uniq(r.products); r.vendors = uniq(r.vendors); r.cwes = uniq(r.cwes);
    return r;
  }

  // NVD names some scorers by ID code. This one is CISA, whose scores also appear in the CVE record.
  function scorer(src) {
    if (src === 'nvd@nist.gov') return 'NVD';
    if (src === '134c704f-9b21-4f2e-91b3-4a467353bcc0') return 'CISA-ADP';
    return /@/.test(src) ? src : 'another scorer';
  }

  function readNvd(data) {
    var c = data.vulnerabilities[0] && data.vulnerabilities[0].cve, out = { scores: [] };
    if (!c) return out;
    Object.keys(c.metrics || {}).forEach(function (k) {
      (Array.isArray(c.metrics[k]) ? c.metrics[k] : []).forEach(function (m) {
        var x = m && m.cvssData;
        if (!x || typeof x.baseScore !== 'number') return; // NVD also lists non-CVSS metrics here
        out.scores.push({ who: scorer(m.source), version: x.version, score: x.baseScore,
          band: String(x.baseSeverity || m.baseSeverity || band(x.baseScore, x.version)).toLowerCase() });
      });
    });
    return out;
  }

  function showScores(list) {
    var s = uniq(list.map(function (x) { return x.score + ' ' + x.band + ' (' + x.who + ', CVSS ' + x.version + ')'; }));
    return s.slice(0, 5).join('; ');
  }

  function typesIn(rec) {
    var hay = rec.title + ' ' + rec.desc + ' ' + rec.problem;
    return Object.keys(TYPES).filter(function (k) {
      var t = TYPES[k];
      return t[1].test(hay) || (t[2] && t[2].test(hay)) || t[3].some(function (n) { return rec.cwes.indexOf(n) >= 0; });
    });
  }

  function judgeType(claimed, rec) {
    var R = typesIn(rec), label = TYPES[claimed][0];
    var names = R.map(function (k) { return TYPES[k][0]; }).join(', ');
    if (R.indexOf(claimed) >= 0) return [SUPPORTED, 'The record also describes ' + label + '.'];
    if (!R.length) return [UNCHECKED, 'The record does not say clearly what type of flaw this is, so read it yourself.'];
    var clash;
    if (UNLIKELY[claimed]) {
      var un = UNLIKELY[claimed].split(' ');
      clash = R.every(function (k) { return un.indexOf(k) >= 0; });
    } else {
      var causes = R.filter(function (k) { return !UNLIKELY[k]; });
      clash = causes.length > 0 && !causes.some(function (k) { return overlaps(k, claimed); });
    }
    return clash ? [CONTRADICTED, 'The text says ' + label + ', but the record describes: ' + names + '.']
      : [UNCHECKED, 'The record does not mention ' + label + ', but does not rule it out. It describes: ' + names + '.'];
  }

  function sameToken(a, b) {
    if (a === b) return true;
    var s = a.length < b.length ? a : b, l = s === a ? b : a;
    return s.length >= 4 && l.indexOf(s) === 0 && l.length - s.length <= 3; // log4j / log4j2
  }

  function judgeProduct(c, rec) {
    var vendorTokens = uniq([].concat.apply([], rec.vendors.map(tokens)));
    var recTokens = uniq(tokens(rec.products.join(' ') + ' ' + rec.title + ' ' + rec.desc));
    var known = uniq(rec.products).slice(0, 4).join(', ') || 'see its description';
    var good = null, bad = null;
    c.names.forEach(function (n) {
      var tk = tokens(n.raw).filter(function (t) { return !STOP_PRODUCT.has(t) && !GENERIC.has(t); });
      var core = tk.filter(function (t) { return !vendorTokens.some(function (v) { return sameToken(v, t); }); });
      if (!tk.length) return;
      var use = core.length ? core : tk;
      var pool = core.length ? recTokens : recTokens.concat(vendorTokens);
      var hits = use.filter(function (t) { return pool.some(function (r) { return sameToken(r, t); }); }).length;
      if (hits * 2 >= use.length) good = good || n; else bad = bad || n;
    });
    if (!good) { // lowercase or unusual names: look for the record's own product names in the text
      var recNames = uniq([].concat.apply([], rec.products.map(tokens))).concat(rec.products.length ? [] : tokens(rec.desc.split(/\s+/).slice(0, 3).join(' ')));
      recNames = recNames.filter(function (t) { return t.length > 1 && !GENERIC.has(t) && !STOP_PRODUCT.has(t) && vendorTokens.indexOf(t) < 0; });
      c.context.some(function (x) {
        if (x.shared) return false;
        return recNames.some(function (t) {
          var m = new RegExp('(?:^|[^A-Za-z0-9])(' + t + ')(?![A-Za-z0-9])', 'i').exec(x.text);
          if (m) good = { raw: m[1], start: x.start + m.index + m[0].length - m[1].length };
          return !!m;
        });
      });
    }
    var pick = good || bad;
    if (!pick) return null;
    c.spans = [{ start: pick.start, end: pick.start + pick.raw.length }];
    c.title = c.cve + ' affects ' + pick.raw;
    return good ? [SUPPORTED, 'The record names this product too (' + known + ').']
      : [CONTRADICTED, 'The record does not mention “' + pick.raw + '”. It lists: ' + known + '.'];
  }

  async function checkCveGroup(cve, group, net) {
    var link = LINKS.cve(cve);
    function set(c, verdict, reason, url) { c.verdict = verdict; c.reason = reason; c.url = url || link; }
    var main = group.filter(function (c) { return c.kind === 'cve'; })[0];
    var details = group.filter(function (c) { return c !== main; });
    function rest(reason) {
      details.forEach(function (c) {
        if (c.kind === 'product' && c.names[0]) { c.title = cve + ' affects ' + c.names[0].raw; c.spans = [{ start: c.names[0].start, end: c.names[0].start + c.names[0].raw.length }]; }
        else if (c.kind === 'product') { c.drop = true; return; }
        set(c, UNCHECKED, reason);
      });
    }
    var parts = cve.split('-'), year = +parts[1];
    if (parts[2].length < 4 || year < 1999 || year > new Date().getFullYear() + 1) {
      set(main, NOT_FOUND, 'This is not a possible CVE ID (the year starts at 1999 and the number has at least 4 digits).', 'https://www.cve.org/');
      return rest('There is no real CVE record to compare this with.');
    }
    var res = await net.cve(cve);
    if (res.state === 'missing') {
      var idInfo = await net.cveId(cve);
      if (idInfo.state === 'missing') {
        set(main, NOT_FOUND, 'The CVE Program has no record of this ID.');
        return rest('There is no real CVE record to compare this with.');
      }
      set(main, UNCHECKED, idInfo.state === 'ok' ? 'This ID is ' + String(idInfo.data.state || 'known').toLowerCase() + ' but has no public details yet.'
        : 'There is no published record, and checking whether the ID is reserved failed: ' + idInfo.why + '.');
      return rest('The record has no public details to compare with.');
    }
    if (res.state === 'error') {
      set(main, UNCHECKED, 'Lookup failed: ' + res.why + '. This says nothing about whether the ID is real.');
      return rest('The CVE record could not be loaded.');
    }
    var rec = readCve(res.data);
    if (rec.state === 'REJECTED') {
      set(main, CONTRADICTED, 'This ID was withdrawn (REJECTED) by the CVE Program. ' + rec.rejected.slice(0, 200));
      return rest('The CVE record was withdrawn, so there is nothing to compare with.');
    }
    set(main, SUPPORTED, 'Published record: ' + (rec.title ? rec.title + '. ' : '') + rec.desc.slice(0, 260) + (rec.desc.length > 260 ? '…' : ''));

    await Promise.all(details.map(async function (c) {
      var j;
      if (c.kind === 'type') { j = judgeType(c.value, rec); return set(c, j[0], j[1]); }
      if (c.kind === 'product') { j = judgeProduct(c, rec); if (!j) { c.drop = true; return; } return set(c, j[0], j[1]); }
      return judgeScore(c, rec, set);
    }));

    async function judgeScore(c, rec, set) {
      if (c.kind === 'score' && c.value > 10) return set(c, CONTRADICTED, 'CVSS scores only go from 0 to 10.', 'https://www.first.org/cvss/');
      function match(x) {
        return c.kind === 'score' ? x.score === c.value && (!c.version || x.version === c.version) : x.band === c.value;
      }
      if (rec.scores.concat(rec.sevs).some(match)) {
        return set(c, SUPPORTED, 'Matches the CVE record: ' + (showScores(rec.scores.filter(match)) || 'rated ' + c.value + ' by ' + rec.sevs.filter(match)[0].who) + '.');
      }
      // Different organisations can score the same CVE differently, so ask NVD before calling it wrong.
      var n = await net.nvd(cve);
      if (n.state !== 'ok') {
        return set(c, UNCHECKED, (rec.scores.length ? 'The CVE record says ' + showScores(rec.scores) + ', but NVD may list another score and' : 'The CVE record has no matching score, and') +
          ' NVD could not be checked: ' + n.why + '.');
      }
      var nvd = readNvd(n.data), every = rec.scores.concat(nvd.scores);
      if (nvd.scores.some(match)) return set(c, SUPPORTED, 'Matches NVD: ' + showScores(nvd.scores.filter(match)) + '.', LINKS.nvd(cve));
      var comparable = c.kind === 'score' && c.version ? every.filter(function (x) { return x.version === c.version; }) : every;
      if (!comparable.length) {
        return set(c, UNCHECKED, every.length ? 'No CVSS ' + c.version + ' score is published. Published: ' + showScores(every) + '.' : 'Neither the CVE record nor NVD publishes a score.', LINKS.nvd(cve));
      }
      set(c, CONTRADICTED, 'Published instead: ' + showScores(every) + '.', LINKS.nvd(cve));
    }
  }

  var NOT_SAFE = ' Existing does not mean it is safe or the one you want.';

  async function checkPackage(c, net, text, claims) {
    function set(verdict, reason, url) { c.verdict = verdict; c.reason = reason; c.url = url; }
    var py = c.eco === 'pypi', site = py ? 'PyPI' : 'npm', name = c.name, note = '';
    if (c.kind === 'import') {
      if (py && PY_STDLIB.indexOf(name) >= 0) return set(SUPPORTED, 'Built into Python, so there is nothing to install.', 'https://docs.python.org/3/py-modindex.html');
      if (!py && NODE_BUILTINS.indexOf(name) >= 0) return set(SUPPORTED, 'Built into Node.js, so there is nothing to install.', 'https://nodejs.org/api/');
      if (!py && (name === 'vscode' || /^node:/.test(c.full))) return set(UNCHECKED, 'This module comes from the program running the code, not from npm.', 'https://nodejs.org/api/');
      if (py && (LOCALISH.has(name) || PLACEHOLDER.test(name) || new RegExp('(?:^|[^\\w])' + name + '\\.py\\b').test(text))) {
        return set(UNCHECKED, 'This looks like a file in your own project, not a package from PyPI.', 'https://docs.python.org/3/tutorial/modules.html');
      }
      if (py && (name === 'google' || name === 'azure')) {
        return set(UNCHECKED, '“' + name + '” is shared by many different packages, so the import alone does not say which one is meant.', 'https://pypi.org/search/?q=' + name);
      }
      if (py && has(IMPORT_TO_PACKAGE, name)) { note = 'The import name “' + name + '” comes from the package “' + IMPORT_TO_PACKAGE[name] + '”. '; name = IMPORT_TO_PACKAGE[name]; }
    }
    var valid = py ? /^[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?$/.test(name) : /^(?:@[\w.~-]+\/)?[\w.~-]+$/.test(name);
    if (!valid) return set(UNCHECKED, 'This is not a valid ' + site + ' package name.', py ? 'https://pypi.org/' : 'https://www.npmjs.com/');
    var url = LINKS[c.eco](name), res = await net[c.eco](name);
    if (res.state === 'error') return set(UNCHECKED, 'Lookup failed: ' + res.why + '. This says nothing about whether the package is real.', url);
    var noLatest = !py && res.state === 'missing' && /^version not found/.test(res.data);
    if (res.state === 'missing' && !noLatest) {
      if (c.custom) return set(UNCHECKED, 'Not on ' + site + ', but the command uses a different package index that this tool does not check.', url);
      if (c.kind === 'import') {
        var related = claims.some(function (o) {
          return o.kind === 'package' && o.eco === c.eco && o.name.toLowerCase().replace(/[^a-z0-9]/g, '').indexOf(name.toLowerCase().replace(/[^a-z0-9]/g, '')) >= 0;
        });
        if (related) return set(UNCHECKED, 'No package has exactly this name, but the text installs a similarly named one that may provide it.', url);
        return set(NOT_FOUND, 'No ' + site + ' package has this name. It may be invented, unless it is your own file or ships inside a differently named package.', url);
      }
      return set(NOT_FOUND, 'No ' + site + ' package has this name. Do not install it: an attacker could register an invented name later (slopsquatting).', url);
    }
    if (noLatest) return set(SUPPORTED, 'The package exists on npm but has no current release.' + NOT_SAFE, url);
    var info = py ? res.data.info : res.data;
    if (!py && /-security(?:\.\d+)?$/.test(info.version || '') && /security.holding/i.test((info.description || '') + JSON.stringify(info.repository || ''))) {
      return set(CONTRADICTED, 'npm holds this name as an empty security placeholder. There is no real package to install.', url);
    }
    if (c.version) {
      var ok, v = c.version;
      if (py) {
        var clean = function (s) { return s.toLowerCase().replace(/(?:\.0)+$/, ''); };
        ok = Object.keys(res.data.releases || {}).some(function (r) { return clean(r) === clean(v); });
      } else {
        var rv = await net.npm(name, v);
        if (rv.state === 'error') return set(UNCHECKED, 'The package exists, but checking version ' + v + ' failed: ' + rv.why + '.', url);
        ok = rv.state === 'ok';
      }
      if (!ok) return set(CONTRADICTED, 'The package exists, but version ' + v + ' was never published or has been removed. Latest is ' + info.version + '.', url);
    }
    set(SUPPORTED, note + 'Found on ' + site + (info.summary || info.description ? ': “' + String(info.summary || info.description).slice(0, 140) + '”.' : '.') +
      (c.kind === 'import' && !note ? ' Import names can differ from package names, so check it is the one meant.' : '') + NOT_SAFE, url);
  }

  async function check(text, opts) {
    opts = opts || {};
    var net = opts.client || createClient(opts), claims = extract(text), groups = new Map();
    claims.forEach(function (c) {
      if (c.cve) { if (!groups.has(c.cve)) groups.set(c.cve, []); groups.get(c.cve).push(c); }
    });
    var jobs = [];
    groups.forEach(function (g, cve) { jobs.push(guard(checkCveGroup(cve, g, net), g)); });
    claims.forEach(function (c) { if (!c.cve) jobs.push(guard(checkPackage(c, net, text, claims), [c])); });
    var done = 0;
    await Promise.all(jobs.map(function (j) { return j.then(function () { if (opts.onProgress) opts.onProgress(++done, jobs.length); }); }));
    return claims.filter(function (c) { return !c.drop && c.verdict; });
  }

  // A bug or an odd record must never turn into a "not found".
  function guard(promise, group) {
    return promise.catch(function (e) {
      group.forEach(function (c) {
        if (c.verdict) return;
        if (!c.spans.length) { c.drop = true; return; }
        c.verdict = UNCHECKED; c.reason = 'Something unexpected in the answer stopped this check (' + String(e && e.message).slice(0, 80) + ').';
        c.url = c.cve ? LINKS.cve(c.cve) : LINKS[c.eco](c.name);
      });
    });
  }

  return { extract: extract, check: check, createClient: createClient,
    SUPPORTED: SUPPORTED, CONTRADICTED: CONTRADICTED, NOT_FOUND: NOT_FOUND, UNCHECKED: UNCHECKED };
})();
