/* Leoport Code Audit — static analysis engine (browser + Node) */
(function (root) {
'use strict';
var SEV = { critical: 25, high: 14, medium: 7, low: 3, info: 0 };
function owaspFor(cat, title) {
  var t = String(title || '');
  if (cat !== 'security') return 'N/A — quality/functionality';
  if (/dependency|vulnerab|CVE|OSV|outdated|verify:/i.test(t)) return 'A06:2021 Vulnerable and Outdated Components';
  if (/XSS|innerHTML|raw HTML|SQL|eval|Function\(\)|document\.write|injection|taint flow|shell command/i.test(t)) return 'A03:2021 Injection';
  if (/SSRF|server-side request/i.test(t)) return 'A10:2021 Server-Side Request Forgery';
  if (/API route without|server action|without auth|open.*rules|allow read|access control|authorization/i.test(t)) return 'A01:2021 Broken Access Control';
  if (/rate limit|upload without|insecure design/i.test(t)) return 'A04:2021 Insecure Design';
  if (/header|CSP|HSTS|frame|nosniff|referrer|permissions-policy|CORS|exposed|NEXT_PUBLIC|client-exposed|helmet|misconfig|plain HTTP|mixed content/i.test(t)) return 'A05:2021 Security Misconfiguration';
  if (/weak hash|Math\.random|http:\/\/|cryptograph/i.test(t)) return 'A02:2021 Cryptographic Failures';
  if (/secret|credential|password|token|session|cookie|login|auth|JWT|private key|\.env|service.role/i.test(t)) return 'A07:2021 Identification and Authentication Failures';
  if (/integrity|deserialize/i.test(t)) return 'A08:2021 Software and Data Integrity Failures';
  if (/log|monitor/i.test(t)) return 'A09:2021 Security Logging and Monitoring Failures';
  return 'A05:2021 Security Misconfiguration';
}
function finding(cat, sev, title, file, line, evidence, why, fix) {
  return { category: cat, severity: sev, title: title, file: file || '(input)', line: line || null,
    evidence: (evidence || '').slice(0, 300), why: why, fix: fix, owasp: owaspFor(cat, title) };
}
var SANITIZER_RE = /(escapeHtml|escapeHTML|escape_html|escapeHTML|sanitize|DOMPurify|encodeURIComponent|validator\.escape|he\.encode|xss\s*\(|bleach|purify|\besc\s*\(|\bescape\s*\()/i;
function isPatternLine(line) { return /\.test\(line\)|\/\\[bdsw]|^\s*\[\//.test(line); }
function linesOf(c) { return c.split(/\r?\n/); }
function entropy(s) {
  var f = {}, i; for (i = 0; i < s.length; i++) f[s[i]] = (f[s[i]] || 0) + 1;
  var e = 0; for (var k in f) { var p = f[k] / s.length; e -= p * Math.log2(p); } return e;
}
function ext(name) { var m = /\.([a-z0-9]+)$/i.exec(name || ''); return m ? m[1].toLowerCase() : ''; }

var SECRET_PATTERNS = [
  [/AKIA[0-9A-Z]{16}/, 'AWS access key ID'],
  [/gh[pousr]_[A-Za-z0-9]{30,}/, 'GitHub token'],
  [/github_pat_[A-Za-z0-9_]{20,}/, 'GitHub fine-grained token'],
  [/sk_live_[A-Za-z0-9]{16,}/, 'Stripe live secret key'],
  [/sk-[A-Za-z0-9]{32,}/, 'API secret key (sk-…)'],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, 'Slack token'],
  [/AIza[0-9A-Za-z_-]{35}/, 'Google API key'],
  [/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/, 'Private key block'],
  [/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, 'Hardcoded JWT'],
  [/(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s'"]+:[^\s'"@]+@/, 'Database URL with embedded password']
];
var RISKY_DEPS = {
  request: 'deprecated since 2020 — use fetch/undici', 'node-sass': 'deprecated — use sass',
  moment: 'legacy/maintenance mode — prefer date-fns/dayjs', tslint: 'deprecated — use ESLint',
  'crypto-js': 'historically risky — prefer platform WebCrypto', jsonwebtoken: 'verify version ≥9 (old majors had auth bypass CVEs)',
  lodash: 'verify ≥4.17.21 (prototype pollution in older)', axios: 'verify current 1.x (SSRF fixes in newer)',
  express: 'verify current 4.19+/5.x', 'body-parser': 'verify current (DoS fixes)', multer: 'verify current 2.x + set limits/fileFilter',
  'node-fetch': 'v2 line is old — prefer built-in fetch', underscore: 'verify ≥1.13.6', minimist: 'verify ≥1.2.6',
  'serialize-javascript': 'verify current (XSS fixes)', ejs: 'verify ≥3.1.10', pug: 'verify current'
};

function analyzeFiles(files) {
  var findings = [], names = {};
  files.forEach(function (f) { names[f.name.replace(/^\.?\//, '')] = true; });
  var totalBytes = 0;

  files.forEach(function (f) {
    var name = f.name, c = f.content || '', e = ext(name), ls = linesOf(c);
    totalBytes += c.length;
    var isJS = ['js','jsx','ts','tsx','mjs','cjs'].indexOf(e) >= 0 || (!e && /function|const |=>/.test(c));
    var isHTML = ['html','htm'].indexOf(e) >= 0 || /^\s*<!doctype html/i.test(c);
    var isCSS = e === 'css', isPY = e === 'py', isJSON = e === 'json';

    if (/(^|\/)\.env(\.|$)/.test(name) && !/example|sample|template/.test(name))
      findings.push(finding('security','critical','.env file included in code',name,1,name,
        'Think of .env as the key ring to the building. If it ships with the code, anyone with the code has the keys.',
        'Remove from repo, add .env to .gitignore, rotate every secret inside it.'));
    if (c.length > 500000) findings.push(finding('quality','medium','Very large file ('+Math.round(c.length/1024)+' KB)',name,1,'',
      'Like one giant duct run — hard to service, slow to load.','Split into modules; lazy-load what is not needed up front.'));

    /* syntax */
    if (isJSON) { try { JSON.parse(c); } catch (err) {
      findings.push(finding('functionality','high','Invalid JSON',name,null,String(err.message).slice(0,100),
        'A config the machine cannot read is a thermostat with cut wires — nothing downstream works.','Fix the JSON syntax error shown.')); } }
    if (isJS && e !== 'ts' && e !== 'tsx') {
      var stripped = c.replace(/^\s*import[\s\S]*?;$/gm,'').replace(/^\s*export\s+(default\s+)?/gm,'');
      try { new Function(stripped); } catch (err) {
        if (!/Cannot use|Unexpected token 'export'|Unexpected token 'import'/.test(err.message))
          findings.push(finding('functionality','high','JavaScript syntax error',name,null,String(err.message).slice(0,120),
            'The unit will not even start — the browser stops at this line.','Fix the syntax error; run the file once before shipping.')); } }
    if (isCSS) { var open=(c.match(/{/g)||[]).length, close=(c.match(/}/g)||[]).length;
      if (open!==close) findings.push(finding('functionality','medium','Unbalanced CSS braces ('+open+' open / '+close+' close)',name,null,'',
        'One missing brace and every rule after it can silently die.','Balance the braces.')); }
    if (isPY && /\t/.test(c) && /^ +[^ ]/m.test(c))
      findings.push(finding('functionality','medium','Mixed tabs and spaces (Python)',name,null,'',
        'Python reads indentation like wiring order — mixed tabs/spaces cause IndentationError.','Use 4 spaces everywhere.'));

    /* package.json deps */
    if (/package\.json$/.test(name)) { try { var pkg = JSON.parse(c);
      ['dependencies','devDependencies'].forEach(function (k) { var d = pkg[k] || {};
        Object.keys(d).forEach(function (dep) { if (RISKY_DEPS[dep])
          findings.push(finding('security','medium','Dependency to verify: '+dep+' '+d[dep],name,null,dep+': '+d[dep],
            'Heuristic only (not a confirmed CVE): '+RISKY_DEPS[dep]+'. Old parts fail like old capacitors — quietly, then all at once.',
            'Run npm audit and update '+dep+' if flagged.')); });
        if (Object.keys(d).length > 60) findings.push(finding('quality','low','Very many dependencies ('+Object.keys(d).length+')',name,null,'',
          'Every dependency is another subcontractor with a key to the building.','Prune unused packages.')); });
      if (pkg.scripts && !pkg.scripts.test) findings.push(finding('quality','low','No test script in package.json',name,null,'',
        'No test script = no pressure test before charging the system.','Add at least a smoke test: "test": "node test.js".'));
    } catch (err) {} }

    var fnStart = null, complexity = 0;
    ls.forEach(function (line, i) {
      var n = i + 1, t = line.trim();
      function add(cat,sev,title,why,fix){ findings.push(finding(cat,sev,title,name,n,t,why,fix)); }

      SECRET_PATTERNS.forEach(function (p) { if (p[0].test(line))
        add('security','critical','Hardcoded secret: '+p[1],
          'A secret in code is a house key taped to the front door — anyone who sees the code owns the account.',
          'Move it to an environment variable / secret store and ROTATE the exposed secret now.'); });
      var generic = /(password|passwd|pwd|api[_-]?key|secret|token|auth)\s*[:=]\s*['"]([^'"]{8,})['"]/i.exec(line);
      if (generic && !/process\.env|import\.meta\.env|example|your[-_ ]|xxx|placeholder|test|dummy/i.test(line))
        add('security','high','Possible hardcoded credential ('+generic[1]+')',
          'Credentials in source leak through repos, backups and screenshots.',
          'Read from environment: process.env.'+generic[1].toUpperCase()+' and rotate the value.');
      var quoted = /['"]([A-Za-z0-9+/=_-]{32,})['"]/.exec(line);
      if (quoted && entropy(quoted[1]) > 4.2 && !/https?:|data:|sha|integrity|class|#[0-9a-f]/i.test(line) && !SECRET_PATTERNS.some(function(p){return p[0].test(line);}))
        add('security','medium','High-entropy string — possible embedded key/token',
          'Long random strings in code are usually keys. If it unlocks anything, it does not belong in source.',
          'Confirm what it is; if a credential, move to env vars and rotate.');

      if (/\beval\s*\(/.test(line) && !/^\s*\/\//.test(line) && !isPatternLine(line) && !/'eval\(\)/.test(line))
        add('security','critical','eval() — code injection sink',
          'eval runs text as code. If any of that text comes from a user, they are driving your system.',
          'Replace with JSON.parse / a lookup table / explicit logic. Never eval user input.');
      if (/new Function\s*\(/.test(line) && !isPatternLine(line) && !/'new Function/.test(line))
        add('security','high','new Function() — code injection sink','Same risk family as eval.','Use explicit functions instead.');
      if (/\.innerHTML\s*(\+?=)/.test(line) && !/innerHTML\s*=\s*['"`]\s*['"`]/.test(line) && !SANITIZER_RE.test(line))
        add('security','high','innerHTML assignment — XSS sink',
          'innerHTML pastes raw HTML into the page. User text in there = script running in visitors\' browsers (XSS), like letting a stranger rewire the panel.',
          'Use textContent for text, or sanitize with DOMPurify before innerHTML.');
      if (/document\.write\s*\(/.test(line) && !isPatternLine(line)) add('security','high','document.write()','Blocks parsing and is an XSS sink.','Use DOM APIs / textContent.');
      if (/dangerouslySetInnerHTML|v-html/.test(line) && !SANITIZER_RE.test(line)) add('security','high','Raw HTML injection (React/Vue)','Bypasses framework escaping — XSS if content is user-influenced.','Sanitize with DOMPurify or render as text.');
      if (/\b(SELECT\b[^<>]*\bFROM|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b/i.test(line) && !/<\/?select/i.test(line) && /(\+\s*\w|\$\{|%s|format\(|f['"])/.test(line))
        add('security','critical','SQL built by string concatenation — injection risk',
          'Gluing user input into SQL is leaving the disconnect open: input like \' OR 1=1 -- rewrites the query.',
          'Use parameterized queries: db.query("SELECT … WHERE id = ?", [id]).');
      if (/(child_process|execSync|os\.system|subprocess.*shell\s*=\s*True|(^|[^\w.])exec\s*\()/.test(line) && !/\.exec\s*\(/.test(line) && /(\+|\$\{|%|format)/.test(line) && !isPatternLine(line))
        add('security','high','Shell command built from strings — command injection risk','User input in a shell string can run arbitrary commands.','Use execFile with an argument array; validate input against an allowlist.');
      if (/Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|cors\(\s*\)|origin\s*:\s*['"]\*['"]/.test(line))
        add('security','high','Wildcard CORS (any site may call this API)','Any website can make browsers call your API — dangerous with credentials.','Allowlist your own origins; never combine * with credentials.');
      if (/localStorage\.setItem\([^)]*(token|jwt|session|auth)/i.test(line))
        add('security','medium','Auth token stored in localStorage','Any XSS bug can read localStorage and steal the session.','Prefer httpOnly, Secure, SameSite cookies for sessions.');
      if (/Math\.random\(\)/.test(line) && /(token|password|secret|session|otp|code|id)/i.test(line))
        add('security','high','Math.random() used for a security value','Math.random is predictable — like a lock with a known combination pattern.','Use crypto.randomBytes / crypto.getRandomValues.');
      if (/\b(md5|sha1)\b/i.test(line) && /(password|passwd|pwd)/i.test(line))
        add('security','high','Weak hash (MD5/SHA1) for passwords','Fast hashes let attackers crack billions of guesses per second.','Use bcrypt/argon2/scrypt with per-user salt.');
      if (/multer\s*\(/.test(line) && !/limits|fileFilter/.test(c))
        add('security','medium','File upload without limits/fileFilter (multer)','Unbounded uploads = disk-fill DoS and malware hosting.','Set limits:{fileSize}, fileFilter allowlist, store outside web root.');
      if (/http:\/\/(?!localhost|127\.0\.0\.1|www\.w3\.org)/.test(line))
        add('security','medium','Plain http:// link/resource','Unencrypted traffic can be read/altered in transit (mixed content if on https page).','Use https:// everywhere.');
      if (/target\s*=\s*['"]_blank['"]/.test(line) && !/rel\s*=\s*['"][^'"]*noopener/.test(line))
        add('security','low','target=_blank without rel=noopener','Opened page can script-navigate your tab (tabnabbing).','Add rel="noopener noreferrer".');
      if (/(cookie|set-cookie)/i.test(line) && /(session|auth|token)/i.test(line) && !/httponly/i.test(line))
        add('security','medium','Session cookie set without visible httpOnly flag','Without httpOnly, XSS can steal the cookie.','Set httpOnly, Secure, SameSite=Lax (or Strict).');
      if (/(login|signin|auth)/i.test(line) && /(app|router)\.(post|get)/.test(line) && !/rateLimit|rate-limit|limiter|throttle/i.test(c))
        add('security','medium','Login route with no rate limiting visible','Unlimited password guesses = credential stuffing playground.','Add rate limiting + lockout/backoff on auth routes.');

      /* quality */
      if (/console\.(log|debug)\s*\(/.test(line)) add('quality','low','console.log left in code','Noise in production; can leak data into browser consoles.','Remove or gate behind a debug flag.');
      if (/\b(TODO|FIXME|XXX|HACK)\b/.test(line)) add('quality','low','TODO/FIXME marker','Unfinished work shipped.','Resolve or file a tracked issue.');
      if (/^\s*debugger\s*;?\s*$/.test(line)) add('quality','medium','debugger statement','Freezes the page for anyone with devtools open.','Remove before shipping.');
      if (/^\s*var\s+/.test(line) && isJS) add('quality','low','var instead of let/const','var hoists and leaks scope — mystery bugs.','Use const by default, let when reassigned.');
      if (/[^=!<>]==[^=]/.test(line) && isJS) add('quality','low','Loose equality ==','== coerces types ("0" == false).','Use === / !==.');
      if (line.length > 180) add('quality','low','Very long line ('+line.length+' chars)','Hard to review — senior devs keep lines scannable.','Wrap / extract variables.');
      if (/\b(if|else if|for|while|case|catch)\b|&&|\|\||\?[^:.]/.test(line)) complexity++;
      if (/function\s+\w+\s*\(|=>\s*{/.test(line) && fnStart === null) fnStart = n;
      if (fnStart !== null && n - fnStart > 80 && /^}/.test(t)) {
        add('quality','medium','Long function (~'+(n-fnStart)+' lines from line '+fnStart+')',
          'One function doing everything is one breaker feeding the whole house — a fault anywhere trips everything.',
          'Split into small named helpers, each one job.'); fnStart = null; }
    });
    if (complexity > 60) findings.push(finding('quality','medium','High cyclomatic complexity estimate ('+complexity+' branches)',name,null,'',
      'Many branches = many paths to test; untested paths are where bugs live.','Extract functions, use lookup tables, add tests for branch paths.'));

    /* unused vars (rough) */
    if (isJS) { var decl = {}, m, re = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g;
      while ((m = re.exec(c))) decl[m[1]] = c.slice(0, m.index).split('\n').length;
      Object.keys(decl).forEach(function (v) {
        var uses = (c.match(new RegExp('\\b'+v.replace(/\$/g,'\\$')+'\\b','g')) || []).length;
        if (uses <= 1 && v.length > 1) findings.push(finding('quality','low','Possibly unused variable: '+v,name,decl[v],'',
          'Dead code confuses the next tech on the job.','Remove it or use it.')); }); }

    /* HTML checks */
    if (isHTML) {
      if (!/<html[^>]*\blang=/.test(c)) findings.push(finding('quality','low','Missing <html lang>',name,1,'','Screen readers need language to pronounce correctly.','Add lang="en" (or es).'));
      if (!/<meta[^>]*name=["']viewport/.test(c)) findings.push(finding('functionality','medium','Missing mobile viewport meta',name,1,'',
        'Without it phones render a shrunken desktop page — most visitors bounce.','Add <meta name="viewport" content="width=device-width, initial-scale=1">.'));
      if (!/<title>[^<]+<\/title>/.test(c)) findings.push(finding('functionality','medium','Missing/empty <title>',name,1,'','Title is the label on the panel — tabs, search, shares.','Add a descriptive title.'));
      if (!/<meta[^>]*name=["']description/.test(c)) findings.push(finding('quality','low','Missing meta description',name,1,'','Search results write their own snippet without it.','Add a 150-char description.'));
      var imgs = c.match(/<img\b[^>]*>/gi) || [];
      imgs.forEach(function (tag) { if (!/\balt\s*=/.test(tag))
        findings.push(finding('quality','medium','Image without alt text',name,null,tag.slice(0,100),'Blind users and broken-image cases get nothing.','Add alt="…" (alt="" only if purely decorative).')); 
        if (!/loading\s*=/.test(tag) && imgs.length > 3)
          findings.push(finding('quality','low','Image without loading="lazy"',name,null,tag.slice(0,80),'Off-screen images slow first paint.','Add loading="lazy" below the fold.')); });
      var inputs = c.match(/<input\b[^>]*>/gi) || [];
      inputs.forEach(function (tag) { if (!/type=["'](hidden|submit|button)/.test(tag) && !/aria-label|id=/.test(tag))
        findings.push(finding('quality','medium','Form input without label/id',name,null,tag.slice(0,100),'Unlabeled inputs fail accessibility and autofill.','Pair <label for> with input id.')); });
      var scripts = c.match(/<script\b[^>]*src=[^>]*>/gi) || [];
      scripts.forEach(function (tag) { if (!/\b(defer|async|type=["']module)/.test(tag))
        findings.push(finding('quality','low','Render-blocking script (no defer/async)',name,null,tag.slice(0,100),'Browser stops painting until it loads — slow first impression.','Add defer, or move to end of body.')); });
      /* broken local assets when multi-file */
      if (files.length > 1) { var refs = c.match(/(?:src|href)\s*=\s*["']([^"']+)["']/gi) || [];
        refs.forEach(function (r) { var u = /["']([^"']+)["']/.exec(r)[1];
          if (/^(https?:|data:|#|mailto:|tel:|\/\/)/.test(u)) return;
          var clean = u.split(/[?#]/)[0].replace(/^\.?\//,'');
          if (clean && !names[clean] && !Object.keys(names).some(function(k){return k.endsWith('/'+clean);}))
            findings.push(finding('functionality','medium','Referenced file not in set: '+u,name,null,r.slice(0,100),
              'A wire run to a device that is not there — 404 in production.','Add the file or fix the path.')); }); }
    }
  });

  findings = findings.concat(taintFindings(files), frameworkFindings(files));
  return buildReport(findings, files.length, totalBytes);
}

/* ---------- data-flow-lite taint tracking ---------- */
var TAINT_SOURCES = [
  [/\breq\.(query|body|params|headers|cookies)\b/, 'req.$1'],
  [/\brequest\.(query|body|params|headers|cookies)\b/, 'request.$1'],
  [/\bctx\.(query|params|request\.body)\b/, 'ctx.$1'],
  [/\blocation\.(search|hash|href)\b/, 'location.$1'],
  [/\bdocument\.(URL|referrer|cookie)\b/, 'document.$1'],
  [/\b(localStorage|sessionStorage)\.getItem\s*\(/, '$1.getItem()'],
  [/\bprompt\s*\(/, 'prompt()'],
  [/new\s+URLSearchParams\b/, 'URLSearchParams'],
  [/(?:getElementById|querySelector)\s*\([^)]*\)\.value\b/, 'form field .value'],
  [/\b(?:e|event)\.target\.value\b/, 'event.target.value']
];
var TAINT_SINKS = [
  [/\.innerHTML\s*\+?=/, 'innerHTML (XSS)', 'critical', 'Use textContent for user text, or sanitize with DOMPurify/escapeHtml before innerHTML.'],
  [/\.outerHTML\s*\+?=/, 'outerHTML (XSS)', 'critical', 'Use textContent / DOM APIs, or sanitize before outerHTML.'],
  [/insertAdjacentHTML\s*\(/, 'insertAdjacentHTML (XSS)', 'critical', 'Insert text with textContent, or sanitize the HTML first.'],
  [/document\.write\s*\(/, 'document.write (XSS)', 'critical', 'Use DOM APIs with textContent instead.'],
  [/\beval\s*\(/, 'eval() (code injection)', 'critical', 'Never eval user input — use JSON.parse or a lookup table.'],
  [/new\s+Function\s*\(/, 'new Function() (code injection)', 'critical', 'Never build functions from user input.'],
  [/dangerouslySetInnerHTML|v-html/, 'raw HTML injection (XSS)', 'critical', 'Sanitize with DOMPurify or render as text.'],
  [/\b(?:query|execute|raw|exec)\s*\([^)]*(?:\+|\$\{)/, 'SQL query string (SQL injection)', 'critical', 'Use parameterized queries with placeholders — never glue input into SQL.'],
  [/(?:^|[^\w.])(?:exec|execSync|spawn|execFile)\s*\([^)]*(?:\+|\$\{)/, 'shell command (command injection)', 'critical', 'Use execFile with an argument array and an allowlist; never build shell strings from input.'],
  [/\b(?:fetch|axios\.(?:get|post|request))\s*\(/, 'outbound fetch URL (SSRF)', 'high', 'Allowlist destination hosts server-side; never fetch a user-supplied URL blindly.'],
  [/\bres\.(?:send|write|end)\s*\(/, 'HTTP response body (reflected XSS)', 'high', 'Escape user data before putting it in HTML responses (or return JSON with a JSON content type).'],
  [/\bres\.redirect\s*\(|location\.href\s*=/, 'redirect target (open redirect)', 'high', 'Allowlist redirect destinations to your own paths/domains.']
];
var COMMON_VARS = { name:1, id:1, data:1, value:1, result:1, input:1, query:1, url:1, code:1, text:1, html:1, user:1, item:1, res:1, req:1, err:1, error:1, body:1, files:1, findings:1, report:1, raw:1, repo:1, deps:1, osv:1, headers:1, resp:1, response:1, out:1, list:1, content:1, title:1, label:1, key:1, token:1 };
function sourceLabel(line) {
  for (var i = 0; i < TAINT_SOURCES.length; i++) {
    var m = TAINT_SOURCES[i][0].exec(line);
    if (m) return TAINT_SOURCES[i][1].replace('$1', m[1] || '');
  }
  return null;
}
function taintFindings(files) {
  var tainted = {}; /* file\0var -> {source, file, line, chain, varName} */
  var parsed = files.map(function (f) { return { name: f.name, lines: linesOf(f.content || '') }; });
  function rhsTaint(rhs, file, lineNo) {
    if (SANITIZER_RE.test(rhs) || /\b(?:Number|parseInt|parseFloat|Boolean)\s*\(/.test(rhs)) return null;
    var src = sourceLabel(rhs);
    if (src) return { source: src, file: file, line: lineNo, chain: [] };
    for (var key in tainted) {
      var o = tainted[key], v = o.varName;
      if (o.file !== file && (COMMON_VARS[v] || v.length < 4)) continue;
      if (new RegExp('\\b' + v.replace(/\$/g, '\\$') + '\\b').test(rhs)) {
        if (o.chain.length > 5) continue;
        return { source: o.source, file: o.file, line: o.line, chain: o.chain.concat([v]) };
      }
    }
    return null;
  }
  for (var pass = 0; pass < 6; pass++) {
    var changed = false;
    parsed.forEach(function (f) {
      f.lines.forEach(function (line, i) {
        var dest = /^\s*(?:const|let|var)?\s*\{([^}]+)\}\s*=\s*(.+)$/.exec(line);
        if (dest) {
          var t0 = rhsTaint(dest[2], f.name, i + 1);
          if (t0) dest[1].split(',').forEach(function (part) {
            var v = part.split(':').pop().split('=')[0].trim();
            if (/^[A-Za-z_$][\w$]*$/.test(v) && !tainted[f.name + '\0' + v]) { t0.varName = v; tainted[f.name + '\0' + v] = t0; changed = true; }
          });
          return;
        }
        var m = /^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.+)$/.exec(line) ||
                /^\s*([A-Za-z_$][\w$]*)\s*\+?=\s*(.+)$/.exec(line);
        if (!m || /^(if|for|while|return)$/.test(m[1])) return;
        var t = rhsTaint(m[2], f.name, i + 1);
        if (t) { var k2 = f.name + '\0' + m[1]; if (!tainted[k2]) { t.varName = m[1]; tainted[k2] = t; changed = true; } }
        else if (SANITIZER_RE.test(m[2]) && tainted[f.name + '\0' + m[1]]) { delete tainted[f.name + '\0' + m[1]]; changed = true; }
      });
    });
    if (!changed) break;
  }
  var out = [], seen = {};
  parsed.forEach(function (f) {
    f.lines.forEach(function (line, i) {
      TAINT_SINKS.forEach(function (sink) {
        if (!sink[0].test(line)) return;
        var isSql = /SQL/.test(sink[1]);
        if (!isSql && SANITIZER_RE.test(line)) return;
        if (/\b(?:Number|parseInt|parseFloat)\s*\(/.test(line) && !sourceLabel(line)) return;
        if (isPatternLine(line)) return;
        var seg = line;
        var fetchM = /(?:fetch|axios\.(?:get|post|request))\s*\(/.exec(line);
        if (fetchM && /SSRF/.test(sink[1])) seg = line.slice(fetchM.index).split(',')[0];
        var eqM = /\.innerHTML\s*\+?=|\.outerHTML\s*\+?=/.exec(line);
        if (eqM) seg = line.slice(eqM.index + eqM[0].length);
        var direct = sourceLabel(seg), hitVar = null, origin = null;
        if (direct) origin = { source: direct, file: f.name, line: i + 1, chain: [] };
        else {
          for (var key2 in tainted) {
            var o2 = tainted[key2], v2 = o2.varName;
            if (o2.file !== f.name && (COMMON_VARS[v2] || v2.length < 4)) continue;
            if (new RegExp('\\b' + v2.replace(/\$/g, '\\$') + '\\b').test(seg)) {
              hitVar = v2; origin = o2; break;
            }
          }
        }
        if (!origin) return;
        var key = f.name + ':' + (i + 1) + ':' + sink[1] + ':' + (hitVar || direct);
        if (seen[key]) return; seen[key] = true;
        var path = origin.source + ' (' + origin.file + ':' + origin.line + ')' +
          (origin.chain.length ? ' → ' + origin.chain.join(' → ') : '') +
          (hitVar ? ' → ' + hitVar : '') + ' → ' + sink[1] + ' (' + f.name + ':' + (i + 1) + ')';
        var fd = finding('security', sink[2], 'Taint flow: user input reaches ' + sink[1], f.name, i + 1,
          path + '  |  ' + line.trim(),
          'Traced like a wire run: data a stranger controls (' + origin.source + ') flows into ' + sink[1] +
          ' with no sanitizer in between. That is exactly how injection attacks get in — the input stops being data and becomes instructions.',
          sink[3]);
        fd.taint = { source: origin.source, sourceFile: origin.file, sourceLine: origin.line,
          via: origin.chain.concat(hitVar ? [hitVar] : []), sink: sink[1], sinkFile: f.name, sinkLine: i + 1 };
        out.push(fd);
      });
    });
  });
  return out;
}

/* ---------- framework-specific rules ---------- */
function frameworkFindings(files) {
  var out = [];
  var all = files.map(function (f) { return f.content || ''; }).join('\n');
  var AUTH_RE = /(getServerSession|auth\s*\(|verify(Token|Session|Auth)?|session|authorization|supabase\.auth|clerk|getUser\s*\(|requireAuth|isAuthenticated|currentUser|jwt\.verify|checkAuth|withAuth|protect)/i;
  files.forEach(function (f) {
    var name = f.name.replace(/\\/g, '/'), c = f.content || '', ls = linesOf(c);
    function add(sev, title, line, ev, why, fix) { out.push(finding('security', sev, title, name, line, ev, why, fix)); }
    ls.forEach(function (line, i) {
      var n = i + 1, t = line.trim();
      var pub = /\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)([A-Z0-9_]*)\b/.exec(line);
      if (pub && /(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD|_TOKEN)/.test(pub[2]))
        add('critical', 'Client-exposed secret env var: ' + pub[1] + pub[2], n, t,
          pub[1] + ' variables are baked into the browser bundle — every visitor can read this secret. It is a key printed on the outside of the lock.',
          'Rename without the ' + pub[1] + ' prefix, read it only in server code, and ROTATE the exposed value.');
      else if (pub && /_KEY$/.test(pub[2]) && !/(ANON|PUBLISHABLE)/.test(pub[2]))
        add('medium', 'Verify client-exposed key is publishable: ' + pub[1] + pub[2], n, t,
          'Anything with the ' + pub[1] + ' prefix ships to browsers. Publishable/anon keys are fine; secret keys are not.',
          'Confirm this is a publishable/anon key. If it is a secret key, move it server-side and rotate.');
      if (/service_role|SERVICE_ROLE/.test(line) && !isPatternLine(line) && !/\.test\(pub/.test(line) &&
          (/use client/.test(c) || /(^|\/)(components|pages|app)\//.test(name) && !/(^|\/)api\//.test(name) || /NEXT_PUBLIC_/.test(line)))
        add('critical', 'Supabase service-role key reachable from client code', n, t,
          'The service-role key bypasses Row Level Security completely — it is the master key to the whole database. In browser code, anyone can take it.',
          'Use the anon key in the browser with RLS policies; keep service-role only in server routes/env vars. Rotate if it shipped.');
      if (/allow\s+(read|write|read\s*,\s*write|get|list|create|update|delete)[^;:]*:\s*if\s+true/.test(line))
        add('critical', 'Firebase/Firestore open security rule (if true)', n, t,
          'This rule lets anyone on the internet read/write this data without logging in. The database door is not just unlocked — it is removed.',
          'Require auth and ownership, e.g. allow read, write: if request.auth != null && request.auth.uid == userId;');
    });
    if (/firebaseConfig|initializeApp\s*\(/.test(c) && /apiKey\s*:/.test(c))
      add('info', 'Firebase web apiKey is an identifier, not a secret — security lives in your rules', null, '',
        'Unlike most API keys, the Firebase web apiKey just names your project. What protects data is Firestore/Storage security rules + Auth. Do not rely on hiding this key.',
        'Audit your security rules (no "if true"), enable App Check, and restrict the key by HTTP referrer in Google Cloud Console.');
    if (/(supabase|createClient\s*\()/.test(c) && /(ANON|anonKey|anon_key)/.test(c) && !/row level security|RLS|policy/i.test(all))
      add('medium', 'Supabase anon key used — verify Row Level Security is ON', null, '',
        'The anon key is safe to ship ONLY if every table has RLS enabled with policies. Without RLS, the anon key reads/writes everything.',
        'Enable RLS on every table and add policies (auth.uid() = user_id). Test with the anon key while logged out.');
    var isNextApi = /(^|\/)(app\/api\/.+\/route|pages\/api\/.+)\.(js|jsx|ts|tsx)$/.test(name);
    if (isNextApi && /(export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)|export\s+default|export\s+const\s+(GET|POST|PUT|PATCH|DELETE))/.test(c) && !AUTH_RE.test(c)) {
      var mutating = /\b(POST|PUT|PATCH|DELETE)\b/.test(c) || /(insert|update|delete|upsert)\s*\(/.test(c);
      add(mutating ? 'high' : 'medium', 'Next.js API route without an auth check', null, name,
        'This route answers anyone who finds the URL' + (mutating ? ' and it changes data' : '') + '. AI code often builds the route and forgets the lock — hiding the link is not security.',
        'Check the session at the top of the handler (auth()/getServerSession()/supabase.auth.getUser()) and return 401 when absent. Validate input server-side too.');
    }
    if (/['"]use server['"]/.test(c) && /export\s+async\s+function/.test(c) && !AUTH_RE.test(c))
      add('high', 'Next.js server action without an auth check', null, name,
        'Server actions are public endpoints wearing a function costume — anyone can invoke them with crafted requests, not just your form.',
        'Verify session + authorization inside every server action; validate arguments with a schema (zod).');
    if (/express\s*\(\s*\)/.test(c)) {
      if (!/helmet/.test(all)) add('medium', 'Express app without helmet security headers', null, name,
        'Helmet sets the standard protective headers (CSP, nosniff, frame protection) in one line. Without it the panel has no cover.',
        'npm i helmet, then app.use(helmet()) before routes.');
      if (/(app|router)\.(post|put|patch|delete)/.test(c) && !/rateLimit|rate-limit|limiter|throttle/i.test(all))
        add('medium', 'Express write routes with no rate limiting visible', null, name,
          'Unlimited requests = brute force and spam floods cost you nothing to prevent and plenty to clean up.',
          'Add express-rate-limit on auth/write routes.');
      if (/express\.json\s*\(\s*\)/.test(c))
        add('low', 'express.json() without a body size limit', null, name,
          'Default limits exist but explicit is better — giant payloads are a cheap denial-of-service.',
          'app.use(express.json({ limit: "100kb" })) sized to your real payloads.');
    }
    if (/(^|\/)api\/[^/]+\.(js|ts)$/.test(name) && !isNextApi &&
        /(module\.exports|export\s+default)/.test(c) &&
        /(POST|PUT|PATCH|DELETE)/.test(c) && /(insert|update|delete|upsert|create|save)\s*\(/i.test(c) && !AUTH_RE.test(c))
      add('high', 'Serverless API handler mutates data without an auth check', null, name,
        'This endpoint changes data and never asks who is calling. Anyone with the URL can drive it.',
        'Verify a session/token before mutating; return 401 otherwise. Check req.method too.');
    if (/vercel\.json$/.test(name)) {
      try {
        var vj = JSON.parse(c);
        if (vj.env) Object.keys(vj.env).forEach(function (k) {
          if (/(SECRET|PRIVATE|PASSWORD|TOKEN|KEY)/.test(k) && vj.env[k])
            add('critical', 'Secret value committed in vercel.json env: ' + k, null, k,
              'vercel.json is committed to the repo — a secret value here is public to anyone with repo access.',
              'Set it in Vercel project env vars (sensitive), remove from vercel.json, rotate the value.');
        });
        if (!vj.headers) add('medium', 'vercel.json has no security headers block', null, name,
          'Vercel will not add CSP/HSTS/frame protection for you by default.',
          'Add a headers block: CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.');
      } catch (e) {}
    }
    if (/next\.config\.(js|ts|mjs)$/.test(name) && /env\s*:\s*\{[^}]*?(SECRET|PRIVATE|PASSWORD)/.test(c))
      add('critical', 'next.config env exposes a secret to the browser bundle', null, name,
        'Values in next.config env are inlined into client JavaScript — readable by every visitor.',
        'Remove from env config; read server-only env vars in server code. Rotate the exposed value.');
  });
  return out;
}

/* ---------- dependencies / OSV / CI helpers ---------- */
function extractDependencies(files) {
  var deps = [];
  files.forEach(function (f) {
    if (!/package\.json$/.test(f.name)) return;
    var pkg; try { pkg = JSON.parse(f.content || ''); } catch (e) { return; }
    [['dependencies', false], ['devDependencies', true], ['peerDependencies', true], ['optionalDependencies', false]]
    .forEach(function (pair) {
      var d = pkg[pair[0]] || {};
      Object.keys(d).forEach(function (name) {
        var range = String(d[name]);
        if (/^(file:|link:|workspace:|git|https?:|npm:)/.test(range) || range === '*' || range === 'latest') return;
        var m = /(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/.exec(range);
        if (!m) return;
        deps.push({ name: name, version: m[1], range: range, file: f.name, dev: pair[1] });
      });
    });
  });
  var seen = {};
  return deps.filter(function (d) { var k = d.name + '@' + d.version; if (seen[k]) return false; seen[k] = true; return true; });
}
function osvFindings(results) {
  var out = [], sevMap = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
  (results || []).forEach(function (r) {
    (r.vulns || []).forEach(function (v) {
      var sev = sevMap[String(v.severity || '').toUpperCase()] || 'medium';
      var cve = (v.aliases || []).filter(function (a) { return /^CVE-/.test(a); })[0];
      var fd = finding('security', sev,
        'Known vulnerability (OSV): ' + r.name + '@' + r.version + ' — ' + v.id + (cve ? ' (' + cve + ')' : ''),
        r.file || 'package.json', null,
        (v.summary || '').slice(0, 220),
        'This is a real, published vulnerability in a part you installed — not a guess. ' +
        (v.summary ? v.summary + ' ' : '') +
        'Attackers scan for known-vulnerable versions automatically, like checking every house on the street for one known broken lock model.',
        v.fixed ? 'Update ' + r.name + ' to ' + v.fixed + ' or newer (npm i ' + r.name + '@^' + v.fixed + '), then re-run the audit.'
                : 'Update ' + r.name + ' to the latest patched release (check the advisory), then re-run the audit.');
      fd.osv = { id: v.id, aliases: v.aliases || [], severity: v.severity || null, fixed: v.fixed || null, package: r.name, version: r.version };
      out.push(fd);
    });
  });
  return out;
}
function ciYaml() {
  return [
    '# .github/workflows/code-shield.yml — Leoport Code Shield in CI',
    'name: Code Shield',
    'on: [push, pull_request]',
    'jobs:',
    '  shield:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-node@v4',
    '        with: { node-version: 20 }',
    '      - name: Run Leoport Code Shield (fails on critical/high or score < 70)',
    '        run: |',
    '          node <<\'NODE\'',
    '          const fs = require("fs"), path = require("path");',
    '          const TEXT = /\\.(js|jsx|ts|tsx|mjs|cjs|html?|css|py|json|ya?ml)$/i;',
    '          const files = [];',
    '          (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) {',
    '            if (/node_modules|\\.git|dist|build/.test(e.name)) continue;',
    '            const p = path.join(d, e.name);',
    '            if (e.isDirectory()) walk(p);',
    '            else if ((TEXT.test(e.name) || e.name === "package.json") && files.length < 60) {',
    '              const c = fs.readFileSync(p, "utf8");',
    '              if (c.length < 200000) files.push({ name: p, content: c }); } } })(".");',
    '          (async () => {',
    '            const r = await fetch("https://leoport-code-audit.vercel.app/api/scan", {',
    '              method: "POST", headers: { "Content-Type": "application/json" },',
    '              body: JSON.stringify({ files }) });',
    '            const j = await r.json();',
    '            console.log("Code Shield:", j.scores.grades.overall, j.scores.overall + "/100 —", j.verdict);',
    '            for (const f of j.findings.filter(f => ["critical","high"].includes(f.severity)))',
    '              console.log("::error::[" + f.severity + "] " + f.title + " (" + f.file + (f.line ? ":" + f.line : "") + ")");',
    '            const bad = j.findings.some(f => ["critical","high"].includes(f.severity));',
    '            if (bad || j.scores.overall < 70) process.exit(1);',
    '          })();',
    '          NODE'
  ].join('\n');
}
function badgeMarkdown(repo) {
  var r = String(repo || 'owner/repo').replace(/^https?:\/\/github\.com\//, '').replace(/\/$/, '');
  return '[![Code Shield](https://leoport-code-audit.vercel.app/api/badge?repo=' + encodeURIComponent(r) +
    ')](https://leoport-code-audit.vercel.app/)';
}

function score(findings, cat) {
  var s = 100, counts = { critical:0, high:0, medium:0, low:0, info:0 }, seen = {};
  findings.forEach(function (f) { if (f.category === cat) {
    var key = f.title.replace(/\(\d+[^)]*\)/g, '');
    seen[key] = (seen[key] || 0) + 1;
    s -= SEV[f.severity] * (seen[key] === 1 ? 1 : 0.25); counts[f.severity]++; } });
  return { score: Math.max(0, s), counts: counts };
}
function grade(s) { return s>=90?'A':s>=80?'B':s>=70?'C':s>=55?'D':'F'; }
function buildReport(findings, fileCount, totalBytes) {
  var q = score(findings,'quality'), sec = score(findings,'security'), fn = score(findings,'functionality');
  var overall = Math.round(q.score*0.3 + sec.score*0.45 + fn.score*0.25);
  var crit = findings.filter(function(f){return f.severity==='critical';}).length;
  var high = findings.filter(function(f){return f.severity==='high';}).length;
  var verdict = crit > 0 ? 'DO NOT SHIP — critical findings must be fixed first.'
    : high > 2 ? 'DO NOT SHIP YET — fix the high-severity items, then re-audit.'
    : high > 0 ? 'SHIP WITH FIXES — address high items this sprint; nothing here blocks a careful launch.'
    : overall >= 85 ? 'SHIP IT — a senior dev would sign this off.'
    : 'SHIP WITH FIXES — clean up the medium/low list as you go.';
  var owasp = {};
  findings.forEach(function (f) {
    if (!f.owasp) f.owasp = owaspFor(f.category, f.title);
    if (f.category === 'security') owasp[f.owasp] = (owasp[f.owasp] || 0) + 1;
  });
  var order = { critical:0, high:1, medium:2, low:3, info:4 };
  findings.sort(function(a,b){ return order[a.severity]-order[b.severity]; });
  return { findings: findings, fileCount: fileCount, totalBytes: totalBytes,
    scores: { quality: q, security: sec, functionality: fn, overall: overall,
      grades: { quality: grade(q.score), security: grade(sec.score), functionality: grade(fn.score), overall: grade(overall) } },
    verdict: verdict, owasp: owasp };
}

/* merge live-URL probe results into findings */
function analyzeProbe(p) {
  var f = [], h = p.headers || {};
  function has(k){ return Object.keys(h).some(function(x){return x.toLowerCase()===k;}); }
  function get(k){ for (var x in h) if (x.toLowerCase()===k) return h[x]; return ''; }
  if (p.status >= 400) f.push(finding('functionality','critical','Live URL returns HTTP '+p.status,p.url,null,'','Visitors hit a dead unit.','Fix routing/deployment so the page returns 200.'));
  else if (p.redirects && p.redirects.length > 2) f.push(finding('functionality','low',p.redirects.length+' redirects before final page',p.url,null,p.redirects.join(' → '),'Each hop adds latency.','Link directly to the final URL.'));
  if (!/^https:/.test(p.finalUrl || p.url)) f.push(finding('security','critical','Site served over plain HTTP',p.url,null,'','All traffic readable/alterable in transit; browsers mark it Not Secure.','Enable HTTPS (free via Vercel/Let\'s Encrypt) and redirect http→https.'));
  var checks = [
    ['content-security-policy','high','Missing Content-Security-Policy','CSP is the breaker panel for XSS — it limits where scripts may load from.','Add a CSP header, start report-only, then enforce.'],
    ['strict-transport-security','medium','Missing HSTS','Without HSTS, first visits can be downgraded to http.','Strict-Transport-Security: max-age=31536000; includeSubDomains'],
    ['x-frame-options','medium','Missing X-Frame-Options / frame-ancestors','Page can be framed for clickjacking.','X-Frame-Options: DENY or CSP frame-ancestors \'self\'.'],
    ['x-content-type-options','low','Missing X-Content-Type-Options: nosniff','Browsers may MIME-sniff uploads into scripts.','X-Content-Type-Options: nosniff'],
    ['referrer-policy','low','Missing Referrer-Policy','Full URLs may leak to third parties.','Referrer-Policy: strict-origin-when-cross-origin'],
    ['permissions-policy','low','Missing Permissions-Policy','Camera/mic/geolocation not explicitly fenced.','Permissions-Policy: camera=(), microphone=(), geolocation=()']
  ];
  checks.forEach(function (c) { if (!has(c[0]) && !(c[0]==='x-frame-options' && /frame-ancestors/.test(get('content-security-policy'))))
    f.push(finding('security',c[1],c[2],p.url,null,'',c[3],c[4])); });
  if (/^.*\*$/.test(get('access-control-allow-origin').trim()) && get('access-control-allow-origin').trim()==='*')
    f.push(finding('security','medium','CORS allows any origin (*) — confirm intentional',p.url,null,'','Any site can call this from visitors\' browsers.','Allowlist trusted origins.'));
  (p.cookies || []).forEach(function (ck) {
    if (!/httponly/i.test(ck)) f.push(finding('security','medium','Cookie without httpOnly',p.url,null,ck.split(';')[0],'XSS can read this cookie.','Add HttpOnly (and Secure + SameSite).'));
    if (!/secure/i.test(ck)) f.push(finding('security','medium','Cookie without Secure flag',p.url,null,ck.split(';')[0],'Cookie can travel over plain http.','Add Secure.'));
    if (!/samesite/i.test(ck)) f.push(finding('security','low','Cookie without SameSite',p.url,null,ck.split(';')[0],'CSRF protection weaker.','Add SameSite=Lax or Strict.')); });
  (p.exposed || []).forEach(function (x) { if (x.status === 200)
    f.push(finding('security','critical','Exposed sensitive path reachable: '+x.path,p.url,null,'HTTP 200, '+(x.contentType||''),
      'This is the panel door left open to the street. Contents were NOT downloaded by this tool.','Block public access immediately and rotate anything inside.')); });
  if (p.html) {
    if (!p.html.title) f.push(finding('functionality','medium','Live page has no <title>',p.url,null,'','Tabs/search/shares show blank.','Add a descriptive title.'));
    if (!p.html.viewport) f.push(finding('functionality','medium','Live page missing mobile viewport',p.url,null,'','Phones get shrunken desktop layout.','Add viewport meta.'));
    if (!p.html.description) f.push(finding('quality','low','Live page missing meta description',p.url,null,'','Weak search snippet.','Add meta description.'));
    if (p.html.mixedContent) f.push(finding('security','medium','Mixed content: http:// resources on https page',p.url,null,'','Browsers block/warn; padlock broken.','Serve every asset over https.'));
    if (p.html.forms > 0) f.push(finding('functionality','info',p.html.forms+' form(s) detected on page',p.url,null,'','Informational: verify each form validates server-side and has CSRF protection where state-changing.','Test submit paths manually.'));
  }
  if (p.responseMs > 2500) f.push(finding('quality','medium','Slow first response ('+p.responseMs+' ms)',p.url,null,'','Slow TTFB hurts conversions and SEO.','Cache, CDN, trim server work.'));
  return f;
}

var api = { analyzeFiles: analyzeFiles, analyzeProbe: analyzeProbe, buildReport: buildReport, entropy: entropy,
  owaspFor: owaspFor, taintFindings: taintFindings, frameworkFindings: frameworkFindings,
  extractDependencies: extractDependencies, osvFindings: osvFindings, ciYaml: ciYaml, badgeMarkdown: badgeMarkdown };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
root.CodeAudit = api;
})(typeof window !== 'undefined' ? window : globalThis);
