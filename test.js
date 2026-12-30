const A = require('./public/analyzer.js');
let fail = 0;
const check = (name, cond) => { console.log((cond ? 'PASS' : 'FAIL') + ' ' + name); if (!cond) fail++; };

const bad = A.analyzeFiles([{ name: 'app.js', content: `
const API_KEY = "${'sk_' + 'live_51H7exampleSecretKeyValue123456'}";
app.post('/login', (req,res)=>{
  const q = "SELECT * FROM users WHERE name = '" + req.body.name + "'";
  document.getElementById('o').innerHTML = req.body.name;
  eval(req.body.code);
  console.log(req.body); // TODO auth
});` }]);
const titles = bad.findings.map(f => f.title).join(' | ');
check('catches hardcoded secret', /Hardcoded secret/.test(titles));
check('catches SQLi pattern', /SQL built/.test(titles));
check('catches XSS innerHTML', /innerHTML/.test(titles));
check('catches eval', /eval/.test(titles));
check('verdict do not ship', /DO NOT SHIP/.test(bad.verdict));
check('bad security score low', bad.scores.security.score < 50);

const clean = A.analyzeFiles([{ name: 'index.html', content: `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Clean</title><meta name="description" content="clean page">
</head><body><h1>Hi</h1><img src="a.png" alt="A" loading="lazy">
<label for="n">Name</label><input id="n" type="text">
<script>const p=document.createElement('p');p.textContent='hi';document.body.appendChild(p);</script>
</body></html>` }]);
check('clean sample high overall', clean.scores.overall >= 90);
check('clean sample no critical/high', !clean.findings.some(f => ['critical','high'].includes(f.severity)));

const probe = A.analyzeProbe({ url: 'https://example.com', finalUrl: 'https://example.com', status: 200,
  redirects: [], headers: { 'content-type': 'text/html' }, cookies: ['session=abc; Path=/'],
  exposed: [{ path: '/.env', status: 200, contentType: 'text/plain' }],
  html: { title: 'x', viewport: true, description: true, forms: 1, mixedContent: false }, responseMs: 300 });
const pt = probe.map(f => f.title).join(' | ');
check('probe flags missing CSP', /Content-Security-Policy/.test(pt));
check('probe flags exposed .env', /Exposed sensitive/.test(pt));
check('probe flags cookie flags', /httpOnly/.test(pt));

const pkg = A.analyzeFiles([{ name: 'package.json', content: JSON.stringify({ dependencies: { request: '^2.88.0', lodash: '^4.17.20' } }) }]);
check('flags risky deps heuristically', pkg.findings.some(f => /Dependency to verify/.test(f.title)));

console.log(fail ? fail + ' FAILURES' : 'ALL TESTS PASS');
process.exit(fail ? 1 : 0);
