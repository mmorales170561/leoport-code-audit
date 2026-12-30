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

/* --- taint tracking --- */
const taint = A.analyzeFiles([{ name: 'app.js', content: `
const userName = req.query.name;
const greeting = "Hello " + userName;
document.getElementById('o').innerHTML = greeting;` }]);
const tf = taint.findings.find(f => /Taint flow/.test(f.title));
check('taint req.query -> innerHTML flagged', !!tf && tf.severity === 'critical');
check('taint path shows source and sink', !!tf && /req\.query/.test(tf.evidence) && /innerHTML/.test(tf.evidence) && tf.taint && tf.taint.sinkLine === 4);
const escaped = A.analyzeFiles([{ name: 'app.js', content: `
const userName = req.query.name;
document.getElementById('o').innerHTML = escapeHtml(userName);` }]);
check('escaped taint not flagged', !escaped.findings.some(f => /Taint flow|innerHTML assignment/.test(f.title)));
const cross = A.analyzeFiles([
  { name: 'input.js', content: 'const searchTermInput = location.search;' },
  { name: 'render.js', content: 'el.innerHTML = searchTermInput;' }]);
check('cross-file taint tracked', cross.findings.some(f => /Taint flow/.test(f.title)));

/* --- framework rules --- */
const next = A.analyzeFiles([{ name: 'app/api/users/route.ts', content: `
export async function POST(req) { const body = await req.json(); return Response.json(await db.insert(body)); }` }]);
check('Next.js API route without auth flagged', next.findings.some(f => /Next\.js API route without/.test(f.title)));
const nextOk = A.analyzeFiles([{ name: 'app/api/users/route.ts', content: `
import { auth } from "@/auth";
export async function POST(req) { const session = await auth(); if (!session) return new Response("no", {status:401}); return Response.json({}); }` }]);
check('Next.js API route with auth not flagged', !nextOk.findings.some(f => /Next\.js API route without/.test(f.title)));
const pubSecret = A.analyzeFiles([{ name: 'app.js', content: 'const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;' }]);
check('NEXT_PUBLIC secret flagged critical', pubSecret.findings.some(f => /Client-exposed secret/.test(f.title) && f.severity === 'critical'));
const svc = A.analyzeFiles([{ name: 'components/Admin.jsx', content: '"use client";\nconst supabase = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);' }]);
check('Supabase service-role in client flagged', svc.findings.some(f => /service-role/.test(f.title)));
const rules = A.analyzeFiles([{ name: 'firestore.rules', content: 'match /users/{id} { allow read, write: if true; }' }]);
check('Firebase open rules flagged', rules.findings.some(f => /open security rule/.test(f.title)));
const express = A.analyzeFiles([{ name: 'server.js', content: "const app = express();\napp.post('/x', (req,res)=>res.json({}));" }]);
check('Express without helmet flagged', express.findings.some(f => /helmet/.test(f.title)));

/* --- OWASP mapping --- */
check('findings carry OWASP mapping', bad.findings.filter(f => f.category === 'security').every(f => /^A\d\d:2021/.test(f.owasp || '')));
check('report OWASP summary present', !!bad.owasp && Object.keys(bad.owasp).length >= 2);
check('SQLi maps to A03 Injection', /A03/.test(A.owaspFor('security', 'SQL built by string concatenation')));
check('CVE maps to A06', /A06/.test(A.owaspFor('security', 'Known vulnerability (OSV): lodash')));

/* --- dependencies / OSV findings / CI / badge --- */
const deps = A.extractDependencies([{ name: 'package.json', content: JSON.stringify({
  dependencies: { lodash: '^4.17.20', local: 'file:../x', latestPkg: 'latest' },
  devDependencies: { express: '~4.17.1' } }) }]);
check('extractDependencies cleans ranges, skips file/latest',
  deps.length === 2 && deps[0].version === '4.17.20' && deps[1].dev === true);
const osvF = A.osvFindings([{ name: 'lodash', version: '4.17.20', file: 'package.json', vulns: [
  { id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], summary: 'Command injection via template', severity: 'HIGH', fixed: '4.17.21' }] }]);
check('osvFindings maps severity/CVE/fixed',
  osvF.length === 1 && osvF[0].severity === 'high' && /CVE-2021-23337/.test(osvF[0].title) && /4\.17\.21/.test(osvF[0].fix));
check('CI YAML calls scan API and fails build', /api\/scan/.test(A.ciYaml()) && /process\.exit\(1\)/.test(A.ciYaml()));
check('badge markdown embeds badge endpoint', /api\/badge\?repo=owner%2Frepo/.test(A.badgeMarkdown('owner/repo')));

console.log(fail ? fail + ' FAILURES' : 'ALL TESTS PASS');
process.exit(fail ? 1 : 0);
