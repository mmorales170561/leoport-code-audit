'use strict';
const $ = s => document.querySelector(s);
let mode = 'paste', uploadedFiles = [], lastReport = null, lastLabel = '';

document.querySelectorAll('.tab').forEach(t => t.onclick = () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.remove('on'));
  t.classList.add('on'); mode = t.dataset.tab;
  ['paste','files','repo','url'].forEach(m => $('#pane-'+m).classList.toggle('hidden', m !== mode));
});

const BAD = `// AI-generated app.js — looks fine, ships broken
const API_KEY = "${'sk_' + 'live_51H7exampleSecretKeyValue123456'}";
const dbPassword = "SuperSecret123!";
app.post('/login', (req, res) => {
  const q = "SELECT * FROM users WHERE name = '" + req.body.name + "'";
  db.query(q, (err, rows) => {
    document.getElementById('out').innerHTML = req.body.name;
    eval(req.body.code);
    console.log("login attempt", req.body);
    // TODO: add auth check later
    res.json(rows);
  });
});
fetch('http://api.example.com/data');`;
const CLEAN = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Clean Sample</title>
<meta name="description" content="A clean, safe sample page.">
</head><body>
<h1>Hello</h1>
<img src="lion.png" alt="Leoport lion logo" loading="lazy">
<label for="name">Name</label><input id="name" type="text">
<script defer src="app.js"><\/script>
<script>
const el = document.getElementById('name');
const apiKey = process.env.API_KEY;
function greet(name) {
  const p = document.createElement('p');
  p.textContent = 'Hello ' + name;
  document.body.appendChild(p);
}
</script>
</body></html>`;
$('#sampleBad').onclick = () => { $('#lang').value='app.js'; $('#code').value = BAD; setMode('paste'); run(); };
const CVE_SAMPLE = JSON.stringify({ name: 'my-vibe-app', version: '1.0.0',
  dependencies: { lodash: '^4.17.20', express: '^4.17.1' },
  scripts: { test: 'node test.js' } }, null, 2);
const cveBtn = $('#sampleCve');
if (cveBtn) cveBtn.onclick = () => { $('#lang').value='package.json'; $('#code').value = CVE_SAMPLE; setMode('paste'); run(); };
$('#sampleClean').onclick = () => { $('#lang').value='index.html'; $('#code').value = CLEAN; setMode('paste'); run(); };
function setMode(m){ document.querySelector(`[data-tab="${m}"]`).click(); }

/* file upload incl. zip via built-in DecompressionStream */
$('#fileInput').onchange = async e => {
  uploadedFiles = [];
  for (const file of e.target.files) {
    if (/\.zip$/i.test(file.name)) uploadedFiles.push(...await unzipText(await file.arrayBuffer()));
    else uploadedFiles.push({ name: file.name, content: await file.text() });
  }
  $('#fileList').textContent = uploadedFiles.length + ' file(s) ready: ' +
    uploadedFiles.slice(0, 12).map(f => f.name).join(', ') + (uploadedFiles.length > 12 ? '…' : '');
};
async function unzipText(buf) {
  const dv = new DataView(buf), out = [];
  // find End of Central Directory
  let eocd = -1;
  for (let i = buf.byteLength - 22; i >= 0; i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('Not a valid zip');
  const count = dv.getUint16(eocd + 10, true); let off = dv.getUint32(eocd + 16, true);
  const dec = new TextDecoder();
  for (let n = 0; n < count && out.length < 80; n++) {
    if (dv.getUint32(off, true) !== 0x02014b50) break;
    const method = dv.getUint16(off + 10, true), size = dv.getUint32(off + 24, true);
    const nameLen = dv.getUint16(off + 28, true), extraLen = dv.getUint16(off + 30, true), commentLen = dv.getUint16(off + 32, true);
    const localOff = dv.getUint32(off + 42, true);
    const name = dec.decode(new Uint8Array(buf, off + 46, nameLen));
    off += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/') || size > 300000 || /node_modules|\.(png|jpe?g|gif|webp|ico|woff2?|mp4|pdf)$/i.test(name)) continue;
    const lNameLen = dv.getUint16(localOff + 26, true), lExtraLen = dv.getUint16(localOff + 28, true);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const compSize = dv.getUint32(localOff + 18, true);
    const data = new Uint8Array(buf, dataStart, compSize);
    try {
      let bytes;
      if (method === 0) bytes = data;
      else if (method === 8) bytes = new Uint8Array(await new Response(
        new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer());
      else continue;
      out.push({ name, content: dec.decode(bytes) });
    } catch (err) { /* skip unreadable entry */ }
  }
  return out;
}

$('#run').onclick = run;
async function run() {
  const st = $('#status'); st.textContent = '▸ scanning…';
  document.body.classList.add('scanning');
  try {
    let report, auditFiles = null;
    if (mode === 'paste') {
      const code = $('#code').value.trim();
      if (!code) throw new Error('Paste some code first — or tap a sample.');
      lastLabel = 'Pasted ' + $('#lang').value;
      auditFiles = [{ name: $('#lang').value, content: code }];
      report = CodeAudit.analyzeFiles(auditFiles);
    } else if (mode === 'files') {
      if (!uploadedFiles.length) throw new Error('Choose files first.');
      lastLabel = uploadedFiles.length + ' uploaded file(s)';
      auditFiles = uploadedFiles;
      report = CodeAudit.analyzeFiles(uploadedFiles);
    } else if (mode === 'repo') {
      const url = $('#repoUrl').value.trim();
      if (!url) throw new Error('Enter a GitHub repo URL.');
      st.textContent = 'Fetching repo…';
      const r = await fetch('/api/repo?url=' + encodeURIComponent(url));
      const j = await r.json(); if (!r.ok) throw new Error(j.error || 'Repo fetch failed');
      lastLabel = 'GitHub ' + j.repo + ' (' + j.analyzedFiles + ' of ' + j.totalFiles + ' files)';
      auditFiles = j.files;
      report = CodeAudit.analyzeFiles(j.files);
    } else {
      let url = $('#siteUrl').value.trim();
      if (!url) throw new Error('Enter a website URL.');
      if (!/^https?:\/\//.test(url)) url = 'https://' + url;
      st.textContent = 'Probing site (headers only, nothing attacked)…';
      const r = await fetch('/api/probe?url=' + encodeURIComponent(url));
      const j = await r.json(); if (!r.ok) throw new Error(j.error || 'Probe failed');
      lastLabel = 'Live site ' + j.finalUrl;
      report = CodeAudit.buildReport(CodeAudit.analyzeProbe(j), 1, 0);
      report.probe = j;
    }
    // Real CVE check via OSV.dev when a package.json is in the set.
    if (auditFiles) {
      const deps = CodeAudit.extractDependencies(auditFiles);
      if (deps.length) {
        st.textContent = '▸ checking ' + deps.length + ' dependencies against OSV.dev CVE database…';
        try {
          const r = await fetch('/api/osv', { method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ dependencies: deps }) });
          const j = await r.json();
          const extra = CodeAudit.osvFindings(j.results || []);
          if (!j.ok) extra.push({ category: 'security', severity: 'info',
            title: 'OSV CVE check unavailable — dependencies not verified',
            file: 'package.json', line: null, evidence: j.error || '',
            why: 'The CVE database could not be reached, so dependency safety is unknown — not clean.',
            fix: 'Re-run later or run npm audit locally.',
            owasp: 'A06:2021 Vulnerable and Outdated Components' });
          const probe = report.probe;
          report = CodeAudit.buildReport(report.findings.concat(extra), report.fileCount, report.totalBytes);
          report.probe = probe;
          report.osv = { ok: j.ok, checked: j.checked, error: j.error || null,
            vulnerable: (j.results || []).filter(x => x.vulns.length).length,
            vulnCount: (j.results || []).reduce((a, x) => a + x.vulns.length, 0) };
        } catch (e) {
          report.osv = { ok: false, checked: deps.length, error: String(e.message || e), vulnerable: 0, vulnCount: 0 };
        }
      }
    }
    lastReport = report;
    render(report);
    saveHistory(report);
    st.textContent = '▸ scan complete.';
  } catch (e) { st.textContent = '⚠ ' + e.message; }
  finally { document.body.classList.remove('scanning'); }
}

const VIBE = [
  [/secret|credential|api key|token|password/i, 'AI assistants love pasting example keys straight into code. If this key is real, treat it as public now: rotate it, then store the new one in environment variables.'],
  [/innerHTML|XSS|raw HTML/i, 'AI-generated code often uses innerHTML because it is the shortest path. Shortest is not safest — anything a visitor types can become script in other visitors\' browsers.'],
  [/SQL/i, 'AI code frequently glues strings into queries. Always ask your AI for parameterized queries explicitly — it rarely volunteers them.'],
  [/eval|Function\(\)/i, 'AI sometimes reaches for eval to "make it flexible". That flexibility is exactly what an attacker needs. Ask for a lookup table instead.'],
  [/auth|login|rate limit/i, 'AI builds the happy path first: login that works, not login that resists guessing. Protection has to be asked for by name.'],
  [/CORS/i, 'Wildcard CORS is a common AI shortcut to make errors go away. It also makes your API callable from any site on Earth.'],
  [/upload/i, 'AI upload code usually accepts any file, any size. Put a fence on type and size before launch.'],
  [/header|CSP|HSTS|frame/i, 'AI rarely adds security headers unless asked. They are free armor — one config block.'],
  [/http:\/\//i, 'AI copies old http:// examples from training data. Everything should be https:// in 2026.'],
  [/localStorage/i, 'AI stores tokens in localStorage because it is easy. Easy for you = easy for an XSS bug to steal.'],
  [/Known vulnerability|OSV|CVE/i, 'AI pins whatever version it remembers from training — often years old with published CVEs. Always ask for current versions, then let OSV/npm audit verify.'],
  [/Taint flow/i, 'This is the exact path an attacker walks: type something evil, watch it land in a dangerous sink. AI code rarely sanitizes unless you demand it by name.'],
  [/Next\.js|server action/i, 'AI builds the route/action and forgets the auth check because the happy path works without it. Every server entry point needs its own lock.'],
  [/Supabase|Firebase|service-role|Row Level/i, 'AI wires up the database fast and leaves rules/RLS for "later". Later is when the breach happens — rules first, features second.'],
  [/helmet|rate limit/i, 'Protective middleware is invisible in demos, so AI skips it. Ask for helmet + rate limiting explicitly on every backend.']
];
function vibeNote(f) { for (const [re, note] of VIBE) if (re.test(f.title)) return note; return ''; }
function fixPrompt(f) {
  return 'Fix this issue in my code and show me the corrected code only, with a one-line explanation:\n' +
    'Issue: ' + f.title + (f.file ? '\nFile: ' + f.file + (f.line ? ' line ' + f.line : '') : '') +
    (f.evidence ? '\nCurrent code: ' + f.evidence : '') +
    (f.owasp ? '\nOWASP Top 10: ' + f.owasp : '') +
    (f.taint ? '\nTaint path: ' + f.evidence : '') +
    '\nRequired fix: ' + f.fix +
    '\nRules: keep the same behavior for honest users, validate all input server-side, never hardcode secrets (use environment variables), and do not weaken any existing security check.';
}

function esc(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function scoreCard(label, s, g) {
  const color = s >= 85 ? 'var(--grn)' : s >= 70 ? 'var(--yel)' : s >= 55 ? 'var(--org)' : 'var(--red)';
  return `<div class="score"><div class="ring" style="--p:${s};--c:${color}"><span class="g" style="color:${color}">${g}</span></div>
    <div class="n">${label}<br><strong>${s}</strong>/100</div></div>`;
}
function render(r) {
  $('#results').classList.remove('hidden');
  const s = r.scores;
  $('#scores').innerHTML =
    scoreCard('Overall', s.overall, s.grades.overall) +
    scoreCard('🛡 Security', s.security.score, s.grades.security) +
    scoreCard('🧹 Code quality', s.quality.score, s.grades.quality) +
    scoreCard('⚙ Functionality', s.functionality.score, s.grades.functionality);
  $('#verdict').textContent = 'Senior-dev verdict: ' + r.verdict;
  const counts = {};
  r.findings.forEach(f => counts[f.severity] = (counts[f.severity] || 0) + 1);
  $('#meta').textContent = lastLabel + ' · ' + r.findings.length + ' finding(s): ' +
    ['critical','high','medium','low','info'].filter(k => counts[k]).map(k => counts[k] + ' ' + k).join(', ') +
    (r.probe ? ' · HTTP ' + r.probe.status + ' in ' + r.probe.responseMs + ' ms' : '') +
    (r.osv ? ' · OSV.dev: ' + (r.osv.ok
      ? r.osv.checked + ' dependencies checked, ' + r.osv.vulnCount + ' known vulnerabilities'
      : 'CVE check unavailable (labeled in findings)') : '');
  const groups = { critical: '🔴 Critical — fix before anyone sees this', high: '🟠 High — fix before launch',
    medium: '🟡 Medium — fix this sprint', low: '🔵 Low — polish', info: '🟢 Notes' };
  let html = '';
  const owaspEntries = Object.entries(r.owasp || {}).sort((a, b) => b[1] - a[1]);
  if (owaspEntries.length) {
    html += '<div class="owasp"><h3>🗂 OWASP Top 10 mapping</h3><div class="chips">' +
      owaspEntries.map(([k, v]) => `<span class="chip">${esc(k)} <strong>×${v}</strong></span>`).join('') +
      '</div><p class="mut">Every security finding below is tagged with its OWASP Top 10 (2021) category — the same map auditors and compliance checklists use.</p></div>';
  }
  if (!r.findings.length) html = '<p class="why">✅ No findings. Clean code — a senior dev would approve this. Keep it that way: re-audit after big changes.</p>';
  for (const sev of ['critical','high','medium','low','info']) {
    const list = r.findings.filter(f => f.severity === sev);
    if (!list.length) continue;
    html += `<h3>${groups[sev]} (${list.length})</h3>`;
    list.forEach((f, i) => {
      const vibe = vibeNote(f);
      html += `<div class="finding ${f.severity}">
        <span class="sev">${f.severity}</span> <strong>${esc(f.title)}</strong>
        <div class="loc">${esc(f.file)}${f.line ? ':' + f.line : ''} · ${esc(f.category)}${f.owasp && f.category === 'security' ? ' · <span class="owasp-tag">' + esc(f.owasp) + '</span>' : ''}</div>
        ${f.evidence ? `<div class="ev">${esc(f.evidence)}</div>` : ''}
        <p class="why">${esc(f.why)}</p>
        ${vibe ? `<p class="why">🤖 <strong>Vibe-coder note:</strong> ${esc(vibe)}</p>` : ''}
        <p class="why fix">🔧 Fix: ${esc(f.fix)}</p>
        <button class="ghost no-print" data-fix="${sev}-${i}">📋 Copy fix prompt for my AI</button>
      </div>`;
    });
  }
  // pre-launch checklist derived from findings
  const has = re => r.findings.some(f => re.test(f.title));
  const item = (ok, label) => `<li>${ok ? '✅' : '⬜'} ${label}</li>`;
  html += `<h3>🚀 Pre-launch safety checklist</h3><ul class="why" style="line-height:1.9">
    ${item(!has(/secret|credential|exposed/i), 'No secrets/keys in code (env vars only, rotated if exposed)')}
    ${item(!has(/XSS|innerHTML|eval/i), 'No XSS sinks (textContent / sanitized HTML)')}
    ${item(!has(/SQL|injection/i), 'Database queries parameterized, input validated server-side')}
    ${item(!has(/auth|login|rate/i), 'Auth checked on every protected route + login rate-limited')}
    ${item(!has(/CORS/i), 'CORS allowlisted to your own domains')}
    ${item(!has(/header|CSP|HSTS/i), 'Security headers on (CSP, HSTS, frame, nosniff)')}
    ${item(!has(/http:\/\//i), 'HTTPS everywhere, no mixed content')}
    ${item(!has(/upload/i), 'File uploads fenced (type + size limits)')}
    ${item(!has(/Known vulnerability|OSV/i), 'Dependencies CVE-clean (OSV.dev / npm audit) and current')}
    ${item(!has(/Taint flow/i), 'No taint flows: user input sanitized before every sink')}
    ${item(!has(/Next\.js|server action|serverless|open.*rule|service-role|Row Level/i), 'Framework locks on: API/action auth, DB rules/RLS, no client secrets')}
    ${item(!has(/syntax|invalid|viewport|title/i), 'Page loads clean: title, mobile viewport, no syntax errors')}
    <li>⬜ Backups on, and you have restored one at least once</li>
    <li>⬜ Error monitoring + a way users can report problems</li>
  </ul>`;
  $('#findings').innerHTML = html;
  document.querySelectorAll('[data-fix]').forEach(btn => btn.onclick = async () => {
    const [sev, i] = btn.dataset.fix.split('-');
    const f = r.findings.filter(x => x.severity === sev)[+i];
    await navigator.clipboard.writeText(fixPrompt(f));
    btn.textContent = '✅ Copied — paste into your AI';
    setTimeout(() => btn.textContent = '📋 Copy fix prompt for my AI', 2500);
  });
  renderCi(r);
  $('#results').scrollIntoView({ behavior: 'smooth' });
}
function renderCi(r) {
  const box = $('#ciBox'); if (!box) return;
  const repoInput = ($('#repoUrl') || {}).value || '';
  const m = /github\.com\/([\w.-]+\/[\w.-]+)/.exec(repoInput);
  const repo = m ? m[1].replace(/\.git$/, '') : 'owner/repo';
  const yaml = CodeAudit.ciYaml();
  const badge = CodeAudit.badgeMarkdown(repo);
  const staticBadge = '[![Code Shield](https://leoport-code-audit.vercel.app/api/badge?score=' +
    r.scores.overall + '&grade=' + r.scores.grades.overall + ')](https://leoport-code-audit.vercel.app/)';
  box.innerHTML = `<h3>🤖 Put Code Shield in CI + README badge</h3>
    <p class="mut">GitHub Action: every push/PR gets scanned; the build fails on critical/high findings or a score under 70.
    Save as <code>.github/workflows/code-shield.yml</code> in your repo.</p>
    <div class="ev" id="ciYaml">${esc(yaml)}</div>
    <div class="row no-print"><button class="ghost" id="copyCi">📋 Copy GitHub Action YAML</button></div>
    <p class="mut" style="margin-top:14px">Live README badge (re-scans the public repo, cached 1h):</p>
    <div class="ev">${esc(badge)}</div>
    <p class="mut">Static badge from this scan (${r.scores.grades.overall} · ${r.scores.overall}/100):</p>
    <div class="ev">${esc(staticBadge)}</div>
    <div class="row no-print"><button class="ghost" id="copyBadge">📋 Copy badge Markdown</button>
    <img alt="Code Shield badge preview" src="/api/badge?score=${r.scores.overall}&grade=${r.scores.grades.overall}" height="20"></div>`;
  const cc = $('#copyCi'); if (cc) cc.onclick = async () => { await navigator.clipboard.writeText(yaml); cc.textContent = '✅ Copied YAML'; };
  const cb = $('#copyBadge'); if (cb) cb.onclick = async () => { await navigator.clipboard.writeText(badge); cb.textContent = '✅ Copied badge'; };
}

function reportMd(r) {
  const s = r.scores;
  let md = `# Leoport Code Audit — ${lastLabel}\n\n**Overall ${s.grades.overall} (${s.overall}/100)** · Security ${s.grades.security} (${s.security.score}) · Quality ${s.grades.quality} (${s.quality.score}) · Functionality ${s.grades.functionality} (${s.functionality.score})\n\n**Verdict:** ${r.verdict}\n`;
  const ow = Object.entries(r.owasp || {});
  if (ow.length) md += '\n## OWASP Top 10 mapping\n' + ow.map(([k, v]) => '- ' + k + ': ' + v + ' finding(s)').join('\n') + '\n';
  if (r.osv) md += '\nDependencies: OSV.dev checked ' + r.osv.checked + ', ' + (r.osv.ok ? r.osv.vulnCount + ' known vulnerabilities' : 'CVE check unavailable') + '.\n';
  for (const f of r.findings)
    md += `\n## [${f.severity.toUpperCase()}] ${f.title}\n- Where: ${f.file}${f.line ? ':' + f.line : ''} (${f.category})${f.owasp ? '\n- OWASP: ' + f.owasp : ''}\n${f.evidence ? '- Evidence: `' + f.evidence.replace(/`/g, "'") + '`\n' : ''}- Why: ${f.why}\n- Fix: ${f.fix}\n`;
  md += '\n_Static analysis + benign probes only — not a pentest. Only audit what you own or have permission to test._\n';
  return md;
}
$('#printBtn').onclick = () => window.print();
$('#copyMd').onclick = async () => { if (lastReport) { await navigator.clipboard.writeText(reportMd(lastReport)); $('#status').textContent = 'Report copied.'; } };
$('#dlMd').onclick = () => {
  if (!lastReport) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([reportMd(lastReport)], { type: 'text/markdown' }));
  a.download = 'leoport-code-audit.md'; a.click();
};
function saveHistory(r) {
  const h = JSON.parse(localStorage.getItem('auditHistory') || '[]');
  h.unshift({ label: lastLabel, grade: r.scores.grades.overall, score: r.scores.overall,
    findings: r.findings.length, at: new Date().toLocaleString() });
  localStorage.setItem('auditHistory', JSON.stringify(h.slice(0, 12)));
  renderHistory();
}
function renderHistory() {
  const h = JSON.parse(localStorage.getItem('auditHistory') || '[]');
  $('#history').innerHTML = h.length
    ? h.map(x => `<div class="mut">• <strong>${esc(x.grade)} (${x.score})</strong> ${esc(x.label)} — ${x.findings} finding(s), ${esc(x.at)}</div>`).join('')
    : '<span class="mut">No audits yet on this browser.</span>';
}
renderHistory();
