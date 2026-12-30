// POST {files:[{name,content}]} -> full Code Shield report JSON (static + taint + framework + OSV CVEs).
// This is what the generated GitHub Action calls.
const A = require('../public/analyzer.js');
const { queryOsv } = require('./_osv');
module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method === 'GET') return res.status(200).json({
    ok: true, usage: 'POST {files:[{name,content}]} (max 60 files, 200KB each). Returns scores, verdict, findings (with OWASP Top 10 mapping), and OSV dependency CVEs.',
    ci: 'See the CI/badge section at https://leoport-code-audit.vercel.app/' });
  try {
    let body = req.body;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
    let files = (body && body.files) || [];
    if (!Array.isArray(files) || !files.length)
      return res.status(400).json({ error: 'Send {files:[{name,content}]}.' });
    let total = 0;
    files = files.slice(0, 60).map(f => {
      const content = String(f.content || '').slice(0, 200000);
      total += content.length;
      return { name: String(f.name || 'file.js').slice(0, 200), content };
    });
    if (total > 3000000) return res.status(413).json({ error: 'Payload too large (3MB cap).' });

    let report = A.analyzeFiles(files);
    const deps = A.extractDependencies(files);
    let osv = { ok: true, checked: 0, results: [] };
    if (deps.length) {
      osv = await queryOsv(deps);
      const extra = A.osvFindings(osv.results);
      if (!osv.ok) extra.push({ category: 'security', severity: 'info',
        title: 'OSV CVE check unavailable — dependencies not verified',
        file: 'package.json', line: null, evidence: osv.error,
        why: 'The CVE database could not be reached, so dependency safety is unknown — not clean.',
        fix: 'Re-run later or run npm audit locally.', owasp: 'A06:2021 Vulnerable and Outdated Components' });
      if (extra.length) {
        const merged = A.buildReport(report.findings.concat(extra), report.fileCount, report.totalBytes);
        merged.osv = { ok: osv.ok, checked: osv.checked, error: osv.error || null,
          vulnerable: osv.results.filter(r => r.vulns.length).length };
        report = merged;
      } else {
        report.osv = { ok: osv.ok, checked: osv.checked, error: osv.error || null, vulnerable: 0 };
      }
    }
    res.status(200).json(report);
  } catch (e) { res.status(400).json({ error: String(e.message || e) }); }
};
