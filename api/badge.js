// GET /api/badge?repo=owner/repo  -> live SVG score badge (static analysis of public repo)
// GET /api/badge?score=92&grade=A -> static badge
const A = require('../public/analyzer.js');
function esc(s) { return String(s).replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' }[c])); }
function svg(label, value, color) {
  const lw = 6 + label.length * 6.5, vw = 10 + value.length * 6.5, w = Math.round(lw + vw);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">
<title>${esc(label)}: ${esc(value)}</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#0b1220"/><rect x="${lw}" width="${vw}" height="20" fill="${color}"/>
<rect width="${w}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${lw / 2}" y="14">🛡 ${esc(label)}</text><text x="${lw + vw / 2}" y="14" font-weight="bold">${esc(value)}</text></g></svg>`;
}
const COLORS = { A: '#2ed573', B: '#7ed957', C: '#ffd166', D: '#ff8c42', F: '#ff5470' };
async function repoScore(repo) {
  const H = { 'User-Agent': 'LeoportCodeShield/2.0', Accept: 'application/vnd.github+json' };
  const metaR = await fetch(`https://api.github.com/repos/${repo}`, { headers: H });
  if (!metaR.ok) throw new Error('repo');
  const meta = await metaR.json();
  const branch = meta.default_branch || 'main';
  const treeR = await fetch(`https://api.github.com/repos/${repo}/git/trees/${branch}?recursive=1`, { headers: H });
  if (!treeR.ok) throw new Error('tree');
  const tree = await treeR.json();
  const TEXT = /\.(js|jsx|ts|tsx|mjs|cjs|html?|css|py|json|yml|yaml)$/i;
  let blobs = (tree.tree || []).filter(t => t.type === 'blob' && t.size < 200000 &&
    (TEXT.test(t.path) || /package\.json$/.test(t.path)) &&
    !/(node_modules|dist|build|vendor|\.min\.)/.test(t.path));
  blobs.sort((a, b) => a.size - b.size);
  const files = [];
  for (const b of blobs.slice(0, 40)) {
    const r = await fetch(`https://raw.githubusercontent.com/${repo}/${branch}/${b.path.split('/').map(encodeURIComponent).join('/')}`, { headers: H });
    if (r.ok) files.push({ name: b.path, content: (await r.text()).slice(0, 200000) });
  }
  if (!files.length) throw new Error('empty');
  const report = A.analyzeFiles(files);
  return { grade: report.scores.grades.overall, score: report.scores.overall };
}
module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('Cache-Control', 'public, s-maxage=3600, stale-while-revalidate=86400');
  const q = req.query || {};
  const label = String(q.label || 'Code Shield').slice(0, 24);
  try {
    if (q.repo && /^[\w.-]+\/[\w.-]+$/.test(String(q.repo))) {
      const { grade, score } = await repoScore(String(q.repo));
      return res.status(200).send(svg(label, grade + ' · ' + score + '/100', COLORS[grade] || '#93a4bd'));
    }
    const score = Math.max(0, Math.min(100, parseInt(q.score, 10) || 0));
    const grade = /^[A-F]$/.test(String(q.grade || '')) ? String(q.grade)
      : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
    return res.status(200).send(svg(label, grade + ' · ' + score + '/100', COLORS[grade]));
  } catch (e) {
    return res.status(200).send(svg(label, 'unknown', '#93a4bd'));
  }
};
