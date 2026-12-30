// POST {dependencies:[{name,version}]} or {packages:[...]} or {dependencies:{name:range}}
// GET  ?deps=lodash@4.17.20,express@4.17.1
const { queryOsv } = require('./_osv');
module.exports = async (req, res) => {
  // Intentional: public read-only API (no credentials/cookies).
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  try {
    let deps = [];
    if (req.method === 'GET') {
      deps = String((req.query && req.query.deps) || '').split(',').filter(Boolean).map(s => {
        const i = s.lastIndexOf('@');
        return i > 0 ? { name: s.slice(0, i), version: s.slice(i + 1) } : { name: s, version: '' };
      });
    } else {
      let body = req.body;
      if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
      body = body || {};
      if (Array.isArray(body.dependencies)) deps = body.dependencies;
      else if (Array.isArray(body.packages)) deps = body.packages;
      else if (body.dependencies && typeof body.dependencies === 'object')
        deps = Object.entries(body.dependencies).map(([name, version]) => ({ name, version }));
    }
    if (!deps.length) return res.status(400).json({ error: 'Send dependencies: [{name, version}] (POST) or ?deps=name@version,... (GET).' });
    const out = await queryOsv(deps);
    res.setHeader('Cache-Control', 'public, s-maxage=3600, stale-while-revalidate=86400');
    res.status(200).json(out);
  } catch (e) {
    res.status(200).json({ ok: false, checked: 0, results: [],
      error: 'OSV.dev CVE check unavailable (' + String(e.message || e) + ') — dependencies were NOT verified.',
      source: 'OSV.dev' });
  }
};
