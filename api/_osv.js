// Real dependency vulnerability checks via OSV.dev (free public API, no key).
// https://google.github.io/osv.dev/api/ — querybatch + vuln details.
const cache = new Map(); // name@version -> {at, vulns}
const TTL = 6 * 60 * 60 * 1000;

async function timedFetch(url, opts = {}, ms = 15000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal,
      headers: { 'User-Agent': 'LeoportCodeShield/2.0 (+https://leoport-code-audit.vercel.app/)',
        'Content-Type': 'application/json', ...(opts.headers || {}) } });
  } finally { clearTimeout(t); }
}

function cleanDeps(deps) {
  const out = [], seen = new Set();
  for (const d of (deps || []).slice(0, 200)) {
    const name = String(d.name || '').trim();
    const m = /(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/.exec(String(d.version || d.range || ''));
    if (!/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(name) || !m) continue;
    const key = name + '@' + m[1];
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name, version: m[1], range: d.range || m[1], file: d.file || 'package.json', dev: !!d.dev });
  }
  return out;
}

function parseVuln(v, pkgName) {
  const db = v.database_specific || {};
  let severity = db.severity || null;
  if (!severity && Array.isArray(v.severity)) {
    // CVSS vector present but no label — leave null; UI treats as medium.
    severity = null;
  }
  let fixed = null;
  for (const aff of (v.affected || [])) {
    if (aff.package && aff.package.name && aff.package.name !== pkgName) continue;
    for (const range of (aff.ranges || [])) {
      for (const ev of (range.events || [])) if (ev.fixed) fixed = ev.fixed;
    }
    if (fixed) break;
  }
  return {
    id: v.id,
    aliases: v.aliases || [],
    summary: (v.summary || v.details || '').replace(/\s+/g, ' ').slice(0, 300),
    severity: severity ? String(severity).toUpperCase() : null,
    fixed,
    published: v.published || null,
    modified: v.modified || null
  };
}

async function queryOsv(rawDeps) {
  const deps = cleanDeps(rawDeps);
  if (!deps.length) return { ok: true, checked: 0, results: [], source: 'OSV.dev' };
  const now = Date.now();
  const results = deps.map(d => ({ ...d, vulns: [] }));
  const toQuery = [];
  results.forEach((r, i) => {
    const hit = cache.get(r.name + '@' + r.version);
    if (hit && now - hit.at < TTL) r.vulns = hit.vulns;
    else toQuery.push(i);
  });
  if (!toQuery.length) return { ok: true, checked: deps.length, cached: true, results, source: 'OSV.dev' };

  try {
    const queries = toQuery.map(i => ({
      package: { name: results[i].name, ecosystem: 'npm' },
      version: results[i].version
    }));
    let r;
    try {
      r = await timedFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST', body: JSON.stringify({ queries })
      });
    } catch (e) { // one retry — OSV occasionally stalls on first hit
      r = await timedFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST', body: JSON.stringify({ queries })
      });
    }
    if (!r.ok) throw new Error('OSV.dev returned HTTP ' + r.status);
    const j = await r.json();
    const batch = j.results || [];

    // Collect unique vuln IDs (cap detail fetches), then fetch details in parallel batches.
    const ids = new Set();
    batch.forEach(b => (b.vulns || []).forEach(v => { if (ids.size < 60) ids.add(v.id); }));
    const details = {};
    const idList = [...ids];
    for (let k = 0; k < idList.length; k += 10) {
      await Promise.all(idList.slice(k, k + 10).map(async id => {
        try {
          const dr = await timedFetch('https://api.osv.dev/v1/vulns/' + encodeURIComponent(id), { method: 'GET' });
          if (dr.ok) details[id] = await dr.json();
        } catch (e) { /* detail is best-effort; id alone still reports */ }
      }));
    }

    toQuery.forEach((idx, qi) => {
      const vulns = ((batch[qi] || {}).vulns || []).map(v =>
        details[v.id] ? parseVuln(details[v.id], results[idx].name)
                      : { id: v.id, aliases: [], summary: '', severity: null, fixed: null });
      results[idx].vulns = vulns;
      cache.set(results[idx].name + '@' + results[idx].version, { at: now, vulns });
    });
    return { ok: true, checked: deps.length, results, source: 'OSV.dev' };
  } catch (e) {
    // Graceful, labeled failure — never silently pretend deps are clean.
    return { ok: false, checked: deps.length, results,
      error: 'OSV.dev CVE check unavailable (' + String(e.message || e) + ') — dependencies were NOT verified against the CVE database.',
      source: 'OSV.dev' };
  }
}

module.exports = { queryOsv, cleanDeps, parseVuln };
