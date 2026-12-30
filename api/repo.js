// Fetch a public GitHub repo's text files (capped) for client-side analysis.
module.exports = async (req, res) => {
  // Intentional: public read-only API (no credentials/cookies), callable from the Muse space/course pages.
  res.setHeader('Access-Control-Allow-Origin', '*');
  try {
    const raw = (req.query && req.query.url) || '';
    const m = /github\.com\/([\w.-]+)\/([\w.-]+)/.exec(raw) || /^([\w.-]+)\/([\w.-]+)$/.exec(raw.trim());
    if (!m) throw new Error('Enter a public GitHub repo URL like https://github.com/owner/repo');
    const owner = m[1], repo = m[2].replace(/\.git$/, '');
    const H = { 'User-Agent': 'LeoportCodeAudit/1.0', Accept: 'application/vnd.github+json' };
    const metaR = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers: H });
    if (!metaR.ok) throw new Error('GitHub repo not found or not public (HTTP ' + metaR.status + ').');
    const meta = await metaR.json();
    const branch = meta.default_branch || 'main';
    const treeR = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/${branch}?recursive=1`, { headers: H });
    if (!treeR.ok) throw new Error('Could not list repo files (HTTP ' + treeR.status + ').');
    const tree = await treeR.json();
    const TEXT = /\.(js|jsx|ts|tsx|mjs|cjs|html?|css|py|json|md|yml|yaml|toml|env|txt|php|rb|go|java|c|cpp|sh|sql)$/i;
    let blobs = (tree.tree || []).filter(t => t.type === 'blob' && t.size < 200000 &&
      (TEXT.test(t.path) || /(^|\/)\.env/.test(t.path) || /package\.json$/.test(t.path)) &&
      !/(node_modules|dist|build|vendor|\.min\.)/.test(t.path));
    const prio = p => /package\.json$|\.env/.test(p) ? 0 : /\.(js|ts|py|php)$/.test(p) ? 1 : /\.html?$/.test(p) ? 2 : 3;
    blobs.sort((a, b) => prio(a.path) - prio(b.path) || a.size - b.size);
    const picked = blobs.slice(0, 60);
    const files = [];
    for (const b of picked) {
      const r = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${b.path.split('/').map(encodeURIComponent).join('/')}`, { headers: H });
      if (r.ok) files.push({ name: b.path, content: (await r.text()).slice(0, 200000) });
    }
    res.status(200).json({ repo: `${owner}/${repo}`, branch, totalFiles: (tree.tree || []).length,
      analyzedFiles: files.length, truncated: blobs.length > picked.length, files });
  } catch (e) { res.status(400).json({ error: String(e.message || e) }); }
};
