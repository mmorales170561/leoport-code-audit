// Live-URL probe: headers, cookies, exposed-path status. Benign GETs only; never returns file contents.
const dns = require('dns').promises;
function isPrivateIP(ip) {
  if (!ip) return true;
  if (ip.includes(':')) return /^(::1|fe80|fc|fd)/i.test(ip);
  const p = ip.split('.').map(Number);
  return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 169 && p[1] === 254) || p[0] >= 224;
}
async function assertPublic(host) {
  if (/^(localhost|.*\.local|.*\.internal)$/i.test(host)) throw new Error('Private/internal hosts are not probed.');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    if (isPrivateIP(host)) throw new Error('Private IP addresses are not probed.');
    return;
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some(a => isPrivateIP(a.address)))
    throw new Error('Host resolves to a private address; not probed.');
}
async function timedFetch(url, opts = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 9000);
  try { return await fetch(url, { ...opts, signal: ctrl.signal, redirect: 'manual',
    headers: { 'User-Agent': 'LeoportCodeAudit/1.0 (+owner-requested check)', Origin: 'https://leoport-code-audit.vercel.app', ...(opts.headers || {}) } }); }
  finally { clearTimeout(t); }
}
module.exports = async (req, res) => {
  // Intentional: public read-only API (no credentials/cookies), callable from the Muse space/course pages.
  res.setHeader('Access-Control-Allow-Origin', '*');
  try {
    const raw = (req.query && req.query.url) || '';
    let url = new URL(raw);
    if (!/^https?:$/.test(url.protocol)) throw new Error('Only http/https URLs.');
    await assertPublic(url.hostname);

    const redirects = []; let resp, start = Date.now();
    for (let hop = 0; hop < 6; hop++) {
      resp = await timedFetch(url.toString());
      if ([301,302,303,307,308].includes(resp.status) && resp.headers.get('location')) {
        const next = new URL(resp.headers.get('location'), url);
        await assertPublic(next.hostname);
        redirects.push(url.toString() + ' → ' + resp.status);
        url = next; continue;
      }
      break;
    }
    const responseMs = Date.now() - start;
    const headers = {}; resp.headers.forEach((v, k) => { headers[k] = v; });
    const cookies = typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
    let html = null;
    const ct = headers['content-type'] || '';
    if (ct.includes('text/html')) {
      const text = (await resp.text()).slice(0, 400000);
      html = {
        title: (/<title>([^<]*)<\/title>/i.exec(text) || [])[1] || '',
        viewport: /<meta[^>]*name=["']viewport/i.test(text),
        description: /<meta[^>]*name=["']description/i.test(text),
        forms: (text.match(/<form\b/gi) || []).length,
        mixedContent: url.protocol === 'https:' && /(?:src|href)\s*=\s*["']http:\/\//i.test(text)
      };
    } else { try { await resp.body.cancel(); } catch (e) {} }

    const paths = ['/.env', '/.git/config', '/config.json', '/wp-config.php.bak', '/backup.zip', '/.DS_Store'];
    const exposed = [];
    for (const p of paths) {
      try {
        const r = await timedFetch(new URL(p, url).toString(), { method: 'GET' });
        exposed.push({ path: p, status: r.status, contentType: r.headers.get('content-type') || '' });
        try { await r.body.cancel(); } catch (e) {}
      } catch (e) { exposed.push({ path: p, status: 0 }); }
    }
    res.status(200).json({ url: raw, finalUrl: url.toString(), status: resp.status,
      redirects, headers, cookies, html, exposed, responseMs });
  } catch (e) {
    res.status(400).json({ error: String(e.message || e) });
  }
};
