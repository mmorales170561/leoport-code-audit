# Leoport Code Shield 🦁🛡
Protective code + security review for vibe coders and real coders. Paste code, upload files/zip,
audit a public GitHub repo, or probe a live site you own. Scorecard (Quality/Security/Functionality),
findings with plain-English explanations, copy-paste AI fix prompts, pre-launch checklist,
Markdown export, localStorage history. Dark cyber theme with Leo the mascot.

## High-end checks
- **Real dependency CVEs (OSV.dev)** — package.json dependencies are checked against the OSV.dev
  vulnerability database (free, no key) via `api/osv.js`: real GHSA/CVE IDs, severity, fixed versions.
  If OSV is unreachable the report labels it instead of pretending deps are clean.
- **Data-flow-lite taint tracking** — user-input sources (`req.query/body/params`, `location.search`,
  form `.value`, localStorage, …) are tracked through variables, including across files, into sinks
  (`innerHTML`, `eval`, SQL strings, shell exec, `document.write`, fetch/SSRF, redirects).
  Findings show the full source → sink path with file:line. Common sanitizers
  (`escapeHtml`, `DOMPurify.sanitize`, `encodeURIComponent`, numeric casts) clear taint.
- **Framework rules** — Next.js API routes/server actions without auth, `NEXT_PUBLIC_`/`VITE_`/
  `REACT_APP_` secret exposure, Express without helmet/rate-limit, React raw HTML,
  Firebase open rules (`if true`) + apiKey-is-an-identifier note, Supabase service-role in client
  code + RLS verification, Vercel env/header exposure.
- **OWASP Top 10 (2021) mapping** — every security finding is tagged; report includes a summary.
- **CI + badge** — generated GitHub Action YAML (`.github/workflows/code-shield.yml`) posts files to
  `api/scan.js` and fails the build on critical/high or score < 70. Live SVG badge:
  `https://leoport-code-audit.vercel.app/api/badge?repo=owner/repo`
  (or static `?score=92&grade=A`).

## API
- `POST /api/scan` `{files:[{name,content}]}` → full report JSON (static + taint + framework + OSV).
- `POST /api/osv` `{dependencies:[{name,version}]}` or `GET /api/osv?deps=lodash@4.17.20`.
- `GET /api/badge?repo=owner/repo` → SVG badge.
- `GET /api/probe?url=…` live-site headers probe. `GET /api/repo?url=…` public repo fetch.

Static analysis + benign header probes + OSV lookup only — not a pentest, no exploitation.
Live: https://leoport-code-audit.vercel.app/
Source: public/ (index with embedded Leo mascot, app.js, analyzer.js), api/ (probe, repo, osv, scan, badge, _osv), test.js (`node test.js`)
