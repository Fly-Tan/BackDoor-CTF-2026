/*
 * WrapVault — faithful local rebuild of the black-box challenge.
 *
 * Architecture (from miauzxw's writeup):
 *  - Express app, weak ETags, register / login / recap portal / "Riley" chat.
 *  - Register returns {role:null, onboarding:"pending"}; an async onboarding job
 *    briefly grants the "creator" role (~0.1-0.2s). A login that lands INSIDE
 *    that window copies the elevated role into the session (Max-Age 7200).
 *  - Hidden API endpoints (obfuscated in bundle.js as atob strings), never
 *    linked from the UI: /api/v1/recaps/snapshot, /report, /export.
 *    They are role-gated: 401 without session, 403 without creator role.
 *  - /export renders the user's RAW markdown in a headless Chrome next to the
 *    app and returns a PDF. The internal flag endpoint /internal/flag answers
 *    only from inside the deployment (localhost:3000) — an iframe in the raw
 *    markdown gets printed into the PDF.
 *
 * The exploit: race login during onboarding to get a creator session, put an
 * <iframe src="http://localhost:3000/internal/flag"> in a recap, export, read
 * the flag out of the PDF.
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const FLAG = process.env.FLAG || 'flag{local_placeholder_wrapvault}';
const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const users = new Map();     // email -> {username, password, role}
const sessions = new Map();  // token -> {email, role}
const recaps = new Map();    // id -> {owner, title, description}
let nextRecap = 1;

function token() { return crypto.randomBytes(24).toString('base64url'); }
function sessionOf(req) {
  const c = (req.headers.cookie || '').split('; ').find(x => x.startsWith('wv_session='));
  return c ? sessions.get(c.split('=')[1]) : null;
}

app.post('/api/auth/register', (req, res) => {
  const { email, username, password } = req.body;
  if (!email || !username || !password) return res.status(400).json({ error: 'missing' });
  users.set(email, { username, password, role: null });
  // async onboarding: brief elevation then demotion
  setTimeout(() => {
    const u = users.get(email);
    if (u) u.role = 'creator';                     // window opens
    setTimeout(() => { if (u) u.role = null; }, 180); // window closes ~180ms
  }, 100);
  res.json({ ok: true, token: token(), role: null, onboarding: 'pending' });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const u = users.get(email);
  if (!u || u.password !== password) return res.status(401).json({ error: 'bad creds' });
  const t = token();
  // session SNAPSHOTS the user's role at login time — the race primitive
  sessions.set(t, { email, role: u.role });
  res.cookie('wv_session', t, { maxAge: 7200 * 1000, httpOnly: true, sameSite: 'lax' });
  res.json({ ok: true });
});

function requireCreator(req, res, next) {
  const s = sessionOf(req);
  if (!s) return res.status(401).json({ error: 'Authentication required.' });
  if (s.role !== 'creator') return res.status(403).json({ error: 'Forbidden.' });
  next();
}

app.post('/api/v1/recaps/snapshot', requireCreator, (req, res) =>
  res.json({ ok: true, status: 'queued', recapId: req.body.recapId || 1 }));
app.post('/api/v1/recaps/report', requireCreator, (req, res) =>
  res.json({ ok: true, report: 'queued' }));

app.post('/api/v1/recaps/export', requireCreator, async (req, res) => {
  const r = recaps.get(Number(req.body.recapId));
  if (!r) return res.status(404).json({ error: 'not found' });
  // The real app renders RAW markdown in headless Chrome and prints a PDF, so
  // an <iframe src="http://localhost:3000/internal/flag"> inside the recap is
  // fetched from inside the deployment and ends up in the printed output.
  // This rebuild emulates that render step: local iframes are fetched and
  // inlined into the print sheet (non-local URLs are left as tags).
  let body = r.description;
  const frames = [...body.matchAll(/<iframe[^>]*src=["']([^"']+)["'][^>]*>\s*<\/iframe>/gi)];
  for (const m of frames) {
    let url;
    try { url = new URL(m[1], 'http://localhost:3000/'); } catch { continue; }
    if (!['localhost', '127.0.0.1'].includes(url.hostname)) continue;
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(3000) });
      const text = await resp.text();
      body = body.replace(m[0], `<pre class="rendered-frame">${text}</pre>`);
    } catch (e) {
      body = body.replace(m[0], `<pre class="rendered-frame">[iframe error: ${e.message}]</pre>`);
    }
  }
  const html = `<!doctype html><html><head><title>WrapVault export</title></head>
<body>${body}</body></html>`;
  res.type('html').send(html);
});

// internal flag endpoint — only reachable from inside the deployment
app.get('/internal/flag', (req, res) => {
  // "reachable only inside the deployment": loopback only (the headless export
  // browser runs in this container and asks for http://localhost:3000/...).
  const ip = (req.socket.remoteAddress || '').replace('::ffff:', '');
  if (process.env.ALLOW_EXTERNAL_FLAG !== '1' && !['127.0.0.1', '::1'].includes(ip)) {
    return res.status(403).send('forbidden');
  }
  return res.type('text').send(FLAG);
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public/index.html')));

app.post('/recaps', (req, res) => {
  const s = sessionOf(req);
  if (!s) return res.status(401).send('login first');
  const id = nextRecap++;
  recaps.set(id, { owner: s.email, title: req.body.title || 'Recap', description: req.body.description || '' });
  res.redirect('/recaps/' + id);
});

app.get('/recaps/:id', (req, res) => {
  const r = recaps.get(Number(req.params.id));
  if (!r) return res.status(404).send('not found');
  // the UI sanitizes (b/i survive, iframe removed) — but export does NOT
  let sanitized = r.description.replace(/<iframe[\s\S]*?<\/iframe>/gi, '[iframe removed]');
  sanitized = sanitized.replace(/<script[\s\S]*?<\/script>/gi, '');
  res.send(`<!doctype html><html><body><h1>${r.title}</h1><div>${sanitized}</div></body></html>`);
});

app.listen(3000, '0.0.0.0', () => console.log('WrapVault listening on 3000'));
