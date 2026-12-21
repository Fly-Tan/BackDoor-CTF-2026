const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { sanitizeForm } = require('./lib/sanitize');

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

const FLAG = process.env.FLAG || (fs.existsSync(path.join(__dirname,'../flag.txt')) ? fs.readFileSync(path.join(__dirname,'../flag.txt'),'utf8').trim() : 'flag{placeholder}');
const MOD = process.env.MOD_TOKEN || crypto.randomBytes(24).toString('hex');
if (!process.env.MOD_TOKEN) {
  console.warn('[FormForge] MOD_TOKEN not set — generated an ephemeral random token. ' +
               'Set MOD_TOKEN (shared with the bot) for a multi-process deploy.');
}

const CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; base-uri 'none'; frame-src 'none'; child-src 'none'";
const forms = new Map();
const queue = [];

function isModerator(req) {
  const m = /(?:^|;\s*)ff_mod=([^;]*)/.exec(req.headers.cookie || '');
  if (!m) return false;
  let val;
  try { val = decodeURIComponent(m[1]); } catch (_) { val = m[1]; }
  const a = Buffer.from(val), b = Buffer.from(MOD);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

app.get('/static/js/telemetry.js', (req, res) => {
  const page = String(req.query.page || '').replace(/"/g, '\\"');
  res.type('application/javascript').send(
`var __page="${page}";
(function(){
  window.addEventListener('error', function(e){
    try { navigator.sendBeacon('/api/telemetry', JSON.stringify({page:__page, msg:e.message})); } catch(_){}
  });
})();`);
});

app.get('/static/js/widget.js', (req, res) => {
  const label = JSON.stringify(String(req.query.label || 'Untitled')).replace(/</g, '\\u003c');
  res.type('application/javascript').send(
`var __label=${label};
(function(){
  var t = document.querySelector('.brand .name');
  if (t && __label) t.setAttribute('title', __label);
})();`);
});

app.use('/static', express.static(path.join(__dirname, 'static')));
app.get('/', (req,res) => res.sendFile(path.join(__dirname,'views','home.html')));

const NAV_ICON = {
  '/': '<path d="M4 20h4L18 10l-4-4L4 16z"/><path d="M14 6l4 4"/>',
  '/templates': '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  '/docs': '<path d="M5 4a2 2 0 0 1 2-2h11v20H7a2 2 0 0 1-2-2z"/><path d="M9 2v20"/>',
  '/changelog': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'
};
const NAV = [['/','Compose','c-cyan',''],['/templates','Templates','c-lime','<span class="count">6</span>'],['/docs','Docs','c-amber',''],['/changelog','Changelog','c-mag','']];

function sidebar(active){
  const items = NAV.map(([href,label,tone,extra]) =>
    `<a href="${href}" class="navi${href===active?' is-active':''}"><span class="ic ${tone}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${NAV_ICON[href]}</svg></span>${label}${extra}</a>`
  ).join('');
  return `<aside class="side">
<div class="brand"><span class="mark"></span><span class="name">Form<b>Forge</b></span></div>
<div><div class="navlbl">Workspace</div><nav class="nav">${items}</nav></div>
<div class="side-foot">
<div class="promo"><h4>Pro review</h4><p>Priority moderation and audit logs for your whole team.</p><button type="button">Upgrade workspace</button></div>
<div class="me"><span class="av">FF</span><div><div class="nm">Form Studio</div><div class="em">studio@formforge.dev</div></div></div>
</div></aside>`;
}

const FONTS = `<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">`;

function shell(title, active, body){
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FormForge — ${title}</title>${FONTS}<link rel="stylesheet" href="/static/css/app.css"></head><body>
<div class="app">${sidebar(active)}<main class="main">${body}</main></div>
</body></html>`;
}

app.get('/templates', (req,res) => res.type('html').send(shell('Templates','/templates',
`<div class="ff-head"><div><div class="ff-crumb">Workspace</div><h1>Templates</h1><p>Start a new form from a prebuilt layout.</p></div></div>
<div class="templates">
<div class="tmpl"><h3>Contact form</h3><p>Name and email fields with a heading.</p></div>
<div class="tmpl"><h3>Feedback</h3><p>A single short response field.</p></div>
<div class="tmpl"><h3>Bug report</h3><p>Summary plus where it happened.</p></div>
<div class="tmpl"><h3>RSVP</h3><p>Attendance and guest count.</p></div>
<div class="tmpl"><h3>Survey</h3><p>A short multi-question layout.</p></div>
<div class="tmpl"><h3>Sign-up</h3><p>Email capture with a call to action.</p></div>
</div>`)));

app.get('/docs', (req,res) => res.type('html').send(shell('Docs','/docs',
`<div class="ff-head"><div><div class="ff-crumb">Help</div><h1>Documentation</h1><p>How FormForge renders and reviews submissions.</p></div></div>
<section class="card"><div class="card-head"><h2>Security model</h2></div><div class="card-body">
<p><b>Preview isolation.</b> Untrusted markup is rendered inside a sandboxed <code>&lt;iframe&gt;</code> nested in a shadow root, isolated from the application document.</p>
<p><b>Content-Security-Policy.</b> Preview pages are served under <code>default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-src 'none'</code>. No inline script and no external origins are permitted.</p>
<p><b>Sanitization.</b> Markup is filtered to an allowlist of formatting and form tags; attributes are stripped.</p>
<p><b>Moderator review.</b> Reported submissions are opened by a moderator in an isolated review browser.</p>
</div></section>`)));

app.get('/changelog', (req,res) => res.type('html').send(shell('Changelog','/changelog',
`<div class="ff-head"><div><div class="ff-crumb">Releases</div><h1>Changelog</h1></div></div>
<section class="card"><div class="card-body">
<p><b>v1.4.2</b> — Preview theming and minor fixes.</p>
<p><b>v1.4.0</b> — Previews now render inside a shadow-root sandbox for stronger isolation.</p>
<p><b>v1.3.0</b> — Hardened Content-Security-Policy; <code>frame-src</code> and <code>child-src</code> set to <code>'none'</code>.</p>
<p><b>v1.2.0</b> — Replaced the legacy <code>srcdoc</code> preview renderer.</p>
<p><b>v1.1.0</b> — Added the moderator review queue.</p>
</div></section>`)));

app.post('/api/forms', (req,res) => {
  const id = crypto.randomBytes(6).toString('hex');
  forms.set(id, sanitizeForm(req.body.markup));
  res.json({ id, url: `/forms/${id}` });
});

app.get('/forms/:id', (req,res) => {
  const T = forms.get(req.params.id);
  if (T === undefined) return res.status(404).send('not found');
  const data = JSON.stringify(T).replace(/</g, '\\u003c');
  res.set('Content-Security-Policy', CSP).type('html').send(
`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FormForge — Preview</title><link rel="stylesheet" href="/static/css/app.css"></head><body>
<div class="app">${sidebar('')}
<main class="main"><div class="preview-shell">
<div class="top">
<div><div class="ff-crumb">Workspace / Forms / ${req.params.id}</div><h1>Form preview</h1></div>
<div class="right"><span class="status"><span class="dot"></span>Queued for review</span>
<span class="pill"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>Strict CSP</span>
<span class="av-top">FF</span></div>
</div>
<section class="card"><div class="card-head"><h2><span class="led c2"></span>Rendered form</h2><span class="badge brand">Awaiting moderator review</span></div>
<div class="card-body"><div id="preview"></div></div></section>
<div class="note"><span class="i">&#9432;</span><span>This submission is queued for moderation. A moderator opens it in an isolated review browser.</span></div>
</div></main></div>
<script type="application/json" id="form-data">${data}</script>
<script src="/static/js/preview.js"></script>
<script src="/static/js/widget.js?label=Preview"></script>
<script src="/static/js/telemetry.js?page=/forms/${req.params.id}"></script>
</body></html>`);
});

app.post('/forms/:id/report', (req,res) => { if(forms.has(req.params.id)) queue.push(req.params.id); res.json({ ok:true }); });
app.get('/api/queue', (req,res) => { if(!isModerator(req)) return res.status(403).json({ error:'moderators only' }); res.json(queue); });
app.post('/api/telemetry', (req,res) => res.json({ ok:true }));

app.get('/moderator/export', (req,res) => {
  if (isModerator(req)) return res.type('text/plain').send(FLAG);
  res.status(403).send('moderators only');
});

module.exports = app;
if (require.main === module) app.listen(process.env.PORT||3000, ()=>console.log('FormForge on', process.env.PORT||3000));
