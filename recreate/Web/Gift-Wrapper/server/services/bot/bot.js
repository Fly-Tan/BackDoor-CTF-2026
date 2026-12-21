'use strict';


const fs = require('node:fs');
const http = require('node:http');
const { execFileSync } = require('node:child_process');
const puppeteer = require('puppeteer-core');
const shape = require('./shape');
const makeLimiter = require('./limits');

const CHROME_PATH = process.env.CHROME_PATH ||
  '/opt/cft/chrome/linux-152.0.7977.82/chrome-linux64/chrome';
const VAULT_URL   = process.env.VAULT_URL   || 'http://vault:3000/';
const APP_URL     = process.env.APP_URL     || 'http://cache:8080/';
const PORT        = parseInt(process.env.BOT_PORT    || '1337', 10);
const VISIT_SLEEP_MS = parseInt(process.env.VISIT_SLEEP_MS || '280000', 10);
const FLAG        = process.env.FLAG  || '';
const BOT_SECRET  = process.env.BOT_SECRET || '';
const A_ORIGIN_HOST = process.env.A_ORIGIN_HOST || 'cache:8080';
const PER_TOKEN_BUDGET = parseInt(process.env.PER_TOKEN_BUDGET || '48', 10);
const TOKEN_WINDOW_MS  = parseInt(process.env.TOKEN_WINDOW_MS  || '3600000', 10);
const GLOBAL_RATE      = parseInt(process.env.GLOBAL_RATE      || '60', 10);
const GLOBAL_WINDOW_MS = parseInt(process.env.GLOBAL_WINDOW_MS || '60000', 10);
const MAX_TOKENS_TRACKED = 1024;
const BOT_CONCURRENCY = parseInt(process.env.BOT_CONCURRENCY || '1', 10);
const MAX_INFLIGHT_PER_TOKEN = parseInt(process.env.MAX_INFLIGHT_PER_TOKEN || '1', 10);
// Queue admission. The per-token budget alone is not backpressure: the global
// limiter admits far more reports per minute than the pool can drain, so an
// unbounded backlog pushes every other team's visit minutes-to-hours out.
const MAX_QUEUE = parseInt(process.env.MAX_QUEUE || '40', 10);
const MAX_QUEUED_PER_TOKEN = parseInt(process.env.MAX_QUEUED_PER_TOKEN || '2', 10);
// Hard ceiling on one visit. puppeteer.launch(), context.close() and
// browser.close() have no timeout of their own, so without this a single hung
// launch wedges a worker slot permanently.
const VISIT_TIMEOUT_MS = parseInt(process.env.VISIT_TIMEOUT_MS || String(VISIT_SLEEP_MS + 60000), 10);
const VISIT_ABANDON_MS = VISIT_TIMEOUT_MS + 15000;
const VISIT_FATAL_MS   = VISIT_TIMEOUT_MS + 120000;

const charge = makeLimiter({ budget: PER_TOKEN_BUDGET, twin: TOKEN_WINDOW_MS, grate: GLOBAL_RATE, gwin: GLOBAL_WINDOW_MS, max: MAX_TOKENS_TRACKED });

const HEARTBEAT = '/tmp/bot-heartbeat';
const beat = (status) => { try { fs.writeFileSync(HEARTBEAT, JSON.stringify({ ts: Date.now(), status })); } catch {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const LAUNCH_ARGS = [
  '--no-sandbox',
  '--disable-dev-shm-usage',
  '--js-flags=--noexpose_wasm,--jitless',
  '--disable-features=HttpsFirstBalancedModeAutoEnable',
  // The studio page animates background-position on four full-viewport radial
  // gradients, which is not compositable: without this Chrome repaints the whole
  // viewport every frame for the entire dwell, burning ~1.6 cores per visit.
  // globals.css already defines the reduced-motion variant, so the DOM the bot
  // sees is unchanged.
  '--force-prefers-reduced-motion',
];

function chromeVersion() {
  try { return execFileSync(CHROME_PATH, ['--version']).toString().trim(); }
  catch (e) { return `chrome --version failed: ${e.message}`; }
}

// A dwell that can be cut short. SIGKILLing chrome does not interrupt a plain
// setTimeout, so without this the body keeps sleeping out the full dwell after
// the watchdog fires and the worker slot stays held.
const sleepOr = (ms, bail) => new Promise((resolve) => {
  const t = setTimeout(resolve, ms);
  bail.then(() => { clearTimeout(t); resolve(); });
});

async function visit(url) {
  console.log(`[bot] visit start: ${url}`);
  let browser = null;
  let context = null;
  let bail;
  const bailed = new Promise((r) => { bail = r; });
  const killer = setTimeout(() => {
    console.error(`[bot] visit exceeded ${VISIT_TIMEOUT_MS}ms, killing chrome: ${url}`);
    try { const p = browser && browser.process(); if (p) p.kill('SIGKILL'); } catch {}
    bail();
  }, VISIT_TIMEOUT_MS);
  try {
    browser = await puppeteer.launch({ headless: true, executablePath: CHROME_PATH, args: LAUNCH_ARGS });
    context = await browser.createBrowserContext();
    const page1 = await context.newPage();
    await page1.goto(VAULT_URL, { timeout: 5000 });
    await page1.waitForSelector('#create');
    await page1.type('#create input[name=note]', FLAG);
    await page1.click('#create input[type=submit]');
    await sleep(1000);
    await page1.close();
    await sleep(1000);

    const page2 = await context.newPage();
    await page2.goto(url, { timeout: 5000 });
    await sleepOr(VISIT_SLEEP_MS, bailed);
    await page2.close();
  } catch (e) {
    console.error('[bot] visit error:', e.message);
  } finally {
    clearTimeout(killer);
    bail();
    // A killed or half-dead browser leaves close() waiting on a dead CDP
    // connection forever, so bound cleanup rather than hold the worker slot.
    try {
      await Promise.race([
        (async () => {
          try { if (context) await context.close(); } catch {}
          try { if (browser) await browser.close(); } catch {}
        })(),
        sleep(8000),
      ]);
    } catch {}
    console.log(`[bot] visit end: ${url}`);
  }
}

// Bounded worker pool. Up to BOT_CONCURRENCY visits run at once, but at most
// MAX_INFLIGHT_PER_TOKEN per team token — so one team can't monopolize the bot,
// and a single team's visits stay serial (clean per-visit solver checkpoint).
// Defaults (1 / 1) make this behaviourally identical to the old serial queue.
const pending = [];
const inflight = new Map();
const activeJobs = new Map();
let active = 0;
let jobSeq = 0;
let completed = 0;
let lastCompletedAt = Date.now();

function tokenOf(url) {
  try { return new URL(url).searchParams.get('team') || '_'; } catch { return '_'; }
}

// Settles no matter what. If visit() itself never settles (a wedged launch, a
// close() that hangs on a half-dead browser), the worker slot is freed anyway so
// the rest of the queue keeps draining.
function runVisit(url) {
  return new Promise((resolve) => {
    const t = setTimeout(() => {
      console.error(`[bot] visit abandoned after ${VISIT_ABANDON_MS}ms, freeing slot: ${url}`);
      resolve();
    }, VISIT_ABANDON_MS);
    visit(url)
      .then(() => {}, (e) => console.error('[bot] visit rejected:', e && e.message))
      .finally(() => { clearTimeout(t); resolve(); });
  });
}

function pump() {
  while (active < BOT_CONCURRENCY) {
    const i = pending.findIndex((j) => (inflight.get(j.token) || 0) < MAX_INFLIGHT_PER_TOKEN);
    if (i === -1) break;
    const job = pending.splice(i, 1)[0];
    active++;
    inflight.set(job.token, (inflight.get(job.token) || 0) + 1);
    const id = ++jobSeq;
    activeJobs.set(id, { url: job.url, token: job.token, started: Date.now() });
    runVisit(job.url).then(job.resolve, job.reject).finally(() => {
      active--;
      activeJobs.delete(id);
      completed++;
      lastCompletedAt = Date.now();
      const n = (inflight.get(job.token) || 1) - 1;
      if (n <= 0) inflight.delete(job.token); else inflight.set(job.token, n);
      beat(active || pending.length ? 'visiting' : 'ready');
      pump();
    });
  }
}

// Admission control, checked before the rate limiter is charged so a submit
// rejected here doesn't burn the team's budget.
function admit(url, token) {
  if (pending.length >= MAX_QUEUE) {
    return `reviewer queue is full (${pending.length} waiting); retry shortly`;
  }
  let queuedForToken = 0;
  for (const j of pending) if (j.token === token) queuedForToken++;
  if (queuedForToken >= MAX_QUEUED_PER_TOKEN) {
    return `you already have ${queuedForToken} visit(s) waiting; let them run before sending more`;
  }
  if (pending.some((j) => j.url === url)) {
    return 'that exact URL is already queued';
  }
  for (const j of activeJobs.values()) {
    if (j.url === url) return 'that exact URL is being visited right now';
  }
  return null;
}

function stats() {
  const now = Date.now();
  let oldestActiveMs = 0;
  for (const j of activeJobs.values()) oldestActiveMs = Math.max(oldestActiveMs, now - j.started);
  return {
    concurrency: BOT_CONCURRENCY,
    active,
    queued: pending.length,
    completed,
    lastCompletedAgoMs: now - lastCompletedAt,
    oldestActiveMs,
    visitSleepMs: VISIT_SLEEP_MS,
    visitTimeoutMs: VISIT_TIMEOUT_MS,
    maxQueue: MAX_QUEUE,
    maxQueuedPerTeam: MAX_QUEUED_PER_TOKEN,
  };
}

// Rough wait for a visit joining the back of the queue, in seconds.
const etaSeconds = () =>
  Math.round((Math.ceil((pending.length + active) / BOT_CONCURRENCY) * (VISIT_SLEEP_MS + 4000)) / 1000);

function enqueueVisit(url) {
  return new Promise((resolve, reject) => {
    pending.push({ url, token: tokenOf(url), resolve, reject });
    pump();
  });
}

(async () => {
  console.log('[bot] chrome --version:', chromeVersion());
  console.log(JSON.stringify({ service: 'bot', node: process.version, puppeteerCore: require('puppeteer-core/package.json').version, chromePath: CHROME_PATH, vault: VAULT_URL, app: APP_URL, perTokenBudget: PER_TOKEN_BUDGET, globalRate: GLOBAL_RATE, concurrency: BOT_CONCURRENCY, maxQueue: MAX_QUEUE, maxQueuedPerTeam: MAX_QUEUED_PER_TOKEN, visitTimeoutMs: VISIT_TIMEOUT_MS }));

  try {
    const browser = await puppeteer.launch({ headless: true, executablePath: CHROME_PATH, args: LAUNCH_ARGS });
    const page = await browser.newPage();
    const resp = await page.goto(APP_URL, { timeout: 10000 });
    console.log(`[bot] health-check ${APP_URL} -> ${resp ? resp.status() : 'no-response'}`);
    await browser.close();
  } catch (e) {
    console.error('[bot] health-check failed:', e.message);
  }
  beat('ready');

  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && (req.url === '/health' || req.url === '/queue')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(Object.assign({ ok: true, service: 'bot' }, stats())));
    }
    if (req.method === 'POST' && req.url === '/api/report') {
      const trusted = BOT_SECRET !== '' && req.headers['x-bot-secret'] === BOT_SECRET;
      let body = '';
      req.on('data', (c) => { body += c; if (body.length > 4096) req.destroy(); });
      req.on('end', () => {
        let url;
        try { url = JSON.parse(body).url; } catch { url = null; }
        if (!url) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'missing url' }));
        }

        if (trusted) {
          console.log(`[bot] report received (internal): ${url}`);
          beat('visiting');
          enqueueVisit(url).then(() => {
            beat('ready');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
          }).catch(() => {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'visit error' }));
          });
        } else {
          const token = shape(url, A_ORIGIN_HOST);
          if (!token) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: `URL must be http://${A_ORIGIN_HOST}/studio?team=<token>` }));
          }
          const denied = admit(url, token);
          if (denied) {
            res.writeHead(429, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: denied, queued: pending.length, active }));
          }
          const blocked = charge(token);
          if (blocked) {
            res.writeHead(429, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: blocked }));
          }

          console.log(`[bot] report received (player, team=${token}): ${url}`);
          beat('visiting');
          enqueueVisit(url).then(() => beat('ready')).catch((e) => console.error('[bot]', e));
          res.writeHead(202, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, queued: true, ahead: pending.length, active, etaSeconds: etaSeconds() }));
        }
      });
      return;
    }
    res.writeHead(404); res.end('not found');
  });
  server.requestTimeout = 0;
  server.headersTimeout = 0;
  server.listen(PORT, '0.0.0.0', () => console.log(`[bot] report intake on :${PORT}`));

  // Docker does not restart a merely-unhealthy container, so a wedged queue
  // would otherwise sit there reporting healthy and serving nobody. If a visit
  // outlives even the abandon timeout, something is broken past in-process
  // recovery: exit and let `restart: unless-stopped` bring back a clean bot.
  setInterval(() => {
    const now = Date.now();
    for (const [id, j] of activeJobs) {
      if (now - j.started > VISIT_FATAL_MS) {
        console.error(`[bot] FATAL: visit ${id} stuck ${now - j.started}ms (${j.url}); exiting for restart`);
        process.exit(1);
      }
    }
  }, 15000).unref();
})().catch((e) => { console.error('[bot] fatal', e); process.exit(1); });
