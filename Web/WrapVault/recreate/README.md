# WrapVault — local recreation

**Original endpoint:** http://136.71.2.216:6015 (offline)
**Writeup:** [miauzxw](https://github.com/miauzxw/backdoorctf-2026) — see [`../writeup/writeup.md`](../writeup/writeup.md)

Black-box challenge, no server source in the handout. Faithful rebuild from the writeup: **Express + async-onboarding role race + hidden recap API + PDF export with an internal flag endpoint**.

## Run

```sh
cd "Web/WrapVault/recreate/app"
npm install
node server.js                 # app on :3000
# or: docker compose up --build  -> :6015
```

Flag is a placeholder: set `FLAG` in `docker-compose.yml` (default `flag{local_placeholder_wrapvault}`), served at `/internal/flag`.

## What's modelled

- **Async onboarding race**: register returns `role:null, onboarding:"pending"`; a background job briefly grants `creator` (~180 ms). `/api/auth/login` snapshots the user's role into the session, so a login inside the window keeps creator for 2 h (`Max-Age=7200`).
- **Hidden role-gated API**: `/api/v1/recaps/{snapshot,report,export}` — 401 without session, 403 without creator. `bundle.js` documents the `atob()`-obfuscated URLs.
- **UI sanitizes** (iframe/script removed on `/recaps/:id`) but **export uses raw markdown** and renders it in headless Chrome next to the app.
- **Internal flag endpoint** `/internal/flag` reachable only from inside the deployment (localhost:3000) — an iframe in the raw recap gets printed into the exported PDF.

> The original printed a real PDF via headless Chrome; this recreation returns the rendered HTML sheet (the iframe/flag is present). To get a literal PDF, pipe the export through a headless-browser print step (puppeteer/Playwright) — the technique is identical.

## Solve

```sh
python3 solve/race_and_export.py http://127.0.0.1:6015
```

It fires logins every 100 ms while register is in flight, keeps the `queued` (creator) session, publishes a recap containing `<iframe src="http://localhost:3000/internal/flag">`, and calls `/api/v1/recaps/export` with the raced cookie. Full calibration and the `pdfinfo`/`pdftotext` workflow are in the writeup.
