# SnipStash — local recreation

**Original endpoint:** http://136.71.2.216:6017/ (offline)
**Writeup:** [miauzxw](https://github.com/miauzxw/backdoorctf-2026) — see [`../writeup/writeup.md`](../writeup/writeup.md)

Black-box challenge, no server source in the handout. Faithful rebuild from the writeup: **Flask + CSP `nonce-… 'strict-dynamic'` + webpack publicPath pollution + admin bot with the flag in localStorage**.

## Run

```sh
cd "Web/SnipStash/recreate"
docker compose up --build                      # app on :6017
python3 collector/collector.py                 # exfil collector on :8001 (local)
# or: docker compose --profile collector up
```

Set `FLAG` in `docker-compose.yml` (default `{"flag":"flag{local_placeholder_snipstash}"}`). The bot stores it in `localStorage.flag`.

## What's modelled

- **CSP** `default-src 'none'; script-src 'nonce-…' 'strict-dynamic'; img-src *; connect-src 'self'` — inline handlers and own `<script>` are dead; `img-src *` is the exfil channel.
- **Server-side note injection before the two nonced scripts** (`app/app.py`), filter removes only `on*=` and leaves `name/id/input/form`.
- **Reconstructed bundle** (`app/static/js/app.bundle.js`) implements the three gadgets: `__proto__[widgets][enabled]` path setter pollutes `Object.prototype`; `{}.widgets.enabled` triggers chunk 303; `<img name="currentScript">` clobbers webpack's automatic publicPath.
- **Collector** serves the malicious `widget.chunk.js` that reads cookie/localStorage/window.name and exfiltrates via image URLs.
- **Admin bot** (Playwright, optional) opens reported URLs with the flag pre-seeded in localStorage.

## Solve

```sh
python3 solve/exploit.py http://127.0.0.1:6017 http://127.0.0.1:8001
# open the REPORT URL in a browser with the collector running, or POST it to /report
# collector logs the k=ls hit containing the flag
```

The original writeup has full reverse-engineering detail (webcrack on the 654 KB bundle, the exact chunk loader and the sequential image exfil).
