# Cache Out! — local recreation

**Original endpoint:** http://136.71.2.216:6014 (offline)
**Writeup:** [miauzxw](https://github.com/miauzxw/backdoorctf-2026) — see [`../writeup/writeup.md`](../writeup/writeup.md)

Black-box challenge, no server source in the handout. This is a faithful rebuild from the writeup: **Varnish 7.6 → Flask/gunicorn ticket desk**, with the cache oracle, ESI `Vary: Cookie` bypass and prefix-match flag model preserved.

## Run

```sh
cd "Web/Cache Out!/recreate"
docker compose up --build
# app via Varnish on http://127.0.0.1:6014
```

Flag is a placeholder: set `FLAG` in `docker-compose.yml` (default `flag{local_placeholder_cache_out}`). The verified-ticket subjects are derived from it in `app/app.py`.

## What's modelled

- **Cache key = URL only** (`varnish/default.vcl` hashes `req.url`).
- **Store only on prefix match**: the backend sets `X-Store-Review: 1` when the ticket subject is a prefix of a verified ticket (the flag); Varnish stores those reviews for ~120 s and passes everything else.
- **ESI `Vary` bypass**: an ESI tag in the ticket body makes Varnish drop `Vary: Cookie` + `Set-Cookie`, so the bot's review copy becomes public.
- **Admin bot**: by default an in-app thread opens the escalated review with an admin cookie. A real Playwright bot is in `bot/bot.py` (`--profile browser-bot`).
- **Frozen-timestamp oracle**: a stored hit keeps the timestamp from the bot's fetch; a miss returns a fresh one. Varnish 7.6 rewrites the `Date` header on delivery, so this rebuild carries the timestamp in `X-Origin-Date` (same semantics as the backend `Date` in the original writeup).
- **Bot goes through the edge**: the in-app bot thread requests `http://varnish/admin/review/<id>` (set `BOT_VIA_EDGE=0` to bypass).

## Solve

```sh
python3 solve/probe.py http://127.0.0.1:6014 "flag{h"     # single probe
python3 solve/probe.py http://127.0.0.1:6014 --extract    # full prefix walk
```

Each probe registers a ticket with the guessed prefix as subject + an ESI tag, escalates, waits for the bot, then compares the review's `X-Origin-Date` across two GETs 5 s apart (the writeup's `Date` test — Varnish 7.6 rewrites `Date`, so the timestamp lives in `X-Origin-Date` here). See the writeup for the original bash oracle and calibration details.

One probe costs ~9 s (4 s bot latency + 5 s second look), so a full `--extract` walk over the 68-character `CHARSET` can take ~10 minutes per character. Narrow `CHARSET` to the characters you expect (e.g. `abc...xyz0123456789_}`) or probe one character at a time while developing.
