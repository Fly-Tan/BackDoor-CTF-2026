# Formforge — local recreation

Full source copied from the handout (`public.zip`). It is a Node/Express app with a Playwright moderator bot.

## Run

Two ways, same app on :3000:

```sh
cd server && docker compose up --build   # app + Playwright webkit bot container
cd local  && ./run.sh                    # no Docker: node app + local Playwright webkit bot
```

`local/run.sh` installs the npm deps and `playwright install webkit` on first run (needs apt
libs: `npx playwright install-deps webkit`), then starts the app and the moderator bot. It exists
because `mcr.microsoft.com/playwright:v1.65.1-jammy` is too large for sandboxes whose Docker uses
the `vfs` storage driver. `./run.sh stop` tears it down.

App: http://localhost:3000 · hostname alias `formforge.test:3000` (add it to `/etc/hosts` if the
bot needs to reach the app under that name). The native runner points the bot at
`http://127.0.0.1:3000` by default; set `ORIGIN` to override.

Defaults live in `docker-compose.yml` and in `local/run.sh`: `FLAG=flag{local_placeholder_formforge}`,
`MOD_TOKEN=local_mod_token_change_me`. The original `flag.txt` says `flag{local_test_placeholder}`
— replace it for a realistic target.

The full CSP-bypass chain was verified against the native runner: the writeup's payload posted
through `/api/forms` + `/report` made the bot fetch `/moderator/export` and navigate to a local
collector with `flag{local_placeholder_formforge}` in the URL. For the collector, replace
`https%3A%2F%2F<collector>` with `http%3A%2F%2F127.0.0.1%3A9999` and run a plain HTTP listener.

## Goal

XSS / CSP bypass to run code in the moderator's session and read `/moderator/export`. A
`</style/>` slips past `sanitize-html`, WebKit copies the selected `<option>` into
`<selectedcontent>` (re-executing the copied SVG script), and `telemetry.js` fails to escape a
backslash so `\"` becomes JS served from `'self'`. See `app/server.js`, `app/lib/sanitize.js`,
`bot/bot.js` and [`../writeup/writeup.md`](../writeup/writeup.md).
