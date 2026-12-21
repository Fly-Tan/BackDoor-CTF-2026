# Formforge — local recreation

Full source copied from the handout (`public.zip`). It is a Node/Express app with a Playwright moderator bot.

## Run

```sh
cd server
docker compose up --build            # works with the built-in placeholder defaults
# or override them:
MOD_TOKEN=$(openssl rand -hex 24) FLAG='flag{my_flag}' docker compose up --build
```

App: http://localhost:3000 · hostname alias `formforge.test:3000` (add it to `/etc/hosts` if the
bot needs to reach the app under that name).

Defaults live in `docker-compose.yml`: `FLAG=flag{local_placeholder_formforge}`,
`MOD_TOKEN=local_mod_token_change_me`. The original `flag.txt` says `flag{local_test_placeholder}`
— replace it for a realistic target.

## Goal

XSS / CSP bypass to run code in the moderator's session and read `/moderator/export`. A
`</style/>` slips past `sanitize-html`, WebKit copies the selected `<option>` into
`<selectedcontent>` (re-executing the copied SVG script), and `telemetry.js` fails to escape a
backslash so `\"` becomes JS served from `'self'`. See `app/server.js`, `app/lib/sanitize.js`,
`bot/bot.js` and [`../writeup/writeup.md`](../writeup/writeup.md).
