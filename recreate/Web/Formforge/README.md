# Formforge — local recreation

Full source copied from the handout (`public.zip`). It is a Node/Express app with a Playwright moderator bot.

## Run
```sh
cd server
MOD_TOKEN=$(openssl rand -hex 24) FLAG='flag{local_placeholder}' docker compose up --build
```
App: http://localhost:3000 · hostname alias `formforge.test:3000`.
The original `flag.txt` says `flag{local_test_placeholder}` — replace it for a realistic target.

## Goal
XSS / CSP bypass to run code in the moderator's session and read `/moderator/export`. See `app/server.js`, `app/lib/sanitize.js`, `bot/bot.js`.
