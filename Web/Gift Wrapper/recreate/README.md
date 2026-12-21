# Gift Wrapper — local recreation

Full multi-service Next.js source copied from the handout (`public.zip`): `web`, `vault`, `cache`, `bot` and `ingress` services, each with a Dockerfile. The handout's `flag.txt` is a local placeholder.

## Run

```sh
cd server
docker compose up --build -d      # studio/ingress on :6012, vault on :6013 (127.0.0.1)
```

The stack reads two env files that are **not** in the handout (they were server-side):

| File | Contents |
|---|---|
| `private/flag.env` | `FLAG=flag{local_placeholder_giftwrapper}`, `BOT_SECRET=...` (bot only) |
| `private/token.env` | `TOKEN_SECRET=...` (studio token signing) |

Both are committed here with placeholder values — edit them if you want a different flag or
secret. `docker compose up --build` works out of the box once they exist.

- Studio (ingress → cache → web): <http://127.0.0.1:6012>
- Vault (internal notes service): <http://127.0.0.1:6013>
- Override the published ports with `HOST_PORT_A` / `HOST_PORT_V` if they collide.

The compose file pins CPUs (`cpuset: 0-5` for the reviewer bot, `6,7` for the rest) to match the
original 8-vCPU deployment; drop those lines on a smaller machine.

## Goal

Markdown recap rendering / internal flag endpoint. The cache in front of the studio ignores the
query string, the preview escapes its `<noscript>`, the vault search leaks one bit per query
through ETag length (padded URL → 431), and `history.length` reads the cross-site 431. See
`services/web/lib/{markup,sanitize,guard,token,store}.js`, `services/bot/bot.js` and
[`../writeup/writeup.md`](../writeup/writeup.md).
