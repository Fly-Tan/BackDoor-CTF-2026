# Gift Wrapper — local recreation

Full multi-service Next.js source copied from the handout (`public.zip`): `web`, `vault`, `cache`, `bot` and `ingress` services, each with a Dockerfile. The handout's `flag.txt` is a local placeholder.

## Run

Two ways, same services and same ports:

```sh
cd server && docker compose up --build -d     # if your Docker can hold ~6 GB of layers
cd local  && ./run.sh                         # no Docker: nginx + node directly (./run.sh stop)
```

Either way:

- Studio (ingress → cache → web): <http://127.0.0.1:6012>
- Vault (internal notes service): <http://127.0.0.1:6013>
- Override the published ports with `HOST_PORT_A` / `HOST_PORT_V` if they collide.

`local/run.sh` exists because the compose stack does not fit in sandboxes whose Docker uses the
`vfs` storage driver: the `node:25` base image alone expands to ~9 GB there. The runner installs
the three services' deps, builds the Next.js studio, starts `vault` on 3000, `web` on 3001,
`bot` on 1337, then brings up the two nginx configs (`local/nginx.cache.conf`,
`local/nginx.ingress.conf`) — identical to `services/*/nginx.conf` except that upstreams are
`127.0.0.1:<port>` instead of Docker DNS names. Needs `nginx` and `chromium` on the host
(`apt-get install -y nginx libnginx-mod-stream chromium`).

`VISIT_SLEEP_MS=8000 ./run.sh` shortens the bot's 110 s dwell so a visit finishes in ~10 s while
testing; leave it unset to match the deployment.

The stack reads two env files that are **not** in the handout (they were server-side):

| File | Contents |
|---|---|
| `private/flag.env` | `FLAG=flag{local_placeholder_giftwrapper}`, `BOT_SECRET=...` (bot only) |
| `private/token.env` | `TOKEN_SECRET=...` (studio token signing) |

Both are committed here with placeholder values — edit them if you want a different flag or
secret. `docker compose up --build` (or `local/run.sh`) works out of the box once they exist.

The compose file pins CPUs (`cpuset: 0-5` for the reviewer bot, `6,7` for the rest) to match the
original 8-vCPU deployment. Those lines are commented out here, because a 5-vCPU host refuses to
start the containers with `invalid cpuset`; uncomment them on an 8-vCPU box.

## Goal

Markdown recap rendering / internal flag endpoint. The cache in front of the studio ignores the
query string, the preview escapes its `<noscript>`, the vault search leaks one bit per query
through ETag length (padded URL → 431), and `history.length` reads the cross-site 431. See
`services/web/lib/{markup,sanitize,guard,token,store}.js`, `services/bot/bot.js` and
[`../writeup/writeup.md`](../writeup/writeup.md).
