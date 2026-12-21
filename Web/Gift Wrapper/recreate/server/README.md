# Wrapped Studio

Design and preview your "Wrapped" cards, then send them to a reviewer to publish.
A Next.js front-end (`services/web`) sits behind an nginx cache (`services/cache`),
alongside a private notes service (`services/vault`) and a reviewer bot
(`services/bot`). A small L4 forwarder (`services/ingress`) publishes the host ports.

## Run locally

```
docker compose build && docker compose up -d
```

Then open:

- **Studio** — <http://studio.wrapped.local:8481>  (or <http://127.0.0.1:8481>)
- **Vault**  — <http://vault.wrapped.local:3001>   (or <http://127.0.0.1:3001>)

The friendly hostnames need entries in your hosts file mapping both
`studio.wrapped.local` and `vault.wrapped.local` to `127.0.0.1`.
