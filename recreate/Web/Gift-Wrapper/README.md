# Gift Wrapper — local recreation

Full multi-service Next.js source copied from the handout (`public.zip`): `web`, `vault`, `bot` services, each with a Dockerfile. The handout's `flag.txt` is a local placeholder.

## Run
```sh
cd server
FLAG='flag{local_placeholder}' docker compose up --build   # if compose file exists
# otherwise build/run each of services/{web,vault,bot} per its Dockerfile
```

## Goal
Markdown recap rendering / internal flag endpoint. See `services/web/lib/{markup,sanitize,guard,token,store}.js` and `services/bot/bot.js`.
