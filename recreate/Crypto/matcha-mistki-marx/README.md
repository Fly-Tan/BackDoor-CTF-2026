# matcha, mistki & marx — local recreation

Exact `chall.py` + `Dockerfile` from the handout. The source contains a placeholder `FLAG`.

## Run (Docker)
```sh
cd server
docker build -t matcha .
docker run -p 6009:6009 matcha
```
Or directly: `socat -T1320 TCP-LISTEN:6009,reuseaddr,fork EXEC:"python3 -u chall.py"`

## Goal
"period cramps ... dessert" — a number-theory / racing puzzle (`RATIOS`, `verify`, ChaCha20Poly1305). See `chall.py`.
