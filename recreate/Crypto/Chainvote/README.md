# Chainvote — local recreation

Exact server source `chall.py` from the handout, plus a local `chall_secrets.py` shim providing `FLAG` and a `getRandom()` that satisfies the server's invariant `pow(digitsum(g)+k, k) == g`.

## Run
```sh
cd server
socat -T600 TCP-LISTEN:6003,reuseaddr,fork EXEC:"python3 -u chall.py"
# connect: nc 127.0.0.1 6003
```

## Goal
Forge proposal-2 votes to pass unanimously, then recover the guardian secret from 128 biased-nonce checkpoints via LLL and forge the release signature. See `../../Crypto/Chainvote/writeup/writeup.md`.
