# Chainvote — local recreation

Exact server source `chall.py` from the handout, plus a local `chall_secrets.py` shim providing `FLAG` and a `getRandom()` that satisfies the server's invariant `pow(digitsum(g)+k, k) == g`. The shim samples from the 37 enumerated self-descriptive powers in the 900–1300 bit range, matching the live server's prime-size distribution so the solver works unchanged offline (`_gk_data.py` holds the pairs).

## Run
```sh
cd server
socat -T600 TCP-LISTEN:6003,reuseaddr,fork EXEC:"python3 -u chall.py"
# connect: nc 127.0.0.1 6003
```

## Solve
```sh
pip3 install fpylll cysignals
python3 solve/exploit.py 127.0.0.1 6003
```
The solver recovers `d`, steals alice/bob/carol's keys, votes yes, breaks the guardian via LLL, forges the release signature, and prints the flag. Verified end-to-end against this recreation.

## Goal
Forge proposal-2 votes to pass unanimously, then recover the guardian secret from 128 biased-nonce checkpoints via LLL and forge the release signature. See `../writeup/writeup.md`.
