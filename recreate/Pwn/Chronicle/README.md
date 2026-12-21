# Chronicle — local recreation

Exact binary `challenge`, bundled loader/libc/libm/libscudo in `lib/`, and original `run.sh`.

## Run
```sh
cd server
echo 'flag{local_placeholder}' > flag.txt
chmod +x run.sh challenge
# direct: ./run.sh
# as a service:
socat -T600 TCP-LISTEN:6025,reuseaddr,fork EXEC:"./run.sh"
```

## Goal
Scudo-hardened heap UAF ("every draft keeps its past") + `vector_shift`/`vector_call` gadgets. See `../../Pwn/Chronicle/writeup/writeup.md`.
