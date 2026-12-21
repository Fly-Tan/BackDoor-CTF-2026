# sstvDecoder — local recreation

Exact binary `challenge` + bundled `lib/` (ld, libc, libm, libcrypto).

## Run
```sh
cd server
echo 'flag{local_placeholder}' > flag.txt
chmod +x challenge
socat -T600 TCP-LISTEN:6023,reuseaddr,fork EXEC:"env LD_LIBRARY_PATH=./lib ./challenge"
```

Original endpoint: nc 136.71.32.116 6023. "No leaks, no handouts ... can you make it talk?"
