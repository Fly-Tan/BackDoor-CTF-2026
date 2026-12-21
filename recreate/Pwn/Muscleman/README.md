# Muscleman — local recreation

Exact `public/chall` (musl 1.2.2) + `public/libc.so`.

## Run
```sh
cd server/public
chmod +x chall libc.so
echo 'flag{local_placeholder}' > flag.txt
# from the public/ dir so ./libc.so resolves:
socat -T600 TCP-LISTEN:6028,reuseaddr,fork EXEC:"./chall"
```

Original endpoint: nc 136.71.32.116 6028. Bug: `memcpy(stderr, user_input, 0x100)` overwrites musl's inline `FILE` function pointers. See `../../Pwn/Muscleman/writeup/writeup.md`.
