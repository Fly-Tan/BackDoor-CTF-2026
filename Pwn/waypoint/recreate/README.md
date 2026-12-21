# waypoint — local recreation

Exact binary `challenge`, bundled `lib/` and original `run.sh`.

## Run
```sh
cd server
echo 'flag{local_placeholder}' > flag.txt
chmod +x run.sh challenge
socat -T600 TCP-LISTEN:6026,reuseaddr,fork EXEC:"./run.sh"
```

Original endpoint: nc 136.71.32.116 6026. "The relay never loses a route." See `challenge` symbols.
