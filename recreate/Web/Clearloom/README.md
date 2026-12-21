# Clearloom — local recreation

Python source copied from the handout (`clearloom-handout.zip`): `server.py`, `attest_seal.py`, `validate.py`, `requirements.txt`.

## Run
```sh
cd server
pip install -r requirements.txt
FLAG='flag{local_placeholder}' python3 server.py
```
Original endpoint: http://136.71.2.216:7000/

## Goal
"The house benchmark, sealed by the coordinator" — reach the operator console (door is too forgiving) and break the seal. See `attest_seal.py` / `validate.py`.
