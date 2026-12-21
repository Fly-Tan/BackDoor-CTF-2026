#!/usr/bin/env python3
"""
Solver for the locally recreated NO HO HO service.

Recovers the 6-digit PIN from the side-channel traces produced by
`simulate_user`, then unlocks the chimney (or decrypts the escrow offline).

Usage:
    python3 solve.py                 # connects to 127.0.0.1:6005
    python3 solve.py host port
"""
import socket, sys, struct, base64, math, json, re

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 6005

KEYPAD = [['1', '2', '3'], ['4', '5', '6'], ['7', '8', '9'], ['*', '0', '#']]
ANTS = [(5.0, -10.0), (39.0, -10.0), (5.0, 40.0)]  # mm, from nvram_cal


def key_touch_mm(digit):
    r = c = None
    for ri, row in enumerate(KEYPAD):
        for ci, k in enumerate(row):
            if k == digit:
                r, c = ri, ci
    cols_px = [180, 360, 540]
    rows_px = [400, 580, 760, 940]
    px_per_mm = 420 / 25.4
    return cols_px[c] / px_per_mm + 2.5, rows_px[r] / px_per_mm - 4.5


# expected (mag0, mag1, mag2) signature per digit
SIG = {}
for d in '0123456789':
    x, y = key_touch_mm(d)
    ds = [math.hypot(x - ax, y - ay) for ax, ay in ANTS]
    SIG[d] = [6000 / (dist + 1) for dist in ds]


class Client:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=10)
        self.s.settimeout(1.5)
        self.buf = b''
        self.read_until('$ ')

    def read_until(self, marker, timeout=6):
        import time
        data = b''
        t = time.time()
        while time.time() - t < timeout:
            if marker.encode() in data:
                break
            try:
                d = self.s.recv(65536)
                if not d:
                    break
                data += d
            except socket.timeout:
                pass
        self.buf += data
        return data.decode('latin-1', 'replace')

    def cmd(self, c, marker='$ ', timeout=6):
        self.s.sendall((c + '\n').encode())
        raw = self.read_until(marker, timeout)
        # response is <output>\n<prompt>; strip the final prompt and any echo
        idx = raw.rfind(marker)
        body = raw[:idx] if idx >= 0 else raw
        # drop a leading echo of the command if present
        body = body.strip()
        if body.startswith(c):
            body = body[len(c):].lstrip('\r\n')
        return body


def recover_pin_from_csi(csi_b64):
    # keep only base64 alphabet characters (drops prompt/echo fragments)
    clean = re.sub(r'[^A-Za-z0-9+/=]', '', csi_b64)
    clean = clean[:len(clean) // 4 * 4]
    raw = base64.b64decode(clean)
    hdr = bytes.fromhex('3d0b2a0600')
    recs = []
    i = 0
    while True:
        j = raw.find(hdr, i)
        if j < 0:
            break
        rec = raw[j:j + 24]
        if len(rec) == 24:
            recs.append(rec)
        i = j + 1
    # group into bursts of 13 frames; average the 3 CSI magnitudes
    pin = ''
    for b in range(6):
        burst = recs[b * 13:(b + 1) * 13]
        mags = [[], [], []]
        for r in burst:
            vals = struct.unpack('<6H', r[9:21])
            # first three words are the three antenna magnitudes
            for k in range(3):
                mags[k].append(vals[k])
        avg = [sum(m) / len(m) for m in mags]
        # nearest signature
        best = min(SIG, key=lambda d: sum((a - s) ** 2 for a, s in zip(avg, SIG[d])))
        pin += best
    return pin


def recover_from_power(rail_raw):
    vals = struct.unpack('<%dH' % (len(rail_raw) // 2), rail_raw)
    # stable backlight plateau samples 63..447, 6 sub-windows of 64
    digits = ''
    for k in range(6):
        chunk = vals[63 + k * 64:63 + (k + 1) * 64]
        plateau = sorted(chunk)[len(chunk) // 2]  # median
        digits += str(int(round((plateau - 44500) / 40)))
    return digits


def main():
    c = Client()
    c.cmd('simulate_user')
    csi = c.cmd('base64 /var/log/vendor/phy_ring0')
    pin = recover_pin_from_csi(csi) if csi else None
    print('[*] CSI-recovered PIN:', pin)

    # also grab power trace as cross-check
    pw = c.cmd('base64 /var/log/hwmon/rail_samp0')
    try:
        rail = base64.b64decode(re.sub(r'[^A-Za-z0-9+/=]', '', pw).rstrip('='))
        ppin = recover_from_power(rail)
        print('[*] power-recovered PIN:', ppin)
        if pin is None:
            pin = ppin
    except Exception as e:
        pass

    if not pin:
        print('[!] could not recover PIN')
        return
    resp = c.cmd('unlock ' + pin)
    print('[*] unlock response:')
    print(resp)


if __name__ == '__main__':
    main()
