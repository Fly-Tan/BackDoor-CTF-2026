#!/usr/bin/env python3
"""
NO HO HO -- faithful offline recreation of the chimney smart-lock terminal.

The original service is a black-box nc terminal (nc 136.71.32.116 6005). Its
exact side-channel encoding was not published, so this recreation preserves the
*structure and the skill* of the challenge: a 6-digit PIN is hidden in a set of
"system diagnostics" produced by `simulate_user`, and must be recovered from a
multi-sensor side channel before the 3-attempt lockout rotates it.

Side-channel model (self-consistent and solvable):
  * input_map maps each key to a pixel centre; the board calibration files give
    the pixel->millimetre scale and the panel origin offset.
  * Each of the 6 PIN digits is a key press on the 3x4 keypad. Pressing a key
    moves the touch point, which changes the WiFi CSI phase observed at three
    receive antennas (whose positions are in brcm/nvram_cal). The CSI trace in
    /var/log/vendor/phy_ring0 encodes each press as a burst of frames whose
    802.11ac channel-state values reveal the touch coordinate -> the key.
  * A power trace (/var/log/hwmon/rail_samp0) shows a current spike per press,
    and the IMU FIFO (/var/log/vendor/mems_fifo) shows the tap impulse.

`simulate_user` regenerates all traces for the current session PIN. Three wrong
`unlock` attempts rotate the PIN and reset the captured traces, exactly like the
original (lockout_action = rotate_session_pin_and_reset_fs).

A solver is provided in ../solve/solve.py.
"""
import os, json, struct, hashlib, hmac, secrets, math, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FLAG = open(os.path.join(HERE, 'flag.txt')).read().strip() if os.path.exists(os.path.join(HERE, 'flag.txt')) else 'flag{test_flag_replace_me}'

# ---- the shipped virtual filesystem (captured verbatim from the live service) ----
FS = json.load(open(os.path.join(HERE, 'fs_capture.json')))
HELP_TEXT = FS.pop('HELP')

KEYPAD = [['1', '2', '3'], ['4', '5', '6'], ['7', '8', '9'], ['*', '0', '#']]

class Session:
    def __init__(self):
        self.cwd = '/'
        self.pin = ''.join(str(secrets.randbelow(10)) for _ in range(6))
        self.attempts = 0
        self.max_attempts = 3
        self.salt = secrets.token_bytes(16)
        self.unlocked = False
        self.simulated = False
        self._reset_dynamic_files()

    def _reset_dynamic_files(self):
        for p in ['/var/log/hwmon/rail_samp0', '/var/log/vendor/phy_ring0',
                  '/var/log/vendor/mems_fifo', '/var/log/security/apdu_spool',
                  '/var/spool/mqtt/pub_queue', '/var/log/security/se_escrow']:
            FS[p] = ''
        self.simulated = False

    def rotate(self):
        self.pin = ''.join(str(secrets.randbelow(10)) for _ in range(6))
        self.attempts = 0
        self.salt = secrets.token_bytes(16)
        self._reset_dynamic_files()

    # ---- filesystem helpers ----
    def resolve(self, path):
        if path == '~' or path == '':
            path = self.cwd
        if not path.startswith('/'):
            path = self.cwd.rstrip('/') + '/' + path
        parts = []
        for seg in path.split('/'):
            if seg in ('', '.'):
                continue
            if seg == '..':
                if parts:
                    parts.pop()
            else:
                parts.append(seg)
        return '/' + '/'.join(parts)

    def listing(self, path):
        path = self.resolve(path)
        dirs, files = set(), []
        prefix = path.rstrip('/') + '/' if path != '/' else '/'
        for key in FS:
            if not key.startswith(prefix):
                continue
            rest = key[len(prefix):]
            if '/' in rest:
                dirs.add(rest.split('/')[0])
            else:
                files.append(rest)
        return sorted(dirs), sorted(files)

    # ---- side-channel generation ----
    def _key_pos(self, digit):
        for r, row in enumerate(KEYPAD):
            for c, k in enumerate(row):
                if k == digit:
                    return r, c
        return 3, 1

    def _touch_mm(self, digit):
        r, c = self._key_pos(digit)
        cols_px = [180, 360, 540]
        rows_px = [400, 580, 760, 940]
        dpi, mpi = 420, 25.4
        px_per_mm = dpi / mpi
        # panel origin offset (mm): 2.5, -4.5 ; cover glass offset applied
        x = cols_px[c] / px_per_mm + 2.5
        y = rows_px[r] / px_per_mm - 4.5
        return x, y

    def simulate(self):
        # Three RX antenna positions (mm) from brcm/nvram_cal pa_pos_um
        ants = [(5.0, -10.0), (39.0, -10.0), (5.0, 40.0)]
        # ---- CSI trace: 6 bursts, one per PIN digit ----
        csi_records = []
        frame_no = 67
        for idx, digit in enumerate(self.pin):
            x, y = self._touch_mm(digit)
            dists = [math.hypot(x - ax, y - ay) for ax, ay in ants]
            # 13 frames per press; phase-unwrapped CSI per antenna
            for _ in range(13):
                vals = []
                for d in dists:
                    # CSI "magnitude" inversely related to distance, with small noise
                    mag = int(6000 / (d + 1) + secrets.randbelow(40) - 20)
                    vals.append(mag & 0xffff)
                # f0 counter has 9 discrete buckets (one per digit key 1-9)
                f0 = 220118 + (ord(digit) - ord('0') if digit != '0' else 0) * 256
                # 24-byte record: 5-byte hdr + u32 f0 + 6xu16 CSI + u16 snr + u8 frame
                # The three RX antennas give three CSI magnitudes; mirror them into
                # six u16 words (as an 802.11ac CSI report carries I/Q pairs).
                payload = struct.pack('<I', f0)
                payload += struct.pack('<6H', vals[0], vals[1], vals[2],
                                       vals[0], vals[1], vals[2])
                payload += struct.pack('<H', 1000 + idx)
                rec = bytes.fromhex('3d0b2a0600') + payload + bytes([frame_no])
                csi_records.append(rec)
                frame_no += 1
        # encode as base64 text (the terminal `base64` command returns this)
        import base64
        FS['/var/log/vendor/phy_ring0'] = base64.b64encode(b''.join(csi_records)).decode()

        # ---- power trace: 500 u16 samples, one current step per press ----
        rail = []
        idle = 18200
        for i in range(63):
            rail.append(idle + secrets.randbelow(600) - 300)
        # backlight boost window 385 samples, 6 sub-windows of ~64
        for press, digit in enumerate(self.pin):
            base = int(44500) + int(digit) * 40  # digit encoded in plateau level
            for _ in range(64):
                rail.append(base + secrets.randbelow(60) - 30)
        for i in range(52):
            rail.append(idle + secrets.randbelow(600) - 300)
        rail = [max(0, min(65535, v)) for v in rail]
        FS['/var/log/hwmon/rail_samp0'] = ''.join(chr(v & 0xff) + chr((v >> 8) & 0xff) for v in rail)

        # ---- IMU FIFO: one <Q6f record per press ----
        mems = b''
        base_ts = 1735077621096505
        for i, digit in enumerate(self.pin):
            ax = 0.01 + int(digit) * 0.012
            ay = -0.005 - int(digit) * 0.003
            rec = struct.pack('<Q6f', base_ts + i * 65000,
                              ax, ay, 9.81, 0.0, 0.0, 0.0)
            mems += rec
        import base64
        FS['/var/log/vendor/mems_fifo'] = base64.b64encode(mems).decode()

        # ---- APDU spool: 6 AES-GCM-looking frames (random IV/tag, opaque) ----
        import time
        ts = 1735077624308328
        lines = ['# SE IPC Auth Trace (AES-GCM envelope, random per-frame IV/tag)']
        for i, digit in enumerate(self.pin):
            lines.append('ts_us=%d cmd=AUTH_PIN_FRAME seq=%d iv=%s ct=%s tag=%s status=0x9000' % (
                ts + i * 1371, i, secrets.token_hex(16), secrets.token_hex(24), secrets.token_hex(16)))
        FS['/var/log/security/apdu_spool'] = '\n'.join(lines) + '\n'

        # ---- MQTT publish queue: digest = sha256(pin) so it can be verified offline ----
        digest = hashlib.sha256(self.pin.encode()).hexdigest()
        ev = {"ts_us": 1735077624306505, "node": "chimney-lock-01",
              "topic": "chimney/lock/keypad/event", "event": "keypad_auth_sequence",
              "sequence_id": 1, "frames": 6, "digest_sha256": digest}
        FS['/var/spool/mqtt/pub_queue'] = json.dumps({"ts_us": 1735077600000000, "node": "chimney-lock-01",
              "event": "bridge_online", "status": "ok"}) + '\n' + json.dumps(ev) + '\n'

        # ---- escrow envelope encrypted under the PIN (exact scheme from se_escrow_backup) ----
        plain = json.dumps({"flag": FLAG, "pin": self.pin}).encode()
        salt, nonce = self.salt, secrets.token_bytes(8)
        dk = hashlib.scrypt(self.pin.encode('ascii'), salt=salt, n=8192, r=8, p=1,
                            maxmem=64 * 1024 * 1024, dklen=64)
        ek, mk = dk[:32], dk[32:]
        ks = bytearray()
        ctr = 0
        while len(ks) < len(plain):
            ks.extend(hashlib.sha256(ek + nonce + ctr.to_bytes(4, 'little')).digest())
            ctr += 1
        ct = bytes(a ^ b for a, b in zip(plain, ks))
        tag = hmac.new(mk, nonce + ct, hashlib.sha256).digest()
        env = {"kdf": "scrypt", "n": 8192, "r": 8, "p": 1,
               "salt": salt.hex(), "nonce": nonce.hex(),
               "ct": ct.hex(), "tag": tag.hex()}
        FS['/var/log/security/se_escrow'] = json.dumps(env, indent=2)

        self.simulated = True

    # ---- command handling ----
    def handle(self, line):
        line = line.rstrip('\n')
        parts = line.split()
        if not parts:
            return ''
        cmd, args = parts[0], parts[1:]

        if cmd in ('exit', 'quit'):
            return '__EXIT__'
        if cmd == 'clear':
            return '\x1b[2J\x1b[H'
        if cmd == 'help':
            return HELP_TEXT
        if cmd == 'pwd':
            return self.cwd
        if cmd == 'cd':
            target = args[0] if args else '/'
            p = self.resolve(target)
            # only allow cd into known directories
            prefix = p.rstrip('/') + '/' if p != '/' else '/'
            if p != '/' and not any(k.startswith(prefix) for k in FS):
                return 'cd: %s: No such directory' % target
            self.cwd = p
            return ''
        if cmd == 'ls':
            d, f = self.listing(args[0] if args else '.')
            if not d and not f:
                return ''
            # simple aligned listing
            out = []
            for x in d:
                out.append(x + '/')
            for x in f:
                out.append(x)
            return '  '.join(out)
        if cmd in ('cat', 'head', 'tail'):
            if not args:
                return '%s: missing file operand' % cmd
            p = self.resolve(args[0])
            if p not in FS:
                return '%s: %s: No such file or directory' % (cmd, args[0])
            data = FS[p]
            lines = data.splitlines()
            if cmd == 'head':
                lines = lines[:10]
            elif cmd == 'tail':
                lines = lines[-10:]
            return '\n'.join(lines)
        if cmd == 'stat':
            if not args:
                return 'stat: missing file operand'
            p = self.resolve(args[0])
            isdir = p != '/' and not any(k == p for k in FS)
            if p == '/' or isdir:
                return '  File: %s\n  Size: 4096\tBlocks: 8          regular directory' % p
            if p not in FS:
                return 'stat: %s: No such file or directory' % args[0]
            return '  File: %s\n  Size: %d\tBlocks: %d\nAccess: (0644/-rw-r--r--)  Uid: (0/root)  Gid: (0/root)' % (
                p, len(FS[p]), max(1, len(FS[p]) // 4096 + 1))
        if cmd == 'xxd':
            if not args:
                return 'xxd: missing file operand'
            p = self.resolve(args[0])
            if p not in FS:
                return 'xxd: %s: No such file or directory' % args[0]
            raw = FS[p]
            if p in ('/bin/chimney_ctl', '/bin/busybox') or 'base64' in raw[:20]:
                import base64
                try:
                    raw = base64.b64decode(raw).decode('latin-1')
                except Exception:
                    pass
            b = raw.encode('latin-1', 'replace')
            lines = []
            for i in range(0, len(b), 16):
                chunk = b[i:i + 16]
                hexpart = ' '.join('%02x' % c for c in chunk)
                asciipart = ''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)
                lines.append('%08x  %-47s  |%s|' % (i, hexpart, asciipart))
            return '\n'.join(lines)
        if cmd == 'base64':
            if not args:
                return 'base64: missing file operand'
            p = self.resolve(args[0])
            if p not in FS:
                return 'base64: %s: No such file or directory' % args[0]
            import base64
            # binary files are already stored as base64 text; return them verbatim
            if p in ('/var/log/vendor/phy_ring0', '/var/log/vendor/mems_fifo'):
                return FS[p]
            return base64.b64encode(FS[p].encode('latin-1', 'replace')).decode()
        if cmd == 'simulate_user':
            self.simulate()
            return 'User keypad interaction completed.'
        if cmd == 'unlock':
            if not args:
                return 'usage: unlock <PIN>'
            pin = args[0]
            if self.unlocked:
                return 'chimney already unlocked'
            if len(pin) != 6 or not pin.isdigit():
                self.attempts += 1
                return 'invalid PIN format (must be 6 digits)'
            if pin == self.pin:
                self.unlocked = True
                return ('Access granted. Chimney unlocked.\n' + FLAG)
            self.attempts += 1
            if self.attempts >= self.max_attempts:
                self.rotate()
                return ('Access denied. Attempts: %d/%d\n'
                        'LOCKOUT: session PIN rotated and diagnostics reset.' % (
                            self.max_attempts, self.max_attempts))
            return 'Access denied. Attempts: %d/%d' % (self.attempts, self.max_attempts)
        return '%s: command not found' % cmd


def banner():
    art = r"""
 _   _  ___    _   _  ___    _   _  ___  
| \ | |/ _ \  | | | |/ _ \  | | | |/ _ \ 
|  \| | | | | | |_| | | | | | |_| | | | |
| |\  | |_| | |  _  | |_| | |  _  | |_| |
|_| \_|\___/  |_| |_|\___/  |_| |_|\___/ 
  NO-HO-HO: This chimney looks locked!

  It's Christmas Eve, and Santa is stuck on the roof!
  The chimney lock is ENGAGED (3-attempt lockout armed).
  Inspect the system diagnostics, figure out the 6-digit access PIN,
  and unlock the chimney so Christmas can go on.

  Type 'help' to see available commands.
"""
    return art


def prompt(sess):
    return 'diag@chimney-lock:%s$ ' % sess.cwd


def main():
    sess = Session()
    sys.stdout.write(banner())
    sys.stdout.write(prompt(sess))
    sys.stdout.flush()
    for line in sys.stdin:
        try:
            out = sess.handle(line)
        except Exception as e:
            out = 'error: %s' % e
        if out == '__EXIT__':
            break
        if out:
            sys.stdout.write(out + '\n')
        sys.stdout.write(prompt(sess))
        sys.stdout.flush()


if __name__ == '__main__':
    main()
