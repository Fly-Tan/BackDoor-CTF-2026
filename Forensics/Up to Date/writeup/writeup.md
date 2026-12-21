# Writeup — Up to Date (Forensics, 435 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Forensics / Up to Date — 435 pts, 183 solves · [`../description.md`](../description.md)
- **Handout:** none shipped with the challenge (see `../description.md` for any external links)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The VM image and proxy log show a compromised software update. The flag is a SHA-256 hash of five recovered facts in the specified order.

## Solution

The proxy log shows a Notepad++ WinGUp request and the downloaded 8.8.9 installer. The applicable issue is `CVE-2025-15556`. The installer's USN `FILE_DELETE|CLOSE` record gives `2026-12-16T22:31:47Z`. A different deleted batch file was only staging and led to rejected hashes.

`host.exe` exposed the salt and ADS path for `sys_update.lnk:secret`. Using the SOFTWARE hive's MachineGuid with `sys_update_salt` as a SHA-256-derived RC4 key reveals `S3cr3t_LNK`. Another MachineGuid-based RC4 key, this time with `c2_config_salt`, decrypts six constants in `acme_telemetry.dll` into the uppercase Base32 configuration. The inventory URL in `agent_config.ini` is a decoy.

The secondary DLL and host were timestomped in the live filesystem. The volume shadow copy's USN `FILE_CREATE` records and the NTFS `$LogFile` both put their real creation at `2026-12-16T19:56:03Z`. That was the missing field in four earlier rejected hashes. Concatenate the five exact strings without separators, hash with SHA-256 and wrap the hex digest in `flag{...}`.

**Process**

1. Convert the OVA's VMDK to a raw disk and extract the NTFS partition read-only. Use the proxy log to identify the WinGUp request for the Notepad++ 8.8.9 installer. Match that version and update mechanism to `CVE-2025-15556`.
2. Follow the installer's NTFS file record, not the similarly named staging batch file. Its live USN journal has a `FILE_DELETE|CLOSE` event at `2026-12-16T22:31:47Z`, which supplies the deletion field.
3. Read the SOFTWARE hive's `MachineGuid`. The host binary supplies `sys_update_salt` and the alternate data stream name `sys_update.lnk:secret`. Derive the RC4 key from SHA-256 of the guide's specified MachineGuid/salt construction and decrypt that stream to obtain `S3cr3t_LNK`.
4. Repeat the MachineGuid-based derivation with `c2_config_salt` for the six encrypted constants in `acme_telemetry.dll`. Their decoded uppercase Base32 string is the configuration field. The clear inventory URL in `agent_config.ini` is not the requested value.
5. The live MFT timestamps of the host and DLL are altered. Enumerate Volume Shadow Copies, decode their USN records at 100-nanosecond precision and inspect the NTFS `$LogFile` standard-information updates. Independent `FILE_CREATE` and transaction records agree on `2026-12-16T19:56:03Z`.
6. Put the five fields in the challenge's exact order with no separators or newline. SHA-256 the resulting UTF-8 bytes and wrap the lowercase hex digest in `flag{}`. The evidence-backed timestamp corrected earlier rejected combinations.

| Position | Field                 | Exact value                                        |
| -------: | --------------------- | -------------------------------------------------- |
|        1 | CVE                   | `CVE-2025-15556`                                   |
|        2 | Installer removal     | `2026-12-16T22:31:47Z`                             |
|        3 | Link secret           | `S3cr3t_LNK`                                       |
|        4 | Payload creation      | `2026-12-16T19:56:03Z`                             |
|        5 | Encoded configuration | `MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====` |

The final hash is over the concatenation, not a JSON array or newline-separated file. The table fixes the exact byte order.

```python
import hashlib
fields = [
    "CVE-2025-15556", "2026-12-16T22:31:47Z", "S3cr3t_LNK",
    "2026-12-16T19:56:03Z", "MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====",
]
flag = "flag{" + hashlib.sha256("".join(fields).encode("utf-8")).hexdigest() + "}"
```

With the OVA's VMDK converted to `disk.raw`, these are the checks that recovered the creation time:

```sh
python3 fable_vss.py disk.raw info
python3 fable_vss.py disk.raw extract 0 fable_work/vss0 0 2 '$Extend/$UsnJrnl:$J' 113880
python3 fable_usn_dump.py 'fable_work/vss0/S_Extend_S_UsnJrnl@S_J' fable_work/vss0_usn.tsv
python3 fable_usn_dump.py evidence/usn.bin fable_work/usn.tsv
python3 fable_mft_dump.py fable_work/vss0/0 fable_work/mft_vss0.tsv
python3 fable_logfile_si.py fable_work/vss0/2 109085 109087
python3 fable_usn_jumps.py fable_work/usn.tsv
python3 fable_vss.py disk.raw extract live fable_work/live_jumplist 107061
python3 fable_jumplist.py fable_work/live_jumplist/107061
python3 fable_solve.py
```

Combines the independently recovered timestamps, CVE, secret, and configuration field into the final hash.

```python
"""Up to Date - recompute all five flag fields from extracted evidence.

Run (isolated, nothing from the image is executed):
    fable_venv/bin/python -I fable_solve.py

Inputs (all produced by read-only extraction, see fable_findings.md):
    evidence/SOFTWARE.hive, evidence/sys_update.secret, evidence/acme_telemetry.dll
    evidence/usn.bin                               live  $UsnJrnl:$J
    fable_work/vss0/S_Extend_S_UsnJrnl@S_J         $UsnJrnl:$J from the shadow copy

Output: prints the five component values and their evidence, and writes the
candidate flags to fable_candidates.secret (mode 0600).  Flags/hashes are never
printed to stdout.
"""
import base64
import datetime as dt
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EPOCH = dt.datetime(1601, 1, 1)


def p(*parts):
    return os.path.join(HERE, *parts)


def ft(ticks):
    t = EPOCH + dt.timedelta(microseconds=ticks // 10)
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07dZ' % (ticks % 10_000_000)


def sec(ticks):
    """Flag format: whole seconds, truncated (not rounded)."""
    return (EPOCH + dt.timedelta(seconds=ticks // 10_000_000)).strftime('%Y-%m-%dT%H:%M:%SZ')


def rc4(data, key):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def usn_records(path):
    data = open(path, 'rb').read()
    pos, n = 0, len(data)
    while pos + 60 <= n:
        size, major, minor = struct.unpack_from('<IHH', data, pos)
        if not (60 <= size <= 0x1000 and size % 8 == 0 and major == 2 and minor == 0 and pos + size <= n):
            pos += 8
            continue
        fref, pref, usn, ticks, reason, src, secid, attrs, nlen, noff = struct.unpack_from('<QQQQIIIIHH', data, pos + 8)
        if noff != 60 or noff + nlen > size or nlen % 2:
            pos += 8
            continue
        name = data[pos + noff:pos + noff + nlen].decode('utf-16le', 'replace')
        yield usn, ticks, fref & 0xFFFFFFFFFFFF, fref >> 48, pref & 0xFFFFFFFFFFFF, reason, name
        pos += size


FILE_CREATE, FILE_DELETE, CLOSE = 0x100, 0x200, 0x80000000
FAKE = 0x01DC6C6E3A06D180          # 2025-12-13T20:22:39.0000000Z, the stomped value


def si_images(logfile, created):
    """Look in a $LogFile for $STANDARD_INFORMATION images (C,M,E,A) of a file whose
    original creation tick is `created`: the pre-stomp image has C == A == created, the
    post-stomp image has C == FAKE and still A == created (same M in both)."""
    data = open(logfile, 'rb').read()
    want = struct.pack('<Q', created)
    before = after = False
    pos = data.find(want)
    while pos >= 0:
        if data[pos + 24:pos + 32] == want:                      # C at pos, A at pos+24
            m = data[pos + 8:pos + 16]
            before = True
            if data.find(struct.pack('<Q', FAKE) + m, 0) >= 0:
                k = data.find(struct.pack('<Q', FAKE) + m)
                after = after or data[k + 24:k + 32] == want
        pos = data.find(want, pos + 1)
    return before, after


def jumplist_witness(path, tick):
    """Explorer jump list DestList: is there an entry last used exactly at `tick`?"""
    try:
        import olefile
        data = olefile.OleFileIO(path).openstream('DestList').read()
    except Exception:                                            # noqa: BLE001
        return None
    pos, hits = 32, []
    while pos + 130 <= len(data):
        last = struct.unpack_from('<Q', data, pos + 100)[0]
        nchar = struct.unpack_from('<H', data, pos + 128)[0]
        target = data[pos + 130:pos + 130 + 2 * nchar].decode('utf-16le', 'replace')
        if last == tick:
            hits.append(target)
        pos += 130 + 2 * nchar + 4
    return hits


def main():
    # ---- field 1 ----------------------------------------------------------------
    cve = 'CVE-2025-15556'

    # ---- fields 3 and 5: static decryption -------------------------------------
    from regipy.registry import RegistryHive
    hive = RegistryHive(p('evidence', 'SOFTWARE.hive'))
    guid = next(v.value for v in hive.get_key('ROOT\\Microsoft\\Cryptography').iter_values()
                if v.name == 'MachineGuid')
    key = hashlib.sha256((guid + 'sys_update_salt').encode()).digest()
    secret = rc4(open(p('evidence', 'sys_update.secret'), 'rb').read(), key).decode('ascii')
    words = (0xecf615fbc69fdafc, 0xa41d441611332d02, 0x1b129901be574a9c,
             0x5aff2ac7e0ac6ff4, 0x4396d591d0b90557, 0xbc04ec1c8483d6b7)   # movabs constants in DllMain
    blob = b''.join(struct.pack('<Q', w) for w in words)
    dll = open(p('evidence', 'acme_telemetry.dll'), 'rb').read()
    assert all(struct.pack('<Q', w) in dll for w in words)
    key = hashlib.sha256((guid + 'c2_config_salt').encode()).digest()
    config = rc4(blob, key).decode('ascii')
    assert config == config.upper() and base64.b32decode(config)
    decoded = base64.b32decode(config).decode()

    # ---- field 4: original FILE_CREATE in the shadow copy's journal ------------
    creates = {}
    for usn, ticks, mft, seq, parent, reason, name in usn_records(p('fable_work', 'vss0', 'S_Extend_S_UsnJrnl@S_J')):
        if name in ('acme_telemetry.dll', 'host.exe') and parent == 106126 and reason == FILE_CREATE:
            creates.setdefault(name, []).append((usn, ticks, mft, seq))
    assert len(creates['acme_telemetry.dll']) == 1 and len(creates['host.exe']) == 1
    dll_usn, dll_ticks, dll_mft, dll_seq = creates['acme_telemetry.dll'][0]
    host_usn, host_ticks, host_mft, host_seq = creates['host.exe'][0]
    assert (dll_mft, dll_seq, host_mft, host_seq) == (109085, 4, 109087, 4)
    assert sec(dll_ticks) == sec(host_ticks)          # both payload files give the same whole second
    created = sec(dll_ticks)

    # ---- field 2: removals recorded in the live journal ------------------------
    removed = {}
    live_dll_create = 0
    for usn, ticks, mft, seq, parent, reason, name in usn_records(p('evidence', 'usn.bin')):
        if reason & FILE_DELETE and name in ('npp.8.8.9.Installer.exe', 'task_setup.bat', 'SetMace.exe',
                                             'ConsoleHost_history.txt'):
            removed.setdefault(name, []).append((usn, ticks))
        if name == 'acme_telemetry.dll' and reason & FILE_CREATE:
            live_dll_create += 1
    assert live_dll_create == 0                       # live journal was churned: no creation record left
    for name in removed:
        assert len(removed[name]) == 1, name
    inst = sec(removed['npp.8.8.9.Installer.exe'][0][1])
    bat = sec(removed['task_setup.bat'][0][1])
    setmace = sec(removed['SetMace.exe'][0][1])
    hist = sec(removed['ConsoleHost_history.txt'][0][1])

    print('1 CVE                  :', cve)
    print('2 artifact removed     :', inst, ' (npp.8.8.9.Installer.exe FILE_DELETE, live USN %d, %s)' % (
        removed['npp.8.8.9.Installer.exe'][0][0], ft(removed['npp.8.8.9.Installer.exe'][0][1])))
    print('    alt task_setup.bat :', bat, ' (%s)' % ft(removed['task_setup.bat'][0][1]))
    print('    alt SetMace.exe    :', setmace, ' (%s)' % ft(removed['SetMace.exe'][0][1]))
    print('    alt PS history     :', hist, ' (%s)' % ft(removed['ConsoleHost_history.txt'][0][1]))
    print('3 secret               :', secret)
    print('4 real creation        :', created, ' (acme_telemetry.dll FILE_CREATE, snapshot USN %d, %s; host.exe USN %d, %s)' % (
        dll_usn, ft(dll_ticks), host_usn, ft(host_ticks)))
    print('5 encoded config       :', config, ' (base32 ->', decoded + ')')

    # ---- independent witnesses for field 4 (never needed to compute it) --------
    for name, tick in (('acme_telemetry.dll', dll_ticks), ('host.exe', host_ticks)):
        snap = si_images(p('fable_work', 'vss0', '2'), tick)
        live = si_images(p('evidence', 'ntfs_logfile.bin'), tick)
        print('witness $LogFile %-18s snapshot before/after-stomp $SI images: %s/%s   live: %s/%s' % (
            name, snap[0], snap[1], live[0], live[1]))
        assert snap == (True, True) and live == (False, False)
    jl = jumplist_witness(p('fable_work', 'live_jumplist', '107061'), host_ticks)
    print('witness live Explorer jump list entry at host.exe creation tick:', jl)

    def flag(*vals):
        return 'flag{' + hashlib.sha256(''.join(vals).encode()).hexdigest() + '}'

    # benign AcmeCorp_AssetScan agent config (decoy for field 5), kept only as a fallback
    decoy = next(line.split('=', 1)[1].strip() for line in open(p('evidence', 'agent_config.ini'))
                 if line.startswith('endpoint_b32='))
    assert decoy != config and base64.b32decode(decoy).startswith(b'https://inventory.acmecorp.local')

    cands = [
        ('A primary: installer removal + snapshot-journal creation', (cve, inst, secret, created, config)),
        ('B alt: task_setup.bat removal + snapshot-journal creation', (cve, bat, secret, created, config)),
        ('C alt: SetMace.exe removal + snapshot-journal creation', (cve, setmace, secret, created, config)),
        ('D alt: ConsoleHost_history.txt removal + snapshot-journal creation', (cve, hist, secret, created, config)),
        ('E low: A with base32 padding stripped', (cve, inst, secret, created, config.rstrip('='))),
        ('F low: B with base32 padding stripped', (cve, bat, secret, created, config.rstrip('='))),
        ('G low: A with the agent_config.ini endpoint_b32 decoy as field 5', (cve, inst, secret, created, decoy)),
        ('H low: B with the agent_config.ini endpoint_b32 decoy as field 5', (cve, bat, secret, created, decoy)),
    ]

    # Sanity: reproduce the four previously rejected hashes from their documented tuples.
    old_raw, old_corr = '2025-12-13T20:22:39Z', '2026-12-16T22:24:49Z'
    rejected = {
        '#1 bat+raw': flag(cve, bat, secret, old_raw, config),
        '#2 installer+raw': flag(cve, inst, secret, old_raw, config),
        '#3 bat+clock-corrected': flag(cve, bat, secret, old_corr, config),
        '#4 installer+clock-corrected': flag(cve, inst, secret, old_corr, config),
    }
    try:
        notes = open(p('progress.md')).read()
    except OSError:
        notes = ''
    for label, value in rejected.items():
        print('rejected %-28s reproduced from tuple and present in progress.md: %s' % (
            label, value[5:-1] in notes))
    new = {flag(*vals) for _, vals in cands}
    assert not new & set(rejected.values())
    print('new candidates differ from all four rejected hashes: True')

    out = p('fable_candidates.secret')
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        os.chmod(out, 0o600)
        fh.write('# Up to Date - candidate flags (local only, mode 0600). Not submitted.\n')
        for label, vals in cands:
            fh.write('%s\n  values: %s\n  %s\n' % (label, ' | '.join(vals), flag(*vals)))
    print('wrote', os.path.relpath(out, HERE), 'mode', oct(os.stat(out).st_mode & 0o777), '(%d candidates, not printed)' % len(cands))


if __name__ == '__main__':
    sys.exit(main())
```

Enumerates Volume Shadow Copies and extracts historical NTFS records.

```python
"""Enumerate Volume Shadow Copy stores in the NTFS partition of disk.raw and
dump selected MFT records / files from each snapshot.

Usage (always run isolated, from anywhere):
  fable_venv/bin/python -I fable_vss.py disk.raw info
  fable_venv/bin/python -I fable_vss.py disk.raw mft <store#> <mft#> [<mft#> ...]
  fable_venv/bin/python -I fable_vss.py disk.raw extract <store#> <outdir> <mft#|path>[:stream] ...

Nothing from the image is executed; the image is only read.
"""
import datetime as dt
import io
import os
import struct
import sys

import pyvshadow

PART_OFFSET = 104448 * 512
EPOCH = dt.datetime(1601, 1, 1)


def ft(ticks):
    if ticks is None:
        return 'None'
    try:
        t = EPOCH + dt.timedelta(microseconds=ticks // 10)
    except OverflowError:
        return 'invalid(%d)' % ticks
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07dZ' % (ticks % 10_000_000)


class OffsetFile(io.RawIOBase):
    """Read-only window into a file starting at a byte offset."""

    def __init__(self, path, offset, size=None):
        self._f = open(path, 'rb')
        self._off = offset
        self._f.seek(0, 2)
        total = self._f.tell()
        self._size = (total - offset) if size is None else size
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, pos, whence=0):
        if whence == 0:
            self._pos = pos
        elif whence == 1:
            self._pos += pos
        else:
            self._pos = self._size + pos
        return self._pos

    def tell(self):
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self._size - self._pos
        n = max(0, min(n, self._size - self._pos))
        self._f.seek(self._off + self._pos)
        data = self._f.read(n)
        self._pos += len(data)
        return data

    def get_size(self):
        return self._size


class StoreFile(io.RawIOBase):
    """File-like view of a pyvshadow store (the reconstructed snapshot volume)."""

    def __init__(self, store):
        self._s = store
        self._size = store.get_size()
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, pos, whence=0):
        if whence == 0:
            self._pos = pos
        elif whence == 1:
            self._pos += pos
        else:
            self._pos = self._size + pos
        return self._pos

    def tell(self):
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self._size - self._pos
        n = max(0, min(n, self._size - self._pos))
        if n == 0:
            return b''
        self._s.seek(self._pos)
        out = bytearray()
        while len(out) < n:
            chunk = self._s.read(n - len(out))
            if not chunk:
                break
            out += chunk
        self._pos += len(out)
        return bytes(out)


def open_volume(path):
    fobj = OffsetFile(path, PART_OFFSET)
    vol = pyvshadow.volume()
    vol.open_file_object(fobj)
    return vol, fobj


def cmd_info(path):
    vol, _ = open_volume(path)
    n = vol.get_number_of_stores()
    print('stores:', n)
    for i in range(n):
        st = vol.get_store(i)
        print('store', i,
              'id', st.get_identifier(),
              'copy_id', st.get_copy_identifier(),
              'copy_set_id', st.get_copy_set_identifier(),
              'created', st.get_creation_time().isoformat() if st.get_creation_time() else None,
              'created_raw', ft(st.get_creation_time_as_integer()),
              'size', st.get_size(),
              'volume_size', st.get_volume_size(),
              'has_data', st.has_in_volume_data())


def ntfs_open(path, store_index):
    from dissect.ntfs import NTFS
    if store_index == 'live':
        fh = OffsetFile(path, PART_OFFSET)
        return NTFS(fh), None
    vol, _ = open_volume(path)
    st = vol.get_store(int(store_index))
    fh = StoreFile(st)
    return NTFS(fh), (vol, st)


def dump_record(ntfs, num):
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
    try:
        rec = ntfs.mft.get(num)
    except Exception as e:  # noqa
        print('  record', num, 'ERROR', type(e).__name__, e)
        return
    hdr = rec.header
    print('record %d seq %d flags %#x lsn %d links %d base %s' % (
        num, hdr.SequenceNumber, int(hdr.Flags), hdr.Lsn, hdr.ReferenceCount, hdr.BaseFileRecordSegment))
    for attr in rec.attributes.values() if hasattr(rec.attributes, 'values') else []:
        pass
    raw = rec.raw if hasattr(rec, 'raw') else None
    # Parse raw record ourselves for exact 100ns values.
    data = ntfs.mft.get(num).data if hasattr(ntfs.mft.get(num), 'data') else None
    for attrs in rec.attributes.values():
        for a in attrs:
            t = a.header.type
            name = a.header.name
            if int(t) == 0x10:
                si = a.attribute.attr
                print('  $SI  C %s  M %s  E %s  A %s  usn %s secid %s' % (
                    ft(si.CreationTime), ft(si.LastModificationTime), ft(si.LastChangeTime), ft(si.LastAccessTime),
                    getattr(si, 'Usn', None), getattr(si, 'SecurityId', None)))
            elif int(t) == 0x30:
                fn = a.attribute.attr
                print('  $FN  %-28r parent %d-%d  C %s  M %s  E %s  A %s  size %d' % (
                    a.attribute.file_name, fn.ParentDirectory.SegmentNumberLowPart, fn.ParentDirectory.SequenceNumber,
                    ft(fn.CreationTime), ft(fn.LastModificationTime), ft(fn.LastChangeTime), ft(fn.LastAccessTime),
                    fn.FileSize))
            elif int(t) == 0x80:
                print('  $DATA name=%r resident=%s size=%s' % (name, a.header.resident, a.header.size))
            else:
                print('  attr %#x name=%r' % (int(t), name))


def cmd_mft(path, store_index, nums):
    ntfs, keep = ntfs_open(path, store_index)
    for n in nums:
        dump_record(ntfs, int(n))


def cmd_extract(path, store_index, outdir, specs):
    ntfs, keep = ntfs_open(path, store_index)
    os.makedirs(outdir, exist_ok=True)
    for spec in specs:
        stream = ''
        target = spec
        if ':' in spec:
            target, stream = spec.split(':', 1)
        try:
            rec = ntfs.mft.get(int(target)) if target.isdigit() else ntfs.mft.get(target)
            fh = rec.open(stream) if stream else rec.open()
            safe = spec.replace('/', '_').replace('\\', '_').replace(':', '@').replace('$', 'S_')
            outp = os.path.join(outdir, safe)
            total = 0
            with open(outp, 'wb') as out:
                os.chmod(outp, 0o600)
                while True:
                    buf = fh.read(1 << 20)
                    if not buf:
                        break
                    out.write(buf)
                    total += len(buf)
            print('extracted', spec, '->', outp, total)
        except Exception as e:  # noqa
            print('FAILED', spec, type(e).__name__, e)


if __name__ == '__main__':
    path, cmd = sys.argv[1], sys.argv[2]
    if cmd == 'info':
        cmd_info(path)
    elif cmd == 'mft':
        cmd_mft(path, sys.argv[3], sys.argv[4:])
    elif cmd == 'extract':
        cmd_extract(path, sys.argv[3], sys.argv[4], sys.argv[5:])
    else:
        sys.exit(__doc__)
```

Decodes USN journal records with their original 100-nanosecond timestamps.

```python
"""Parse evidence/usn.bin (raw $UsnJrnl:$J stream, USN_RECORD_V2) into a TSV.

Usage: python3 -I fable_usn_dump.py evidence/usn.bin fable_work/usn.tsv
Columns: offset, usn, time(UTC, 100ns precision), mft, seq, parent_mft, parent_seq,
reason(hex), reason(names), source_info(hex), attrs(hex), name
"""
import struct, sys, datetime as dt

REASONS = [
 (0x1,'DATA_OVERWRITE'),(0x2,'DATA_EXTEND'),(0x4,'DATA_TRUNCATION'),
 (0x10,'NAMED_DATA_OVERWRITE'),(0x20,'NAMED_DATA_EXTEND'),(0x40,'NAMED_DATA_TRUNCATION'),
 (0x100,'FILE_CREATE'),(0x200,'FILE_DELETE'),(0x400,'EA_CHANGE'),(0x800,'SECURITY_CHANGE'),
 (0x1000,'RENAME_OLD_NAME'),(0x2000,'RENAME_NEW_NAME'),(0x4000,'INDEXABLE_CHANGE'),
 (0x8000,'BASIC_INFO_CHANGE'),(0x10000,'HARD_LINK_CHANGE'),(0x20000,'COMPRESSION_CHANGE'),
 (0x40000,'ENCRYPTION_CHANGE'),(0x80000,'OBJECT_ID_CHANGE'),(0x100000,'REPARSE_POINT_CHANGE'),
 (0x200000,'STREAM_CHANGE'),(0x400000,'TRANSACTED_CHANGE'),(0x800000,'INTEGRITY_CHANGE'),
 (0x80000000,'CLOSE')]
EPOCH = dt.datetime(1601,1,1)

def ft(ticks):
    t = EPOCH + dt.timedelta(microseconds=ticks//10)
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07d' % (ticks % 10_000_000)

def records(data):
    pos = 0; n = len(data)
    while pos + 60 <= n:
        size, major, minor = struct.unpack_from('<IHH', data, pos)
        if not (60 <= size <= 0x1000 and size % 8 == 0 and major == 2 and minor == 0 and pos + size <= n):
            pos += 8; continue
        fref, pref, usn, ticks, reason, src, secid, attrs, nlen, noff = struct.unpack_from('<QQQQIIIIHH', data, pos+8)
        if noff != 60 or noff + nlen > size or nlen % 2:
            pos += 8; continue
        name = data[pos+noff:pos+noff+nlen].decode('utf-16le','replace')
        yield pos, usn, ticks, fref & 0xFFFFFFFFFFFF, fref >> 48, pref & 0xFFFFFFFFFFFF, pref >> 48, reason, src, attrs, name
        pos += size

def rnames(r):
    return '|'.join(n for b,n in REASONS if r & b)

if __name__ == '__main__':
    data = open(sys.argv[1],'rb').read()
    with open(sys.argv[2],'w') as out:
        c = 0
        for pos, usn, ticks, mft, seq, pmft, pseq, reason, src, attrs, name in records(data):
            out.write('\t'.join(map(str,[pos, usn, ft(ticks), mft, seq, pmft, pseq, '%#x'%reason, rnames(reason), '%#x'%src, '%#x'%attrs, name]))+'\n')
            c += 1
    print('records', c)
```

Reads the MFT entries and preserves their exact NTFS timestamps.

```python
"""Dump an extracted NTFS $MFT file to TSV with exact 100ns timestamps.

Usage: python3 -I fable_mft_dump.py <mft.bin> <out.tsv>

Columns:
 rec, seq, inuse, isdir, lsn, links, base_rec, parent, parent_seq, path,
 si_c, si_m, si_e, si_a, si_usn, fn_c, fn_m, fn_e, fn_a, size, streams, flags_note

fn_* come from the Win32/POSIX-namespace $FILE_NAME (namespace != 2), i.e. the
long name.  `streams` lists $DATA stream names with sizes ("" = unnamed).
`flags_note` holds simple timestomp hints (SI_C<FN_C, zero sub-second parts).
"""
import datetime as dt
import struct
import sys

EPOCH = dt.datetime(1601, 1, 1)
REC = 1024


def ft(ticks):
    if not ticks:
        return '-'
    try:
        t = EPOCH + dt.timedelta(microseconds=ticks // 10)
    except OverflowError:
        return 'invalid'
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07d' % (ticks % 10_000_000)


def fixup(rec):
    rec = bytearray(rec)
    uoff, ucnt = struct.unpack_from('<HH', rec, 4)
    if uoff + 2 * ucnt > len(rec) or ucnt < 2:
        return None
    usn = rec[uoff:uoff + 2]
    for i in range(1, ucnt):
        pos = i * 512 - 2
        if pos + 2 > len(rec):
            break
        if rec[pos:pos + 2] != usn:
            return None
        rec[pos:pos + 2] = rec[uoff + 2 * i:uoff + 2 * i + 2]
    return rec


def parse(rec):
    if rec[:4] != b'FILE':
        return None
    rec = fixup(rec)
    if rec is None:
        return None
    lsn, seq, links, aoff, flags, used, alloc, base = struct.unpack_from('<QHHHHIIQ', rec, 8)
    out = dict(seq=seq, links=links, flags=flags, lsn=lsn, base=base & 0xFFFFFFFFFFFF, si=None, fns=[], streams=[])
    pos = aoff
    while pos + 16 <= min(used, len(rec)):
        atype, alen = struct.unpack_from('<II', rec, pos)
        if atype == 0xFFFFFFFF or alen < 16 or pos + alen > len(rec):
            break
        nonres = rec[pos + 8]
        nlen = rec[pos + 9]
        noff = struct.unpack_from('<H', rec, pos + 10)[0]
        aname = rec[pos + noff:pos + noff + 2 * nlen].decode('utf-16le', 'replace') if nlen else ''
        if not nonres:
            clen, coff = struct.unpack_from('<IH', rec, pos + 16)
            content = bytes(rec[pos + coff:pos + coff + clen])
        else:
            content = None
        if atype == 0x10 and content and len(content) >= 48:
            c, m, e, a = struct.unpack_from('<QQQQ', content, 0)
            usn = struct.unpack_from('<Q', content, 64)[0] if len(content) >= 72 else 0
            out['si'] = (c, m, e, a, usn)
        elif atype == 0x30 and content and len(content) >= 66:
            parent = struct.unpack_from('<Q', content, 0)[0]
            c, m, e, a = struct.unpack_from('<QQQQ', content, 8)
            nl, ns = content[64], content[65]
            name = content[66:66 + 2 * nl].decode('utf-16le', 'replace')
            out['fns'].append((parent & 0xFFFFFFFFFFFF, parent >> 48, c, m, e, a, ns, name))
        elif atype == 0x80:
            if nonres:
                size = struct.unpack_from('<Q', rec, pos + 48)[0]
            else:
                size = len(content)
            out['streams'].append((aname, size, 'R' if not nonres else 'N'))
        pos += alen
    return out


def main(src, dst):
    data = open(src, 'rb').read()
    n = len(data) // REC
    recs = {}
    for i in range(n):
        r = parse(data[i * REC:(i + 1) * REC])
        if r:
            recs[i] = r
    # merge extension records' $DATA/$FN into base for stream listing
    for i, r in recs.items():
        b = r['base']
        if b and b in recs and b != i:
            recs[b]['streams'].extend(r['streams'])
            recs[b]['fns'].extend(r['fns'])

    def best_fn(r):
        if not r['fns']:
            return None
        longs = [f for f in r['fns'] if f[6] != 2]
        return (longs or r['fns'])[0]

    cache = {}

    def path(i, depth=0):
        if i in cache:
            return cache[i]
        if i == 5:
            return ''
        r = recs.get(i)
        if not r or depth > 64:
            return '<orphan-%d>' % i
        f = best_fn(r)
        if not f:
            return '<noname-%d>' % i
        p = path(f[0], depth + 1)
        res = (p + '/' if p else '') + f[7]
        cache[i] = res
        return res

    with open(dst, 'w', encoding='utf-8', errors='replace') as out:
        for i in sorted(recs):
            r = recs[i]
            if r['base']:
                continue
            f = best_fn(r)
            si = r['si'] or (0, 0, 0, 0, 0)
            notes = []
            if f and si[0] and f[2]:
                if si[0] < f[2]:
                    notes.append('SI_C<FN_C')
                if si[0] % 10_000_000 == 0:
                    notes.append('SI_C_zero_subsec')
                if f[2] % 10_000_000 == 0:
                    notes.append('FN_C_zero_subsec')
            streams = ';'.join('%s:%d:%s' % s for s in r['streams'])
            row = [i, r['seq'], int(bool(r['flags'] & 1)), int(bool(r['flags'] & 2)), r['lsn'], r['links'], r['base'],
                   f[0] if f else '', f[1] if f else '', path(i),
                   ft(si[0]), ft(si[1]), ft(si[2]), ft(si[3]), si[4],
                   ft(f[2]) if f else '-', ft(f[3]) if f else '-', ft(f[4]) if f else '-', ft(f[5]) if f else '-',
                   max([s[1] for s in r['streams'] if s[0] == ''] or [0]), streams, ','.join(notes)]
            out.write('\t'.join(str(x).replace('\t', ' ').replace('\n', ' ') for x in row) + '\n')
    print('records', len(recs))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
```

Finds standard-information timestamp changes in NTFS transaction records.

```python
"""Decode NTFS $LogFile client records that update $STANDARD_INFORMATION of given MFT records.

Usage: python3 -I fable_logfile_si.py <logfile.bin> <mft#> [<mft#> ...]

For every UpdateResidentValue (0x07) redo/undo pair whose target is the MFT
cluster of one of the records and whose record_offset/attribute_offset point at
the $SI timestamps (record offset 0x38, attribute offset 0x18), print the LSN,
the redo image (new values) and the undo image (previous values) as C/M/E/A.
Only reads the file; assumes 4096-byte RCRD pages, 1024-byte MFT records and
4096-byte clusters (true for this image).
"""
import datetime as dt
import struct
import sys

EPOCH = dt.datetime(1601, 1, 1)
PAGE = 4096
OPS = {0x00: 'Noop', 0x02: 'InitializeFileRecordSegment', 0x03: 'DeallocateFileRecordSegment',
       0x05: 'CreateAttribute', 0x06: 'DeleteAttribute', 0x07: 'UpdateResidentValue',
       0x08: 'UpdateNonResidentValue', 0x09: 'UpdateMappingPairs', 0x0E: 'AddIndexEntryAllocation',
       0x0F: 'DeleteIndexEntryAllocation', 0x13: 'UpdateFileNameAllocation', 0x12: 'UpdateFileNameRoot',
       0x0C: 'AddIndexEntryRoot', 0x0D: 'DeleteIndexEntryRoot'}


def ft(v):
    try:
        t = EPOCH + dt.timedelta(microseconds=v // 10)
    except OverflowError:
        return 'invalid'
    if not 1990 < t.year < 2100:
        return 'n/a(%#x)' % v
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07dZ' % (v % 10_000_000)


def fixed_page(buf):
    if buf[:4] != b'RCRD':
        return None
    page = bytearray(buf)
    uoff, ucnt = struct.unpack_from('<HH', page, 4)
    if uoff + 2 * ucnt > PAGE or ucnt != PAGE // 512 + 1:
        return None
    for i in range(1, ucnt):
        pos = i * 512 - 2
        page[pos:pos + 2] = page[uoff + 2 * i:uoff + 2 * i + 2]
    return bytes(page)


def main():
    path = sys.argv[1]
    targets = {}
    for a in sys.argv[2:]:
        n = int(a)
        byte = n * 1024
        targets[(byte // 4096, (byte % 4096) // 512)] = n
    data = open(path, 'rb').read()
    seen = set()
    for poff in range(0, len(data) - PAGE + 1, PAGE):
        page = fixed_page(data[poff:poff + PAGE])
        if page is None:
            continue
        for off in range(0x40, PAGE - 0x58, 8):
            lsn, prev_lsn, undo_next, dlen, cid, rtype, txid, flags = struct.unpack_from('<QQQIIIIH', page, off)
            if rtype != 1 or not (0x28 <= dlen <= 0x400) or lsn == 0 or lsn >> 40:
                continue
            c = off + 0x30
            if c + 0x28 > PAGE:
                continue
            (redo_op, undo_op, redo_off, redo_len, undo_off, undo_len, tattr, nlcn,
             rec_off, attr_off, cbo, _r, tvcn) = struct.unpack_from('<HHHHHHHHHHHHQ', page, c)
            if redo_op != 0x07 or undo_op != 0x07 or nlcn != 1:
                continue
            key = (tvcn, cbo)
            if key not in targets:
                continue
            if c + max(redo_off + redo_len, undo_off + undo_len) > PAGE:
                continue
            if (lsn, key) in seen:
                continue
            seen.add((lsn, key))
            redo = page[c + redo_off:c + redo_off + redo_len]
            undo = page[c + undo_off:c + undo_off + undo_len]
            print('LSN %d  file_off %#x  mft %d  record_off %#x attr_off %#x  redo_len %d undo_len %d' % (
                lsn, poff + off, targets[key], rec_off, attr_off, redo_len, undo_len))
            if rec_off == 0x38 and attr_off == 0x18 and redo_len >= 32 and undo_len >= 32:
                r = struct.unpack_from('<QQQQ', redo, 0)
                u = struct.unpack_from('<QQQQ', undo, 0)
                print('    undo (before): C %s  M %s  E %s  A %s' % tuple(ft(x) for x in u))
                print('    redo (after) : C %s  M %s  E %s  A %s' % tuple(ft(x) for x in r))
            else:
                print('    redo %s' % redo[:48].hex())
                print('    undo %s' % undo[:48].hex())


if __name__ == '__main__':
    main()
```

Finds clock jumps in the decoded USN journal timeline.

```python
"""Print clock discontinuities in a USN TSV (from fable_usn_dump.py).
Usage: python3 -I fable_usn_jumps.py <usn.tsv> [forward_gap_seconds=600]
A row is printed when time goes backwards by >2s or forwards by more than the gap.
"""
import sys, datetime as dt
gap = float(sys.argv[2]) if len(sys.argv) > 2 else 600.0
prev = None; prev_row = None
def parse(s):
    return dt.datetime.strptime(s[:26], '%Y-%m-%dT%H:%M:%S.%f')
n = 0
for line in open(sys.argv[1], encoding='utf-8', errors='replace'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 12: continue
    t = parse(f[2]); n += 1
    if prev is not None:
        d = (t - prev).total_seconds()
        if d < -2 or d > gap:
            print('JUMP %+.3fs' % d)
            print('   before: usn=%s %s %s' % (prev_row[1], prev_row[2], prev_row[11]))
            print('   after : usn=%s %s %s' % (f[1], f[2], f[11]))
    else:
        print('FIRST usn=%s %s %s' % (f[1], f[2], f[11]))
    prev = t; prev_row = f
print('LAST usn=%s %s %s' % (prev_row[1], prev_row[2], prev_row[11]))
print('records', n)
```

Decodes Jump List entries that link a user action to the installer.

```python
"""Parse the DestList stream of an *.automaticDestinations-ms jump list (static, read-only).

Usage: fable_venv/bin/python -I fable_jumplist.py <extracted .automaticDestinations-ms>

Prints one line per DestList entry: entry id (hex = name of the LNK stream), NetBIOS host,
last recorded access time (UTC), access count and the target path.
"""
import datetime as dt
import struct
import sys

import olefile

EPOCH = dt.datetime(1601, 1, 1)


def ft(ticks):
    if not ticks:
        return '-'
    try:
        t = EPOCH + dt.timedelta(microseconds=ticks // 10)
    except OverflowError:
        return 'invalid'
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + '%07dZ' % (ticks % 10_000_000)


def main():
    ole = olefile.OleFileIO(sys.argv[1])
    print('streams:', ' '.join('/'.join(s) for s in ole.listdir()))
    data = ole.openstream('DestList').read()
    version, n_entries, n_pinned = struct.unpack_from('<III', data, 0)
    print('DestList version %d entries %d pinned %d size %d' % (version, n_entries, n_pinned, len(data)))
    pos = 32
    fixed = 130 if version >= 3 else 114          # Win10 (v3/v4) vs Win7/8 (v1) entry header size
    while pos + fixed <= len(data):
        host = data[pos + 72:pos + 88].split(b'\0')[0].decode('ascii', 'replace')
        entry_id = struct.unpack_from('<I', data, pos + 88)[0]
        count = struct.unpack_from('<f', data, pos + 96)[0]
        last = struct.unpack_from('<Q', data, pos + 100)[0]
        pin = struct.unpack_from('<i', data, pos + 108)[0]
        if version >= 3:
            nchar = struct.unpack_from('<H', data, pos + 128)[0]
            path = data[pos + 130:pos + 130 + 2 * nchar].decode('utf-16le', 'replace')
            pos += 130 + 2 * nchar + 4
        else:
            nchar = struct.unpack_from('<H', data, pos + 112)[0]
            path = data[pos + 114:pos + 114 + 2 * nchar].decode('utf-16le', 'replace')
            pos += 114 + 2 * nchar
        print('entry %x host %s last_access %s count %.2f pin %d path %s' % (entry_id, host, ft(last), count, pin, path))


if __name__ == '__main__':
    main()
```

**Flag:** `flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}`
