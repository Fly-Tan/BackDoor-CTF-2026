# Writeup — Understand The Flow (Rev, 413 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Rev / Understand The Flow — 413 pts, 211 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The firmware prompt describes rows, columns and an inward spiral. The file is an EFI application that accepts a small encoded program.

## Solution

The input is Base64 for a tiny movement VM. The decoder accepts printable operand bytes, at most 64 instructions, and a terminating `}`. The canvas is 16 columns by 91 rows. Drawing 91 left-to-right rows, then 16 bottom-to-top columns, then eight rings of an inward spiral gives 139 segments. Before drawing, the VM XORs each segment index into its start cell. Leaving that side effect out turns the supposed art into noise.

The script below builds the short program, applies the same in-place neighbor XOR as the EFI, and checks all 1,456 canvas bytes against the unmodified application in an isolated harness. The visible glyphs, read downward in order, form the flag.

**Process**

1. The attachment is an x86-64 EFI PE. Static tracing shows its input is a Base64 string that decodes to a movement VM program. The parser accepts printable operands, at most 64 instructions and a final `}`; plain-text guesses execute no movements.
2. Decode the opcode and operand tables. The useful operations set/add/subtract registers, branch and draw horizontal or vertical segments. Encode each operand `n` as `chr(33 + (n+54) % 94)` before Base64 wrapping.
3. Treat the 1,456-byte canvas as 16 columns by 91 rows. Draw 91 left-to-right rows, sixteen bottom-to-top columns and eight inward spiral rings, for 139 segments. XOR the segment number into its start cell before drawing, as the VM does.
4. Each visited cell XORs with the low byte of the sum of its current orthogonal neighbors, in place. Omitting start-cell markers produces mostly nonprintable output; including them yields twelve glyph bands. The isolated EFI run matches all 1,456 canvas bytes and all 139 movement records.
5. Render the bytes as 91 rows of 16. Mark byte values 36, 38, 64, 66, 77 and 87 as filled cells, then read the glyph bands downward to obtain the flag.

Runs the EFI attachment in an isolated local harness and records its state transitions.

```python
"""Isolated EFI runner for this attachment. Never print the guest's data."""
import hashlib
import os
from pathlib import Path
import resource
import selectors
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SRC = ROOT/'wave2_secondary_efi.c'
EXE = ROOT/'wave2_secondary_efi'
IMG = ROOT/'dist/BOOTX64.EFI'
EXPECTED = 'b90c7825457d968d20a276577173492774475db222c82f7088b0646dac02d3e5'
DISPLAY = 1280 * 800 * 4
CANVAS = 0x5b0
MOVES = 512 * 4
RAW_SIZE = DISPLAY + CANVAS + MOVES


def build():
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='wave2_secondary_build_') as tmp:
        target = Path(tmp)/EXE.name
        subprocess.run(['gcc', '-static', '-pipe', '-O2', '-fno-strict-aliasing',
                        '-Wall', '-o', str(target), str(SRC)],
                       check=True, env=dict(os.environ, TMPDIR=tmp))
        target.chmod(0o700)
        target.replace(EXE)


def cap():
    for limit, n in [(resource.RLIMIT_CORE, 0), (resource.RLIMIT_AS, 96 << 20),
                     (resource.RLIMIT_CPU, 12), (resource.RLIMIT_FSIZE, 0)]:
        resource.setrlimit(limit, (n, n))


def run(inp=b'x', trace=False):
    if IMG.is_symlink() or IMG.parent.resolve() != ROOT/'dist':
        raise RuntimeError('Unexpected file location')
    if hashlib.sha256(IMG.read_bytes()).hexdigest() != EXPECTED:
        raise RuntimeError('Unexpected build')
    if EXE.is_symlink() or not EXE.exists() or EXE.stat().st_mtime_ns < SRC.stat().st_mtime_ns:
        build()
    cmd = ['bwrap', '--unshare-all', '--new-session', '--die-with-parent',
           '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/',
           '--ro-bind', str(EXE), '/wave2_secondary_efi',
           '--ro-bind', str(IMG), '/wave2_secondary_image',
           '--remount-ro', '/', '--', '/wave2_secondary_efi']
    if trace:
        cmd.append('trace')
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, preexec_fn=cap, bufsize=0) as p:
        p.stdin.write(inp[:4096])
        p.stdin.close()
        data = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            while selector.select(14):
                chunk = p.stdout.read(65536)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > 6 << 20:
                    p.kill()
                    raise RuntimeError('Oversize guest output')
            else:
                p.kill()
                raise RuntimeError('Sandbox timeout')
        code = p.wait(timeout=4)
    if code or len(data) < 4096:
        raise RuntimeError(('sandbox', code, len(data)))
    events = [e for e in struct.iter_unpack('<4I', data[:4096]) if e[0]]
    return events, bytes(data[4096:])


def observe(inp=b'x'):
    """Return visit counts, sampled instructions and parser return for small probes."""
    _, raw = run(inp, True)
    if len(raw) != RAW_SIZE + 5*0x1500 + 4:
        raise RuntimeError('Incomplete trace')
    code = raw[RAW_SIZE:RAW_SIZE+0x1500]
    hits = struct.unpack('<5376I', raw[RAW_SIZE+0x1500:-4])
    return {i+0x4000:n for i,n in enumerate(hits) if n}, code, int.from_bytes(raw[-4:], 'little')


if __name__ == '__main__':
    from base64 import b64encode
    for probe, expected in [(b'x', 0), (b64encode(b'zWWW}'), 1)]:
        counts, code, got = observe(probe)
        assert got == expected and counts[0x4700] == 1
        if got:
            assert code[0x924:0x931] == b'kqwzxvnpmbgh}'
            assert list(code[0x9a0:0x9ad]) == [2,2,2,3,3,3,3,1,2,3,3,3,0]
            assert counts[0x5000] == 1
    print('Parser controls, opcode table, arities and one-cell drawing trace verified.')
```

Models the canvas rules and encodes the movement program that reaches the target state.

```python
"""Independently model the canvas and encode the matching EFI movement program."""
from base64 import b64encode
from pathlib import Path
from itertools import groupby
import os
import re
import argparse

ROOT = Path(__file__).resolve().parent
W,H=16,91
SIZE=W*H

def segments():
    for y in range(H):
        yield 'z',y,0,W-1
    for x in range(W):
        yield 'v',x,H-1,0
    for i in range(W//2):
        yield 'z',i,i,W-1-i
        yield 'v',W-1-i,i+1,H-1-i
        yield 'z',H-1-i,W-2-i,i
        yield 'v',i,H-2-i,i+1

def cells(segment):
    op,index,first,last=segment
    step=1 if first<=last else -1
    for k in range(first,last+step,step):
        yield (k,index) if op=='z' else (index,k)

def draw(stamp=True):
    a=bytearray((ROOT/'dist/BOOTX64.EFI').read_bytes()[0x3800:0x3800+SIZE])
    assert len(a)==SIZE
    passes=list(segments())
    for group in (passes[:H],passes[H:H+W],passes[H+W:]):
        visit=[xy for s in group for xy in cells(s)]
        assert len(visit)==len(set(visit))==SIZE
    if stamp:
        for j,s in enumerate(passes):
            x,y=next(cells(s))
            a[W*y+x]^=j
    for s in passes:
        for x,y in cells(s):
            p=W*y+x
            total=(a[p-1] if x else 0)+(a[p+1] if x+1<W else 0)
            total+=(a[p-W] if y else 0)+(a[p+W] if y+1<H else 0)
            a[p]^=total&255
    return bytes(a)

def program():
    # r0, r1, r2, r3 denote left, right, top, bottom. r4 counts iterations.
    code=[]
    def emit(op,*args):
        assert all(0<=a<94 for a in args)
        code.append(op.encode()+bytes(33+(a+54)%94 for a in args))
    emit('k',1,W-1)
    emit('k',4,H)
    rows=len(code)
    emit('z',2,0,1)
    emit('q',2,1)
    emit('m',4,rows)
    emit('k',2,0)
    emit('k',3,H-1)
    emit('k',4,W)
    cols=len(code)
    emit('v',0,3,2)
    emit('q',0,1)
    emit('m',4,cols)
    emit('k',0,0)
    emit('k',4,W//2)
    spiral=len(code)
    emit('z',2,0,1)
    emit('q',2,1)
    emit('v',1,2,3)
    emit('w',1,1)
    emit('z',3,1,0)
    emit('w',3,1)
    emit('v',0,3,2)
    emit('q',0,1)
    emit('m',4,spiral)
    emit('}')
    assert len(code)<=64
    return b64encode(b''.join(code))

def validate(a):
    from wave2_secondary_lab import run, DISPLAY, RAW_SIZE
    seq=program()
    events,raw=run(seq)
    assert events[-1]==(7,0,0,0) and len(raw)==RAW_SIZE
    actual=raw[DISPLAY:DISPLAY+SIZE]
    moves=raw[DISPLAY+SIZE:]
    expected=b''.join(bytes((int(op=='v'),index,start,end)) for op,index,start,end in segments())
    assert moves.startswith(expected) and not any(moves[len(expected):])
    print('EFI movement records matched',len(expected)//4)
    print('EFI bytes equal to model',sum(x==y for x,y in zip(a,actual)),'of',SIZE)
    assert actual==a
    assert not any(raw[:DISPLAY])

def read_canvas(a):
    # Two palettes create variable shading but a clean binary separation.
    ink = {36,38,64,66,77,87}
    paper = {34,39,44,45,46,96}
    assert set(a)==ink|paper
    rows=[''.join('#' if c in ink else ' ' for c in a[i:i+W])
          for i in range(0,SIZE,W)]
    glyphs=[list(lines) for used,lines in groupby(rows,lambda r:bool(r.strip())) if used]
    assert len(glyphs)==12
    fmt=(ROOT/'description.md').read_text()
    prefix=re.search(r'(?i)flag format:\s*([A-Za-z0-9_]+)\{',fmt)[1]

    def read_glyph(lines):
        # Recognize the block capitals on this canvas by their strokes.
        n=[s.count('#') for s in lines]
        left=[s.index('#') for s in lines]
        right=[s.rindex('#') for s in lines]
        if n==[14,2,10,2,2,2] and max(left)==0:
            return 'F'
        if n==[2,2,2,2,14] and max(left)==0:
            return 'L'
        if n==[10,8,14,8,8] and lines[1]==lines[3]==lines[4]:
            return 'A'
        if n==[12,4,2,9,4,12] and right[2]<4 and right[3]>12:
            return 'G'
        if n==[12,4,2,2,4,12] and max(right[2:4])<4:
            return 'C'
        if n==[12,2,12,2,12] and right[1]<4 and left[3]>11:
            return 'S'
        if n==[10,12,12,12,8] and all(
                l.startswith('#####') and l.endswith('#####') for l in lines):
            diagonal=[l[4:12].find('#') for l in lines[:4]]
            if diagonal==sorted(diagonal) and diagonal[-1]>diagonal[0]:
                return 'N'
        if n==[8]*5 and left==sorted(left) and right==sorted(right,reverse=True):
            if right[-1]-left[-1]==7 and right[0]-left[0]==15:
                return 'V'
        if len(lines)==13 and n[0]==n[-1]==6 and n[6]==3:
            if left[6]<left[0] and right[6]<right[0]:
                return '{'
            if left[6]>left[0] and right[6]>right[0]:
                return '}'
        raise ValueError('Unrecognized glyph at band %d' % (1+glyphs.index(lines)))

    candidate=''.join(map(read_glyph,glyphs))
    assert re.fullmatch(re.escape(prefix)+r'\{[A-Z]{6}\}',candidate)
    return candidate,rows

def save_result(candidate,rows):
    # Never emit the rendered private result to a terminal or log.
    path=ROOT/'wave2_secondary_result.txt'
    data=(candidate+'\n\n'+'\n'.join(row.rstrip() for row in rows)+'\n').encode('ascii')
    if path.is_symlink():
        raise RuntimeError('Unexpected destination')
    if path.exists():
        if path.read_bytes()!=data or path.stat().st_mode&0o077:
            raise RuntimeError('Existing result differs or has unexpected permissions')
        return
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(data)

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--verify',action='store_true',help='test the full input in the isolated EFI lab')
    ap.add_argument('--save',action='store_true',help='write private transcription and drawing locally')
    args=ap.parse_args()
    a=draw()
    print('segments',len(list(segments())),'input bytes',len(program()))
    print('printable',sum(32<=v<=126 for v in a),'symbols',len(set(a)))
    if args.verify:validate(a)
    candidate,rows=read_canvas(a)
    print('Recognized all',len(candidate),'glyphs. Format matches the description.')
    if args.save:save_result(candidate,rows)
```

**Flag:** `FLAG{CANVAS}`
