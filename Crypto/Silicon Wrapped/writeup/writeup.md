# Writeup — Silicon Wrapped (Crypto, 452 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / Silicon Wrapped — 452 pts, 157 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** `nc 127.0.0.1 6006` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Crypto/Silicon Wrapped/recreate" && ./serve.sh` · solver: `python3 solve/solve.py 127.0.0.1 6006`
- **Note:** the scripts below still point at the original host (`136.71.x.x`); swap in `127.0.0.1` + the local port above to run them against the recreation.

---

## Description

An Ascon-AEAD128 session wraps a track under a chip-derived key. The service offers `PLAY`, `PROBE` and an EQ setting that makes an internal ring oscillator droop.

## Solution

The demo key decrypts only the demo vector. A separate Ascon implementation matches that vector. Live nonce/tag pairs and sixteen final-round fault bits must be collected on one connection. A droop at a chosen final S-box clock reports whether a four-bit AND slice is zero. The tag and inverse linear diffusion constrain the unknown key.

With 1,024 observations per slice, one term-0 key candidate authenticated the session’s wrapped ciphertext; the term-1 candidate failed. Decrypting and sending the secret through `SUBMIT` returned the flag.

**Process**

1. Implement Ascon-AEAD128 independently and compare its test tag with `f523e27ab4b751e63f2a0e84b72c9a6e`. The demo key and wrapped payload are test material, not the live secret.
2. Keep a single live connection because its `WRAPPED` ciphertext and key change by session. Use `PLAY` to obtain nonce/tag pairs and `PROBE` to decode the 4,800-sample logic trace. EQ controls oscillator droop timing.
3. Align sixteen EQ settings to the final-round S-box clocks. At each clock, `FAULT_DETECTED` reports whether the targeted four-bit AND slice is nonzero. Adjacent sample positions do not produce that signal.
4. Combine the fault bits with the known tag and inverse Ascon linear diffusion. At 256 observations the top candidate failed ciphertext authentication; 1,024 observations per slice separated the correct term-0 candidate from term 1.
5. Authenticate and decrypt the wrapped ciphertext from that same session, then send the recovered secret through `SUBMIT`. A key from another session would fail even if its fault model were correct.

Implements Ascon-AEAD128 and checks the handout's known-answer vector.

```python
"""Small NIST SP 800-232 Ascon-AEAD128 implementation for this handout."""

MASK = (1 << 64) - 1
RC = (0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3,
      0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b)


def ror(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK


def permute(s, rounds):
    for c in RC[16 - rounds:]:
        x0, x1, x2, x3, x4 = s
        x2 ^= c
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        y0 = x0 ^ (~x1 & x2)
        y1 = x1 ^ (~x2 & x3)
        y2 = x2 ^ (~x3 & x4)
        y3 = x3 ^ (~x4 & x0)
        y4 = x4 ^ (~x0 & x1)
        y1 ^= y0
        y0 ^= y4
        y3 ^= y2
        y2 = ~y2
        y0 &= MASK
        y1 &= MASK
        y2 &= MASK
        y3 &= MASK
        y4 &= MASK
        s = [y0 ^ ror(y0, 19) ^ ror(y0, 28),
             y1 ^ ror(y1, 61) ^ ror(y1, 39),
             y2 ^ ror(y2, 1) ^ ror(y2, 6),
             y3 ^ ror(y3, 10) ^ ror(y3, 17),
             y4 ^ ror(y4, 7) ^ ror(y4, 41)]
    return s


def words(data):
    return [int.from_bytes(data[i:i + 8], 'little') for i in range(0, len(data), 8)]


def rate(s):
    return s[0].to_bytes(8, 'little') + s[1].to_bytes(8, 'little')


def init(key, nonce, ad):
    k0, k1 = words(key)
    n0, n1 = words(nonce)
    s = permute([0x00001000808c0001, k0, k1, n0, n1], 12)
    s[3] ^= k0
    s[4] ^= k1
    if ad:
        for i in range(0, len(ad) + 1, 16):
            block = ad[i:i + 16]
            if len(block) == 16:
                a0, a1 = words(block)
            else:
                a0, a1 = words(block + b'\x01' + b'\0' * (15 - len(block)))
            s[0] ^= a0
            s[1] ^= a1
            s = permute(s, 8)
    s[4] ^= 1 << 63
    return s


def finish(s, key):
    k0, k1 = words(key)
    s[2] ^= k0
    s[3] ^= k1
    s = permute(s, 12)
    return (s[3] ^ k0).to_bytes(8, 'little') + (s[4] ^ k1).to_bytes(8, 'little')


def encrypt(key, nonce, ad, plaintext):
    s = init(key, nonce, ad)
    out = bytearray()
    full = len(plaintext) // 16
    for i in range(full):
        p0, p1 = words(plaintext[16*i:16*i+16])
        s[0] ^= p0
        s[1] ^= p1
        out.extend(rate(s))
        s = permute(s, 8)
    tail = plaintext[full*16:]
    padded = tail + b'\x01' + b'\0' * (15 - len(tail))
    p0, p1 = words(padded)
    s[0] ^= p0
    s[1] ^= p1
    out.extend(rate(s)[:len(tail)])
    return bytes(out), finish(s, key)


def decrypt(key, nonce, ad, ciphertext, tag):
    s = init(key, nonce, ad)
    out = bytearray()
    full = len(ciphertext) // 16
    for i in range(full):
        block = ciphertext[16*i:16*i+16]
        out.extend(bytes(a ^ b for a, b in zip(rate(s), block)))
        s[0], s[1] = words(block)
        s = permute(s, 8)
    tail = ciphertext[full*16:]
    out.extend(bytes(a ^ b for a, b in zip(rate(s), tail)))
    remaining = bytearray(rate(s))
    remaining[:len(tail)] = tail
    remaining[len(tail)] ^= 1
    s[0], s[1] = words(remaining)
    return bytes(out) if finish(s, key) == tag else None
```

Infers the last-round state bits from ineffective-fault observations.

```python
import json,sys
import numpy as np
from scipy.optimize import linear_sum_assignment
from ascon_aead128 import ror,MASK,decrypt

def spread(x,a,b):return x^ror(x,a)^ror(x,b)
def invert_rows(a,b):
 rows=[]
 for i in range(64):
  left=sum(((spread(1<<j,a,b)>>i)&1)<<j for j in range(64))
  rows.append(left|(1<<(64+i)))
 for j in range(64):
  p=next(i for i in range(j,64) if (rows[i]>>j)&1)
  rows[j],rows[p]=rows[p],rows[j]
  for i in range(64):
   if i!=j and ((rows[i]>>j)&1):rows[i]^=rows[j]
 assert all((r&MASK)==1<<i for i,r in enumerate(rows))
 return [r>>64 for r in rows]
INV3=invert_rows(10,17);INV4=invert_rows(7,41)
def inv(v,rows):return sum(((r&v).bit_count()&1)<<i for i,r in enumerate(rows))
P={i:{} for i in range(5)}
for a in range(32):
 x=[(a>>i)&1 for i in range(5)]
 x[0]^=x[4];x[4]^=x[3];x[2]^=x[1]
 t=[((~x[(i+1)%5])&x[(i+2)%5])&1 for i in range(5)]
 y=[x[i]^t[i] for i in range(5)]
 y[1]^=y[0];y[0]^=y[4];y[3]^=y[2];y[2]^=1
 for i in range(5):
  k=(y[3],y[4]); P[i].setdefault(k,[]).append(t[i])
P={i:{k:sum(v)/len(v) for k,v in dic.items()} for i,dic in P.items()}
OFFSET=[54,22,66,34,10,46,70,18,62,38,14,50,26,58,42,30]
CHANNEL=[OFFSET.index(10+4*i) for i in range(16)]

def solve(data,term,layout):
 tags=data['tags']; faults=data['faults'];n=len(tags)
 w3=np.array([inv(int.from_bytes(bytes.fromhex(t[:16]),'little'),INV3) for t in tags],dtype=np.uint64)
 w4=np.array([inv(int.from_bytes(bytes.fromhex(t[16:]),'little'),INV4) for t in tags],dtype=np.uint64)
 # Match each clock row to the physical 4-bit slice and infer the 8 key bits in pre-diffusion coordinates.
 obs=np.array(faults,dtype=np.float64)
 scoremat=np.empty((16,16));maskmat=np.empty((16,16),dtype=np.uint8)
 ptable=np.array([[P[term][(a,b)] for b in range(2)] for a in range(2)])
 candidate=np.arange(256,dtype=np.uint64)
 for group in range(16):
  pos=[4*group+i if layout=='adjacent' else group+16*i for i in range(4)]
  m3=np.array([sum(((m>>i)&1)<<p for i,p in enumerate(pos)) for m in range(256)],dtype=np.uint64)
  m4=np.array([sum(((m>>(i+4))&1)<<p for i,p in enumerate(pos)) for m in range(256)],dtype=np.uint64)
  v3=w3[None,:]^m3[:,None];v4=w4[None,:]^m4[:,None]
  q=np.ones((256,n),dtype=np.float64)
  for p in pos:q*=1-ptable[((v3>>np.uint64(p))&1).astype(np.int8),((v4>>np.uint64(p))&1).astype(np.int8)]
  logp=np.log(np.maximum(1-q,1e-300));logq=np.log(np.maximum(q,1e-300))
  scores=obs@(logp-logq).T+logq.sum(axis=1)[None,:]
  maskmat[:,group]=np.argmax(scores,axis=1)
  scoremat[:,group]=scores[np.arange(16),maskmat[:,group]]
 rows,groups=linear_sum_assignment(-scoremat)
 score=scoremat[rows,groups].sum()
 path=[(int(r),int(g),int(maskmat[r,g])) for r,g in zip(rows,groups)]
 u3=u4=0
 for row,g,mask in path:
  pos=[4*g+i if layout=='adjacent' else g+16*i for i in range(4)]
  for i,p in enumerate(pos):u3|=((mask>>i)&1)<<p;u4|=((mask>>(i+4))&1)<<p
 k0=spread(u3,10,17);k1=spread(u4,7,41)
 key=k0.to_bytes(8,'little')+k1.to_bytes(8,'little')
 d=data['wrapped'];plain=decrypt(key,bytes.fromhex(d['WRAPPED_NONCE']),b'FLAG',bytes.fromhex(d['WRAPPED_CT']),bytes.fromhex(d['WRAPPED_TAG']))
 print('term',term,'layout',layout,'score',round(score,2),'verified',plain is not None,flush=True)
 return plain
if __name__=='__main__':
 d=json.load(open(sys.argv[1] if len(sys.argv)>1 else 'last_round.json'))
 for term in range(5):
  for layout in ('adjacent','stride'):
   solve(d,term,layout)
```

Collects live fault traces, recovers the session key, and submits the unwrapped secret.

```python
"""Recover a live session key from final-round ineffective-fault leakage."""
import json,random,re,socket,time
from infer_last import solve
s=socket.create_connection(('136.71.32.116',6006),timeout=10)
s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
f=s.makefile('rb');wrapped={}
while True:
 l=f.readline()
 if b'=' in l and not l.startswith(b'==='):
  k,v=l.strip().split(b'=',1)
  if k in (b'WRAPPED_NONCE',b'WRAPPED_CT',b'WRAPPED_TAG'):wrapped[k.decode()]=v.decode()
 if l.startswith(b'Commands:'):break
def cmd(x):
 s.sendall(x.encode()+b'\n');return f.readline().strip().decode()
def plays(nonces):
 out=[]
 for off in range(0,len(nonces),256):
  group=nonces[off:off+256]
  s.sendall(''.join('PLAY '+n+'\n' for n in group).encode())
  out.extend(f.readline().strip().decode() for _ in group)
 return out
rng=random.Random(260526)
D={'wrapped':wrapped,'nonces':[],'tags':[],'faults':[[] for _ in range(16)]}
start=time.time()
for count in (1024,512,512):
 nonces=[rng.getrandbits(128).to_bytes(16,'big').hex() for _ in range(count)]
 assert cmd('EQ 0000').startswith('EQ_OK')
 lines=plays(nonces)
 tags=[]
 for n,line in zip(nonces,lines):
  p=line.split();assert len(p)==3 and p[0]=='VALID' and p[1]==n,line
  tags.append(p[2])
 D['nonces'].extend(nonces);D['tags'].extend(tags)
 print('baseline',len(D['nonces']),'sec',round(time.time()-start,1),flush=True)
 for row,low in enumerate(range(180,241,4)):
  eq=f'10{low:02x}';assert cmd('EQ '+eq).startswith('EQ_OK')
  lines=plays(nonces)
  for n,t,line in zip(nonces,tags,lines):
   if line.startswith('FAULT_DETECTED'):D['faults'][row].append(1)
   elif line=='VALID '+n+' '+t:D['faults'][row].append(0)
   else:raise RuntimeError(line)
  print('slice',row,'samples',len(D['faults'][row]),'sec',round(time.time()-start,1),flush=True)
 with open('live_last.json','w') as out:json.dump(D,out)
 for term in (1,0):
  plain=solve(D,term,'adjacent')
  if plain is not None:
   secret=plain.decode('utf-8')
   response=cmd('SUBMIT '+secret)
   print('server_response',response,flush=True)
   with open('solution_evidence.json','w') as out:
    json.dump({'samples':len(D['nonces']),'term':term,'response':response},out)
   s.sendall(b'QUIT\n');s.close()
   raise SystemExit(0)
print('No authenticated key after maximum sampling',flush=True)
s.sendall(b'QUIT\n');s.close()
```

**Flag:** `flag{wy4_bruh_57ill_bu1lding_7h4t_57airc4s3}`
