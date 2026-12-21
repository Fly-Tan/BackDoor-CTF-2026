# Writeup — Your Year in Fraud (Crypto, 467 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / Your Year in Fraud — 467 pts, 132 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** `nc 127.0.0.1 6001` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Crypto/Your Year in Fraud/recreate" && ./serve.sh` (model verifier) — `MODE=real ./serve.sh` after `./setup.sh` runs the genuine `ezkl`
- **Note:** the scripts below still point at the original host (`136.71.x.x`); swap in `127.0.0.1` + the local port above to run them against the recreation.

---

## Description

A debloated zero-knowledge ML circuit classifies the supplied transaction as benign. It asks for a valid proof claiming malicious without changing the public input.

## Solution

The custom `ezkl` binary checks the sign of a decomposed value but skips one limb range check. An unrestricted field limb represents the same public input with the opposite effective sign. A GDB hook changes those limbs at witness decomposition. Searching sign masks raises the output above the live threshold of 21.3. The regenerated proof passes local `mock` and `verify`, with all 64 public instances unchanged.

The live service took raw proof JSON followed by `END_PROOF`. It verified the proof and returned the flag.

**Process**

1. Establish a baseline from the supplied transaction: the normal witness scores `-28444/8192`, or about `-3.4722`, and a genuine baseline proof verifies. Directly changing its output violates an equality constraint.
2. Disassemble the customized `ezkl` prover at the decomposition step. With the default debloated layout, one field limb lacks a range check while the sign limb remains constrained. A large field limb can reconstruct the same public input with an opposite effective sign.
3. Hook witness decomposition under the local debugger and change only selected private limbs. Search sign masks until the model output exceeds the live threshold, 21.3. The chosen mask scores `174878/8192 = 21.347412109375`.
4. Regenerate a real proof with that witness. Both local `mock` and cryptographic `verify` pass, and all 64 public input instances equal the baseline. Submit the proof JSON followed by the service's `END_PROOF` delimiter; its verified response contains the flag.

Changes the unchecked proof limb at the prover's decomposition step.

```python
import gdb, os
P=21888242871839275222246405745257275088548364400416034343698204186575808495617
R=(1<<256)%P
MINUS=(-R)%P
mask={}
for entry in os.getenv('FORGE_MASK','').split(';'):
    if not entry: continue
    group,indices=entry.split(':')
    mask[int(group)]={int(x) for x in indices.split(',') if x}
count=0
class Forge(gdb.Breakpoint):
    def __init__(self):
        super().__init__('*(_start+0x2dbd95)', internal=False)
        self.silent=True
    def stop(self):
        global count
        count+=1
        selected=mask.get(count,set())
        if not selected:return False
        inf=gdb.selected_inferior()
        sp=int(gdb.parse_and_eval('$rsp'))
        base=int.from_bytes(inf.read_memory(sp+0x6c0,8),'little')
        n=int.from_bytes(inf.read_memory(sp+0x6c8,8),'little')
        if n>300 or n%3:return False
        for i in selected:
            if i>=n//3:continue
            a=base+i*3*0x68+0x10
            sign=int.from_bytes(inf.read_memory(a,32),'little')
            if sign not in (R,MINUS):continue
            hi=int.from_bytes(inf.read_memory(a+0x68,32),'little')*pow(R,-1,P)%P
            lo=int.from_bytes(inf.read_memory(a+0xd0,32),'little')*pow(R,-1,P)%P
            value=-(hi*16384+lo)
            inf.write_memory(a,(MINUS if sign==R else R).to_bytes(32,'little'))
            inf.write_memory(a+0x68,(0).to_bytes(32,'little'))
            inf.write_memory(a+0xd0,((value*R)%P).to_bytes(32,'little'))
        return False
Forge()
class Equal(gdb.Breakpoint):
    def __init__(self):
        super().__init__('*(_start+0x2e5520)', internal=False)
        self.silent=True
        self.count=0
    def stop(self):
        self.count+=1
        if self.count!=94:return False
        inf=gdb.selected_inferior()
        ptr=int(gdb.parse_and_eval('$rcx'))
        base=int.from_bytes(inf.read_memory(ptr+8,8),'little')
        mont=int.from_bytes(inf.read_memory(base+0x10,32),'little')
        val=(mont*pow(R,-1,P))%P
        signed=val if val<P//2 else val-P
        print('SCORE',signed,signed/8192)
        return False
Equal()
```

Searches proof inputs and masks that preserve the public checks after the limb change.

```python
#!/usr/bin/env python3
import json,random,re,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
GROUPS={27:32,31:32,35:32,39:16}
BITS=[(g,i) for g,n in GROUPS.items() for i in range(n)]
random.Random(2026).shuffle(BITS)
def evaluate(mask):
    spec=';'.join(f'{g}:'+','.join(str(i) for i in sorted(j for h,j in mask if h==g)) for g in GROUPS if any(h==g for h,j in mask))
    cmd=['/home/ubu/ctf/sandbox_run.sh','--dir','work','--','env','RAYON_NUM_THREADS=1','FORGE_MASK='+spec,'gdb','-q','-batch','-x','forge.gdb','--args','./ezkl','mock','-W','witness.json','-M','network.ezkl']
    r=subprocess.run(cmd,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=20)
    m=re.search(r'^SCORE (-?\d+)',r.stdout,re.M)
    if not m:raise RuntimeError(r.stdout[-1000:])
    return int(m.group(1))
def save(mask,score):
    Path('work/best_mask.json').write_text(json.dumps({'score':score,'mask':sorted(mask)}))
mask=set();score=evaluate(mask);print('START',score,flush=True)
for round_no in range(4):
    changes=0
    for j,bit in enumerate(BITS):
        trial=mask ^ {bit}
        val=evaluate(trial)
        if val>score:
            mask,score=trial,val;changes+=1;save(mask,score)
            print('BEST',round_no,j,score,score/8192,bit,flush=True)
            if score>21.3*8192:break
    print('ROUND',round_no,score,changes,flush=True)
    if score>21.3*8192 or not changes:break
print('FINAL',score,sorted(mask),flush=True)
```

Generates the final proof and verifies the altered witness against the local circuit.

```python
#!/usr/bin/env python3
import json,subprocess
from pathlib import Path
root=Path(__file__).resolve().parent
best=json.loads((root/'work/best_mask.json').read_text())
score=best['score']
assert score>21.3*8192
w=json.loads((root/'work/witness.json').read_text())
w['outputs']=[[score.to_bytes(32,'little').hex()]]
w['pretty_elements']['outputs']=[[hex(score)]]
w['pretty_elements']['rescaled_outputs']=[[str(score/8192)]]
(root/'work/witness_final.json').write_text(json.dumps(w))
groups={}
for g,i in best['mask']:groups.setdefault(g,[]).append(i)
spec=';'.join(str(g)+':'+','.join(str(i) for i in sorted(items)) for g,items in sorted(groups.items()))
base=['/home/ubu/ctf/sandbox_run.sh','--dir','work','--','env','RAYON_NUM_THREADS=1','FORGE_MASK='+spec,'gdb','-q','-batch','-x','forge.gdb','--args','./ezkl']
def go(args):
    p=subprocess.run(base+args,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    print(p.stdout[-1600:])
    if 'verification failed' in p.stdout or 'exited with code' in p.stdout or 'succeeded' not in p.stdout:raise RuntimeError('failed')
go(['mock','-W','witness_final.json','-M','network.ezkl'])
go(['prove','-W','witness_final.json','-M','network.ezkl','--pk-path','pk.bin','--srs-path','srs','--proof-path','proof_final.json','--check-mode','unsafe'])
p=subprocess.run(['/home/ubu/ctf/sandbox_run.sh','--dir','work','--','./ezkl','verify','-S','settings.json','--proof-path','proof_final.json','--vk-path','vk.json','--srs-path','srs'],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
print(p.stdout)
if p.returncode or 'verified: true' not in p.stdout:raise RuntimeError('verification failed')
proof=json.loads((root/'work/proof_final.json').read_text())
assert proof['instances'][0][:64]==w['inputs'][0]
assert int.from_bytes(bytes.fromhex(proof['instances'][0][64]),'little')==score
print('FINAL_SCORE',score,score/8192)
```

Sends the locally verified proof to the challenge oracle.

```python
#!/usr/bin/env python3
"""Submit a locally verified proof to the organizer-designated TCP oracle."""
import socket
from pathlib import Path

HOST, PORT = '136.71.32.116', 6001
proof = Path('work/proof_final.json').read_text()
with socket.create_connection((HOST, PORT), timeout=10) as sock:
    sock.settimeout(60)
    banner = sock.recv(8192).decode('utf-8', errors='replace')
    if 'END_PROOF' not in banner:
        raise RuntimeError(f'Unexpected oracle banner: {banner[:1000]!r}')
    sock.sendall((proof + '\nEND_PROOF\n').encode())
    chunks=[]
    total=0
    while total<131072:
        try:chunk=sock.recv(min(8192,131072-total))
        except socket.timeout:break
        if not chunk:break
        chunks.append(chunk);total+=len(chunk)
    response=b''.join(chunks).decode('utf-8',errors='replace')
    Path('oracle_response.txt').write_text(response)
    print(response)
```

**Flag:** `flag{fraud_in_zkML_or_was_it}`
