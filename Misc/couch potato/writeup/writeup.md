# Writeup — couch potato (Misc, 100 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / couch potato — 100 pts, 520 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

A capture card, an IR logic trace and an HDMI trace recorded a grandfather wandering around Teletext during an ad break. The flag was on a page with concealed graphics.

## Solution

RC-5 decoding gave `TEXT`, `GREEN`, `552`, then `RED`. The red Fastext link on page 552 pointed to page `7E1`, “QUIZ ANSWERS.” An acknowledged HDMI CEC `Set OSD String` showed `#1 21:05:00`, fixing a 40-second offset. Two later timestamp messages were NACKed and were excluded.

The `HOLD` commands froze subpages 1 and 6 during the ad. Rendering their concealed Teletext mosaics and then applying `REVEAL` gave the flag in six pieces. The platform later confirmed the submitted string.

**Process**

1. Extract the logic capture, Teletext packet dump and remote-code table. Decode the RC-5 trace to reconstruct the navigation: `TEXT`, `GREEN`, `5`, `5`, `2`, `RED`.
2. Parse 42-byte Teletext packets. Page 552's red Fastext link targets `7E1`, the quiz-answer page. The acknowledged HDMI CEC time display establishes a 40-second offset. Later time displays with NACKed bytes are not reliable anchors.
3. Apply the two `HOLD` events to the page broadcasts. They freeze subpages 1 and 6 during the ad interval. Render their concealed mosaic rows and apply the `REVEAL` state. Read the six text pieces in row order and join them into the submitted flag.

Extracts the logic-analyzer channels and decodes the remote-control and HDMI events.

```python
import zipfile,itertools
with zipfile.ZipFile('work/living_room.sr') as z:
 data=b''.join(z.read(n) for n in ('logic-1-1','logic-1-2','logic-1-3'))

def runs(ch):
 pos=0
 for val,g in itertools.groupby(x>>ch&1 for x in data):
  n=len(list(g)); yield pos,val,n; pos+=n

ir=list(runs(0))
for pos,val,n in ir:
 if val!=0:continue
 # A frame begins after a long idle high.
 i=ir.index((pos,val,n))
 if i==0 or ir[i-1][2]<3000:continue
 bits=[]
 for k in range(14):
  a=data[pos-89+44+round(k*177.8)]&1
  b=data[pos-89+133+round(k*177.8)]&1
  bits.append('1' if (a,b)==(1,0) else '0' if (a,b)==(0,1) else '?')
 bitstr=''.join(bits)
 if '?' not in bitstr:
  sys=int(bitstr[3:8],2); cmd=int(bitstr[8:],2); toggle=bitstr[2]
  print(f'IR {pos/1e5:8.3f} {bitstr} sys={sys} cmd={cmd} toggle={toggle}')
 else:print('IR BAD',pos/1e5,bitstr)
print('\nCEC:')
cr=list(runs(1))
i=0
while i<len(cr):
 pos,val,n=cr[i]
 if val!=0 or not 340<=n<=400:
  i+=1;continue
 start=pos; i+=2 # skip start low, high
 by=[]; eoms=[]; acks=[]
 while i+17<len(cr):
  bits=[]
  for j in range(10):
   if i+2*j>=len(cr):break
   low=cr[i+2*j]
   if low[1]!=0:break
   bits.append(1 if low[2]<100 else 0 if low[2]<200 else '?')
  if len(bits)<10 or '?' in bits:break
  by.append(int(''.join(map(str,bits[:8])),2));eoms.append(bits[8]);acks.append(bits[9]);i+=20
  if bits[8]:break
 print(f'CEC {start/1e5:8.3f} bytes={bytes(by).hex()} eom={eoms} ack={acks}')
```

Parses the 42-byte teletext packets into page, row, and link records.

```python
from collections import Counter,defaultdict
raw=open('work/teletext.t42','rb').read()
packets=[raw[i:i+42] for i in range(0,len(raw),42)]
code=[0x15,0x02,0x49,0x5e,0x64,0x73,0x38,0x2f,0xd0,0xc7,0x8c,0x9b,0xa1,0xb6,0xfd,0xea]
def ham(b):
 ds=[(b^v).bit_count() for v in code]
 m=min(ds)
 return ds.index(m) if m<=1 and ds.count(m)==1 else None

def addr(p):
 a,b=ham(p[0]),ham(p[1])
 if a is None or b is None:return None
 v=a|b<<4; return (v&7 or 8),v>>3&31

print('addr counts',Counter(addr(p) for p in packets).most_common(40))
heads=[]
for i,p in enumerate(packets):
 a=addr(p)
 if a and a[1]==0:
  nums=[ham(x) for x in p[2:10]]
  text=''.join(chr(x&0x7f) if 32<=x&0x7f<127 else '.' for x in p[10:])
  heads.append((i,a[0],nums,text))
print('headers',len(heads))
for h in heads[:60]:print(h)
cur={}; pages=defaultdict(lambda:defaultdict(list))
for i,p in enumerate(packets):
 a=addr(p)
 if not a:continue
 mag,row=a
 if row==0:
  ns=[ham(x) for x in p[2:10]]
  page=f'{mag}{ns[1]:X}{ns[0]:X}' if None not in ns[:2] else '?'
  sub=tuple(ns[2:6]);cur[mag]=(page,sub)
 if mag not in cur:continue
 page,sub=cur[mag]
 pages[(page,sub)][row].append((i,p))
print('unique pages',len(pages))
for (page,sub),rows in sorted(pages.items()):
 conceal=[];flags=[]; texts=[]
 for row,ls in rows.items():
  for i,p in ls:
   d=p[2:] if row else p[10:]
   t=''.join(chr(x&0x7f) if 32<=x&0x7f<127 else '.' for x in d)
   if 0x18 in [x&0x7f for x in d]:conceal.append((row,i,t))
   if 'flag{' in t.lower():flags.append((row,i,t))
   if row in (1,3):texts.append((row,t))
 if conceal or flags:
  print('PAGE',page,sub,'rows',sorted(rows),'conceal',conceal[:10], 'flags',flags[:10])
```

Renders a selected teletext page as an image so its mosaic text can be read.

```python
exec(open('work/t42.py').read().split("print('addr counts'")[0])
import sys
want=int(sys.argv[1]);cur={}; rows={}
for i,p in enumerate(packets):
 a=addr(p)
 if not a:continue
 m,r=a
 if r==0:
  ns=[ham(x) for x in p[2:10]]
  cur[m]=(f'{m}{ns[1]:X}{ns[0]:X}',(ns[3]&7)*10+ns[2])
 if m in cur and cur[m]==('7E1',want) and 6<=r<=14 and r not in rows:rows[r]=p[2:]
for r in range(6,15):
 d=rows.get(r,bytes(40))
 for y in range(3):
  out=''
  for x in d:
   v=x&127
   if v not in range(0x20,0x40) and v not in range(0x60,0x80):v=0x20
   bits=(v&31)|((v&64)>>1)
   for col in range(2):out+='██' if bits&(1<<(y*2+col)) else '  '
  print(out.rstrip())
```

Converts the decoded teletext page graphics into candidate answer text.

```python
exec(open('work/t42.py').read().split("print('addr counts'")[0])
from PIL import Image
import sys
want=int(sys.argv[1]);cur={};rows={}
for p in packets:
 a=addr(p)
 if not a:continue
 m,r=a
 if r==0:
  ns=[ham(x) for x in p[2:10]]
  cur[m]=(f'{m}{ns[1]:X}{ns[0]:X}',(ns[3]&7)*10+ns[2])
 if m in cur and cur[m]==('7E1',want) and 6<=r<=14 and r not in rows:rows[r]=p[2:]
im=Image.new('L',(80,27),255)
for r,d in rows.items():
 for cx,x in enumerate(d):
  v=x&127
  if v not in range(0x20,0x40) and v not in range(0x60,0x80):continue
  bits=(v&31)|((v&64)>>1)
  for y in range(3):
   for col in range(2):
    if bits&(1<<(y*2+col)):im.putpixel((cx*2+col,(r-6)*3+y),0)
im.resize((800,270),Image.Resampling.NEAREST).save(f'work/sub{want}.png')
```

**Flag:** `flag{vanilla` / `_sponge_cake` / `_topped`, then `_with_whipped` / `_cream_and_` / `berries}`
