# Writeup — Real Mario (Rev, 456 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Rev / Real Mario — 456 pts, 151 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The PE accepts an input and generates a game executable through a VM. Most generated `Mario.exe` candidates are decoys.

## Solution

An early Unicorn harness passed a fabricated memory-info pointer into the worker. The real entry passes `SHA256(v)`, where `v` is the 64-byte length, input and zero-padding buffer. Correcting that pointer changed the selected slot with the input. The first stage is invertible: a 64 by 64 byte matrix, sixteen small Feistel handlers and a 32 by 32 word matrix. Forty slots gave plausible hex inputs, but only slot 23's input selected slot 23 itself.

The resulting input passed the unmodified emulated state gate and CRC, producing a 51,712-byte `Mario.exe`. This DOS/.NET polyglot contains further stages. The DOS disassembly gives coin and enemy states; its win token passes through the .NET levels to derive the final AES-GCM key. The tag authenticates and the platform accepts the flag. The game was parsed and emulated without native execution.

The source blocks below are the final inversion, verification and polyglot stages. They assume the supplied PE is present.

**Process**

1. Trace the PE entry into its worker. The worker's second argument is `SHA256(v)`, where `v` is a 64-byte buffer containing length, input and zero padding. An earlier emulator passed a fabricated memory-info pointer and made the selected slot appear constant.
2. With the correct digest, the input selects one of 40 slots. Invert the 64 by 64 byte matrix modulo 256, each block's four-round Feistel transform, and the 32 by 32 word matrix modulo `2^32`. The second pass over the same bytes checks redundancy.
3. Each slot yields a candidate input, but only slot 23's candidate selects slot 23 when run naturally. The unmodified emulated worker accepts its state equality and CRC and writes a 51,712-byte `Mario.exe` with an MZ header.
4. Parse that output as a DOS/.NET polyglot. The DOS stage requires a power-up at `(14,16)`, fourteen coins, eight enemies and valid section CRCs. Its win token passes the .NET configuration HMAC.
5. Model the .NET levels from CIL: level 37 needs nine eligible coins and eight enemies; level 11 needs eleven coins, eight enemies and a power-up at `(26,7)`. The resulting token and DOS state derive the final shuffled AES-GCM key. A valid tag confirms the flag without running the dropped executable.

Emulates the protected worker with the same SHA-256 input passed by its caller.

```python
"""Corrected worker driver: dab0(rcx=v[64], rdx=SHA256(v)), as main builds at 0x1415f6bc2..6c6b."""
import sys,struct,hashlib
sys.path[:0]=['/challenge','/challenge/deps']
from unicorn import *
from unicorn.x86_const import *
BASE=0x140000000
blob=open('/challenge/challenge.exe','rb').read()
SECS=[(0x1000,0x400,0x15f6200),(0x15f8000,0x15f6600,0x200),(0x15f9000,0x15f6800,0x3be00),
      (0x1635000,0x1632600,0x1c00),(0x1637000,0x1634200,0x3400),(0x163c000,0x1637600,0xe00),(0x163d000,0x1638400,0x200)]
exec(open('/challenge/iatmap.py').read())
SENT=0xF0000000; HEAP=0x1000000000; FF=0x2222000; END=0x3333000; STK=0x7ff00000000
S2N={SENT+8*i:n for i,(va,n) in enumerate(sorted(IATMAP.items()))}
TABLE=struct.unpack('<512Q',blob[0x1416313c0-0x1415f9000+0x15f6800:][:4096])
def vec(inp): return (bytes([len(inp)])+inp).ljust(64,b'\0')
class Emu:
    def __init__(s,g=0x2d8435b2):
        s.u=u=Uc(UC_ARCH_X86,UC_MODE_64); s.hp=HEAP+0x1000; s.writes=[]; s.opens=[]
        u.mem_map(BASE,0x1660000)
        for va,off,sz in SECS:u.mem_write(BASE+va,blob[off:off+sz])
        u.mem_write(0x1415f8000,struct.pack('<I',g))
        for i,(va,n) in enumerate(sorted(IATMAP.items())):u.mem_write(va,struct.pack('<Q',SENT+8*i))
        u.mem_map(STK,0x800000);u.mem_map(HEAP,0x8000000);u.mem_map(SENT,0x1000);u.mem_map(FF,0x1000);u.mem_map(END,0x1000)
        u.hook_add(UC_HOOK_CODE,s.imp,begin=SENT,end=SENT+0xfff)
    def tsc(s,u,_):
        u.reg_write(UC_X86_REG_RAX,0x1000);u.reg_write(UC_X86_REG_RDX,0);return True
    def r(s,a,n):return bytes(s.u.mem_read(a,n))
    def w(s,a,d):s.u.mem_write(a,bytes(d))
    def reg(s,n):return s.u.reg_read(globals()['UC_X86_REG_'+n])
    def setreg(s,n,v):s.u.reg_write(globals()['UC_X86_REG_'+n],v)
    def alloc(s,n):
        p=s.hp;s.hp+=(n+31)&~15;s.w(p,bytes(n));return p
    def cstr(s,p):
        o=b''
        while (c:=s.r(p,1))!=b'\0':o+=c;p+=1
        return o
    def imp(s,u,a,sz,_):
        n=S2N[a];c,d,e,f=(s.reg(x) for x in('RCX','RDX','R8','R9'));ret=0
        if n=='memset':s.w(c,bytes([d&255])*e);ret=c
        elif n=='memcpy':s.w(c,s.r(d,e));ret=c
        elif n=='strncpy':s.w(c,s.cstr(d)[:e].ljust(e,b'\0'));ret=c
        elif n=='calloc':ret=s.alloc(c*d)
        elif n=='malloc':ret=s.alloc(c)
        elif n=='memcmp':
            x,y=s.r(c,e),s.r(d,e);ret=0 if x==y else 1 if x>y else -1
        elif n=='strlen':ret=len(s.cstr(c))
        elif n=='fopen':s.opens.append(s.cstr(c));ret=FF
        elif n=='__acrt_iob_func':ret=FF
        elif n=='fwrite':s.writes.append(s.r(c,d*e));ret=e
        elif n.startswith('QueryPerf'):s.w(c,struct.pack('<Q',1000000));ret=1
        elif n=='GetCurrentProcessId':ret=4242
        elif n not in('free','fclose','fflush'):print('UNHANDLED',n)
        sp=s.reg('RSP');ra=struct.unpack('<Q',s.r(sp,8))[0]
        s.setreg('RSP',sp+8);s.setreg('RIP',ra);s.setreg('RAX',ret&(2**64-1))
    def hook(s,a,f,end=None):s.u.hook_add(UC_HOOK_CODE,f,begin=a,end=end or a)
    def run(s,v,seed,dig=None,limit=60_000_000_000):
        v=v.ljust(64,b'\0');s.w(0x14163b048,struct.pack('<Q',seed))
        s.V=s.alloc(64);s.w(s.V,v);s.D=s.alloc(64);s.w(s.D,dig or hashlib.sha256(v).digest())
        sp=STK+0x400000-8;s.w(sp,struct.pack('<Q',END))
        s.setreg('RSP',sp);s.setreg('RCX',s.V);s.setreg('RDX',s.D)
        s.u.emu_start(0x14000dab0,END)
```

Tests how the input selects a worker dispatch slot.

```python
"""Does the selected slot depend on input once dab0 gets the real SHA256(v)?"""
import sys; sys.path[:0]=["/challenge","/challenge/deps"]
from opus_lib import *
for w in (b'Mario',b'Luigi',b'1',b'2',b'123',b'A'*48):
    e=Emu();x={}
    def f(u,a,sz,_):x['slot']=e.reg('R13')&0xffffffff;u.emu_stop()
    e.hook(0x14000dde0,f);e.run(vec(w),1077932)
    e2=Emu();y={}
    def h(u,a,sz,_):y['slot']=e2.reg('R13')&0xffffffff;u.emu_stop()
    e2.hook(0x14000dde0,h);e2.run(vec(w),1077932,struct.pack('<QQIIQ',0x1415f8000,0x140000000,0x80,0,0x1000))
    print(w,'real digest slot',x['slot'],'| old fake-MBI slot',y['slot'])
```

Records the path, bytecode tags, and comparison constants for each dispatch slot.

```python
"""For forced slots and several inputs: PHI block list, tags, R index order, and gate compare constants."""
import sys; sys.path[:0]=["/challenge","/challenge/deps"]
from opus_lib import *
import json,hashlib
def cap(inp,slot,seed=1077932):
    e=Emu();st=dict(on=0,ctx=0,last=None,prev=False,blocks=[],chk=[],reads=[],w1f4=[])
    def sel(u,a,s,_):
        if slot is not None:e.setreg('R13',slot)
        st['slot']=e.reg('R13')&0xffffffff
    e.hook(0x14000dfb2,sel)
    def go(u,a,s,_):
        st['on']=1;st['ctx']=c=e.reg('RSI')
        u.hook_add(UC_HOOK_MEM_READ,lambda u,acc,ad,sz,v,_:st['reads'].append((ad-c-0x100,sz)),begin=c+0x100,end=c+0x13f)
        u.hook_add(UC_HOOK_MEM_WRITE,lambda u,acc,ad,sz,v,_:st['chk'].append(v&0xffffffff),begin=c+0x1e0,end=c+0x1e3)
        st['t0']=struct.unpack('<I',e.r(c+0x1f4,4))[0]
    e.hook(0x14000dfcf,go)
    e.hook(0x14000e03c,lambda u,a,s,_:u.emu_stop())
    def vm(u,a,s,_):
        if not st['on']:return
        sp=e.reg('RSP');q=lambda o:struct.unpack('<Q',e.r(sp+o,8))[0]
        if q(0x40)&0xffffffff:return
        st['last']=dict(code=e.reg('RCX'),len=e.reg('RDX'),seed=e.reg('R8')&0xffffffff,mode=e.reg('R9')&255,key=q(0x28)&255,inp=e.r(q(0x30),16).hex(),idx=[o for o,z in st['reads'][-8:]],t=struct.unpack('<I',e.r(st['ctx']+0x1f4,4))[0])
    e.hook(0x1400185e0,vm)
    def d000(u,a,s,_):
        if not st['on']:return
        off=e.reg('RCX')-st['ctx']
        if off==0:st['mark']=(e.reg('RDX')&255,e.reg('R8')&0xffffffff)
        if off==0x40 and (e.reg('RDX')&255)<16:
            b=dict(st['last']);b['k']=e.reg('RDX')&255;b['step'],b['tnew']=st['mark'];st['blocks'].append(b)
    e.hook(0x14000d000,d000)
    def phi(u,a,s,_):st['phi']=e.r(st['ctx']+0x140,128).hex();st['xkey']=e.reg('RDX')&0xffffffff;st['xret']=struct.unpack('<Q',e.r(e.reg('RSP'),8))[0]
    e.hook(0x140001920,phi)
    def gate(u,a,s,_):
        st['gr']={r:e.reg(r) for r in('RAX','RCX','RDX','RSI','RDI','R8','R9','R10','R11','RSP')};st['gstk']=e.r(e.reg('RSP'),0xc00).hex();u.emu_stop()
    e.hook(0x14000e780,gate)
    e.run(vec(inp),seed)
    return {k:v for k,v in st.items() if k in('slot','t0','blocks','chk','phi','xkey','xret','gr','gstk')}
if __name__=='__main__':
    res={}
    for inp,slot in [(b'Mario',26),(b'Luigi',26),(b'flag{AAAAAAAAAAAAAAAAAAAAAAAAA}',26),(b'Mario',3),(b'Mario',11)]:
        r=cap(inp,slot);res['%s/%d'%(inp.decode(),slot)]=r
        print(inp,slot,'t0 %x'%r['t0'],'nblk',len(r['blocks']),'gate',r.get('gr') is not None,'chk',[hex(x) for x in r['chk']],'xkey',hex(r.get('xkey',-1)))
        for b in r['blocks']:print('  k%d step%x code%x len%x key%02x mode%d tag %s t %08x idx %s'%(b['k'],b['step'],b['code'],b['len'],b['key'],b['mode'],b['inp'][16:],b['t'],b['idx']))
    json.dump(res,open('opus_paths.json','w'))
```

Traces the selected worker path and decodes its virtual-machine operations.

```python
"""Capture VM calls in the selected dispatch; print decoded bytecode for PHI steps."""
import sys; sys.path[:0]=["/challenge","/challenge/deps"]
from opus_lib import *
import json
NAMES={0:'ldb',1:'stb',2:'movi',3:'mov',4:'xor',5:'add',6:'sub',7:'andhash',8:'shl',9:'shr',10:'sbox',11:'gfmul',12:'rol',13:'movor1',14:'or',15:'halt',16:'and',17:'mulp',18:'addp',19:'jnz',20:'jind',21:'xcode',22:'call',23:'nop'}
NOPER={0:2,1:2,2:5,3:2,4:2,5:2,6:2,7:1,8:2,9:2,10:1,11:2,12:2,13:2,14:2,15:0,16:2,17:2,18:2,19:3,20:2,21:2,22:5,23:0}
SB=blob[0x141634480-0x1415f9000+0x15f6800:][:256]
def nk(k,mode,pos):
    if mode==0:return (k*0x83+0x11)&255
    if mode==1:return ((k<<1)^(0x1d if k&0x80 else 0)^0x5a)&255
    if mode==2:return (((k<<3)|(k>>5))+0x6d)&255
    return ((SB[k]^0xc6)+pos)&255
def capture(inp,seed=1077932):
    e=Emu();calls=[];st={'on':0,'n':0}
    e.hook(0x14000dfcf,lambda u,a,s,_:st.update(on=1))
    e.hook(0x14000e03c,lambda u,a,s,_:u.emu_stop())
    def vm(u,a,s,_):
        if not st['on']:return
        sp=e.reg('RSP');q=lambda o:struct.unpack('<Q',e.r(sp+o,8))[0]
        ra=q(0)
        ln=e.reg('RDX')
        outer=struct.unpack('<Q',e.r(sp+0x50,8))[0] if not 0x1400185e0<=ra<0x14001ad80 else ra
        calls.append(dict(code=e.reg('RCX'),len=ln,seed=e.reg('R8')&0xffffffff,mode=e.reg('R9')&255,key=q(0x28)&255,inp=e.r(q(0x30),16).hex(),depth=q(0x40)&0xffffffff,ret=ra,caller=outer))
    e.hook(0x1400185e0,vm)
    e.hook(0x14000d000,lambda u,a,s,_:calls.append(dict(step=e.reg('RDX')&255,h=(e.reg('RCX')-e.reg('RSP'))&0xffff)) if st['on'] else None)
    e.run(vec(inp),seed);return calls
def vmrun(c,inp=None,trace=False,out=True):
    e=Emu();I=e.alloc(16);O=e.alloc(16);e.w(I,inp or bytes.fromhex(c['inp']));T=[]
    sp=STK+0x400000-8;e.w(sp,struct.pack('<Q',END));e.w(sp+0x28,struct.pack('<QQQQ',c['key'],I,O,c.get('depth',0)))
    e.setreg('RSP',sp);e.setreg('RCX',c['code']);e.setreg('RDX',c['len']);e.setreg('R8',c['seed']);e.setreg('R9',c['mode'])
    def t(u,a,s,_):
        sp=e.reg('RSP');op=e.reg('RCX')&255;pos=(e.reg('R8'))+1;k=e.r(sp+0x77,1)[0];mode=e.reg('RBP')&3
        ops=[];code=e.r(sp+0x110,0x800)
        for i in range(NOPER.get(op,0)):ops.append(code[(pos+i)&0x7ff]^k);k=nk(k,mode,pos+i+1)
        T.append((pos-1,op,ops,struct.unpack('<8I',e.r(sp+0xf0,32)),e.r(sp+0x80,16),sp))
    if trace:e.hook(0x1400187bd,t)
    e.u.emu_start(0x1400185e0,END)
    return struct.pack('<I',e.reg('RAX')&0xffffffff),e.r(O,16),T
def fmt(op,o):
    n=NAMES.get(op,'?%d'%op)
    if op==0:return 'ldb r%d, m[%d]'%(o[0]&7,o[1]&15)
    if op==1:return 'stb m[%d], r%d'%(o[0]&15,o[1]&7)
    if op==2:return 'movi r%d, %08x'%(o[0]&7,int.from_bytes(bytes(o[1:]),'little'))
    if op in(8,9,12):return '%s r%d, %d'%(n,o[0]&7,o[1]&31)
    if op==11:return 'gfmul r%d, %02x'%(o[0]&7,o[1])
    if op in(7,10):return '%s r%d'%(n,o[0]&7)
    if op in(19,22):return n+' '+' '.join('%02x'%x for x in o)
    if op in(15,23):return n
    return '%s r%d, r%d'%(n,o[0]&7,o[1]&7)
if __name__=='__main__':
    cs=capture(b'Mario');json.dump(cs,open('opus_calls_Mario.json','w'))
    vm=[c for c in cs if 'code' in c];print(len(vm),'vm calls')
    import collections
    print(collections.Counter((c['mode'],c['depth'],c['len']>0x400) for c in vm))
    # group: last vm call before each step-tag
    last=None;phi=[]
    for i,c in enumerate(cs):
        if 'step' in c and c['step']<16 and i and 'step' in cs[i-1]:phi.append(last)
        if 'code' in c and c['depth']==0:last=c
    print('phi blocks',len(phi))
    for c in phi:print({k:(hex(v) if isinstance(v,int) else v) for k,v in c.items()})
    c=phi[0];a,o,T=vmrun(c,trace=True);print('ret',a.hex(),'out',o.hex(),'steps',len(T))
    for p,op,ops,r,m,sp in T:print('%x %04x %-24s %s %s'%(sp&0xffff,p,fmt(op,ops),' '.join('%x'%x for x in r),m.hex()))
```

Inverts the worker's Feistel and PHI stages to recover valid input bytes.

```python
"""Invert entry-185's PHI target -> W -> Feistel blocks -> R -> v for every slot. Writes candidate to a 0600 file; prints no plaintext."""
import sys; sys.path[:0]=["/challenge","/challenge/deps"]
from opus_lib import *
from opus_paths import cap
import json,hashlib,os
P=2**32
rol=lambda x,n:((x<<n)|(x>>(32-n)))&(P-1); ror=lambda x,n:rol(x,(32-n)%32)
rd=lambda va,n:blob[va-0x1415f9000+0x15f6800:][:n]
S40=struct.unpack('<40I',rd(0x1416343e0,160)); SB=rd(0x141634480,256)
M2=[list(struct.unpack('<32I',rd(0x1416323e0+128*i,128))) for i in range(32)]
M1=[list(rd(0x1416333e0+64*i,64)) for i in range(64)]
def inv(M,mod):
    n=len(M);A=[r[:]+[int(i==j) for j in range(n)] for i,r in enumerate(M)]
    for c in range(n):
        p=next(r for r in range(c,n) if A[r][c]&1);A[c],A[p]=A[p],A[c];k=pow(A[c][c],-1,mod);A[c]=[x*k%mod for x in A[c]]
        for r in range(n):
            if r!=c and A[r][c]:f=A[r][c];A[r]=[(x-f*y)%mod for x,y in zip(A[r],A[c])]
    return [r[n:] for r in A]
mul=lambda M,v,mod:[sum(a*b for a,b in zip(r,v))%mod for r in M]
def F(x):return int.from_bytes(bytes(SB[b]^0xc6 for b in x.to_bytes(4,'little')),'little')
def xform(w,key=0):
    w=w[:]
    for rnd in range(4):
        e=(rnd*(-0x7a143595))%P
        for i in range(32):
            a=(F(w[(i+1)%32])+w[(i-1)%32]*0x9e3779b1)%P
            w[i]=rol(a,(7+5*rnd+3*i)%32)^key^((e-0x3d4d51cb*i)%P)^w[i]
    return w
def unxform(w,key=0):
    w=w[:]
    for rnd in reversed(range(4)):
        e=(rnd*(-0x7a143595))%P
        for i in reversed(range(32)):
            a=(F(w[(i+1)%32])+w[(i-1)%32]*0x9e3779b1)%P
            w[i]^=rol(a,(7+5*rnd+3*i)%32)^key^((e-0x3d4d51cb*i)%P)
    return w
class Block:
    """Run one bytecode block, optionally replacing m[0:8] at round boundary j and stopping at j+1."""
    def __init__(s,b):
        s.b=b;s.e=e=Emu();s.I=e.alloc(16);s.O=e.alloc(16);s.SP=STK+0x400000-8;s.patch=None;s.snap=[]
        e.hook(0x1400187bd,s.step)
    def step(s,u,a,z,_):
        e=s.e;sp=e.reg('RSP')
        if sp!=s.SP-0x958:return
        if s.prev:
            s.prev=False;j=len(s.snap)
            if s.patch and s.patch[0]==j:e.w(sp+0x80,s.patch[1])
            s.snap.append(e.r(sp+0x80,8))
            if s.patch and j==s.patch[0]+1:u.emu_stop();return
        if e.reg('RCX')&255==1:
            from opus_vmtrace import nk
            k=e.r(sp+0x77,1)[0];pos=(e.reg('R8')&0xffff)+1
            if (e.r(sp+0x110+pos,1)[0]^k)&15==7:s.prev=True
    def run(s,inp,patch=None):
        e,b=s.e,s.b;s.prev=False;s.snap=[];s.patch=patch
        if patch and patch[0]==0:inp=patch[1]+inp[8:]
        s.snap=[inp[:8]];e.w(s.I,inp);e.w(s.SP,struct.pack('<Q',END));e.w(s.SP+0x28,struct.pack('<QQQQ',b['key'],s.I,s.O,0))
        for r,v in(('RSP',s.SP),('RCX',b['code']),('RDX',b['len']),('R8',b['seed']),('R9',b['mode'])):e.setreg(r,v)
        e.u.emu_start(0x1400185e0,END);return e.r(s.O,16)
    def invert(s,out8,tag):
        o=s.run(bytes(8)+tag);n=len(s.snap)-1
        assert n>=1 and s.snap[-1]==o[:8],('boundary',n,s.snap[-1].hex(),o.hex())
        cur=out8
        for j in reversed(range(n)):
            R=cur[:4];B=int.from_bytes(cur[4:],'little');f=[]
            for L in(0,P-1):
                s.run(bytes(8)+tag,(j,L.to_bytes(4,'little')+R));f.append(int.from_bytes(s.snap[j+1][4:],'little'));assert s.snap[j+1][:4]==R
            L=(B^f[0]) if f[1]==f[0]^(P-1) else (B-f[0])%P
            cur=L.to_bytes(4,'little')+R
        assert s.run(cur+tag)[:8]==out8,'forward check'
        return cur
def slot_of(v):
    e=Emu();x={}
    e.hook(0x14000dde0,lambda u,a,s,_:(x.update(s=e.reg('R13')&0xffffffff),u.emu_stop()));e.run(v,1077932);return x['s']
def main():
    M1i,M2i=inv(M1,256),inv(M2,P)
    ref=json.load(open('opus_paths.json'));r0=ref['Mario/26'];B=r0['blocks']
    # constants, then validate the model on every captured run
    g0=lambda b:int.from_bytes(bytes.fromhex(b['inp'])[12:16],'little')
    Ck=[g0(b)^b['t']^S40[26] for b in B];BL=[Block(b) for b in B]
    def nxt(t,w0,w1,k):return (rol(rol(w1,13)^t^w0,7)*0x9e3779b1+Dk[k])%P
    Dk=[0]*16;W=[]
    for k,b in enumerate(B):
        o=BL[k].run(bytes.fromhex(b['inp']));w=struct.unpack('<2I',o[:8]);W+=w;Dk[k]=(b['tnew']-nxt(b['t'],*w,k))%P
    # byte position -> R index, derived from data: candidates must match in every captured run
    runs=[(mul(M1,list(vec(n.rsplit('/',1)[0].encode())),256),r['blocks']) for n,r in ref.items()]
    PM=[]
    for k,b in enumerate(B):
        c=[[i for i in b['idx'] if all(bytes.fromhex(bl[k]['inp'])[p]==R[i] for R,bl in runs)] for p in range(8)]
        assert all(len(q)==1 for q in c),('posmap',k,c);PM.append([q[0] for q in c])
    assert sorted(sum(PM[:8],[]))==list(range(64))==sorted(sum(PM[8:],[]))
    for name,r in ref.items():
        inp,sl=name.rsplit('/',1);R=mul(M1,list(vec(inp.encode())),256)
        for k,b in enumerate(r['blocks']):
            x=bytes.fromhex(b['inp']);assert x[:8]==bytes(R[i] for i in PM[k]),('order',k)
            assert g0(b)==Ck[k]^b['t']^S40[int(sl)];w=struct.unpack('<2I',BL[k].run(x)[:8]);assert nxt(b['t'],*w,k)==b['tnew']
            assert BL[k].invert(struct.pack('<2I',*w),x[8:])==x[:8]
    print('model validated on',len(ref),'runs; rounds/block',[len(b.snap)-1 for b in BL])
    for s in range(40):
        r=cap(b'Mario',s)
        g=r['gr'];stk=bytes.fromhex(r['gstk'])
        e=None;phi=list(struct.unpack('<32I',bytes.fromhex(r['phi'])));T=xform(phi)
        assert unxform(T)==phi
        tb=struct.pack('<32I',*T);sp=g['RSP'];arr={}
        for n in('RDX','RCX','RSI'):
            o=g[n]-sp
            if n=='RSI':o-=128
            if 0<=o<=len(stk)-128:arr[n]=stk[o:o+128]
        cmpb=[a for n,a in arr.items() if n!='RCX' and a!=tb]
        if len(cmpb)!=1:print('slot',s,'cmp ambiguous',{n:a==tb for n,a in arr.items()});continue
        need=unxform(list(struct.unpack('<32I',cmpb[0])));Wt=mul(M2i,need,P)
        t=r['t0'];R=[None]*64;ok=0;bad=0
        for k,b in enumerate(B):
            w0,w1=Wt[2*k:2*k+2];tag=bytes.fromhex(b['inp'])[8:12]+struct.pack('<I',Ck[k]^t^S40[s])
            x=BL[k].invert(struct.pack('<2I',w0,w1),tag)
            for i,v in zip(PM[k],x):
                if R[i] is None:R[i]=v
                elif R[i]==v:ok+=1
                else:bad+=1
            t=nxt(t,w0,w1,k)
        v=bytes(mul(M1i,R,256));n=v[0];fmt=n<=48 and not any(v[n+1:]) and all(32<=c<127 for c in v[1:n+1])
        sel=slot_of(v) if fmt else None
        print('slot',s,'cmpfp',hashlib.sha256(cmpb[0]).hexdigest()[:8],'R agree/disagree',ok,bad,'wellformed',fmt,'len',n if fmt else '-','selects',sel,flush=True)
        if fmt and not bad and sel==s:
            fd=os.open('opus_input.secret',os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);os.write(fd,v[1:n+1]);os.close(fd)
if __name__=='__main__':main()
```

Runs the recovered input through the unmodified worker to confirm its output.

```python
"""Natural run of the worker: real SHA256(v), no forced slot/state, clean g. Output saved 0600; only metadata printed."""
import sys; sys.path[:0]=["/challenge","/challenge/deps"]
from opus_lib import *
import hashlib,os
inp=open(sys.argv[1],'rb').read() if sys.argv[1].endswith('.secret') else sys.argv[1].encode()
for seed in (1077932,19277):
    e=Emu();ev=[]
    e.hook(0x14000dfb2,lambda u,a,s,_:ev.append(('selected slot',e.reg('R13')&0xffffffff)))
    e.hook(0x14000e0d0,lambda u,a,s,_:ev.append(('entry185 slot',struct.unpack('<I',e.r(struct.unpack('<Q',e.r(e.reg('RSP')+0x28,8))[0]+0x1f0,4))[0])))
    e.hook(0x14000e79d,lambda u,a,s,_:ev.append(('state diff_or',hex(e.reg('R10')&0xffffffff))))
    def wr(u,a,s,_):ev.append(('fwrite@185',e.reg('R8')*e.reg('RDX')))
    e.hook(0x14000ebeb,wr)
    e.hook(0x140013e0b,lambda u,a,s,_:ev.append(('fwrite@274',e.reg('R8')*e.reg('RDX'))))
    e.run(vec(inp),seed);print('seed',seed,'end',hex(e.reg('RIP')),ev,'files',e.opens)
    for i,w in enumerate(e.writes):
        print('  write',i,len(w),'MZ' if w[:2]==b'MZ' else '',hashlib.sha256(w).hexdigest())
        if len(w)>64:
            fd=os.open('opus_Mario.exe.secret',os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);os.write(fd,w);os.close(fd)
```

Disassembles the embedded .NET CIL to expose the later stage's checks.

```python
"""Minimal static CIL disassembler (stdlib only). usage: python3 -I opus_ildis.py file.exe > out.il"""
import struct,sys
b=open(sys.argv[1],'rb').read();U=struct.unpack_from
pe=U('<I',b,0x3c)[0];ns=U('<H',b,pe+6)[0];os_=U('<H',b,pe+20)[0];secs=[]
for i in range(ns):
    o=pe+24+os_+40*i;vs,va,rs,ra=U('<4I',b,o+8);secs.append((va,max(vs,rs),ra))
def off(r):return next(r-va+ra for va,s,ra in secs if va<=r<va+s)
cli=off(U('<I',b,pe+24+(96 if U('<H',b,pe+24)[0]==0x10b else 112)+14*8)[0])
md=off(U('<I',b,cli+8)[0]);p=md+16+U('<I',b,md+12)[0]+2;n=U('<H',b,p)[0];p+=2;st={}
for _ in range(n):
    o,s=U('<II',b,p);e=b.index(0,p+8);nm=b[p+8:e].decode();st[nm]=(md+o,s);p=p+8+((e-p-8)//4+1)*4
T=st.get('#~',st.get('#-'))[0];hs=b[T+6];valid=U('<Q',b,T+8)[0];p=T+24;R={}
for i in range(64):
    if valid>>i&1:R[i]=U('<I',b,p)[0];p+=4
S='s';G='g';B='b'
def ix(t):return ('i',(t,))
def cx(bits,*t):return ('c',bits,t)
tdr=cx(2,2,1,0x1b)
SC={0:[2,S,G,G,G],1:[cx(2,0,0x1a,0x23,1),S,S],2:[4,S,S,tdr,ix(4),ix(6)],4:[2,S,B],6:[4,2,2,S,B,ix(8)],8:[2,2,S],9:[ix(2),tdr],0xa:[cx(3,2,1,0x1a,6,0x1b),S,B],0xb:[2,cx(2,4,8,0x17),B],
0xc:[cx(5,6,4,1,2,8,9,0xa,0,0xe,0x17,0x14,0x11,0x1a,0x1b,0x20,0x23,0x26,0x27,0x28),cx(3,0x3f,0x3f,6,0xa,0x3f),B],0xd:[cx(1,4,8),B],0xe:[2,cx(2,2,6,0x20),B],0xf:[2,4,ix(2)],0x10:[4,ix(4)],0x11:[B],0x12:[ix(2),ix(0x14)],0x14:[2,S,tdr],0x15:[ix(2),ix(0x17)],0x17:[2,S,B],0x18:[2,ix(6),cx(1,0x14,0x17)],0x19:[ix(2),cx(1,6,0xa),cx(1,6,0xa)],0x1a:[S],0x1b:[B],0x1c:[2,cx(1,4,6),S,ix(0x1a)],0x1d:[4,ix(4)],0x20:[4,2,2,2,2,4,B,S,S],0x23:[2,2,2,2,4,B,S,S,B],0x28:[4,4,S,cx(2,0x26,0x23,0x27)],0x29:[ix(2),ix(2)],0x2a:[2,2,cx(1,2,6),S],0x2b:[cx(1,6,0xa),B],0x2c:[ix(0x2a),tdr]}
def sz(c):
    if isinstance(c,int):return c
    if c==S:return 4 if hs&1 else 2
    if c==G:return 4 if hs&2 else 2
    if c==B:return 4 if hs&4 else 2
    if c[0]=='i':return 4 if R.get(c[1][0],0)>65535 else 2
    return 4 if max(R.get(t,0) for t in c[2])>=1<<(16-c[1]) else 2
D={}
for t in sorted(R):
    rows=[]
    for _ in range(R[t]):
        r=[]
        for c in SC[t]:
            z=sz(c);v=int.from_bytes(b[p:p+z],'little');p+=z
            if not isinstance(c,int) and c[0]=='c':v=(c[2][v&((1<<c[1])-1)],v>>c[1])
            r.append(v)
        rows.append(r)
    D[t]=rows
def s(o):o+=st['#Strings'][0];return b[o:b.index(0,o)].decode('utf8','replace')
def cu(o):
    x=b[o]
    if x<128:return x,o+1
    if x<192:return (x&63)<<8|b[o+1],o+2
    return int.from_bytes(bytes([x&31])+b[o+1:o+4],'big'),o+4
def us(o):l,q=cu(st['#US'][0]+o);return b[q:q+l-1].decode('utf-16le','replace')
def blob(o):l,q=cu(st['#Blob'][0]+o);return b[q:q+l]
def own(tbl,col,i):
    k=0
    for j,t in enumerate(D[2]):
        if t[col]<=i:k=j
    return s(D[2][k][1])
def tok(v):
    t,i=v>>24,v&0xffffff
    if t==0x70:return repr(us(i))
    if t==2:return s(D[2][i-1][1])
    if t==1:return s(D[1][i-1][1])
    if t==4:return own(4,4,i)+'::'+s(D[4][i-1][1])
    if t==6:return own(6,5,i)+'::'+s(D[6][i-1][3])
    if t==0xa:
        c,nm,_=D[0xa][i-1];return tok(c[0]<<24|c[1])+'::'+s(nm)
    if t==0x1b:return 'spec:'+blob(D[0x1b][i-1][0]).hex()
    if t==0x2b:m,g=D[0x2b][i-1];return tok(m[0]<<24|m[1])+'<>'
    return '%08x'%v
O={};N=''
names="nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg.s:b ldarga.s:b starg.s:b ldloc.s:b ldloca.s:b stloc.s:b ldnull ldc.-1 ldc.0 ldc.1 ldc.2 ldc.3 ldc.4 ldc.5 ldc.6 ldc.7 ldc.8 ldc.s:c ldc:i ldc.i8:q ldc.r4:f ldc.r8:d ? dup pop jmp:t call:t calli:t ret br.s:r brfalse.s:r brtrue.s:r beq.s:r bge.s:r bgt.s:r ble.s:r blt.s:r bne.un.s:r bge.un.s:r bgt.un.s:r ble.un.s:r blt.un.s:r br:R brfalse:R brtrue:R beq:R bge:R bgt:R ble:R blt:R bne.un:R bge.un:R bgt.un:R ble.un:R blt.un:R switch:S ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8 callvirt:t cpobj:t ldobj:t ldstr:t newobj:t castclass:t isinst:t conv.r.un ? ? unbox:t throw ldfld:t ldflda:t stfld:t ldsfld:t ldsflda:t stsfld:t stobj:t".split()
for i,x in enumerate(names):O[i]=x
for i,x in zip(range(0x8c,0xa6),"box:t newarr:t ldlen ldelema:t ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:t stelem:t unbox.any:t".split()):O[i]=x
O.update({0xd0:'ldtoken:t',0xd1:'conv.u2',0xd2:'conv.u1',0xd3:'conv.i',0xd4:'conv.ovf.i',0xdc:'endfinally',0xdd:'leave:R',0xde:'leave.s:r',0xdf:'stind.i',0xe0:'conv.u'})
for i,x in enumerate("arglist ceq cgt cgt.un clt clt.un ldftn:t ldvirtftn:t ? ldarg:h ldarga:h starg:h ldloc:h ldloca:h stloc:h localloc ? endfilter unaligned:b volatile tail initobj:t constrained:t cpblk initblk ? rethrow ? sizeof:t".split()):O[0xfe00+i]=x
def body(r):
    o=off(r);h=b[o]
    if h&3==2:c,n=o+1,h>>2;loc=0
    else:c=o+12;n=U('<I',b,o+4)[0];loc=U('<I',b,o+8)[0]
    q=c
    while q<c+n:
        a=q-c;k=b[q];q+=1
        if k==0xfe:k=0xfe00|b[q];q+=1
        nm,_,f=O.get(k,'??%x'%k).partition(':');x=''
        if f in'bcrhiqfdtR' and f:
            z,m={'b':(1,'B'),'c':(1,'b'),'r':(1,'b'),'h':(2,'H'),'i':(4,'i'),'q':(8,'q'),'f':(4,'f'),'d':(8,'d'),'t':(4,'I'),'R':(4,'i')}[f];v=U('<'+m,b,q)[0];q+=z
            x=tok(v) if f=='t' else 'L%x'%(q-c+v) if f in'rR' else str(v)
        elif f=='S':
            m=U('<I',b,q)[0];q+=4;t=U('<%di'%m,b,q);q+=4*m;x=' '.join('L%x'%(q-c+v) for v in t)
        yield a,nm,x
if __name__=='__main__':
    print('ENTRY',tok(U('<I',b,cli+20)[0]))
    for f,r in D.get(0x1d,[]):print('FIELDRVA',tok(4<<24|r),hex(off(f)),blob(D[4][r-1][2]).hex())
    for i,m in enumerate(D[6]):
        print('\n== ',tok(6<<24|i+1),'sig',blob(m[4]).hex(),'static' if m[2]&16 else 'inst','rva %x'%m[0])
        if m[0]:
            for a,nm,x in body(m[0]):print('  %x: %s %s'%(a,nm,x))
```

Models the DOS stage's coin, enemy, and token state without executing it.

```python
"""Static model of the DOS stage (no execution of the PE/COM)."""
import struct,zlib,sys
D='opus_emu/'
b=bytearray(open(D+'opus_dos.bin.secret','rb').read())+bytearray(0x1800)
W=lambda a:b[a]|b[a+1]<<8
M=0xffff;rol=lambda x,n:((x<<n)|(x>>(16-n)))&M
def mix(s,ax,dx):
    s=list(s);s[0]^=ax;s[1]=(s[1]+dx)&M
    for _ in range(2):
        for i in range(8):
            a=rol((s[i]+s[(i+1)&7])&M,5);s[i]=a^((s[(i+3)&7]+0x9e37)&M)
    return s
def crypt(data,s,ax,dx):
    k=mix(s,ax,dx);o=bytearray()
    for c in data:
        k=mix(k,0x1357,0x9e37);kb=struct.pack('<8H',*k);o.append(c^kb[0]^kb[9])
    return bytes(o)
def crc(d):c=zlib.crc32(d);return c&M,c>>16
S1,S2,S3,S4=0x12c6,0x1367,0x1483,0x16b5
K=b[0x1756]
def coin(st,row,col):
    f9,fb=st;ax=(row*0x45d9+col*0x9e37+0x1357)&M;dx=((row*0x2b99&M)^(col*0x517c&M))^0xa55a
    ax=rol((ax+dx)&M,5)^0xa55a;dx=(rol(dx^ax,3)+0x45d9)&M
    f9^=ax;fb=(fb+dx)&M;f9=rol(f9^fb,5);fb=(rol(fb,3)+f9+0x45d9)&M
    return f9,fb
def level():
    m=[[0]*140 for _ in range(22)]
    def st(r,c,t):
        if 0<=r<22 and 0<=c<140:m[r][c]=t
    p=0x183d
    while b[p] in(1,2,3,4,5):
        o=b[p]
        if o==1:
            t,c0,r0,c1,r1=b[p+1:p+6]
            # push order: bp=first; [bp+6]=3rd? resolved in caller
            rects.append((t,c0,r0,c1,r1));p+=6
            for r in range(r0,r1+1):
                for c in range(c0,c1+1):st(r,c,t)
        elif o in(2,3,4):
            c,h=b[p+1],b[p+2];p+=3
            if o==2:
                st(20-h,c,10);st(20-h,c+1,10)
                for r in range(21-h,20):st(r,c,5);st(r,c+1,5)
            else:
                for i in range(h):
                    for r in range((19-i) if o==3 else (20-h+i),20):st(r,c+i,6)
        else:t,c,r=b[p+1:p+4];st(r,c,t);p+=4
    return m
rects=[]
if __name__=='__main__':
    print('K %02x coin thr %d enemy mask %02x flagY max %d'%(K,b[0x175b]^K,b[0x175c]^K,W(0x175d)^(K|K<<8)))
    # power-up block: solve the two 16-bit equations at 0x472
    sol=[(c,r) for c in range(140) for r in range(22) if ((c*0x83+r*0x11)&M)^0x5a3c==W(0x1757) and ((c*0x1d5+r*0x47+0x2468)&M)^0xc35a==W(0x1759)]
    print('powerup (col,row)',sol)
    m=level();print('rects',rects);print('tiles',{t:[(c,r) for c in range(140) for r in range(22) if m[r][c]==t] for t in(3,7,8,11)})
    for r in range(22):print(''.join(' #B?u|S*F-TM'[x] if x<12 else '%x'%x for x in m[r]))
    print('enemies x',list(b[0x18bb:0x18c3]))
```

Derives the DOS win token and verifies the .NET configuration HMAC.

```python
"""Derive DOS win token; check against the .NET stage config HMAC. Prints no secrets."""
import struct,hashlib,hmac,os,itertools,re
from opus_dosmodel import *
import opus_dosmodel as dm
def wr(fn,d):
    f=os.open(fn,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);os.write(f,d);os.close(f)
pe=open(D+'opus_Mario.exe.secret','rb').read()
key=open(D+'opus_input.secret','rb').read().decode()
sha=lambda x:hashlib.sha256(x).digest()
deob=lambda d:bytes(c^24^(i*29&255) for i,c in enumerate(d))
ORDER=[(c,11) for c in range(40,47)]+[(c,8) for c in range(76,83)]
def dos(order=ORDER,kills=range(8)):
    s=list(struct.unpack('<8H',b[0x175f:0x176f]));c,r=14,16
    a=c<<8|r;s=mix(s,a,a^0xa55a);p1=crypt(b[S1:S2],s,a,(r<<8|c)^0x3c6e)
    k=crc(p1);s=mix(s,*k);p2=crypt(b[S2:S3],s,*k)
    s=mix(s,*crc(p2));fd=ff=0
    for i in kills:
        x=b[0x18bb+i];fd^=((x*0x45d9+i*0x9e37+0x2468)&M)^0xa55a;ff=(ff+(((x*0x517c+i*0x2b99+0x1357)&M)^0x3c6e))&M
    mask=sum(1<<i for i in kills);a=(K<<8|mask)^fd;d=ff^0x71d3
    s=mix(s,a,d);p3=crypt(b[S3:S4],s,a,d)
    st=(0,0)
    for cc,rr in order:st=coin(st,rr,cc)
    s=mix(s,*st);t=0xa1b2^0x3c4d;s=mix(s,t,t^0xd051)
    return struct.pack('<8H',*mix(s,0x5749,0x4e54))[:8].hex(),(p1,p2,p3),s
def opencfg(blob,l1,l2,k):
    iv,ct,tag=blob[:16],blob[16:48],blob[48:64]
    if hmac.new(sha(l2+k),iv+ct,hashlib.sha256).digest()[:16]!=tag:return None
    from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
    e=Cipher(algorithms.AES(sha(l1+k)),modes.CTR(iv)).encryptor();return e.update(ct)
B1=pe[0xaa00:0xaa40];L1=deob(pe[0xaa80:0xaa88]);L2=deob(pe[0xaa88:0xaa90])
if __name__=='__main__':
    tok,secs,s=dos()
    for n,p in zip('123',secs):wr(D+'opus_sec%s.bin.secret'%n,p);print('sec',n,len(p),'head',p[:12].hex(),'tail',p[-6:].hex())
    print('labels',L1,L2)
    h=sha(('%s:%s'%(key,tok)).encode());c=opencfg(B1,L1,L2,h);print('HMAC ok:',c is not None)
    if c:wr(D+'opus_wintok.secret',tok.encode());print('cfg byte0',c[0],'params',list(c[1:8]),list(c[24:28]))
```

Models the .NET ledger and computes the final reveal inputs.

```python
"""Model the .NET ledger; HMAC-verify warp stage 1; compute the final reveal. Prints no secrets."""
import struct,hashlib,sys,itertools,re
from opus_stage2 import *
sys.argv=['x',D+'opus_Mario.exe.secret']
import io,contextlib,runpy
import opus_ildis as IL
U32=lambda x:struct.pack('<i',x)
f={}
def fld(off,n):return pe[off:off+n]
warp,s1,s2,pref=(deob(fld(*a)) for a in((0xaab0,5),(0xaab8,4),(0xaac0,4),(0xaac8,11)))
M1,M2=deob(fld(0xaa90,9)),deob(fld(0xaaa0,9));B2=fld(0xaa40,64)
# level / enemy tables from the .cctor order
cct=open(D+'opus_Mario.il.secret').read().split('::.cctor sig')[1].split('\n== ')[0].split('\n')
rva={l.split()[1]:int(l.split()[2],16) for l in open(D+'opus_Mario.il.secret') if l.startswith('FIELDRVA')}
tabs=[];sz=None;cur=None
for l in cct:
    q=l.split()
    if len(q)<2:continue
    if q[1].startswith('ldc'):last=int(q[2]) if len(q)>2 else int(q[1].split('.')[1])
    if q[1]=='newarr' and q[2]=='Byte':sz=last
    elif q[1]=='newarr':tabs.append([])
    elif q[1]=='ldtoken' and tabs:tabs[-1].append(fld(rva[q[2]],sz))
lv=lambda i:bytes(c^24^((i*55+j*29)&255) for j,c in enumerate(tabs[0][i]))
en=lambda i:[c^24^((i*91+j*41)&255) for j,c in enumerate(tabs[1][i])]
def ilhash():
    td=IL.D[2];k=next(i for i,t in enumerate(td) if IL.s(t[1])=='_x3cd509');a=td[k][5];z=td[k+1][5];h=hashlib.sha256();n=0
    for i in range(a,z):
        m=IL.D[6][i-1]
        if IL.s(m[3]) in('.ctor','.cctor') or not m[0]:continue
        o=IL.off(m[0]);c,l=(o+1,IL.b[o]>>2) if IL.b[o]&3==2 else (o+(IL.U('<H',IL.b,o)[0]>>12)*4,IL.U('<I',IL.b,o+4)[0])
        h.update(U32(l)+IL.b[c:c+l]);n+=1
    return h.digest(),n
def absorb(st,label,v,led,ilh,dbg,extra):return sha(st+label+b''.join(map(U32,v))+(led or bytes(32))+ilh+struct.pack('<I',dbg)+extra)
def coins(level,bound,ge):
    g=[[0]*145 for _ in range(15)];d=lv(level-1);p=0
    def put(r,c,t):
        if 0<=r<15 and 0<=c<145:g[r][c]=t
    while p<len(d) and d[p]!=255:
        o=d[p]
        if o==1:
            t,c0,r0,c1,r1=d[p+1:p+6];p+=6
            for r in range(r0-7,r1-6):
                for c in range(c0,c1+1):put(r,c,t)
        elif o in(2,3,4):g_ops.append((o,d[p+1],d[p+2]));p+=3
        elif o==5:put(d[p+3]-7,d[p+2],d[p+1]);p+=4
        else:p+=1
    cs=[(c,r) for c in range(145) for r in range(15) if g[r][c] in(3,7)]
    return [x for x in cs if (x[0]>=bound if ge else x[0]<=bound)],len(cs),[(c,r) for c in range(145) for r in range(15) if g[r][c]==11],{x:g[x[1]][x[0]] for x in cs}
g_ops=[]
def ledger(order,level):
    l=bytes(32)
    for c,r in order:l=sha(l+b'C'+U32(c)+U32(r)+U32(level))
    return l
if __name__=='__main__':
    print('labels',warp,s1,s2,'reveal prefix len',len(pref),'levels',len(tabs[0]),len(tabs[1]))
    tok=dos()[0];h=sha(('%s:%s'%(key,tok)).encode());c=opencfg(B1,L1,L2,h);ilh,n=ilhash();print('IL methods',n)
    col,row,need,nl,big,mask,cnt=c[1:8];salt=c[8:24];bound,ge,pc,pr=c[24:28]
    st=sha(salt+h);st=absorb(st,warp,(24,col,row,need,int(big!=0)),None,ilh,0,lv(23))
    cs,tot,pw,kind=coins(nl,bound,ge);print('warp->level',nl,'need coins',cnt,'eligible',len(cs),'of',tot,'powerups',pw,'req',(pc,pr),'enemies',len(en(nl-1)),'mask %x'%mask);print(cs,set(kind.values()))
    out=None
    for order in ([cs] if len(cs)==cnt else itertools.combinations(cs,cnt)):
        t=absorb(st,s1,(1,nl,mask,cnt,bound^(ge<<8)),ledger(order,nl),ilh,0,lv(nl-1))
        x=opencfg(B2,M1,M2,t)
        if x:out=(t,x);break
    print('stage1 HMAC ok',out is not None)
    if out:
        t,x=out;print('byte0',x[0]);l2,mask2,big2=x[1:4];salt2=x[4:20];cnt2,bd2,ge2,pc2,pr2=x[20:25]
        t=sha(t+salt2);cs,tot,pw,kind=coins(l2,bd2,ge2)
        print('level',l2,'mask %x'%mask2,'big',big2,'need',cnt2,'eligible',len(cs),'of',tot,'pw',pw,'req',(pc2,pr2),'enemies',len(en(l2-1)));print(cs,set(kind.values()))
        if len(cs)==cnt2:
            t=absorb(t,s2,(2,l2,mask2,cnt2,bd2^(ge2<<8)),ledger(cs,l2),ilh,0,lv(l2-1))
            fin=sha(h+t)[:16].hex();text=pref+fin.encode()
            wr(D+'opus_final.secret',text);print('final text shape',re.sub(rb'[0-9a-f]',b'x',fin.encode()).decode(),'prefix repr',repr(pref))
```

Reconstructs the shuffled AES-GCM key and authenticates the final plaintext.

```python
"""DOS finale: state + .NET token -> S-box-shuffled AES-128-GCM, tag verified. Plaintext saved 0600, not printed."""
from opus_stage2 import *
raw=lambda s:b''.join(struct.pack('<H',x) for x in s)
wd=lambda x:list(struct.unpack('<8H',x))
xt=lambda a:((a<<1)^(0x1b if a&128 else 0))&255
def gm(a,c):
    r=0
    while c:
        if c&1:r^=a
        a=xt(a);c>>=1
    return r
def sbox(seed):
    S=[]
    for i in range(256):
        x=1
        for _ in range(254):x=gm(x,i)
        d=0x63
        for _ in range(5):d^=x;x=((x<<1)|(x>>7))&255
        S.append(d)
    t=mix(wd(seed),0x5342,0x4f58)
    for i in range(255,0,-1):
        t=mix(t,0x1357,0x9e37);j=(t[0]^t[3])%(i+1);S[i],S[j]=S[j],S[i]
    return S
def expand(k,S):
    w=[list(k[i:i+4]) for i in range(0,16,4)];rc=1
    for i in range(4,44):
        x=w[-1][:]
        if i%4==0:x=[S[c] for c in x[1:]+x[:1]];x[0]^=rc;rc=xt(rc)
        w.append([a^c for a,c in zip(w[i-4],x)])
    return [sum(w[i:i+4],[]) for i in range(0,44,4)]
def enc(p,rk,S):
    s=[a^c for a,c in zip(p,rk[0])]
    for r in range(1,11):
        s=[S[c] for c in s];s=[s[(i+4*(i%4))%16] for i in range(16)]
        if r<10:
            o=[]
            for c in range(0,16,4):
                q=s[c:c+4];t=q[0]^q[1]^q[2]^q[3];o+=[q[i]^t^xt(q[i]^q[(i+1)%4]) for i in range(4)]
            s=o
        s=[a^c for a,c in zip(s,rk[r])]
    return bytes(s)
def gh(x,h):
    x,v,z=int.from_bytes(x,'big'),int.from_bytes(h,'big'),0
    for i in range(127,-1,-1):
        if x>>i&1:z^=v
        v=(v>>1)^((0xe1<<120) if v&1 else 0)
    return z.to_bytes(16,'big')
xor=lambda a,c:bytes(p^q for p,q in zip(a,c))
def reveal(token):
    _,secs,s=dos();s=mix(s,*crc(secs[2]));t=0xa1b2^0x3c4d;s=mix(s,t,t^0xd053);s=mix(s,0x464c,0x82);st=raw(s)
    x=wd(xor(st,token))
    for c in range(1,0x201):x=mix(x,c^0x6a09,(c+0x9e37)&M)
    k=raw(x);nonce=bytes(k[(i+5)&15]^st[(i+11)&15] for i in range(12))
    blob=crypt(b[0x1715:0x1756],wd(k),0x4348,0x4b33)
    S=sbox(xor(xor(blob[:16],st),k));rk=expand(k,S);n,c0,c1,tag=blob[16],blob[17:33],blob[33:49],blob[49:65]
    H=enc(bytes(16),rk,S);y=gh(c0,H)
    if n>16:y=gh(xor(y,c1),H)
    y=gh(xor(y,bytes(14)+struct.pack('>H',n*8)),H);E=lambda i:enc(nonce+struct.pack('>I',i),rk,S)
    ok=xor(y,E(1))==tag
    return ok,n,(xor(c0,E(2))+xor(c1,E(3)))[:min(n,31)]
if __name__=='__main__':
    T=bytes.fromhex(open(D+'opus_final.secret').read().split(': ')[1])
    for name,t in(('net token',T),('stage1 key',bytes.fromhex(key)),('zero control',bytes(16))):
        ok,n,p=reveal(t);print(name,'tag ok:',ok,'len',n,'printable',all(32<=c<127 for c in p))
        if ok:
            wr(D+'opus_flag.secret',p);print('  shape',re.sub(rb'[a-z]',b'a',re.sub(rb'[A-Z]',b'A',re.sub(rb'[0-9]',b'9',p))).decode(),'| starts flag{:',p.startswith(b'flag{'),'ends }:',p.endswith(b'}'))
```

**Flag:** `flag{p1ng_p0ng_d0s_w4rp_p1p3}`
