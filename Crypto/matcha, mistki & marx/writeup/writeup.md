# Writeup — matcha, mistki & marx (Crypto, 489 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Crypto / matcha, mistki & marx — 489 pts, 76 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** `nc 127.0.0.1 6009` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Crypto/matcha, mistki & marx/recreate/server" && socat -T1320 TCP-LISTEN:6009,reuseaddr,fork EXEC:"python3 -u chall.py"` (or `docker build -t matcha . && docker run -p 6009:6009 matcha`)
- **Note:** the scripts below still point at the original host (`136.71.x.x`); swap in `127.0.0.1` + the local port above to run them against the recreation.

---

## Description

The service sends 1,465 fraction races over ten rounds and imposes a 1,320-second deadline. Later rounds are encrypted until earlier answers are correct.

## Solution

For each race, the large speeds have a common factor `g`, while every small decoy speed is below `g`. A suffix gcd scan finds `g`. Write `d = r g` and `k = 1 + r t`. The real answer is `k/d` or its symmetric partner. Each decoy gives a narrow modular interval for the roughly 37-bit `t`. Checking every inequality against the original row catches lattice near-misses.

The working client used a full-dimensional lattice with BKZ-35 and coordinate reorientation for most rows, then sent the stubborn rows to an exact OpenCL GPU search. It solved all ten rounds in 997.8 seconds. The authenticated VAULT payload decrypted and the platform accepted its flag.

**Process**

1. Each connection has ten dependent rounds and about 1,465 races total. A wrong `FINISH` closes the session, and later rounds remain encrypted until the previous answer succeeds. The 1,320-second deadline requires a solver that finishes most rows in well under a second.
2. Split each speed list into large multiples and small decoys. A suffix GCD of the large values recovers the hidden `g`. Write the answer as `k/(r*g)` with `k=1+r*t`, where `0<=t<g`; the large speeds determine `q/r`.
3. Each decoy `b<g` constrains `t` through `q*g <= b*(1+r*t) mod (r*g) <= (r-q)*g`. Verify this inequality against the original row for every candidate. The roughly 37-bit `t` makes direct enumeration too slow.
4. Use a full-dimensional lattice with BKZ-35 and reordered coordinates for most rows. Send stubborn rows to the exact OpenCL interval checker; its floating-point estimate is corrected with integer arithmetic before acceptance.
5. Benchmark on synthetic races drawn from the challenge's distributions. The live client solved all ten rounds in 997.8 seconds, then authenticated the VAULT payload and submitted the decrypted flag.

Parses each race and solves its exact modular interval constraints.

```python
"""Independent exact local solver; never executes the challenge handout."""
import math
from fpylll import IntegerMatrix, LLL, BKZ, GSO, Enumeration, EvaluatorStrategy
from fpylll.fplll.pruner import prune, Pruning

RATIOS = tuple((q,r) for r in (19,23,25,26,27,29,31,32,33,34,35,37,39)
               for q in range(2,r//2) if math.gcd(q,r)==1 and 17*r<=100*q<=26*r)

def parse_row(values):
    values=sorted(values)
    h=0
    for i in range(len(values)-1,-1,-1):
        old=h
        h=math.gcd(h,values[i])
        if old>=2**36 and h<2**36:
            g=old; bs=values[:i+1]; speeds=values[i+1:]
            break
    else:
        raise ValueError('no g boundary')
    if not (2**36<=g<2**38 and bs and all(b<g for b in bs)):
        raise ValueError('bad speed split')
    candidates=[]
    for q,r in RATIOS:
        vals=[min((v//g)%r,r-(v//g)%r) for v in speeds]
        if min(vals)==q:
            candidates.append((q,r))
    if len(candidates)!=1:
        raise ValueError(f'ambiguous ratio: {candidates}')
    q,r=candidates[0]
    return bs,speeds,g,q,r

def valid(t,values,g,q,r):
    d=r*g
    k=1+r*t
    a=min(k,d-k)
    if not (0<t<g and math.gcd(a,d)==1 and 0<a*2<=d):
        return False
    clearance=d
    for v in values:
        z=a*v%d
        c=min(z,d-z)
        if c*r<q*d: return False
        clearance=min(clearance,c)
    return clearance*r==q*d

def solve_row(values,block_size=40,subset=50):
    all_bs,_,g,q,r=parse_row(values)
    p=1-2*q/r
    if len(all_bs)>=60:
        sizes=[len(all_bs)-6]
    else:
        sizes=[min(subset,len(all_bs))]
    if sizes[-1]!=len(all_bs): sizes.append(len(all_bs))
    for m in sizes:
        bs=sorted(all_bs,key=lambda b:math.gcd(b,g))[:m]
        if math.gcd(bs[0],g)!=1:
            raise ValueError('no invertible b')
        inv=pow(bs[0],-1,g)
        A=IntegerMatrix(m,m)
        A[0,0]=1
        for i in range(1,m):
            A[0,i]=(bs[i]*inv)%g
            A[i,i]=g
        LLL.reduction(A)
        BKZ.reduction(A,BKZ.Param(block_size=min(block_size,m)))
        M=GSO.Mat(A,float_type='ld'); M.update_gso()
        target=tuple(round(g/2-b/r) for b in bs)
        projected=M.from_canonical(target)
        diagonal=[M.get_r(i,i) for i in range(m)]
        mu=m*p*p/12
        sd=math.sqrt(m*p**4/180)
        for radius in (mu+2*sd,mu+3*sd):
            radius2=radius*g*g
            for cost in (1e8,1e9):
                try:
                    pr=prune(radius2,cost,[diagonal],1,metric='solutions',flags=Pruning.GRADIENT|Pruning.CVP,float_type='ld')
                    pruning=pr.coefficients
                except (RuntimeError,ValueError):
                    pruning=None
                enum=Enumeration(M,100000,EvaluatorStrategy.BEST_N_SOLUTIONS)
                try:
                    sol=enum.enumerate(0,m,radius2,0,target=projected,pruning=pruning)
                except Exception as e:
                    if 'No solution found' not in str(e): raise
                    sol=[]
                for _,coeff in sol:
                    y0=round(sum(coeff[j]*A[j,0] for j in range(m)))
                    t=(y0*inv)%g
                    if valid(t,values,g,q,r):
                        d=r*g
                        a=min(1+r*t,d-(1+r*t))
                        return a,d,dict(g=g,q=q,r=r,t=t,radius=radius,candidates=len(sol),m=m,cost=cost)
                if len(sol)>=100000:
                    break
    raise RuntimeError('lattice exhausted without valid fraction')
```

Generates deterministic local races with the service's field distributions.

```python
"""Deterministic synthetic races with challenge-equivalent per-field distributions."""
import math
import random

from third_fresh_solver import RATIOS


def make(seed):
    rng = random.Random(seed)
    q,r = rng.choice(RATIOS)
    g = rng.randrange(2**36,2**38)
    marks=[0]+[i+r*rng.randrange(10,20000) for i in range(1,r)]
    while math.gcd(*marks)!=1:marks[1]+=r
    speeds={g*abs(marks[i]-marks[j]) for i in range(r) for j in range(i)
            if q<=i-j<=r-q}
    for _ in range(17):
        speeds.add(g*(r*rng.randrange(1,20000)+rng.randint(q,r-q)))
    d=r*g
    t=rng.randrange(g)
    while math.gcd(1+r*t,d)!=1:t=rng.randrange(g)
    needed=math.ceil(math.log(4*g)/-math.log1p(-2*q/r))
    bs=set()
    while len(bs)<needed:
        b=rng.randrange(10,g)
        if q*g<=b*(1+r*t)%d<=(r-q)*g:bs.add(b)
    return tuple(sorted(speeds|bs)),t,(q,r,g,len(bs))
```

Changes lattice coordinate order to test independent enumeration branches.

```python
"""Random basis coordinate order for independent enumeration pruning paths."""
import argparse
import math
import random
import time

from fpylll import IntegerMatrix, LLL, BKZ, GSO, Enumeration, EvaluatorStrategy, Pruning
from fpylll.fplll.pruner import prune

from new_math_sol_gen import make
from third_fresh_solver import parse_row, valid


def solve(row, seed=0, block=35, delta=1, attempts=10,
          preproc=1e7, nsol=200000, verbose=False, omit=0, strategy='best'):
    all_bs,_,g,q,r=parse_row(row)
    m=len(all_bs)-omit
    p=1-2*q/r;mu=m*p*p/12;sd=math.sqrt(m*p**4/180)
    # A rare high-norm planted point can lie outside the usual radius.
    # The wider enumeration is worthwhile only in the lower dimensions;
    # at large m it saturates the solution cap and delays exact fallback.
    extra=int(omit==0 and m<=50 and delta==1.5)
    lo=tuple((q*g-b+r-1)//r for b in all_bs)
    hi=tuple(((r-q)*g-b)//r for b in all_bs)
    rng=random.Random(seed+267433)
    t_start=time.monotonic();total_nodes=0;costs=[]
    for attempt in range(attempts+extra):
        radius=(mu+(delta if attempt<attempts else 3.5)*sd)*g*g
        bs=all_bs[:]
        if attempt==0:bs=sorted(bs,key=lambda b:math.gcd(b,g))[:m]
        else:
            rng.shuffle(bs)
            ix=next(i for i,b in enumerate(bs) if math.gcd(b,g)==1)
            bs[0],bs[ix]=bs[ix],bs[0]
            bs=bs[:m]
        inv=pow(bs[0],-1,g)
        A=IntegerMatrix(m,m);A[0,0]=1
        for i in range(1,m):A[0,i]=(bs[i]*inv)%g;A[i,i]=g
        st=time.monotonic();LLL.reduction(A);BKZ.reduction(A,BKZ.Param(min(block,m)))
        red=time.monotonic()-st
        M=GSO.Mat(A,float_type='ld');M.update_gso()
        target=tuple(round(g/2-b/r) for b in bs)
        st=time.monotonic()
        pr=prune(radius,preproc,[[M.get_r(i,i) for i in range(m)]],.9,float_type='ld')
        pr_t=time.monotonic()-st
        strategy_code={'best':EvaluatorStrategy.BEST_N_SOLUTIONS,
                       'first':EvaluatorStrategy.FIRST_N_SOLUTIONS,
                       'opportunistic':EvaluatorStrategy.OPPORTUNISTIC_N_SOLUTIONS}[strategy]
        enum=Enumeration(M,nsol,strategy_code)
        st=time.monotonic()
        try:found=enum.enumerate(0,m,radius,0,target=M.from_canonical(target),pruning=pr.coefficients)
        except Exception as e:
            if 'No solution found' in str(e):found=[]
            else:raise
        et=time.monotonic()-st;total_nodes+=enum.get_nodes()
        costs.append((round(red,2),round(pr_t,2),round(et,2),round(pr.expectation,2),len(found)))
        for _,coeff in found:
            y0=sum(int(coeff[i])*int(A[i,0]) for i in range(m))
            t=y0*inv%g
            if all(x<=b*t%g<=y for b,x,y in zip(all_bs,lo,hi)) and valid(t,row,g,q,r):
                return t,dict(ok=True,n=m,ratio=f'{q}/{r}',wall=round(time.monotonic()-t_start,2),attempt=attempt+1,nodes=total_nodes,costs=costs)
    return None,dict(ok=False,n=m,ratio=f'{q}/{r}',wall=round(time.monotonic()-t_start,2),attempt=attempts+extra,nodes=total_nodes,costs=costs)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--start',type=int,default=1200);ap.add_argument('--count',type=int,default=20);ap.add_argument('--block',type=int,default=35);ap.add_argument('--delta',type=float,default=1);ap.add_argument('--attempts',type=int,default=10);ap.add_argument('--preproc',type=float,default=1e7);ap.add_argument('--omit',type=int,default=0);ap.add_argument('--strategy',choices=('best','first','opportunistic'),default='best');ap.add_argument('--nsol',type=int,default=200000);args=ap.parse_args()
    for seed in range(args.start,args.start+args.count):
        row,t,meta=make(seed)
        x,info=solve(row,seed,args.block,args.delta,args.attempts,args.preproc,nsol=args.nsol,omit=args.omit,strategy=args.strategy)
        info['seed']=seed;info['same']=x==t
        print(info,flush=True)
```

Measures solver success and runtime on generated races before live use.

```python
import concurrent.futures, math, random, secrets, time
from third_fresh_solver import RATIOS, solve_row

def make(seed):
    rng=random.Random(seed)
    q,r=rng.choice(RATIOS)
    g=rng.randrange(2**36,2**38)
    marks=[0]+[i+r*rng.randrange(10,20000) for i in range(1,r)]
    while math.gcd(*marks)!=1: marks[1]+=r
    speeds={g*abs(marks[i]-marks[j]) for i in range(r) for j in range(i) if q<=i-j<=r-q}
    for _ in range(17): speeds.add(g*(r*rng.randrange(1,20000)+rng.randint(q,r-q)))
    d=r*g
    t=secrets.randbelow(g)
    while math.gcd(1+r*t,d)!=1: t=secrets.randbelow(g)
    needed=math.ceil(math.log(4*g)/-math.log1p(-2*q/r))
    bs=set()
    while len(bs)<needed:
        b=rng.randrange(10,g)
        if b%g and q*g<=b*(1+r*t)%d<=(r-q)*g: bs.add(b)
    return tuple(sorted(speeds|bs)),t,(q,r,g,len(bs))

def job(seed):
    row,t0,params=make(seed)
    start=time.monotonic()
    a,d,meta=solve_row(row)
    return seed,round(time.monotonic()-start,3),a,d,meta,t0,params

if __name__=='__main__':
    seeds=list(range(100,110))
    with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
        futures=[pool.submit(job,s) for s in seeds]
        for fut in concurrent.futures.as_completed(futures):
            seed,secs,a,d,meta,t0,params=fut.result()
            print('RESULT',seed,secs,params,'match',meta['t']==t0,'radius',round(meta['radius'],3),'candidates',meta['candidates'],flush=True)
```

Checks candidate modular intervals on the GPU with exact integer correction.

```python
"""Exact OpenCL fallback for a race's decoy modular interval CSP.

The floating point quotient is only an estimate; integer correction below
guarantees the remainder is exact for g < 2**38 and 0 <= t < g.
"""
import time

import numpy as np
import pyopencl as cl

SOURCE = r'''
inline ulong modmul(ulong t, ulong b, ulong bs, ulong g, float inv) {
    ulong lo = t & 524287UL;
    ulong hi = t >> 19;
    ulong x = b * lo;
    ulong q = convert_ulong_rtz(convert_float(x) * inv);
    ulong qg = q*g;
    if (qg > x) qg -= g;
    ulong rem = x-qg;
    if (rem >= g) rem -= g;
    x = bs * hi;
    q = convert_ulong_rtz(convert_float(x) * inv);
    qg = q*g;
    if (qg > x) qg -= g;
    ulong rem2 = x-qg;
    if (rem2 >= g) rem2 -= g;
    rem += rem2;
    return rem >= g ? rem-g : rem;
}
__kernel void sieve(ulong start, ulong g,
                    __global const ulong *b, __global const ulong *bs,
                    __global const ulong *lower, __global const ulong *upper,
                    int n, float inv, __global ulong *out,
                    __global uint *count) {
    ulong t = start + get_global_id(0);
    if (t >= g) return;
    for (int i=0; i<n; i++) {
        ulong z = modmul(t,b[i],bs[i],g,inv);
        if (z < lower[i] || z > upper[i]) return;
    }
    uint pos = atomic_inc(count);
    if (pos < 64) out[pos] = t;
}
__kernel void sieve16(ulong start, ulong g,
                    __global const ulong *b, __global const ulong *bs,
                    __global const ulong *lower, __global const ulong *upper,
                    int n, float inv, __global ulong *out,
                    __global uint *count) {
    ulong base = start + 16UL*get_global_id(0);
    if (base >= g) return;
    ulong z0=modmul(base,b[0],bs[0],g,inv);
    ulong z1=modmul(base,b[1],bs[1],g,inv);
    for (int j=0;j<16;j++) {
        ulong t=base+(ulong)j;
        if (t>=g) break;
        int pass = z0 >= lower[0] && z0 <= upper[0] &&
                   z1 >= lower[1] && z1 <= upper[1];
        if (pass) {
            for (int i=2; i<n; i++) {
                ulong z=modmul(t,b[i],bs[i],g,inv);
                if (z<lower[i] || z>upper[i]) {pass=0;break;}
            }
            if (pass) {
                uint pos=atomic_inc(count);
                if (pos<64) out[pos]=t;
            }
        }
        z0+=b[0]; if(z0>=g)z0-=g;
        z1+=b[1]; if(z1>=g)z1-=g;
    }
}
'''


def gpu_solve(bs,g,q,r,values=None,chunk=1<<29,device=None,block16=False):
    """Return verified t or None after exhaustive t search.

    If values is supplied, check the entire original speed row exactly.
    """
    if device is None:
        device=next((d for p in cl.get_platforms() for d in p.get_devices()
                     if d.type & cl.device_type.GPU),None)
        if device is None: raise RuntimeError('No OpenCL GPU device available')
    context=cl.Context([device])
    queue=cl.CommandQueue(context)
    program=cl.Program(context,SOURCE).build()
    kernel=cl.Kernel(program,'sieve16' if block16 else 'sieve')
    bs=sorted(bs)
    # Small decoys first improves rejection speed; all bounds are exact.
    b=np.asarray(bs,dtype=np.uint64)
    shifted=np.asarray([(x*(1<<19))%g for x in bs],dtype=np.uint64)
    lower=np.asarray([(q*g-x+r-1)//r for x in bs],dtype=np.uint64)
    upper=np.asarray([((r-q)*g-x)//r for x in bs],dtype=np.uint64)
    flags=cl.mem_flags
    def ro(x): return cl.Buffer(context,flags.READ_ONLY|flags.COPY_HOST_PTR,hostbuf=x)
    bdev,sdev,ldev,udev=map(ro,(b,shifted,lower,upper))
    outdev=cl.Buffer(context,flags.WRITE_ONLY,64*8)
    countdev=cl.Buffer(context,flags.READ_WRITE,4)
    count=np.zeros(1,dtype=np.uint32)
    out=np.zeros(64,dtype=np.uint64)
    starttime=time.monotonic()
    for start in range(0,g,chunk):
        cl.enqueue_copy(queue,countdev,count)
        nwork=min(chunk,g-start)
        kernel(queue,((nwork+15)//16 if block16 else nwork,),None,np.uint64(start),np.uint64(g),bdev,sdev,ldev,udev,np.int32(len(bs)),np.float32(1/g),outdev,countdev).wait()
        cl.enqueue_copy(queue,count,countdev).wait()
        if count[0]:
            cl.enqueue_copy(queue,out,outdev).wait()
            for t0 in out[:min(int(count[0]),64)]:
                t=int(t0)
                if not all((q*g-x+r-1)//r <= (x*t)%g <= ((r-q)*g-x)//r for x in bs):
                    raise RuntimeError('GPU arithmetic mismatch')
                if values is not None:
                    from third_fresh_solver import valid
                    if not valid(t,values,g,q,r): continue
                elif __import__('math').gcd(1+r*t,r*g)!=1:
                    continue
                print('GPU SOLVED',t,'searched',start+nwork,'seconds',round(time.monotonic()-starttime,3),flush=True)
                return t
        # Reset count before next chunk.
        count[0]=0
    return None


if __name__=='__main__':
    import argparse
    from third_fresh_bench import make
    from third_fresh_solver import parse_row,valid
    p=argparse.ArgumentParser();p.add_argument('--seed',type=int,default=102);p.add_argument('--chunk',type=int,default=1<<29);p.add_argument('--block16',action='store_true')
    a=p.parse_args()
    row,t0,_=make(a.seed)
    bs,_,g,q,r=parse_row(row)
    print('START','seed',a.seed,'g',g,'q/r',q,r,'decoys',len(bs),'planted',t0,flush=True)
    t=gpu_solve(bs,g,q,r,row,a.chunk,block16=a.block16)
    print('EXACT',t,valid(t,row,g,q,r),flush=True)
```

Runs the verified solver against the live race protocol and submits each answer.

```python
"""Connect to the authorized challenge endpoint after local benchmarks pass."""
import argparse, multiprocessing as mp, os, queue, socket, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from third_fresh_solver import solve_row, parse_row, valid

HOST='136.71.32.116'
PORT=6009
INFO=b'mfw when someone jokes about women: >:-('

def decode_rows(blob,count):
    lines=blob.splitlines()
    if len(lines)!=count: raise ValueError(f'expected {count} rows, got {len(lines)}')
    return [tuple(map(int,line.split())) for line in lines]

def cpu_worker(conn,idx,row):
    start=time.monotonic()
    try:
        from new_math_sol_reorient import solve
        seed=(sum(row[:4])+len(row))&0xffffffff
        t,meta=solve(row,seed=seed,block=35,delta=1.5,attempts=6,preproc=1e7)
        if t is None: raise RuntimeError('reorientation search exhausted')
        _,_,g,q,r=parse_row(row)
        if not valid(t,row,g,q,r): raise RuntimeError('CPU answer failed exact verifier')
        d=r*g; a=min(1+r*t,d-(1+r*t))
        conn.send((idx,f'{a}/{d}'.encode(),round(time.monotonic()-start,3),meta,None))
    except BaseException as exc:
        conn.send((idx,None,round(time.monotonic()-start,3),None,repr(exc)))
    finally:
        conn.close()

def gpu_worker(tasks,results):
    from fourth_math_gpu_exact import gpu_solve
    while True:
        task=tasks.get()
        if task is None: return
        idx,row=task
        try:
            bs,_,g,q,r=parse_row(row)
            t=gpu_solve(bs,g,q,r,row,block16=True)
            if t is None or not valid(t,row,g,q,r):
                raise RuntimeError('GPU exhaustive search found no valid fraction')
            d=r*g; a=min(1+r*t,d-(1+r*t))
            results.put((idx,f'{a}/{d}'.encode(),None))
        except BaseException as exc:
            results.put((idx,None,repr(exc)))

def solve_round(rows,workers,cpu_seconds,gpu_tasks,gpu_results,number,start):
    answers=[None]*len(rows)
    active={}
    gpu_pending=set()
    next_idx=0
    done=0
    last_reported=0
    def launch():
        nonlocal next_idx
        while len(active)<workers and next_idx<len(rows):
            idx=next_idx; next_idx+=1
            parent,child=mp.Pipe(duplex=False)
            proc=mp.Process(target=cpu_worker,args=(child,idx,rows[idx]))
            proc.start(); child.close()
            active[idx]=(proc,parent,time.monotonic())
    launch()
    while done<len(rows):
        for idx,(proc,conn,began) in list(active.items()):
            if conn.poll():
                try:
                    _,answer,secs,meta,error=conn.recv()
                except EOFError:
                    answer=None; error='CPU process exited without result'
                conn.close(); proc.join(timeout=.1); active.pop(idx)
                if answer is None:
                    gpu_tasks.put((idx,rows[idx])); gpu_pending.add(idx)
                    print('round',number,'GPU fallback',idx,'reason',error,flush=True)
                else:
                    answers[idx]=answer; done+=1
            elif time.monotonic()-began>cpu_seconds or not proc.is_alive():
                proc.terminate(); proc.join(timeout=1); conn.close(); active.pop(idx)
                gpu_tasks.put((idx,rows[idx])); gpu_pending.add(idx)
                print('round',number,'GPU fallback',idx,'CPU seconds',round(time.monotonic()-began,1),flush=True)
        while True:
            try: idx,answer,error=gpu_results.get_nowait()
            except queue.Empty: break
            if idx not in gpu_pending: raise RuntimeError('unexpected GPU result')
            gpu_pending.remove(idx)
            if answer is None: raise RuntimeError(f'GPU row {idx}: {error}')
            answers[idx]=answer; done+=1
        launch()
        if done!=last_reported and (done%10==0 or done==len(rows)):
            print('round',number,'solved',done,'of',len(rows),'elapsed',round(time.monotonic()-start,1),'GPU queued',len(gpu_pending),flush=True)
            last_reported=done
        if done<len(rows): time.sleep(.05)
    return answers

def run(workers,cpu_seconds):
    start=time.monotonic()
    gpu_tasks=mp.Queue(); gpu_results=mp.Queue()
    gpu=mp.Process(target=gpu_worker,args=(gpu_tasks,gpu_results))
    gpu.start()
    with socket.create_connection((HOST,PORT),timeout=30) as sock, sock.makefile('rb') as reader:
        pre=reader.readline().split()
        if len(pre)!=4 or pre[0]!=b'PF3': raise ValueError(f'bad greeting: {pre!r}')
        rounds,deadline,key=int(pre[1]),int(pre[2]),bytes.fromhex(pre[3].decode())
        print('connected',rounds,deadline,flush=True)
        sock.settimeout(None)
        for number in range(1,rounds+1):
            header=reader.readline().strip().split()
            if number==1:
                if len(header)!=3 or header[:2]!=[b'ROUND',b'1']: raise ValueError(f'bad round header {header!r}')
                count=int(header[2]); rows=decode_rows(b''.join(reader.readline() for _ in range(count)),count)
            else:
                if len(header)!=5 or header[:2]!=[b'LOCK',str(number).encode()]: raise ValueError(f'bad lock header {header!r}')
                count=int(header[2]); label=b' '.join(header[:3]); nonce=bytes.fromhex(header[3].decode())
                blob=ChaCha20Poly1305(key).decrypt(nonce,bytes.fromhex(header[4].decode()),label)
                rows=decode_rows(blob,count)
            if reader.readline().strip()!=b'GO': raise ValueError('missing GO')
            answers=solve_round(rows,workers,cpu_seconds,gpu_tasks,gpu_results,number,start)
            line=b'FINISH '+str(number).encode()+b' '+b' '.join(answers)
            if len(line)>8192: raise ValueError('answer line too long')
            sock.sendall(line+b'\n')
            key=HKDF(hashes.SHA256(),32,key,INFO).derive(line)
        vault=reader.readline().strip().split()
        if len(vault)!=3 or vault[0]!=b'VAULT': raise ValueError(f'bad vault {vault!r}')
        flag=ChaCha20Poly1305(key).decrypt(bytes.fromhex(vault[1].decode()),bytes.fromhex(vault[2].decode()),b'VAULT')
        out='third_fresh_flag.secret'
        fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
        with os.fdopen(fd,'wb') as f: f.write(flag+b'\n')
        print('FLAG_FILE',out,'elapsed',round(time.monotonic()-start,1),flush=True)
    gpu_tasks.put(None); gpu.join(timeout=5)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true',required=True)
    parser.add_argument('--workers',type=int,default=10)
    parser.add_argument('--cpu-seconds',type=float,default=15)
    args=parser.parse_args()
    run(args.workers,args.cpu_seconds)
```

**Flag:** `flag{1f_y0u_w4n7_70_w1n_4_r4c3_run_4l0n3_l0lll}`
