# Writeup — NO HO HO (Misc, 439 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / NO HO HO — 439 pts, 178 solves · [`../description.md`](../description.md)
- **Handout:** none shipped with the challenge (see `../description.md` for any external links)
- **Local instance:** `nc 127.0.0.1 6005` — original endpoint is offline; see [`../recreate/`](../recreate)
- **Run it:** `cd "Misc/NO HO HO/recreate" && ./serve.sh` · solver: `python3 solve/solve.py 127.0.0.1 6005`

---

## Description

Santa's chimney terminal wanted a six-digit PIN and allowed only three guesses. It also exposed RF captures from a keypad.

## Solution

The static escrow password resembled the PIN but failed on the live session. The six keypad digits changed by session. Four `simulate_user` traces from one terminal connection, plus twelve calibration captures, established the RF wavelength, keypad origin and receiver phase offsets. Each press window had a clear nearest key in the complex phase-difference model.

The six digits had to be sent through the same connection. The first `unlock` opened the chimney and returned the flag; reconnecting would have changed the digits.

**Process**

1. Read the terminal limits before testing. The chimney grants three PIN guesses. The recovered static scrypt escrow value fails as the live PIN, and new terminal sessions show different RF paths, so calibration and unlock must use one connection.
2. Collect four `simulate_user` traces on that connection. Fit the phase model using twelve calibration captures: wavelength about 57.7 mm, keypad origin near `(2.3,-3.7)` mm and two receiver phase offsets.
3. Divide the live trace into six press windows. For each, compare its measured complex phase difference with the calibrated keys and take the lowest-residual digit. Send all six digits through the original terminal connection; its first `unlock` returns the flag.

Fits the antenna geometry and phase offsets from the calibration traces.

```python
import numpy as np
from scipy.optimize import differential_evolution
P=np.load('calibration/phase.npy').reshape(-1,2)
A=np.array([[5,-10],[39,-10],[5,40.]])
ids=[0,1,2,3,4,5,6,7,8,10]
xy=np.array([[(col+1)*180/420*25.4,(row*180+400)/420*25.4] for row in range(4) for col in range(3)])[ids]
def circ(x):return np.angle(np.exp(1j*x))
for flipx in [1,-1]:
 for flipy in [1,-1]:
  for sign in [1,-1]:
   XY=xy*[flipx,flipy]
   def loss(v):
    lam,dx,dy,o1,o2=v
    ds=np.linalg.norm(XY[:,None,:]+[dx,dy]-A[None,:,:],axis=2);Q=circ(sign*(ds[:,1:]-ds[:,0,None])*2*np.pi/lam+[o1,o2]);E=np.sum(circ(P[:,None,:]-Q[None,:,:])**2,axis=2)
    return np.mean(np.min(E,axis=1))
   res=differential_evolution(loss,[(10,80),(-15,15),(-25,25),(-np.pi,np.pi),(-np.pi,np.pi)],popsize=8,maxiter=80,polish=True,workers=1,seed=123)
   print(flipx,flipy,sign,round(res.fun,3),np.round(res.x,2),flush=True)
```

Decodes six keypad presses from the RF trace captured in one live session.

```python
#!/usr/bin/env python3
"""Decode the six keypad presses in the preserved terminal session RF capture."""
import struct

import numpy as np

records=np.array(list(struct.iter_unpack("<QI6h",open("session_phy_ring0.bin","rb").read())),dtype=np.int64)
edges=np.r_[0,np.where(np.diff(records[:,0])>10000)[0]+1,len(records)]
assert len(edges)==5
centers=[.6,1.0,1.4,1.8,2.2,2.6]
observed=[]
for center in centers:
    ratios=[]
    for lo,hi in zip(edges[:-1],edges[1:]):
        run=records[lo:hi]
        t=(run[:,0]-run[0,0])/1e6
        iq=np.stack([run[:,2+2*i]+1j*run[:,3+2*i] for i in range(3)],axis=1)
        z=iq[(t>=center-.05)&(t<center+.05)]
        cross=z[:,1:]*np.conj(z[:,0,None])
        ratios.extend(cross/np.abs(cross))
    observed.append(np.angle(np.mean(ratios,axis=0)))
observed=np.array(observed)

# Calibrated by fit_geometry.py against 12 independent keypad captures.
lambda_mm=57.71
origin_mm=np.array([2.28,-3.69])
phase_offset=np.array([-1.81,2.23])
antennas=np.array([[5,-10],[39,-10],[5,40.]])
labels=["1","2","3","4","5","6","7","8","9","*","0","#"]
digit_ids=[0,1,2,3,4,5,6,7,8,10]
keys=np.array([[(col+1)*180/420*25.4,(row*180+400)/420*25.4]
               for row in range(4) for col in range(3)])
dist=np.linalg.norm(keys[:,None,:]+origin_mm-antennas[None,:,:],axis=2)
predicted=np.angle(np.exp(1j*(-(dist[:,1:]-dist[:,0,None])*2*np.pi/lambda_mm+phase_offset)))
error=np.sum(np.angle(np.exp(1j*(observed[:,None,:]-predicted[None,:,:])))**2,axis=2)
chosen=[]
for i,row in enumerate(error):
    idx=min(digit_ids,key=lambda j:row[j])
    chosen.append(labels[idx])
    print(i+1,labels[idx],round(float(row[idx]),3))
print("access PIN:","".join(chosen))
```

**Flag:** `flag{h0_h0_h0_y0u_g0_t0_n1c3_l157_f0r_n3x7_t3n_y34rs}`
