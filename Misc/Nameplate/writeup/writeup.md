# Writeup — Nameplate (Misc, 480 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / Nameplate — 480 pts, 104 solves · [`../description.md`](../description.md)
- **Handout:** none shipped with the challenge (see `../description.md` for any external links)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

A crashed ship left a hull bus log, motor sound, engraving-arm parts and a mostly dark camera recording. The flag asks for the post-crash engraving plus the mark on the arm.

## Solution

The bus positions are signed 24-bit values in frames `0x2B1`; `0x2B3` carries the tool state. Aligning those frames with tool clicks in the soundtrack recovered 423 strokes across six runs. The loose gears and cams turn motor steps into a planar pen path. Runs 5 and 6 both have the damaged-gear knock, but the high-frequency cutting sound is present at every press in run 5 and absent in run 6. Run 6 spells something, but the tool was not cutting.

Reconstruct run 5's three rows, join them exactly as engraved, and append the arm mark `K7RN`. The accepted flag uses that run. The scripts below do the bus/audio alignment, gear fit, run selection and transcription checks.

**Process**

1. Parse the DBC and bus log. Frame `2B1` carries two signed big-endian 24-bit motor positions; `2B3` carries tool contact. The logged transitions match the cumulative motion derived from the stereo motor recording, which continues after the bus log ends.
2. Separate six engraving runs by long gaps and tool-contact sounds. Fit the recovered gear and cam geometry to convert motor steps to pen motion. The first three runs use a 48/40 tooth ratio; the last three use 52/40.
3. Runs 5 and 6 share a damaged-gear knock. Only run 5 also contains the cutting-contact signature required by the prompt. Render its three rows from the reconstructed strokes, keeping the engraved order and spacing.
4. Inspect the early camera frames for the arm mark `K7RN`. Append that mark to run 5's transcription. A run-6 candidate was rejected; run 5 was accepted.

Identifies the engraved run from its contact sounds and damage pattern.

```python
"""Identify the engraved run by damage and contact signatures in the raw PCM."""
from pathlib import Path
import numpy as np
from scipy import signal


def select(pcm, motors, runs, paths, rate, target):
    # Include travel to the first stroke and back home. These activity windows
    # are independently bounded by at least 0.5 seconds without a step.
    both = np.sort(np.concatenate([t for t,_ in motors]))
    gaps = np.flatnonzero(np.diff(both) > .5*rate)
    intervals = [(both[0],both[gaps[0]])] + list(zip(both[gaps+1],np.r_[both[gaps[1:]],both[-1]]))
    assert len(intervals)==len(runs)
    steps, values = motors[0]
    sos = signal.butter(5, [650,980], btype="bandpass", fs=rate, output="sos")
    out = []
    for i,((lo,hi), run, (teeth,_)) in enumerate(zip(intervals,runs,paths),1):
        assert lo < run[0] and run[-1] < hi
        # Each gear tooth spans 100 steps on the 16-tooth driver. Residual
        # transients recur near step 1980, just short of the 20th pitch.
        crossings = steps[(steps>=lo)&(steps<=hi)&(values[1:]%(teeth*100)==1980)]
        ix = crossings[:,None]+np.arange(-1024,1024)
        y = pcm[ix].mean(2)
        phase = ix*(2*np.pi/rate)
        y -= 907.7*np.sin(47*phase)+435.7*np.sin(94.3*phase)
        z = signal.sosfiltfilt(sos,y,axis=1)
        knock = z[:,725:1475].std(1)
        # Before motor travel resumes, compare equally long noise windows
        # before and after tool-down. A second difference suppresses the
        # common hum and the low-pitched actuation click.
        def noise(delta):
            samples = pcm[run[::2,None]+delta].astype(float)
            return np.diff(samples,n=2,axis=1).std((1,2))
        ratio = noise(np.arange(200,1584))/noise(np.arange(-1584,-200))
        n = np.sum(knock>130)
        c = np.sum(ratio>1.2)
        print(f"Run {i}   knocks {n}/{len(knock)}   cutting {c}/{len(ratio)}   "
              f"median {np.median(knock):.1f} PCM and {np.median(ratio):.2f}x")
        out.append((knock,ratio))
    selected = [i for i,(k,r) in enumerate(out) if np.all(k>130) and np.all(r>1.2)]
    assert len(selected)==1
    draw_evidence(out, selected[0],target)
    return selected[0]


def draw_evidence(out, selected, target):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig,axes = plt.subplots(2,1,figsize=(10,7),facecolor="#f8f8f5")
    fig.subplots_adjust(left=.105,right=.955,top=.81,bottom=.115,hspace=.49)
    fig.text(.06,.93, f"Run {selected+1} has both the gear knock and the cutting sound",
             size=17,fontweight="bold",color="#14304a")
    fig.text(.06,.885,"Each dot is one gear crossing or one tool press. The short horizontal bars show medians.",
             size=11,color="#425b68")
    for m, (ax,title,unit,cutoff) in enumerate(zip(axes,
        ["Knock near the same tooth on each turn","High-frequency noise after the tool drops"],
        ["Band RMS (PCM)", "After / before"], [130,1.2])):
        ax.set_title(title,loc="left",fontweight="bold",fontsize=12,color="#18374d",pad=10)
        ax.set_facecolor("#f8f8f5")
        ax.set_axisbelow(True)
        ax.grid(axis="y",color="#d9dddc",lw=.75)
        for side in ax.spines.values():
            side.set_visible(False)
        ax.tick_params(length=0,pad=6,labelcolor="#40515c")
        ax.set_ylabel(unit,color="#40515c")
        ax.axhline(cutoff,color="#b08552",ls="--",lw=1)
        for i,pair in enumerate(out):
            vals=pair[m]
            x=1+i
            color="#007b62" if i==selected else "#42647a"
            if i==selected:
                ax.axvspan(x-.45,x+.45,color="#ddf1e9",zorder=-5)
            jitter=.43*((np.arange(len(vals))*.618033989)%1-.5)
            ax.scatter(x+jitter,vals,s=12,color=color,alpha=.55,edgecolors="none")
            ax.hlines(np.median(vals),x-.28,x+.28,color="#122737",lw=2)
        ax.set_xlim(.5,6.5)
        ax.set_xticks(np.arange(1,7),[f"Run {i}" for i in range(1,7)])
        ax.set_ylim(*( (0,200) if m==0 else (.86,1.68) ))
    fig.text(.06,.033,"Dashed lines show the detection thresholds. The final run has the knock alone.",color="#425b68",size=10)
    fig.savefig(Path(target)/"selection.png",dpi=145)
    plt.close(fig)
```

Synchronizes the recovered audio and bus traces, then reconstructs the pen strokes and camera mark.

```python
"""Rebuild the six engravings and camera mark from the extracted Nameplate files.

Run with Python 3, NumPy, SciPy, matplotlib and ffmpeg. No network access.
Everything written by this script is private to this directory.
"""
from pathlib import Path
import os
import subprocess
import numpy as np
from scipy import signal
from scipy.spatial import cKDTree, ConvexHull
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "attachments" / "extracted"
RATE = 48000
OFFSET = 412.731  # The first logged position corresponds to audio t = 5 seconds.


def bus():
    pos, tool = [], []
    for line in (SRC / "blackbox.log").read_text().splitlines():
        ts, _, data = line.split()
        frame, payload = data.split("#")
        t = float(ts[1:-1]) - OFFSET
        b = bytes.fromhex(payload)
        if frame == "2B1":
            assert (sum(b[:7]) & 255) == b[7]
            pos.append([t, *(int.from_bytes(b[i:i+3], "big", signed=True) for i in (0, 3))])
        elif frame == "2B3":
            tool.append([t, b[0] & 1])
    pos, tool = np.array(pos), np.array(tool)
    assert np.max(np.abs(np.diff(pos[:, 1:], axis=0))) == 15
    assert np.all(tool[:, 1] == 1 - np.arange(len(tool)) % 2)
    return pos, tool[:, 0]


def click_times(pcm, times):
    # Learn tool-down and tool-up sounds from the logged interval.
    dec = 8
    sos = signal.butter(3, [130, 700], "bandpass", fs=RATE, output="sos")
    y = signal.sosfiltfilt(sos, pcm.mean(axis=1, dtype=np.float32))[::dec].copy()
    ix = np.rint(times * RATE / dec).astype(int)
    patterns = [np.mean([y[j:j+240] for j in ix[k::2]], axis=0) for k in range(2)]
    scores = np.array([signal.fftconvolve(y, w[::-1], "valid") / np.linalg.norm(w)
                       for w in patterns])
    best = scores.max(0)
    events = signal.find_peaks(best, distance=180, height=.45*np.median(best[ix]))[0]
    assert np.array_equal(scores[:, events].argmax(0), np.arange(len(events)) % 2)
    assert np.max(abs(events[:len(ix)]-ix)) <= 1
    return events * dec


def motor_steps(pcm, axis, pos, times):
    # Static stereo bleed, measured on isolated step pulses.
    y = pcm[:, axis].astype(np.float32)
    y -= np.float32((.34, .27)[axis]) * pcm[:, 1-axis]
    y /= np.float32(1 - .34*.27)
    sos = signal.butter(4, 600, "highpass", fs=RATE, output="sos")
    y = signal.sosfiltfilt(sos, y).astype(np.float32)
    # Train on both directions. During travel the faster motor steps once
    # every 32 samples (1500 steps/s). A pulse is centered within each slot.
    ref = pos[np.searchsorted(pos[:, 0], times+.005), 1:].astype(int)
    stacks = {1: [], -1: []}
    for u, n, d in zip(times[1::2], times[2::2], np.diff(ref, axis=0)[1::2]):
        length = abs(d[axis])
        if length < 200 or abs((n-u-.09)*1500-length) > .05:
            continue
        a = int(round((u+.05)*RATE)) + 16
        stacks[np.sign(d[axis])].append(y[a:a+32*200].reshape(200, 32)[:, :28])
    responses = []
    for sign in (1, -1):
        pulse = np.concatenate(stacks[sign]).mean(0)
        responses.append(np.correlate(y, pulse/np.linalg.norm(pulse), "valid"))
    best = np.maximum(*responses)
    steps = signal.find_peaks(best, distance=27, height=1800)[0]
    direction = np.where(responses[0][steps] > responses[1][steps], 1, -1)
    value = np.r_[0, np.cumsum(direction)]
    assert value[-1] == 0 and np.min(np.diff(steps)) >= 30
    sampled = value[np.searchsorted(steps, np.rint(pos[:,0]*RATE), side="right")]
    error = abs(sampled-pos[:,axis+1])
    assert error.max() <= 1 and np.mean(error==0) > .99
    print(f"Motor {'AB'[axis]}: {(error==0).sum():,}/{len(pos):,} exact at 100 Hz, max error {error.max():.0f} step.")
    assert np.array_equal(value[np.searchsorted(steps, times*RATE)], ref[:, axis])
    print(f"Motor {'AB'[axis]}: {len(steps):,} steps, {len(times)} logged positions match, final value zero.")
    return steps, value


def triangles(i):
    """Orient STL with the broad underside at z=0 and the raised bars above."""
    path = SRC / "parts" / f"part_{i:02d}.stl"
    dtype = np.dtype([("n", "<3f4"), ("v", "<9f4"), ("attr", "<u2")])
    a = np.fromfile(path, dtype=dtype, offset=84)["v"].reshape(-1, 3, 3).astype(float)
    cross = np.cross(a[:, 1]-a[:, 0], a[:, 2]-a[:, 0])
    length = np.linalg.norm(cross, axis=1)
    z = cross[length.argmax()] / length.max()
    zs = a.reshape(-1, 3) @ z
    if zs.mean() > (zs.min()+zs.max())/2:
        z = -z
    # The base and rails have 264 mm sides. Use those edges to set the y axis.
    # On the cams any in-plane rotation is fine, as the keyway sets zero.
    edges = (a - np.roll(a, 1, axis=1)).reshape(-1, 3)
    parallel = edges[np.abs(edges @ z) < 1.e-3]
    y = parallel[np.linalg.norm(parallel, axis=1).argmax()]
    x = np.cross(y, z)
    x /= np.linalg.norm(x)
    t = a @ np.stack([x, np.cross(z, x), z], axis=1)
    t[:, :, 2] -= t[:, :, 2].min()
    bottom = t[t[:, :, 2] < .001, :2]
    t[:, :, :2] -= (bottom.min(0)+bottom.max(0))*.5
    if i in (3, 4, 12):
        # Orient the notch at +y, and mount rails using the asymmetric holes.
        low = t[t[:, :, 2] < .001, :2]
        if i == 4:
            # The plate's extra corner is at x=+69, y=+74.
            rotate = not np.any(np.linalg.norm(low-[69, 74], axis=1)<.01)
        else:
            holes = low[abs(low[:, 0]) < 2]
            rotate = ((holes[:, 1].min()+holes[:, 1].max()) > 0) != (i == 3)
        if rotate:
            t[:, :, :2] *= -1
    return t


def cam(i, center):
    t = triangles(i)
    plane = np.unique(t[t[:, :, 2] < .001, :2].round(5), axis=0)
    inner = plane[np.linalg.norm(plane, axis=1) < 15]
    # Fit the 4 mm bore. The two outer keyway corners give the home direction.
    keep = np.ones(len(inner), dtype=bool)
    for _ in range(3):
        b = inner[keep]
        c = np.linalg.lstsq(np.c_[2*b, np.ones(len(b))], (b*b).sum(1), rcond=None)[0][:2]
        keep = np.linalg.norm(inner-c, axis=1) < 4.2
    key = (inner[~keep]-c).mean(0)
    angle = np.pi/2 - np.arctan2(key[1], key[0])
    mat = np.array([[np.cos(angle), np.sin(angle)], [-np.sin(angle), np.cos(angle)]])
    t[:, :, :2] = (t[:, :, :2]-c) @ mat
    edge = (plane[np.linalg.norm(plane-c, axis=1)>20]-c) @ mat
    az = np.arctan2(-edge[:, 0], edge[:, 1])
    radius = np.linalg.norm(edge, axis=1)
    assert np.allclose([radius.min(),radius.max()], [30,54], atol=.01)
    def displacement(phase):
        return (np.interp(phase, az, radius, period=2*np.pi)
                - np.interp(0., az, radius, period=2*np.pi)) / 20
    return displacement, t+center


def bar_segments(t):
    # Each raised stroke has a thin, rectangular, horizontal top. Group triangles
    # by shared vertices, then recover the long centerline of each top face.
    cross = np.cross(t[:, 1]-t[:, 0], t[:, 2]-t[:, 0])
    top = t[(np.ptp(t[:, :, 2], axis=1)<.001) & (t[:, 0, 2]>t[:, :, 2].min()+7) & (cross[:, 2]>0)]
    pairs = cKDTree(top.reshape(-1, 3)).query_pairs(.001,output_type="ndarray") // 3
    graph = coo_matrix((np.ones(len(pairs)),pairs.T),shape=(len(top),len(top)))
    count, groups = connected_components(graph, directed=False)
    lines = []
    for j in range(count):
        v = np.unique(top[groups==j].reshape(-1,3).round(4),axis=0)
        hull = v[ConvexHull(v[:, :2]).vertices]
        edges = hull-np.roll(hull,1,axis=0)
        delta = edges[np.linalg.norm(edges,axis=1).argmax()]
        if np.linalg.norm(delta)<5:
            continue
        middle = (v.max(0)+v.min(0))/2
        lines.append([middle-delta/2, middle+delta/2])
    return np.array(lines)


def assemble():
    a, ta = cam(14, [5,-70,16])
    b, tb = cam(17, [5,60,40])
    parts = [bar_segments(triangles(4)), bar_segments(triangles(3))+[110,0,6],
             bar_segments(triangles(12))+[87,0,6], bar_segments(ta), bar_segments(tb)]
    assert list(map(len, parts)) == [23,10,11,6,8]
    return a, b, np.concatenate(parts)


def engravings(motors, runs, a, b):
    for run in runs:
        ticks = np.linspace(run[::2], run[1::2], 90).T
        A, B = [value[np.searchsorted(steps, ticks)] for steps, value in motors]
        choices = []
        # Select the reduction giving the clearest aligned horizontal and
        # vertical strokes. The 16-tooth pinion drives the chosen gear.
        for teeth in (44, 48, 52, 56):
            alpha = a(A*2*np.pi*16/(1600*teeth))
            beta = b(B*2*np.pi*16/(1600*40))
            z = 110j*np.exp(1j*alpha) - 90*np.exp(1j*(alpha+beta))
            z *= np.exp(-1j*np.radians(42.5))
            spread = np.minimum(np.ptp(z.real, axis=1), np.ptp(z.imag, axis=1))
            choices.append((np.minimum(spread, 1).mean(), teeth, z))
        _, teeth, z = min(choices, key=lambda item: item[0])
        print(f"{run[0]/RATE:7.2f} s   {len(z):3d} strokes   {teeth} teeth")
        yield teeth, np.stack((z.real,z.imag),axis=-1)


def projection(lines):
    # Projected uprights lie on rays of constant (y-cy)/(D-x-kz).
    # For their slope s=dy/dx, -cy+sD-s*k*z = s*x-y.
    x, y, z = lines.mean(axis=1).T
    dx, dy, _ = (lines[:,1]-lines[:,0]).T
    slope = dy/(dx+1.e-10)
    upright = (x>20) & (abs(slope)<.24) & (np.arange(len(x))<44)
    M = np.c_[np.ones(len(x)), slope, -z*slope]
    target = x*slope-y
    neg_cy, distance, k = np.linalg.lstsq(M[upright],target[upright], rcond=None)[0]
    assert np.max(abs(M[upright]@[neg_cy,distance,k]-target[upright]))<.1
    # The silhouette is consistent with this elevation and a ~970 px focal length.
    cz = 365
    cx = distance-k*cz
    print(f"Camera estimate: ({cx:.1f}, {-neg_cy:.1f}, {cz}) mm, pitch {np.degrees(np.arctan(k)):.2f} deg")
    def project(xyz):
        x,y,z = xyz[...,0],xyz[...,1],xyz[...,2]
        scale = 970 / (distance-x-k*z)
        u = 640 + scale*np.hypot(1,k)*(y+neg_cy)
        v = 400 - scale*(z-cz-k*(x-cx))
        return np.stack((u,v),axis=-1)
    return project


def check_transcription(xy):
    """Compare repeated engraved characters without printing the candidate."""
    path = HERE/"candidate.secret.txt"
    if not path.is_file():
        return
    import re
    match = re.fullmatch(r"flag\{([A-Z0-9_]+)_([A-Z0-9]{4})\}", path.read_text().strip())
    assert match and len(match[1]) == 42
    # The fifth inscription uses a regular grid of pitch 7.4 by 14 mm.
    centers = (xy.min(1)+xy.max(1))/2
    row = np.rint((148.75-centers[:,1])/14).astype(int)
    col = np.rint((centers[:,0]+51.95)/7.4).astype(int)
    lengths = [14,15,13]
    assert np.array_equal(np.bincount(row),[31,30,31])
    assert np.all((col>=0) & (col<np.array(lengths)[row]))
    index = np.cumsum([0]+lengths[:-1])[row]+col
    assert len(np.unique(index)) == 42
    glyphs = {}
    for i,char in enumerate(match[1]):
        u = xy[index==i].reshape(-1,2)
        u -= (u.min(0)+u.max(0))/2
        glyphs.setdefault(char,[]).append(u)
    def distance(x,y):
        return max(cKDTree(x).query(y)[0].max(), cKDTree(y).query(x)[0].max())
    same = max(distance(v[0],w) for v in glyphs.values() for w in v)
    other = min(distance(v[0],w[0]) for c,v in glyphs.items() for d,w in glyphs.items() if c<d)
    assert same < .6 and other > 1
    print(f"42 glyphs. Repeated shapes within {same:.3f} mm of the first, distinct exemplars at least {other:.3f} mm apart.")


def draw(runs, paths, lines, chosen):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.collections import LineCollection
    fig, axes = plt.subplots(4,2,figsize=(14,14),facecolor="#f8f8f5")
    fig.subplots_adjust(left=.045,right=.955,top=.89,bottom=.033,wspace=.12,hspace=.38)
    fig.text(.045,.96,"Nameplate    /    Motor paths",size=22,weight="bold",color="#123048")
    fig.text(.045,.930,"The highlighted run has both the damaged gear sound and cutting noise. The last run traces a path without cutting.", size=12,color="#425b68")
    def decorate(ax,title):
        ax.axis('off')
        ax.set_aspect("equal", adjustable="datalim")
        ax.set_title(title,loc="left",fontsize=12,fontweight="bold",pad=5,color="#1b5261")
    for i, (ax,run,(teeth,xy)) in enumerate(zip(axes.flat,runs,paths),1):
        title = f"{i:02}     {run[0]/RATE:.1f}–{run[-1]/RATE:.1f} s     /     {len(xy)} strokes     /     {teeth} teeth"
        decorate(ax,title)
        ax.add_collection(LineCollection(xy, colors="#0c6558" if i==chosen+1 else "#1b3041",
                                         linewidths=1.55, capstyle="round", joinstyle="round"))
        ax.autoscale()
        ax.margins(.04)
    check_transcription(paths[chosen][1])
    pr = projection(lines)
    # Display the complete bar set. No strokes are removed from the projection.
    ax=axes[3,0]
    decorate(ax,"Arm mark     /     All 58 raised bars at home")
    ax.add_collection(LineCollection(pr(lines), colors="#1b3041",linewidths=2.6,capstyle="round"))
    ax.autoscale()
    ax.invert_yaxis()
    ax.margins(.04)
    ax=axes[3,1]
    decorate(ax,"Camera check     /     Projected plate outline over frame 0")
    raw=subprocess.check_output(["ffmpeg","-v","error","-threads","2","-i",str(SRC/"hullcam.mkv"),
                                 "-frames:v","1","-f","rawvideo","-pix_fmt","gray","-"])
    img=np.frombuffer(raw,np.uint8).reshape(800,1280)
    ax.imshow(img,cmap="gray")
    outline=np.array([[120,-132],[-120,-132],[-120,74],[69,74],[69,132],[120,132],[120,-132]])
    ax.plot(*pr(np.c_[outline,np.full(7,6)]).T, color="#1bdeba",linewidth=1.4)
    ax.set_aspect("equal", adjustable="box")
    ax.set_xlim(235,1065)
    ax.set_ylim(625,175)
    fig.savefig(HERE/"reconstruction.png",dpi=155)
    plt.close(fig)


def main():
    os.umask(0o077)
    os.environ.setdefault("MPLCONFIGDIR", str(HERE))
    pos, times = bus()
    pcm = np.frombuffer(subprocess.check_output([
        "ffmpeg", "-v", "error", "-i", str(SRC / "hullcam.mkv"), "-map", "0:a:0",
        "-ar", str(RATE), "-ac", "2", "-f", "s16le", "-"]), dtype="<i2").reshape(-1, 2)
    events = click_times(pcm, times)
    motors = [motor_steps(pcm, i, pos, times) for i in (0,1)]
    runs = np.split(events, np.flatnonzero(np.diff(events)>9*RATE)+1)
    assert [len(j)//2 for j in runs] == [39,36,67,90,92,99]
    a, b, lines = assemble()
    print("Raised bars:",len(lines))
    from selection import select
    paths = list(engravings(motors,runs,a,b))
    chosen = select(pcm,motors,runs,paths,RATE,HERE)
    del pcm
    print(f"Selected run {chosen+1}")
    draw(runs,paths,lines,chosen)


if __name__ == "__main__":
    main()
```

**Flag:** `flag{ON3_7HING_YOU_C4N7_74K3_4W4Y_I_4M_IRON_M4N_K7RN}`
