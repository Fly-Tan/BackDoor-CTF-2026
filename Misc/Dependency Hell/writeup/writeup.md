# Writeup — Dependency Hell (Misc, 224 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Misc / Dependency Hell — 224 pts, 375 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

An internal Python package index had trapped CI in dependency resolution. The target machine was CPython 3.9.18 on Linux x86\_64. The task was to find the version set it should have installed.

## Solution

A full pip search exhausted memory. Filtering wheels for CPython 3.9.18 on Linux x86\_64 reduced the problem to version constraints. The 61-version packages then behaved like finite-field coordinates.

The recovered selection contained 1,124 wheels. A final check against all 2,289 active requirements in the raw metadata confirmed it was a valid installation, not merely a solution to the reduced equations.

Run the four blocks below in the challenge directory. They parse the supplied index, filter marker and wheel compatibility, recover the linear coordinates, and verify the selected installation.

**Process**

1. Read wheel `METADATA` directly. The archive has 22,691 wheel records across 1,124 normalized package names; installing them is unnecessary. Evaluate Python tags, `Requires-Python`, version specifiers, extras and environment markers for CPython 3.9.18 on Linux x86\_64.
2. Resolve the dependency graph from `flagchecker[strict]`. Every package is forced into the installation. The 58 packages with 49 versions carry the 288 flag bits, eight bits per byte in most-significant-bit order. The 261 packages with 61 versions constrain shared seven-version leaves.
3. Eliminate deterministic packages before solving. The surviving Latin constraints reduce to rank 251 over GF(7) with four free leaf coordinates. Enumerate the remaining `7^4 = 2401` assignments and decode the selected `flag-bit-000` through `flag-bit-287` versions.
4. Reconstruct a wheel choice for all 1,124 packages, then independently evaluate every original requirement. All 2,289 active requirements pass; the simplified equations alone would not prove a valid install.

Parses the wheel index and solves the compatible version constraints without installing packages.

```python
#!/usr/bin/env python3
"""Resolve the challenge wheel metadata without installing any wheel."""

import email
import io
import sys
import zipfile
from collections import defaultdict

from ortools.sat.python import cp_model
from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


ARCHIVE = "files/dependency-hell.zip"


def read_index():
    packages = defaultdict(list)
    with zipfile.ZipFile(ARCHIVE) as archive:
        for filename in archive.namelist():
            if not filename.endswith(".whl"):
                continue
            with zipfile.ZipFile(io.BytesIO(archive.read(filename))) as wheel:
                metadata_filename = next(
                    name for name in wheel.namelist() if name.endswith(".dist-info/METADATA")
                )
                metadata = email.message_from_bytes(wheel.read(metadata_filename))
            name = canonicalize_name(metadata["Name"])
            version = Version(metadata["Version"])
            requirements = [Requirement(text) for text in metadata.get_all("Requires-Dist", [])]
            packages[name].append((version, requirements, filename))
    return packages


def main():
    packages = read_index()
    print(f"Read {sum(map(len, packages.values()))} wheels in {len(packages)} packages", flush=True)

    environment = default_environment()
    environment.update(
        python_version="3.9",
        python_full_version="3.9.18",
        os_name="posix",
        sys_platform="linux",
        platform_system="Linux",
        platform_machine="x86_64",
        implementation_name="cpython",
        extra="",
    )
    model = cp_model.CpModel()
    candidates = {
        package: [model.NewBoolVar(f"{package}=={version}") for version, _, _ in wheels]
        for package, wheels in packages.items()
    }
    installed = {package: model.NewBoolVar(f"installed:{package}") for package in packages}
    for package, variables in candidates.items():
        model.AddAtMostOne(variables)
        model.AddBoolOr([installed[package].Not(), *variables])
        for variable in variables:
            model.AddImplication(variable, installed[package])

    model.Add(candidates["flagchecker"][0] == 1)
    requirement_cache = {}
    active_count = 0
    for package, wheels in packages.items():
        for index, (_, requirements, _) in enumerate(wheels):
            source = candidates[package][index]
            for requirement in requirements:
                marker_env = environment.copy()
                if package == "flagchecker":
                    marker_env["extra"] = "strict"
                if requirement.marker and not requirement.marker.evaluate(marker_env):
                    continue
                active_count += 1
                target = canonicalize_name(requirement.name)
                key = (target, str(requirement.specifier))
                if key not in requirement_cache:
                    valid = [
                        requirement.specifier.contains(version, prereleases=True)
                        for version, _, _ in packages[target]
                    ]
                    requirement_cache[key] = valid
                valid = requirement_cache[key]
                model.AddImplication(source, installed[target])
                if sum(valid) <= len(valid) - sum(valid):
                    model.AddBoolOr([
                        source.Not(),
                        *(var for var, ok in zip(candidates[target], valid) if ok),
                    ])
                else:
                    for variable, ok in zip(candidates[target], valid):
                        if not ok:
                            model.AddBoolOr([source.Not(), variable.Not()])
    print(f"Added {active_count} active requirements", flush=True)

    solver = cp_model.CpSolver()
    solver.parameters.num_search_workers = 1
    solver.parameters.max_memory_in_mb = 1400
    solver.parameters.log_search_progress = False
    status = solver.Solve(model)
    print(f"Solver status: {solver.StatusName(status)}", flush=True)
    if status not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        return 1

    bits = []
    selected = []
    for package in sorted(packages):
        for (version, _, filename), variable in zip(packages[package], candidates[package]):
            if solver.Value(variable):
                selected.append((package, version, filename))
                if package.startswith("flag-bit-"):
                    bits.append((int(package.removeprefix("flag-bit-")), int(str(version))))
    bits.sort()
    print(f"Selected {len(selected)} wheels, {len(bits)} flag bits", flush=True)
    if len(bits) != 288 or [number for number, _ in bits] != list(range(288)):
        print("Flag bit coverage is incomplete", flush=True)
        return 1
    payload = bytes(
        int("".join(str(bit) for _, bit in bits[start:start + 8]), 2)
        for start in range(0, 288, 8)
    )
    print(f"Decoded flag bytes: {payload!r}", flush=True)

    with open("resolution.tsv", "w") as output:
        for package, version, filename in selected:
            output.write(f"{package}\t{version}\t{filename}\n")
    print("Saved resolution.tsv", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Eliminates wheel versions that violate Python tags, environment markers, or dependency bounds.

```python
#!/usr/bin/env python3
"""Prune impossible wheel versions using metadata constraints only."""

from collections import Counter, defaultdict

from packaging.markers import default_environment
from packaging.utils import canonicalize_name

from solve import read_index


def filter_domains(packages):
    environment = default_environment()
    environment.update(
        python_version="3.9",
        python_full_version="3.9.18",
        os_name="posix",
        sys_platform="linux",
        platform_system="Linux",
        platform_machine="x86_64",
        implementation_name="cpython",
        extra="",
    )
    domains = {name: (1 << len(wheels)) - 1 for name, wheels in packages.items()}
    requirements = {}
    cache = {}
    for name, wheels in packages.items():
        for index, (_, deps, _) in enumerate(wheels):
            grouped = {}
            for requirement in deps:
                marker_env = environment.copy()
                if name == "flagchecker":
                    marker_env["extra"] = "strict"
                if requirement.marker and not requirement.marker.evaluate(marker_env):
                    continue
                target = canonicalize_name(requirement.name)
                key = (target, str(requirement.specifier))
                if key not in cache:
                    mask = 0
                    for j, (version, _, _) in enumerate(packages[target]):
                        if requirement.specifier.contains(version, prereleases=True):
                            mask |= 1 << j
                    cache[key] = mask
                grouped[target] = grouped.get(target, domains[target]) & cache[key]
            requirements[name, index] = grouped

    iteration = 0
    while True:
        iteration += 1
        removed = 0
        for name, wheels in packages.items():
            domain = domains[name]
            for index in range(len(wheels)):
                if not (domain & (1 << index)):
                    continue
                if any(not (allowed & domains[target]) for target, allowed in requirements[name, index].items()):
                    domains[name] &= ~(1 << index)
                    removed += 1
        print(f"Pruning pass {iteration}: removed {removed} versions", flush=True)
        if not removed:
            break
    return domains, requirements


if __name__ == "__main__":
    packages = read_index()
    domains, requirements = filter_domains(packages)
    summary = Counter(mask.bit_count() for mask in domains.values())
    print("Remaining package domain sizes:", sorted(summary.items()))
    bits = []
    for index in range(288):
        package = f"flag-bit-{index:03d}"
        mask = domains[package]
        if mask.bit_count() != 1:
            print(f"Unresolved {package}: {mask:b}")
            continue
        selected = mask.bit_length() - 1
        bits.append(int(str(packages[package][selected][0])))
    if len(bits) == 288:
        flag = bytes(int("".join(str(bit) for bit in bits[i:i+8]), 2) for i in range(0, 288, 8))
        print("Flag bytes:", repr(flag))
```

Turns the surviving version choices into finite-field equations and recovers the encoded coordinates.

```python
from solve import read_index
from filter_domains import filter_domains
from collections import defaultdict, Counter
p=read_index();_,r=filter_domains(p)
relations=[]
for n,w in p.items():
 if len(w)!=61:continue
 rows=set()
 for i in range(61):
  req=r[n,i].copy();mid=next(t for t in req if len(p[t])==6);j=req.pop(mid).bit_length()-1
  for t,m in r[mid,j].items():req[t]=req.get(t,127)&m
  if all(m.bit_count()==1 for m in req.values()):
   ts=tuple(sorted(req));rows.add(tuple(req[t].bit_length()-1 for t in ts))
 relations.append((n,ts,rows))
coords={};good=[];bad=[]
for n,ts,rows in relations:
 L={(a,b):c for a,b,c in rows}
 if len(L)!=49 or len(set((a,c) for a,b,c in rows))!=49 or len(set((b,c) for a,b,c in rows))!=49:
  bad.append(n);continue
 R0=[L[0,b] for b in range(7)];R1=[L[1,b] for b in range(7)]
 C0=[L[a,0] for a in range(7)];C1=[L[a,1] for a in range(7)]
 invR0={v:i for i,v in enumerate(R0)};invC0={v:i for i,v in enumerate(C0)}
 perms=([invC0[v] for v in C1],[invR0[v] for v in R1],[R1[invR0[v]] for v in range(7)])
 for t,perm in zip(ts,perms):
  orbit=[0]
  for i in range(6):orbit.append(perm[orbit[-1]])
  assert len(set(orbit))==7,(n,t,perm)
  if t not in coords:coords[t]={v:i for i,v in enumerate(orbit)}
 good.append((n,ts,rows))
print('good/bad',len(good),len(bad),'coords',len(coords),'bad names',bad,flush=True)
counts=Counter()
equations=[]
for n,ts,rows in good:
 transformed={(coords[ts[0]][a],coords[ts[1]][b],coords[ts[2]][c]) for a,b,c in rows}
 match=[]
 for alpha in range(1,7):
  for beta in range(1,7):
   for gamma in range(1,7):
    values={(alpha*a+beta*b+gamma*c)%7 for a,b,c in transformed}
    if len(values)==1:match.append((alpha,beta,gamma,next(iter(values))))
 counts[len(match)]+=1
 if match:equations.append((n,ts,match[0]))
 if not match:print('FAIL',n,ts,flush=True)
print('linear match counts',counts,flush=True)
names=sorted(coords);col={n:i for i,n in enumerate(names)}
matrix=[]
for n,ts,(a,b,c,d) in equations:
 row=[0]*(len(names)+1)
 for t,k in zip(ts,(a,b,c)):row[col[t]]=k
 row[-1]=d
 matrix.append(row)
pivots=[]
for j in range(len(names)):
 hit=next((i for i in range(len(pivots),len(matrix)) if matrix[i][j]),None)
 if hit is None:continue
 matrix[len(pivots)],matrix[hit]=matrix[hit],matrix[len(pivots)]
 row=matrix[len(pivots)];factor=pow(row[j],-1,7)
 row[:]=[(x*factor)%7 for x in row]
 for i,other in enumerate(matrix):
  if i==len(pivots) or not other[j]:continue
  factor=other[j]
  other[:]=[(x-factor*y)%7 for x,y in zip(other,row)]
 pivots.append(j)
assert not any(not any(row[:-1]) and row[-1] for row in matrix)
free=[j for j in range(len(names)) if j not in pivots]
print('linear rank',len(pivots),'nullity',len(free),'free leaves',[names[i] for i in free],flush=True)
inverse_coords={n:{v:k for k,v in mapping.items()} for n,mapping in coords.items()}
bad_relations=[(n,ts,rows) for n,ts,rows in relations if n in bad]
lookups=[]
for n,w in p.items():
 if len(w)!=49:continue
 targets=sorted({t for i in range(49) for t in r[n,i]})
 leaves=[t for t in targets if len(p[t])==7]
 bits=[t for t in targets if len(p[t])==2]
 assert len(leaves)==2
 mapping={tuple(single.bit_length()-1 for single in (r[n,i][t] for t in leaves)):
          tuple(single.bit_length()-1 for single in (r[n,i][t] for t in bits))
          for i in range(49)}
 assert len(mapping)==49
 lookups.append((n,leaves,bits,mapping))
fixed={**{i:ord(c) for i,c in enumerate('flag{')},35:ord('}')}
survivors=0
for free_values in __import__('itertools').product(range(7),repeat=len(free)):
 x=[0]*len(names)
 for j,v in zip(free,free_values):x[j]=v
 for i,j in enumerate(pivots):
  x[j]=(matrix[i][-1]-sum(matrix[i][k]*x[k] for k in free))%7
 values={n:inverse_coords[n][x[col[n]]] for n in names}
 if any(tuple(values[t] for t in ts) not in rows for _,ts,rows in bad_relations):continue
 survivors+=1
 bitvalues={}
 for _,leaves,bits,mapping in lookups:
  result=mapping[tuple(values[t] for t in leaves)]
  for n,v in zip(bits,result):
   if n in bitvalues:assert bitvalues[n]==v
   bitvalues[n]=v
 assert len(bitvalues)==288
 flagbits=[bitvalues[f'flag-bit-{i:03d}'] for i in range(288)]
 payload=bytes(int(''.join(map(str,flagbits[i:i+8])),2) for i in range(0,288,8))
 ascii_ok=all(byte<128 for byte in payload)
 format_ok=all(payload[i]==v for i,v in fixed.items())
 print('survivor',free_values,'ASCII',ascii_ok,'format',format_ok,'payload',repr(payload),flush=True)
 selected=values.copy()
 selected.update(bitvalues)
 for hub,wheels in p.items():
  if len(wheels)!=61:continue
  matching=[]
  for i in range(61):
   req=r[hub,i]
   mid=next(t for t in req if len(p[t])==6)
   j=req[mid].bit_length()-1
   if all(mask & (1<<values[target]) for target,mask in req.items() if target!=mid) and all(
       mask & (1<<values[target]) for target,mask in r[mid,j].items()):
    matching.append((i,mid,j))
  assert matching,hub
  i,mid,j=matching[0]
  selected[hub]=i;selected[mid]=j
 for lookup,wheels in p.items():
  if len(wheels)!=49:continue
  matching=[i for i in range(49) if all(mask & (1<<selected[target]) for target,mask in r[lookup,i].items())]
  assert len(matching)==1,(lookup,matching)
  selected[lookup]=matching[0]
 selected['flagchecker']=0
 assert set(selected)==set(p)
 checked=0
 for name,i in selected.items():
  for target,mask in r[name,i].items():
   assert mask & (1<<selected[target]),(name,i,target,selected[target])
   checked+=1
 with open('independent_resolution.tsv','w') as out:
  for name in sorted(selected):
   version,_,filename=p[name][selected[name]]
   out.write(f'{name}\t{version}\t{filename}\n')
 print('validated',len(selected),'wheels and',checked,'grouped active dependencies',flush=True)
print('nonlinear survivors',survivors,flush=True)
```

Checks the selected wheels against every requirement in the original metadata.

```python
#!/usr/bin/env python3
"""Independently check a saved resolution against every wheel requirement."""

from packaging.markers import default_environment
from packaging.utils import canonicalize_name
from packaging.version import Version

from solve import read_index


def main():
    packages = read_index()
    selection = {}
    with open("resolution.tsv") as source:
        for line in source:
            name, version, filename = line.rstrip("\n").split("\t")
            assert name not in selection
            matching = [
                (candidate, deps)
                for candidate, deps, path in packages[name]
                if path == filename and candidate == Version(version)
            ]
            assert len(matching) == 1, name
            selection[name] = matching[0]
    assert set(selection) == set(packages)
    environment = default_environment()
    environment.update(
        python_version="3.9",
        python_full_version="3.9.18",
        os_name="posix",
        sys_platform="linux",
        platform_system="Linux",
        platform_machine="x86_64",
        implementation_name="cpython",
        extra="",
    )
    checked = 0
    for name, (_, deps) in selection.items():
        marker_env = environment.copy()
        if name == "flagchecker":
            marker_env["extra"] = "strict"
        for req in deps:
            if req.marker and not req.marker.evaluate(marker_env):
                continue
            target = canonicalize_name(req.name)
            assert req.specifier.contains(selection[target][0], prereleases=True), (
                name, req, selection[target][0]
            )
            checked += 1
    bits = [int(str(selection[f"flag-bit-{i:03d}"][0])) for i in range(288)]
    flag = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, 288, 8))
    print(f"Verified {len(selection)} selected wheels and {checked} active dependencies")
    print(f"Decoded flag bytes: {flag!r}")


if __name__ == "__main__":
    main()
```

**Flag:** `flag{pubgrub_cant_do_linear_algebra}`
