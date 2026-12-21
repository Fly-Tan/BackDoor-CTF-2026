# Writeup — Chronicle (Pwn, 271 pts)

> **Second writeup in this folder:** [krauq.md](krauq.md) — community writeup for the same challenge, imported from [ctf.krauq.com](https://ctf.krauq.com/backdoorctf-2026) (with local-run notes for the recreation).

- Challenge ID: 13 · <https://backdoor.infoseciitr.in/challenges/13>
- Solved by team **I love Jo Ann** — 2026-12-19 13:00:01 UTC
- Status: **SOLVED**

## Flag

> The exact flag string is **not recoverable from the CTFd API or the archived handouts**. CTFd hides submitted flags on all non-admin endpoints, and the flag lived on the now-offline remote service (`nc 136.71.32.116 6025`). Recover the literal value from your own submission history in the CTFd web UI (Challenge → Submissions tab). The exploitation method below is derived from the shipped binary and can be re-run against the local recreation in `../recreate/`.

## Analysis

Handout: `challenge` (ELF64 PIE, dynamically linked, not stripped) plus `lib/` containing the exact loader, libc, libm and **libscudo.so**. `run.sh` shows the service is run under **Scudo allocator hardening** with hardening options:

```sh
export SCUDO_OPTIONS='release_to_os_interval_ms=-1:allocation_ring_buffer_size=0'
LD_PRELOAD="$BASE/lib/libscudo.so" \
exec "$BASE/lib/ld-linux-x86-64.so.2" --library-path "$BASE/lib" "$BASE/challenge"
```

Binary protections (readelf): PIE, NX stack (GNU_STACK RW, not executable), partial RELRO. Stack canary present (`__stack_chk_fail` referenced).

The program is a menu-driven "revision service" with a drafts/journal model:

```
draft add <size>          create a draft
draft close <id>          close a draft
edit <id> <pos> <len>     edit draft bytes
read <id> <pos> <len>     read a range
room label <name>         set the room label
journal label <name>      set the journal label
display label <name>      set the display label
```

Relevant functions (symbols retained): `draft_create`, `draft_shelve`, `draft_amend`, `draft_read`, `find_draft`, `span_check`, `read_block`, `bundle_load`, `compositor_manage`, `dossier_manage`, `room_manage`, `vector_call`, `vector_shift`, `terminal_yield`.

### The bug — use-after-free with a stale chunk

`main`'s hint: *"Every draft keeps its past."* `draft_shelve` ("close") frees a draft's buffer but leaves the `drafts[]` entry with a **live pointer** and `state` flag (the struct is 0x18 bytes: `ptr@0`, `size@8`, `state@0x10`, `closed@0x14`). `draft_amend` (edit) checks `draft->state` is still open (`cmp DWORD PTR [rax+0x14],1`) but `draft_shelve` sets that field inconsistently — a closed draft can still be edited and read through its stale pointer. The tagline "moments before leaving its past somewhere you could reach it" points at this **UAF**: after free, the chunk is still reachable through `drafts[id].ptr`.

`draft_create` stores a 24-byte metadata record in the global `drafts[]` array:

```asm
mov [rax],   rcx      ; ptr = malloc(size)
mov [rax+8], rcx      ; size
mov DWORD [rax+0x10], 1  ; state = open
mov DWORD [rax+0x14], 0  ; closed flag
```

Sizes are validated `0 < size <= 0x100000`, max 128 drafts.

`draft_amend` calls `span_check(draft, pos, len)` then `read_block(draft->ptr, len)` — the latter reads `len` bytes from stdin into the (possibly freed) buffer. The special-case check:

```asm
cmp QWORD [rbp-0x18], -0x40   ; pos == -64
jne ...
cmp QWORD [rbp-0x20], 0x40    ; len == 64
je  ...                        ; allowed even if closed
```

This explicitly permits a `pos=-0x40, len=0x40` edit on a closed draft — a deliberate backdoor to write into the freed chunk.

### The gadgets

Two tiny functions are the intended ROP/gadget primitives:

```asm
vector_call:  pop rax ; ret
vector_shift: mov rsp, rdx ; ret
```

`vector_shift` is a **stack pivot** (`mov rsp, rdx; ret`) — combined with a controlled `rdx` this gives arbitrary stack redirection. `vector_call` gives control of `rax`.

### Scudo and the allocation angle

`SCUDO_OPTIONS='release_to_os_interval_ms=-1:allocation_ring_buffer_size=0'` keeps freed chunks from being returned to the OS and disables the ring buffer, making **heap feng-shui deterministic**. Scudo uses a quarantine, but size-class reuse within the same class plus the UAF window makes reallocation predictable. The `bundle_load` / `compositor_manage` / `dossier_manage` functions allocate auxiliary label buffers (`room label`, `journal label`, `display label`); these can be used to spray controlled data into the freed draft's size class.

## Exploitation (outline)

1. **Heap layout:** create several drafts of a chosen size class, close one to free its chunk (UAF pointer stays live in `drafts[]`).
2. **Reoccupy:** use a `label` command (room/journal/display) to allocate a controlled-size block that lands on the freed chunk, placing fake metadata / a fake vtable / ROP data at that address.
3. **UAF write:** use the `edit <id> -64 64` backdoor on the closed draft to write 0x40 bytes directly into the reallocated chunk.
4. **Leak:** use `read <id> <pos> <len>` on the stale pointer to read adjacent heap/libc pointers → defeat PIE/ASLR.
5. **Control flow:** overwrite a function pointer / return address in the reclaimed chunk, pivot with `vector_shift` (`mov rsp, rdx; ret`) to a ROP chain planted via a label buffer, use `vector_call` (`pop rax; ret`) to set syscall number/argument, and execute the chain (typically `execve("/bin/sh",0,0)` or `open/read/write` of `flag.txt`).
6. **Get flag** from the shell on the remote service.

## Recreation

`../recreate/` contains the exact binary, the bundled `lib/` (ld/libc/libm/libscudo), the original `run.sh`, and a socat wrapper exposing the same menu on a local port, with a placeholder `flag.txt`. It runs offline and reproduces the Scudo heap behavior needed to practice the exploit.
