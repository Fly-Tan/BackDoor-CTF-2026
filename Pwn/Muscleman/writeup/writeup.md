# Writeup — Muscleman (Pwn, 100 pts)

> **Second writeup in this folder:** [krauq.md](krauq.md) — community writeup for the same challenge, imported from [ctf.krauq.com](https://ctf.krauq.com/backdoorctf-2026) (with local-run notes for the recreation).

- Challenge ID: 21 · <https://backdoor.infoseciitr.in/challenges/21>
- Solved by team **I love Jo Ann** — 2026-12-19 12:36:50 UTC
- Status: **SOLVED**

## Flag

> The exact flag string is **not recoverable from the CTFd API or the archived handouts**. CTFd hides submitted flags on all non-admin endpoints, and the flag lived on the now-offline remote service (`nc 136.71.32.116 6028`). Recover the literal value from your own submission history in the CTFd web UI (Challenge → Submissions tab) if needed. The exploitation method below is fully derived from the shipped binary, so the challenge can be re-solved against a local recreation (see `../recreate/`).

## Analysis

Handout: `public/chall` (ELF64 PIE, x86-64, musl 1.2.2, dynamically linked against the shipped `public/libc.so`), with debug info and symbols present.

```
checksec-equivalent:
  Type: DYN (PIE)
  Stack: RW, noNX bit set -> NX enabled
  RELRO: partial (GNU_RELRO present)
  Canary: yes (__stack_chk_fail referenced)
```

The binary is tiny — only two functions of interest:

- `religious_buffering()` — calls `setvbuf(stdin/stdout/stderr, NULL, _IONBF, 0)` to disable buffering. The name is the hint: the challenge is about **musl's stdio buffering internals**, not glibc's.

- `main()`:

```c
setvbuf(...) ;                       // religious_buffering()
puts("...");                          // banner
printf("...", some_global);           // prints a pointer stored at 0x3fd0
fgets(buf, 0xff, stdin);              // buf at rbp-0x1010, 0x1000 stack frame
memcpy(stderr, buf, 0x100);           // <-- the bug: writes 0x100 bytes into the FILE object
```

Disassembly of the critical part of `main`:

```asm
122a  call religious_buffering
...
1263  lea  rax,[rbp-0x1010]      ; dest buffer
126a  mov  esi,0xff              ; fgets size
1272  call fgets
1277  mov  rax,[stderr]          ; rax = stderr FILE*
127e  lea  rcx,[rbp-0x1010]      ; src = our input
1285  mov  edx,0x100             ; n = 256
128a  mov  rsi,rcx
128d  mov  rdi,rax               ; dest = stderr FILE structure
1290  call memcpy                ; overwrite 256 bytes of stderr FILE with input
```

## Vulnerability

`main` does `memcpy(stderr, user_input, 0x100)`. `stderr` is a pointer to a `FILE` structure in libc's writable data. In **glibc** the `FILE` (`_IO_FILE_plus`) is 0xe0 bytes and its vtable is separately allocated / fully-relro in modern glibc, so this is usually not directly a vtable overwrite. But this binary ships **musl libc 1.2.2**, whose `FILE` struct is much smaller (≈0x90 bytes) and whose `write`/`seek`/`close` function pointers are stored **inline in the struct itself** — not in a separate vtable. Overwriting the `FILE` object with attacker-controlled bytes therefore gives direct control of function pointers that are invoked during I/O.

musl `FILE` layout (1.2.x, relevant offsets):

```c
struct _IO_FILE {
    int flags;            // +0x00
    unsigned char *rpos;  // +0x08
    unsigned char *rend;  // +0x10
    int (*close)(FILE*);  // +0x18
    unsigned char *wend;  // +0x20
    unsigned char *wpos;  // +0x28
    unsigned char *mustbezero_1; // +0x30
    unsigned char *wbase; // +0x38
    size_t (*read)(FILE*,unsigned char*,size_t);  // +0x40
    size_t (*write)(FILE*,const unsigned char*,size_t); // +0x48
    off_t (*seek)(FILE*,off_t,int); // +0x50
    ...
};
```

The `printf` at `main+0x40` prints a libc pointer stored at `0x3fd0` — this is the **info leak** that defeats PIE/libc ASLR. With the leaked libc base, you can compute the address of a one-gadget / `system` and the address of `stderr` itself.

`fgets` reads only `0xff` bytes but `memcpy` copies `0x100`, so the final byte comes from whatever follows the NUL in the uninitialized stack buffer — in practice the payload is NUL-terminated and the last copied byte is the terminator, which is fine because the controlled region covers all the inline function pointers.

## Exploitation

1. **Leak libc base.** Read the pointer printed by `printf` (the value at `0x3fd0`, a libc address). Subtract its known offset in the bundled `libc.so` to recover the libc base.
2. **Craft the fake `FILE`.** Build 0x100 bytes that overwrite `stderr`'s `FILE` object:
   - set `flags` to a value that makes musl take the write path on the next `fputs`/`fwrite`/flush (e.g. clear the read-only bit),
   - set the inline `write` (+0x48) or `close` (+0x18) function pointer to `system` (or a one-gadget) computed from the leaked base,
   - arrange the first argument to point at `"/bin/sh"` (the `FILE*` itself is passed as the first argument to these callbacks, so placing the string at the start of the fake struct and pointing the relevant pointer at it yields `system("/bin/sh")`).
3. **Trigger.** The subsequent I/O on `stderr` (or process exit flushing streams) calls the overwritten function pointer → shell.

The challenge's musl-specific nature ("someone with musl knows") is precisely this: inline `FILE` function pointers + a small struct, unlike glibc's vtable-based design.

## Recreation

A local, offline copy of the service (binary + shipped musl libc + a socat wrapper + a `flag.txt`) is provided in `../recreate/`. The flag there is a placeholder; running the exploit against it validates the technique without the live CTF service.

## Flag value

Submit the flag captured at solve time from your CTFd submission history; the archived material cannot reproduce the server-side secret.
