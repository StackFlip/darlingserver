# Content that many programs copy

Run on a Linux host with a C compiler that has the address and thread sanitizers (`CC` defaults to `cc`):

```sh
tests/large-copy.sh
```

The script builds `mach_vm_copy()` cut out of `duct-tape/src/memory.c` with `duct-tape/src/large-copy.h`. The test process
stands for the programs.

Covered cases: content of 1 to 8 MB that comes once is copied, and from the second time on it is one memory file that
programs map privately; each keeps its own changes; content that only starts or ends the same is not mixed up; no
program can write to the file through the descriptor it gets; shared memory, files, memory with other protections,
unaligned ranges and another program's memory are written to, not replaced; overlapping ranges; the server keeps at
most 4 files and 16 MB; memory that can't be read leaves nothing behind; 8 threads at once.

Before, each program got its own copy. iOS hands its app database (4 MB) to about 50 programs, and each copies it with
`mach_vm_copy()`.
