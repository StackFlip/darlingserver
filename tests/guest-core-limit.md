# Core size limit of the container's processes

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh guest_core_limit [source-root]
```

On macOS a process starts with a core size limit of 0 under an unlimited hard limit (`launchctl
limit core` prints `0 unlimited` on macOS 26; XNU's initial limits are `DFLCSIZ` 0 and `MAXCSIZ`
`RLIM_INFINITY`), so a crash writes no core file unless the program or its shell raised the limit.
darlingserver used to give launchd, and with it every process of the container, the server's hard
limit as its soft limit. Every crash then wrote a Linux core file, and with a piped `core_pattern`
(systemd-coredump) a process with a large, sparsely used address space cannot finish dying until
the kernel has written all of it, holes included, into the pipe: a crashed WebKit WebContent
process (about 70 GB reserved) took minutes, during which it was neither reported as terminated
nor attachable by a debugger.

The test cuts `guestCoreLimit()` out of `src/darlingserver.cpp` (`tests/host/extract-static.sh`)
and checks that it gives a soft limit of 1 under the server's hard limit; that a child which reserves
64 GiB, touches one page per GiB and then dies of SIGSEGV under it is reaped within half a second; and
that a process can raise the limit back to the hard limit without privileges (as `ulimit -c unlimited` in a `darling shell` does).
Against the revision before the change the function does not exist and the test does not build.

The limit is 1 and not 0 because the kernel starts the handler of a piped `core_pattern` even with 0, and
the dead process waits for it: a crash with 4 GiB reserved took 7.03 s without a limit, 1.12 s with 0 and
0.00 s with 1 on Ubuntu with apport. The guest's `getrlimit()` shows the 1 as 0, and its `setrlimit()`
stores 0 as 1 (`darling/tests/core-limit.c` in xnu).
