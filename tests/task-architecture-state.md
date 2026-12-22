# Tasks of another architecture than the server's

Host-only test, no darlingserver build needed:

```sh
tests/task-architecture-state.sh                 # working tree
tests/task-architecture-state.sh <source-root>   # another checkout
CC=aarch64-linux-gnu-gcc RUNNER="qemu-aarch64 -L <sysroot>" tests/task-architecture-state.sh   # an arm64 server
```

An emulator runs x86_64 programs on an arm64 host, or arm64 ones on an x86-64 host. The task then has the
architecture of the program, and so have its Mach thread states, exception codes, state flavors and CPU type.

The script cuts the thread state functions and `dtape_thread_process_signal()` out of `duct-tape/src/thread.c`, links them
with `duct-tape/src/thread-state.c`, and runs them for an x86_64, an i386 and an ARM64 task on the host at hand:
the registers of a signal frame load, read back through `thread_get_state()` and save unchanged; short buffers,
faulting copies and flavors of the other architecture are refused; and faults give the codes of the task's
architecture. `SANITIZE=address,undefined` builds it with the sanitizers.

Before the server chose by task, it only had the code of its own architecture: the ARM64 cases failed on an
x86-64 host and the x86 ones on an arm64 host. Not run under a live server.
