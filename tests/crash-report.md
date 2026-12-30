# What a crash of the server leaves in the log

Run on a Linux host with a C++ compiler (`CXX` defaults to `c++`):

```sh
tests/crash-report.sh
```

Covered cases: a write to address 0; a jump to a wild address on a damaged stack; the same without a readable stack; an
exception that nobody catches. Each has to end the process with its own signal, and leave the signal, the address, the
words of the stack and the server's own code addresses among them in the log.

Before, only `backtrace()` told where it happened. On a damaged stack it crashes itself, and the log then had the
registers but no hint of the caller.
