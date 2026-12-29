# A child can be signalled as soon as fork() returns

Runs against an installed Darling, with `tests/kill-after-fork.c` built for Darling and given by path:

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/kill-after-fork tests/kill-after-fork.sh   # ROUNDS defaults to 100
```

Each round forks a child and sends it `SIGTERM` or `SIGKILL` at once. Then a second child forks a third process and
exits at once, and the third process signals itself with signal 0 after 50 ms. No signal may be refused.

The server refuses signals to a process whose sandbox state it does not know. It used to learn the state of a forked
child only from the child's own request, after the parent had already returned from `fork()`. Until then `kill()`
failed with `ENOTSUP`, for a few milliseconds and much longer when the computer was busy or the program was
translated. A child whose parent was gone by then never got its state. Now the state is set while the parent is
still in `fork()`.
