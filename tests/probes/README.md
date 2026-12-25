# Test probes

Small programs the integration tests (`tests/e2e.rs`) run under proot-next.
They reproduce the failures found while bringing up real applications, so a
regression shows up here before it shows up in a browser or a game.

| Probe | Built for | What it proves |
|---|---|---|
| `socketcall32` | i686, static musl | A 32-bit `connect()` issued through the i386 `socketcall` multiplexer is translated through a binding (what gave Half-Life its sound). |
| `armtest` | armv7, static musl | readlink, getcwd, stat64, open, O_PATH, chdir and uname from a 32-bit ARM tracee on an aarch64 host. |
| `gpprobe.c` | host, needs `libudev-dev` | Chromium's gamepad discovery: libudev enumeration, the O_PATH opens it does, device node access and the udev monitor. Built and run by the test when the header is present. |
| `stubprobe.c` | x86_64 or aarch64 host, `cc` (and `-m32 -no-pie` on x86_64); its 32-bit ARM checks are built by hand with an armhf compiler, the suite does not | What a program takes for granted about its syscalls, under the guest stub: preserved registers, NULL and over-long paths, output buffers, pointers the kernel refuses, 48 threads at once, every signal blocked, a handler with a full mask, a `SIGSYS` handler of its own, spawn, vfork, and an exec whose environment does not fit a mailbox slot. Built by the test, checked natively first. |
| `interrupted.c` | host, `cc` | Signals around served calls: a handler that makes one while the program waits in `sigsuspend`, `ppoll`, `pselect` or `epoll_pwait` with other signals blocked, 300 jumps out of handlers that interrupted one, and forks in such handlers, whose children go on with the call too. Built by the test, checked natively first. |
| `preempted.c` | host, `cc` | Threads of a program's own, on stacks in no order, preempted by a timer signal whose handler switches to the next: a call one had under way goes on as its own after the others made theirs. Built by the test, checked natively first. |
| `int80.c` | x86_64 host, `cc` | `fork`, `umask`, `fchdir` and `clone` made by `int $0x80` from 64-bit code answer as natively. Built by the test, checked natively first. |
| `bsstail.c` | x86_64 or aarch64 host, `cc` (and `-m32` on x86_64) | The page after a program's bss reads zero once the guest stub's loader has mapped it, as the kernel leaves it; Ubuntu's i386 `ld.so` allocates its first link map there. |
| `winefilter.c` | x86_64 host, `cc` | Installs the seccomp filter Proton's Wine uses for some games, which traps syscalls made from low addresses as Windows code; the guest stub's gates must lie above its line. |
| `denyunknown.c` | x86_64 or aarch64 host, `cc` | Runs a command under a seccomp filter that refuses unknown syscall numbers, as container runtimes' default profiles do. |
| `pathrace.c` | host, `cc` | A guest renaming its own directories away and planting symlinks to a host directory in their place, while its other threads open and create files through them, never reaches the host directory: the supervisor acts through the descriptors its walk pinned. Built by the test. |
| `dumpable.c` | host, `cc` | A process that clears its dumpable flag with `prctl`, as Bitwarden's process isolation and Chromium's sandbox do, keeps opening paths, descriptor-relative paths and threads, and reads the flag back as it set it. Built by the test. |
| `tmpfilelink.c` | host, `cc` | An `O_TMPFILE` published as Qt's `QSaveFile` does it, by `linkat` of its `/proc/self/fd` link with `AT_SYMLINK_FOLLOW`, lands through a binding, and the link itself is refused without the flag, as natively. Built by the test, checked natively first. |
| `pathcalls.c` | host, `cc` | The calls that take a path answer as the kernel's: modes under a umask, a slash or a dot after a name, the limits of `openat2`, `/proc/self` in a process and a thread, directories moved, removed or closed off under a descriptor, or named as `/proc` marks a removed one, a FIFO that is there already, unknown flags, a session's terminal, and the working directory of a child. Built by the test, checked natively first. |
| `readonly.c` | host, `cc` | Calls on a read-only mount and through descriptors on it answer as Linux does on a read-only bind mount, the order of the errors included; expectations are in the probe, which prints `0 differ` on such a mount natively. Built by the test. |
| `fifos.c` | host, `cc` | Opens that wait on a FIFO, by its name, held to a limit and through a descriptor's link: other processes are served meanwhile, each opens with its writer, and a signal ends the wait. Built by the test, checked natively first. |
| `samestring.c` | host, `cc` | One path string of the program's serves several calls at once: threads that spawn it, and a `stat` right after the `inotify_add_watch` that had it rewritten. Built by the test, checked natively first. |
| `orphans.c` | host, `cc` | What a child starts with whose parent has ended, or adopts orphans: its directory, and whether it can write a file of a read-only view. |
| `waits.c` | host, `cc` | What ends an `epoll_wait`, `sigwaitinfo` or `semop` while a child exits, with and without handlers; `int80` makes a `chdir` by the 32-bit ABI. |
| `execcases.c` | host, `cc` | Execs with the edge cases programs meet, one per name given: long and many arguments, execs from a child that runs in its parent's memory on a small stack, and what `execve` refuses. Built by the tests, checked natively first in each. |
| `spawnstorm.c` | host, `cc` | Threads that start programs, scripts and missing paths at once by the same strings, with `posix_spawn`, `fork` and a child on a borrowed stack, get what they asked for, and of threads of one process that exec at once one does. Built by the test, checked natively first. |
| `execstack.c` | x86_64 or aarch64 host, `cc` | A program linked with an executable stack runs code from it, as GCC's nested functions do. Built by the test, dynamic and static, checked natively first. |

`build.sh` builds the two Rust probes into `tests/probes/bin/`, which the
tests look for; a missing probe makes its test skip with a message rather
than fail, so `cargo test` works on a tree that never ran `build.sh`.
