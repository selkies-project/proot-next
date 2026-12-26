# Architecture

## Process model

```
proot (supervisor)
 ├─ main thread ........ ptrace tracer (tracer.rs): seccomp-trace stops for
 │                        execve/chdir/chroot/bind/connect, fork/exec events
 └─ notify-N threads ... leader/followers pool (seccomp/notify.rs) answering
                          user notifications for every other path syscall
tracee tree ............ inherits one seccomp filter (seccomp/filter.rs)
                          installed by the first child before execve
```

The first child does `PR_SET_NO_NEW_PRIVS`, `PTRACE_TRACEME`, installs the
filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER`, passes the listener fd back
over a socketpair with `SCM_RIGHTS`, raises `SIGSTOP`, then `chdir`s and
`execve`s.  Both of those last calls are already traced.

The tracer collects the stops of all tracees before it serves any.  `waitpid`
for whichever is first gives the same few again and again while they make one
traced call after another, and the rest would stay stopped for good.

## Directories of its own

A launch makes an alias directory for the trampolines and program names and, in
bwrap mode, one for the materialized root and what is mounted over it, both
under `$XDG_RUNTIME_DIR` or a private directory of the temporary one.  Each
holds a file named `lock` that its supervisor keeps locked, and each launch
removes those of killed supervisors it finds unlocked beside its own
(`scratch.rs`); a pid would not tell, as launches from several containers may
share the directory.

## Signals

The supervisor shares its caller's process group with the guest, so the
terminal's `^C` and `^Z` reach both, and died or stopped of them before the
guest could answer.  `signals.rs` blocks the signals that end or stop in every
thread and takes them in one: those the kernel sent the whole group are the
guest's own business, those a process sent the supervisor's pid go on to the
first tracee, and the supervisor stops itself once the first tracee has stopped
in answer to the terminal, for the caller's shell to see the job stop.  A stop
of the guest by its own pid is left alone: whoever sent it continues that pid
only.  Once the first tracee is gone a signal to end kills what is left.
`--die-with-parent` is a parent-death signal taken the same way, so temporary
directories go too.

A signal handled while a syscall waits for the supervisor ends it with `EINTR`
unless the handler has `SA_RESTART`, an answer `open`, `stat` or `fork` never
gives and programs do not expect: `dash`, whose `SIGCHLD` handler has no such
flag, gives up with `Cannot fork`.  From Linux 5.19 the kernel holds such a
signal back once the notification is received
(`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`), which leaves the microseconds until
then.  Under ptrace on x86_64 the tracer, which sees the signal first, has the
call made again whatever the handler's flags.  In the guest-stub mode the stub
holds signals back until a call is answered, but for an open and a `connect`,
which may wait for a peer: those it makes again.  Neither repeats one that does
wait, once the supervisor has it: the stub is told so in the mailbox.

An older kernel lets the signal end a call the supervisor is carrying out, and the
call is made again, by the kernel itself where the handler has `SA_RESTART`.  A
second `mkdir` would then find its own directory there.  The supervisor sees that
its answer did not arrive, keeps it, and gives it to the same call of the same
thread (`syscall/undelivered.rs`).

## ABIs

Two hosts: x86_64 (serving x86_64 and i386 tracees) and aarch64 (serving
aarch64 and 32-bit ARM tracees).  A 32-bit ARM thread reports an 18-word
register set through `NT_PRSTATUS`, which is how it is told apart; its
syscall number is r7, its `stat64` has 8-byte-aligned 64-bit fields (104
bytes), 64-bit arguments arrive on even register pairs, and its
`O_DIRECTORY`/`O_NOFOLLOW` values differ from x86's, so open flags are
remapped per ABI before any handler reads them.  `src/abi.rs` maps every ABI's numbers onto the canonical x86_64
ones the handlers use; `tracee/regs.rs` has one backend per host, and on
aarch64 the syscall number is changed through the `NT_ARM_SYSTEM_CALL`
regset.  Handlers size `struct stat` from the host's libc, since it is 128
bytes on aarch64 and 144 on x86_64.

A 32-bit process uses the i386 ABI: different numbers, arguments in
`ebx..ebp`, 4-byte pointers and a few 32-bit structure layouts.  The filter
has one jump table per ABI, both landing on the same actions.  Notifications
carry the arch, so `syscall/notify.rs` maps an i386 number to the x86_64
handler plus a `Variant` describing the layout differences; at ptrace stops the
code segment selector tells the ABI and `Regs` maps registers accordingly.  The
exec handler reads argv in the caller's pointer width and retargets ELF32
programs at the 32-bit loader.

## Syscall tiers

| tier | mechanism | syscalls | why |
|---|---|---|---|
| notify | listener pool | open/stat/access/readlink/getcwd/mkdir/unlink/rename/link/symlink/chmod/chown/utimensat/truncate/statfs/xattr/inotify/openat2/statx... | result can be produced by the supervisor and written back or injected with ADDFD |
| trace | ptrace stop | execve, execveat, chdir, chroot, connect, bind | must change the tracee's own state; args rewritten on its stack |
| allow | none | everything else | no path involved |
| refuse | `EPERM` from the filter | `clone`/`unshare` with a `CLONE_NEW*` flag, `setns`, `fanotify_init`; `clone3` via a handler | see below |
| refuse | `ENOSYS` from the filter | `io_uring_setup`, `landlock_create_ruleset`, `open_tree`, `fspick`, the `*xattrat` and `file_*attr` calls | the kernel would act on the host's paths, or past the supervisor; callers fall back (`syscall::UNSERVED_SYSCALLS`) |

`uname` joins the notify tier only when `-k` fakes a kernel release.

## No namespaces inside the guest

The supervisor does the filesystem work in its own mount namespace.  A
tracee that created one of its own (bubblewrap run by glycin for GTK's image
loaders, Firefox's content sandbox, a nested bwrap) would get its `mkdir`s
and `open`s served from the wrong namespace: bwrap's `newroot` landed in the
host's `/tmp` and its loaders then failed.  So namespace creation is refused
with `EPERM`, which is what a default Docker container answers too and what
every such helper already handles: bwrap prints "No permissions to create a
new namespace" and glycin falls back to running its loaders unsandboxed.
`clone` and `unshare` are checked in BPF on their flags argument; `clone3`
keeps its flags in memory, so it is notified in both modes and checked by
`syscall::direct::do_clone`; `setns` is refused outright.

## Nested proot and bwrap

The kernel allows one tracer per process and one listener per seccomp
filter chain, so a proot started inside the guest can never be a second
supervisor (PRoot gets around the first limit by emulating ptrace for its
tracees, at about ten times the cost of a single PRoot, and would still hit
the second).  It does not need to be one: the supervisor already serves
every descendant, and a nested launch only needs a different translation
table for one subtree.  So an `execve` of the supervisor's own binary
(matched by inode), or of any ELF named `proot`, `proot-next` or `bwrap`
(matched by name, unless `PROOT_NEST=0`), is not carried out.
`exec/nested.rs` parses the command line with the same front ends as
`main`, on the tracee's behalf: paths are looked up in the tracee's view,
the working directory and environment are the tracee's (its `envp` is read
from the exec), and `--args`, `--file` and `--seccomp` descriptors are read
through `/proc/<pid>/fd`.  The root and the host side of every binding are
translated through the requester's view, so the result is a flat table in
host terms: a nested view can see no more than the view it was asked from,
and a third level composes the same way.  The requester's bindings beneath a
nested bind are carried along under it, as a recursive bind mount carries
submounts, but for those the nested launch mounts over: pressure-vessel binds
the host `/` at `/run/host` and points the container's 32-bit loader at the one
it finds there.  The root PRoot's command line names is such a bind too, so
`-r /` is the requester's own root with what is mounted in it, and stays
read-only where the requester sees it so.  The table, with the launch's
`-k`/`-0`/`--hostname` values, is a `View` (`state.rs`); each process record
holds an `Arc` to its view, inherited at fork, and the directory cache is
shared across views and keyed by view.

The process that called `proot` becomes the command, so the caller's child,
its exit status and its signals are the kernel's own.  The exec is
retargeted at the trampoline in both modes, exec'd by its full path with
ptrace, and the record carries what only the process itself can do: the
complete argument vector, a replaced environment, the `chdir` (with ptrace;
without it the view's virtual cwd is set), `setsid`, the death signal, the
caller's seccomp programs, the umask, the descriptors to close or to wait
on, the status descriptors, and for `--json-status-fd` a fork whose parent
waits and reports the exit code, which is bubblewrap's own process shape in
the one case a caller depends on it.  The files bubblewrap's own process
holds to the end, `--sync-fd` and the `--lock-file` locks, are held by the
supervisor as long as the view lasts.  A usage error, `--help` or `--version` is also carried out by the
trampoline, on the caller's own stderr or stdout.  The process enters its
view at the trampoline's exec of the real target, where the pending record
is completed (`exec::finish_pending`); until then its syscalls pass
through untranslated, as they do for every trampoline.

The filter is fixed at launch, so a nested `-0` or `-k` is refused with a
message unless the outer launch already notifies those syscalls; a nested
`--hostname` is dropped in that case.  bwrap's materialized root is removed
when the last process of the view is gone.

## Without ptrace

A container profile that filters the `ptrace` syscall still allows the
listener, `process_vm_readv` and `/proc/<pid>/mem` (the kernel's access check
for those is separate from the syscall), so the trace tier is served through
notifications instead.  `launch.rs` probes with `PTRACE_PEEKUSER` on itself,
which a working ptrace answers with `ESRCH` and a filter with its own errno;
`PROOT_NO_PTRACE=1` forces the mode for testing.  A notification cannot
change registers, only answer, continue, or install a descriptor, so
(`syscall/direct.rs`):

* `chdir`, `fchdir` and `chroot` are answered without running.  Each process
  has a virtual cwd in `procs.rs`, path translation resolves relative paths
  against it, and the kernel's own cwd of every tracee is pinned to the alias
  directory under `$XDG_RUNTIME_DIR`.
* `connect` and `bind` are done by the supervisor on a socket of the same
  type and `O_NONBLOCK`/`O_CLOEXEC` (read from `/proc/net/unix` and
  `fdinfo`), which replaces the tracee's descriptor through `ADDFD` with
  `SETFD`.  Options set before the call and a `bind` before a `connect` are
  lost; `SO_PEERCRED` names the supervisor.
* `execve` cannot be retargeted from outside, so the path string is
  overwritten in place through `/proc/<pid>/mem` (which, unlike
  `process_vm_writev`, writes read-only pages) with `e`, a two-byte name that
  resolves in the pinned cwd to a static trampoline (`exec/shim/`, embedded).
  The supervisor writes `r<pid>` next to it with the planned exec path and
  leading arguments, lets the exec continue, passes the trampoline's own
  syscalls through untranslated while `/proc/<pid>/exe` is the trampoline,
  and records the program at the trampoline's exec of the real target.  A
  program the kernel would refuse is refused before the rewrite with the
  kernel's errno (a shell depends on `ENOEXEC` to run `#!`-less scripts
  itself; `binfmt_misc` entries are matched the kernel's way).  `execveat`
  with `AT_EMPTY_PATH` replaces the descriptor with one on the trampoline;
  a path given with a dirfd is replaced by `/proc/self/cwd/e`, or where it is
  too short for that by `e` with the dirfd replaced by the alias directory.
* `inotify_add_watch` and the `O_PATH` opens that cannot be served with a
  read-only descriptor (sockets, devices, unreadable files, symlinks with
  `O_NOFOLLOW`; `O_DIRECTORY` on anything else is `ENOTDIR` before that, which
  `mv` relies on to tell a destination file from a directory) get the same
  in-place rewrite to a transient one-character
  symlink, or `<alias>/<name>` through a symlink to the parent where the
  final component must not be followed.  A bare name too short for that is
  reached through a hard link to the final component instead, the same
  inode: in the alias directory when that is on the target's mount, else as
  `<alias>/<alias>` through a staging directory created on that mount
  (`linkat` refuses a link across mounts, and `fs.protected_hardlinks` one to
  another owner's symlink).  The link is removed once the path is consumed;
  `readlinkat` with an empty path on such a descriptor is answered from the
  inode, reopened through `/proc`.  A path relative to a directory
  descriptor that joins onto it with nothing to translate is left to the
  kernel.  The original bytes are put back once the task has consumed the
  argument, judged by CPU time from `/proc/<pid>/schedstat`
  (`/proc/<pid>/syscall` reads `running` both before and after the copy), and
  only if the memory still holds exactly what was written: a freed or reused
  buffer is left alone.  A `vfork`/`posix_spawn` child's exec path lives in
  the parent and is restored there under the same rule.
* The supervisor reads and writes tracee memory on its own authority, which
  Yama's default `ptrace_scope` of 1 (Ubuntu) grants only towards
  descendants, so it makes itself a child subreaper: a double-forked daemon
  is adopted rather than handed to init, and reaped by the launcher.
* Without fork events, `procs.rs` discovers a process at its first
  notification and copies its parent's state from `/proc`.  `clone` and
  relatives are notified only to queue a snapshot of the parent for the
  child; the forking thread's next fork or change of state settles it, with the
  child or without one that is already gone, and a parent that exits first leaves its snapshots to an orphan
  list, so a daemon's double fork inherits the right cwd.  Exits come from
  pidfds polled by a reaper thread.  Thread-to-process mappings are cached
  for a second.

Nothing of the "looking like nothing is there" work applies: there is no
tracer to hide, breakpoints and fatal signals are the kernel's business, and
a guest can be debugged again.

The cost is confined to the former trace tier.  One `bench/run.sh` run on
the host above, same rootfs, ptrace mode against the no-ptrace mode: path
lookups identical within noise, unix socket connect 3.2x against 2.3x,
fork+wait 1.2x against 0.9x, fork+exec 1.4x against 1.9x (two execs per
exec), `getcwd` 29x against 40x.

## Yama scope 2

Both modes rest on the kernel's ptrace access check towards every tracee.
Yama's `ptrace_scope` of 2 refuses it to anyone without `CAP_SYS_PTRACE`,
even towards a child, and checks that capability in the tracee's user
namespace.  So `access.rs` forks a probe child before anything else and
tries `PTRACE_SEIZE` (when the filter allows ptrace) and a read of a known
static through `process_vm_readv` or `/proc/<pid>/mem`, first plainly and
then with the child in a fresh user namespace.  The first plan that works
wins: ptrace, ptrace in a namespace, no-ptrace, no-ptrace in a namespace.
In a namespace the first tracee calls `unshare(CLONE_NEWUSER)` and writes
an identity map of its own uid and gid before installing the filter; the
supervisor stays in the initial namespace and owns the new one, which gives
it every capability there.  The tracer seizes the child after receiving the
listener, by which time the child is inside.  `PTRACE_SEIZE` on itself is
no use as a probe: it answers `ESRCH` at scope 2 as everywhere else.  When
no plan works the guest-stub mode below takes over; where it cannot (not
x86_64 or aarch64, or `PROOT_GUEST_STUB=0`) the launch fails with exit 1 rather than
serving a guest whose memory it cannot read (a no-ptrace guest hung at the
first notification).

The default Docker and Kubernetes `RuntimeDefault` profiles refuse
`unshare` without `CAP_SYS_ADMIN`, and an added `CAP_SYS_PTRACE` is not
effective for a non-root user, so a typical pod on a scope 2 node ends up
in the guest-stub mode.

## Guest stub restricted mode

Where `unshare` is also refused (the common Kubernetes case, and Docker's
default profile for a user without `CAP_SYS_ADMIN`), neither ptrace nor a
user namespace is available, so the supervisor cannot read or write guest
memory at all.  Nearly every syscall it serves has its important argument
in guest memory (the path of `open`, the buffer of `stat`).  This mode puts
a stub inside each guest process that moves that memory where the
supervisor can see it.  `guest_stub.rs` is the supervisor's side, the
trampoline's `stub.rs` and `loader.rs` the guest's, and `layout.rs` (in the
trampoline's crate, compiled into both) the contract between them.

### Gates and the filter

One page at a fixed address holds two gates, the allow gate and the
notify gate.  The filter reads the instruction pointer of every syscall
before anything else: one made from the allow gate is allowed, one from
the notify gate goes to the listener, whatever its number.  64-bit and
32-bit processes have their gate page, and their mailbox, at addresses of
their own: `0x7100_0000_0000` on x86_64, `0x40_0000_0000` on aarch64 (inside
a 39-bit address space too, under where position-independent programs
load), `0xe0000000` for both 32-bit ABIs.  A 64-bit gate is `syscall; jmp
*%r12` or `svc #0; br x16`, the caller passing its return address in a
register the kernel preserves and no syscall reads, so it needs no stack;
i386 uses every free register for arguments, so a 32-bit gate is `int
$0x80; ret`, called, and on 32-bit ARM `svc #0; bx lr`, called.  On ARM the
gate code is written and then pushed through the caches (`dc cvau`/`ic
ivau`, the `cacheflush` call) before it runs.  Everything else meets the
usual tiers, except that the trace list
is every served syscall, returned as `SECCOMP_RET_TRAP` with a tag, plus
`rt_sigaction` and `rt_sigprocmask`.  The stub passes on as it is one that
needs only registers (`fork`, `fchdir`, the `-0` identity calls), and makes
any again that a signal ended before the supervisor had received it (see
"Signals").  `vfork` and a `clone` with `CLONE_VM` or a stack are notified
directly: their child could not leave the stub's signal handler.  `clone3`,
whose flags are in memory, gets `ENOSYS`, on which every C library falls back
to `clone`.  The compat tiers are built the same way from the i386 or ARM
numbers, i386 `bind` and `connect` of `socketcall` trapped by their call
number.

Telling the stub's syscalls apart by the address they are made from means
no register value a program might happen to pass can make the filter take
its call for the stub's, as a marker in an argument register could.

The x86_64 address has to clear another program's filter too.  For games
that make Windows syscalls directly, Proton's Wine installs a filter
(`install_bpf` in `dlls/ntdll/unix/signal_x86_64.c`) that traps every
syscall made from an address whose high word is `0x7000` or lower as the
game's, native libraries being mapped above that.  Its trap outranks our
filter's allow, the stub passes the `SIGSYS` on to Wine's handler as it
should, and Wine crashed on the stub's own `gettid` (a Windows DOSBox
build under Proton Experimental) while the gates were at `0x6e70_0000_0000`.

### Mailbox

A 16 MiB memfd, mapped `MAP_SHARED` at a fixed address in every guest and
anywhere in the supervisor.  Its first page holds, for each slot, its owner,
the signal frame it was claimed in, and a flag, set when the supervisor has
received a call that may wait for a peer; then come 128 slots of 128 KiB.
A thread claims a slot by writing its thread id
into the owner with a compare-and-swap and frees it by writing 0; a thread
that finds every slot taken takes back those whose owner no longer exists
(`kill(tid, 0)` answers `ESRCH`) and otherwise yields until one frees.
Each invocation of the handler claims its own slot, so a signal handler
that interrupts it can make trapped syscalls of its own.  One that jumps
(`siglongjmp`) instead of returning leaves the slot claimed.  The thread takes
it over at a call whose signal frame lies where that of the claim was, which
is recorded beside the owner: only then has it ended for certain, as handlers
that switch between stacks (`swapcontext`) go on with interrupted calls later.
A thread that holds more than three gives up the first when all are taken, and
that call, should it still go on, is staged again.  One that forks has the
child go on with the interrupted call as well, in a slot that is the
parent's; the child counts the fork in its own memory, sees that the count
is not that of its claim, and stages the call again in a slot of its own.
Where the kernel restarts the call itself, for a handler with `SA_RESTART`,
the supervisor sees that the slot is not the caller's and tells the stub.

`tracee::mem` serves guest addresses inside the mailbox from the
supervisor's mapping and answers `EFAULT` for every other address, so the
handlers in `syscall::notify` and `syscall::direct` run unchanged on the
staged copies, and a handler that reads memory the stub did not stage
fails visibly instead of reading the guest by accident on a host where it
could.

### The handler

On a tagged `SIGSYS` the handler reads the syscall's number and arguments
from the signal frame, then, by the table in `layout.rs`:

1. copies every path into a 4 KiB area of its slot (a NULL path stays
   NULL, one without a NUL in 4096 bytes fails with `ENAMETOOLONG`), every
   input buffer (`struct open_how`, a socket address, a `timespec` pair,
   an extended attribute value) after them, and reserves room for every
   output buffer, pointing those arguments at the copies.  A pointer the
   kernel would refuse must be `EFAULT` and not a fault of the handler's, so
   the kernel is asked about each page first, by an `rt_sigprocmask` without a
   valid `how`, which is `EFAULT` or `EINVAL`;
2. makes the syscall itself from the notify gate.  The supervisor answers
   it from the copies, injects a descriptor, or lets it continue, in which
   case the kernel runs it on the copies, which are valid memory in the
   process; a path the kernel must open in the caller (`O_PATH`,
   `inotify_add_watch`) is replaced in place by its host path, which the
   4 KiB area always has room for;
3. copies back what the call wrote (the whole `struct stat`, or as many
   bytes as `readlink` returned), by a `process_vm_writev` to itself where
   the container allows it, frees the slot and stores the result in
   the saved result register (`rax`, `eax`, `x0`, `r0`).

The other saved registers are never touched, so the program finds them as
a syscall leaves them.  The handler makes its own syscalls through the allow
gate with inline assembly: the thread pointer belongs to the program, so no
libc.  It runs with every signal but `SIGSYS` blocked, which costs nothing, as
the kernel sets the mask with the frame.  A handler of the program's that forked
while a path is copied into the slot would leave a child that goes on copying
into it when its parent has long made another call from there.  The program's
own mask is set again around an open and a `connect`, once all is staged.  An
exec is made with signals blocked, and the trampoline sets the mask, which its
record has: the child of a handler that forks after the answer would exec
without a record of its own.

`SIGSYS` must never be blocked when a trap fires: the kernel then resets
the handler and kills the process.  Programs block every signal routinely
(`posix_spawn`'s child, a thread created with a full mask, a handler
registered with `sigfillset`), so `rt_sigprocmask` is emulated on the mask
saved in the signal frame, which `rt_sigreturn` installs, with `SIGSYS`
left out, and `rt_sigaction` strips `SIGSYS` from every handler's mask.
For `SIGSYS` itself `rt_sigaction` records the program's action without
installing it, and a `SIGSYS` that is not one of the filter's traps (a
filter of the program's own, `kill`) goes to that action.

`rt_sigsuspend`, `ppoll`, `pselect6` and `epoll_pwait` give the kernel a mask
to wait under, which handlers that run meanwhile have too, and programs wait
so with all but one signal blocked.  The filter traps these calls where they
have a mask, and the stub leaves `SIGSYS` out of a copy of it.  It does not
wait itself, as the program's handlers would then run on what the stub's stack
has left: it keeps the registers and the copy below the program's stack
pointer, and changes the signal frame so that the program goes on at the allow
gate with them and from there where it was.

### Exec, and the first program

Signal handlers are reset by `execve` and `ld.so` opens libraries before
any preloaded code runs, so a stub loaded with `LD_PRELOAD` would arrive
too late.  Every exec goes through the trampoline instead, which loads the
program in place.

On `execve` the handler stages the path, `argv` and `envp` (only `argv[0]`
when they do not fit in a slot, which is enough for anything but a nested
launch, then refused with `E2BIG`).  The supervisor plans the exec from the
copy as in the no-ptrace mode, refuses what the trampolines cannot load
(a format only `binfmt_misc` knows with `ENOEXEC`, a 32-bit program on a
kernel without ia32 emulation with `EOPNOTSUPP`), installs a descriptor of
the mailbox into the caller with `ADDFD`, writes the record and answers
with that descriptor's number.  The handler frees its slot and execs `e`
through the allow gate with the caller's own vectors.  For a 32-bit
program the record says so, and `e` execs `e32`, the i386 or 32-bit ARM
build of the same trampoline, with its own vectors, leaving the record for
it; the other way round, a 32-bit process's stub execs `e` like any other.
rustc links i686 and armv7 musl statically but not position-independent,
so those trampolines are linked at `0xd0000000`, above where fixed-address
programs load and far below position-independent ones.  The x86_64 one is
position-independent, and so is the aarch64 one, for which rustc has no
static position-independent output either: `build.sh` links it by hand with
musl's self-relocating `rcrt1.o`.

The trampoline maps the gates first and makes its own syscalls through the
allow gate until the stub is armed, maps the mailbox from the descriptor
named in the record, arms the handler, and tells the supervisor with a
`getpid` from the notify gate carrying a mark, at which the pending exec is
completed (the program recorded for `/proc/self/exe`, a nested view
entered).  That has to be a real syscall: container runtimes' profiles
refuse unknown numbers, and their refusal outranks the notification.  Then
it opens the program by the guest path the record names, through an
ordinary, trapped `open` translated in the view the process now runs in,
and maps it the way `binfmt_elf` would: a position-independent
file wherever `mmap` finds room, aligned to its segments, a fixed-address
one only where nothing is mapped, in pages of the size the kernel reports,
the bss past the last file page anonymous.  The
rest of the last file page of a segment with a bss is zeroed to the end of
the page, not only of the segment, as the kernel does: glibc's `ld.so`
allocates its first link map from that tail without clearing it, and
Ubuntu's i386 `ld.so` crashed on the file data a shorter clearing left
there.  The
interpreter is opened through an ordinary, trapped `open`, so the
supervisor translates it, and loaded the same way.  The new stack goes
below the trampoline's frames, with the trampoline's own auxiliary vector
(vDSO, `AT_RANDOM`, ids, hardware capabilities) and the entries that
describe the program replaced; the argument and environment pointers point
at the strings the kernel already holds, so `/proc/self/cmdline` and a
program that rewrites its title see what they would.  The vector the
kernel keeps, which `PR_GET_AUXV` and `/proc/self/auxv` return (rustix
reads it, and uutils' multi-call binary picks its applet by the name in
its `AT_EXECFN`), points at the path `e` was exec'd by, which is padded
with slashes to the longest a staged path can be (`./…/e`) so the
trampoline can write the program's path over it.  `comm` is set from the
record.  A 32-bit ARM entry point with the Thumb bit is entered in Thumb.

The first program is planned by the supervisor before it lets the child
go, and the child execs the trampoline through the allow gate with the
mailbox descriptor it inherited.

### Costs and limits

- No dearer than the other modes: best of five on this host, `ls -lR /usr`
  in the test rootfs took 50 ms against 57 ms without ptrace and 55 ms with
  it, and 300 execs of `/bin/true` 130 ms against 168 ms and 119 ms.  The
  trap and the copies cost about what `process_vm_readv` and
  `/proc/<pid>/mem` do.
- 32-bit programs run where the kernel has ia32 emulation, or on aarch64
  where the CPU and kernel run AArch32.
- A 32-bit process gives up 16 MiB of its address space at `0xe0100000`
  to the mailbox, and `e32` sits at `0xd0000000`.
- On aarch64 the loader maps programs without `PROT_BTI`, so a program
  built for branch target identification runs without it on CPUs that
  have it.
- `/proc/<pid>/exe` and the first line of `/proc/<pid>/maps` name the
  trampoline at the kernel level; the supervisor answers for `exe`.  The
  auxiliary vector the kernel keeps describes the trampoline but for
  `AT_EXECFN`.
- A call made with `int $0x80` from 64-bit code that the stub would serve is
  `ENOSYS`, as from x32, but for `fork`, `umask`, `fchdir` and `clone`.
- `mlockall` counts the 16 MiB of the mailbox against `RLIMIT_MEMLOCK`, and
  fails with `ENOMEM` under the usual limit of 8 MiB.
- A `SIGSYS` sent to a program that blocks it is not held back.
- A vfork child that changes the `SIGSYS` action changes it for its parent
  too, since the recorded action lives in shared memory.
- 128 calls that wait in the kernel with a path, such as opens of FIFOs
  without another end, hold every slot, and the calls of all guests wait for
  one of them.
- On aarch64 `x17` is lost over a wait under a signal mask.
- A trapped call takes some kilobytes of the stack it is made on.  A signal
  handler on an alternate stack of the smallest size (`_SC_MINSIGSTKSZ`) that
  makes one, `fork` included, runs out of it and crashes; 8 KiB are enough.
- The main thread's trapped calls run on one alternate stack, so a program
  whose signal handlers switch between stacks (`swapcontext`) on that thread
  crashes, unless it has turned the alternate stack off.  Other threads do not.

### Status

The fallback: `access::probe` selects the mode when neither ptrace nor a
user namespace reaches the guest's memory, unless `PROOT_GUEST_STUB=0`
rules it out; `PROOT_GUEST_STUB=force` selects it anywhere, which is how
the e2e suite covers it on any host.  x86_64 and aarch64 hosts, for their
64-bit and 32-bit programs.
Checked with Firefox and a Chromium build rendering pages headless and the
GTK4 proot-apps installer (glycin's nested bwrap loaders included) on a
desktop host, with Firefox through proot-apps inside a selkies container
under Docker's default profile at Yama scope 2, and on i386 with a Debian
trixie rootfs (shell, apt under `-0`, gcc) and the stub probe built for
i386, run under proot and under its `bwrap` front end in a locked-down
selkies container with Ubuntu 26.04's i386 libraries.  Steam in a selkies
container under Docker's default profile with every capability but the six
its init needs dropped and `no-new-privileges`, at Yama scope 2, took the
mode as the fallback for pressure-vessel's `bwrap` and ran games through
every runtime path Steam uses: native 64-bit and native 32-bit programs in
the Steam Linux Runtime, and Windows programs, 32-bit ones included, under
Proton 11 and Proton Experimental.  On aarch64
(Neoverse-N1, 4K pages, 48-bit addresses), in a locked-down selkies
container with the mode forced: the e2e suite in all three modes, the stub
probe for aarch64 and for 32-bit ARM, and an armhf Debian rootfs running
apt and gcc under `-0`.

## Why a small warm pool

The kernel hands a notification to the longest-waiting receiver.  On an idle
host that is a cold core in a deep C-state, which costs more than the round
trip itself.  `seccomp/notify.rs` therefore lets exactly one thread wait at a
time, spinning on `poll` for `PROOT_SPIN_US` before sleeping, and hands the
token to a spinning follower when it receives.  Four threads was the sweet
spot on a 32-core powersave host; 32 threads was 3x slower than one.

From Linux 6.6 the listener takes `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP`: the
kernel wakes the receiver on the processor the calling thread is leaving, and
the caller back there, warm without spinning.  With several threads calling this
draws them all to one processor (`make -j8` on two took a third longer), so the
leader sets it once one thread has made 64 calls in a row and clears it at the
first call of another.  In that time the leader wakes no follower to take the
token, which cost as much as a call: it is back before the next one.  One
follower stays on watch and takes the token when the leader has served the same
call for 5 to 10 ms, as on a slow filesystem or one the guest itself serves.  A
`find` alone then takes a quarter to a third less time.  On crowded processors
it would take more, and more calls would be ended by a signal before they are
received: there two threads that take turns get twice the time of one.  The
follower on watch reads how long the leader could run but did not
(`schedstat`), and above a quarter of the time the leader hands over again, for
0.1 s at first and up to 3 s where it is no better after that.

## Path translation

`fs/binding.rs` holds the longest-prefix tables both ways, and keeps the
host side of the root and of every binding open as an `O_PATH` descriptor.
`fs/canon.rs` walks a guest path component by component from those
descriptors: each intermediate component is opened `O_PATH` relative to the
directory walked so far (`openat2` with `RESOLVE_NO_SYMLINKS`, so a symlink
reports itself), a symlink's target is re-entered as a guest path, and a
component that is a mount point of the view switches to that binding's own
descriptor.  The walk never touches a textual host path, so neither a
symlink inside the rootfs nor a rename of the rootfs's own parents on the
host (the rootfs under a bound `$HOME`) leads it out.  Its result is the
canonical guest path plus the pinned parent directory and the final name,
and the handlers in `syscall/notify.rs` act on that pair with the `*at`
syscalls and `O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW`, since the walk already
followed a final symlink when asked to.  A symlink found there was swapped
in by the guest after the walk: the call is walked again, three times at
most, so the link is resolved inside the guest, then fails with `ELOOP`.
Syscalls without a `dirfd` form (`truncate`, `statfs`, `chmod`, the xattr
family) act on the object's `/proc/self/fd/<n>`, which the kernel resolves
to the open inode once the object is seen not to be a symlink; the
`l*xattr` variants act on `/proc/self/fd/<parent>/<name>`, since the name as
it is now is what they are for.  A mount point itself (`/`, a binding) is
acted on through its own descriptor the same way, and is busy to `unlink`,
`rmdir` and `rename` as a mount point is.  A `/proc/<pid>/fd/N` link as the
last component is left to the kernel, which re-opens the object behind it
(a memfd, a pipe); followed by more components it must be a directory,
whose path is re-entered as a guest path.

An empty path fails with `ENOENT` before any walk, as the kernel's lookup
fails it, rather than naming the working directory: CUDA's driver unlinks
`""` before it binds an abstract socket, and gives up on `EISDIR`.  The calls
that let an empty path name `dirfd` itself, `AT_EMPTY_PATH` and `readlinkat`,
resolve the descriptor's own path, or the working directory's for
`AT_FDCWD`, and the ptrace tier leaves an empty path to the kernel.

A missing final component is returned as a name in its parent, so the
kernel creates it or reports `ENOENT` through the pinned directory.  A
missing intermediate component fails the lookup with `ENOENT`, as the
kernel's would: `stat("/missing/..")` is `ENOENT`, where PRoot resolves it
lexically to `/`.  The binding table is the exception: a binding's guest
path is canonicalized when the view is built with the rest kept lexical and
the final component as given, so a binding named through a symlink of the
rootfs (`/lib/ld-linux.so.2` on a merged-usr host) lands on the entry
lookups resolve to.  A binding whose host side does not exist yet is walked
textually, and pinned by the first lookup that finds it there.  So is a
directory the view has only because a binding lies below it, where `glue`
could not make a placeholder (a rootfs the user cannot write): the walk goes
on by name to the binding's own descriptor, as PRoot resolves it lexically.

The directory cache (`DirCache`) holds the `O_PATH` descriptors of canonical
guest directories already walked, keyed by view, capped at 512 descriptors
and flushed on every syscall that may replace a directory; a walk that began
before a flush records nothing after it.  A `chmod` that takes a search right from a
directory flushes it too, and a directory reached from a descriptor or the working
directory is kept apart from those walked from the root, since that says nothing of
whether its parents may be searched.  A lookup through
a cached entry lands in the directory the entry pinned, whatever the name
points to now, so the stale answer a change made outside proot-next can give
is that directory, never a path the kernel walks.  Without the cache
(`PROOT_NO_PATH_CACHE=1`) every component costs one `openat2`, about a
quarter more on a `stat` loop.

What stays textual is what the tracee must walk itself.  The ptrace tier
rewrites the paths of `execve`, `chdir`, `chroot`, `connect`, `bind`,
`inotify_add_watch` and `O_PATH` opens in the tracee's memory
(`syscall/traced.rs`); without ptrace the exec trampoline runs the host path
of the program and the loader, and the alias directory's transient symlinks
stand for the host paths of `inotify_add_watch` and of `O_PATH` opens of
special files.  A unix socket address names the socket as
`/proc/self/fd/<parent>/<name>`, so its parents are pinned while a swap of
the final name during a `connect` is followed.  There a guest racing its own
call lands where its symlink points, which reaches nothing its user cannot
reach already, and the README says so: proot-next confines paths, as PRoot
does, and is no boundary against a guest working against it.
A relative path is walked from the directory itself, opened through
`/proc/<pid>/fd` or `/proc/<pid>/cwd` (`fs::translate::base_dir`); the link's
path, detranslated, only tells where in the guest that is, for the bindings
below it and for `..`.  A directory that was moved, removed or closed off by
its parents' modes since it was opened thus answers as the kernel's does.
Without ptrace the process table holds the working directory open.

A slash after the last component asks for a directory: a lookup walks it as
`name/.`, and a call that makes, removes or renames the entry passes the slash
on to the kernel (`fs::canon::Entry`).  A last component of `.` or `..` names no
entry, and those calls answer it themselves.  `openat2`'s `RESOLVE_*` limits are
kept by the walk, since the kernel sees one component of it at a time.

What a call creates gets the mode the tracee's umask leaves, read from
`/proc/<tid>/status` and kept for a second or until any tracee calls `umask`; the
supervisor's own umask is 0 from the first fork on.
A FIFO that waits for its other end is waited on by a thread of its own where the tracee cannot
open it itself, never by a worker of the pool.
A device or a FIFO whose host path is the one the tracee passed is opened by
the tracee itself: a terminal becomes the controlling one of the session that
opens it, and `/dev/tty` is the opener's.

## Mount points

A directory listing is the kernel's: `getdents` runs untranslated on a
descriptor of the host directory, so a binding whose guest path has nothing
behind it on disk is found by name and missing from its parent's listing.
Loaders that discover drivers by listing a directory (libglvnd's
`egl_vendor.d`, the Vulkan loader's `icd.d`, the OpenCL ICD loader) then
never see a vendor file bound in one by one, which is how proot-apps hands
the NVIDIA driver to its guests.  `fs/glue.rs` does what PRoot does: when a
view is built, every missing component of a binding's guest path is
created in the directory under it, an empty file or a directory after the
binding's host side, and removed when the view ends.  The walk never
follows a symlink and never creates under a read-only binding.  Each
placeholder carries the `user.proot-next.placeholder` attribute, so one
left by a supervisor that was killed is adopted and removed by the next
launch.  Launches that share a rootfs each hold a shared `flock` on those they
use, and the last of them removes one.  `PROOT_DONT_POLLUTE_ROOTFS` turns this off.  Emulating `getdents`
instead would need the tracee's directory position, which only
`pidfd_getfd` reaches and a default container profile refuses.

## execve

The kernel resolves `PT_INTERP` itself, which would escape the guest.  The
exec handler translates the program, expands `#!` interpreters and reads
`PT_INTERP`.  A dynamically linked program of the host's machine is exec'd
through `l`, a copy of the exec trampoline whose role byte the supervisor
rewrites when it installs it.  `l` is given the program's canonical guest
path, the path the caller named and then the caller's argv; it opens the
program and its interpreter by guest path, through ordinary translated
`openat`s, maps them the way `binfmt_elf` would (see the guest-stub loader
below) and jumps to the interpreter with an auxiliary vector describing the
program, so the dynamic loader runs as if the kernel had loaded it and takes
`$ORIGIN` from `/proc/self/exe`.  The program goes where the kernel puts a
position-independent program: `l` was exec'd without an interpreter, so the
kernel moved its break down to `ELF_ET_DYN_BASE`, and the program is mapped
right below that break, terabytes from the libraries and from everything
mapped later.  The kernel moves the break only for a position-independent
executable; a fixed-address `l` keeps its break right after itself, and the
program, mapped at `ELF_ET_DYN_BASE` all the same, lies above its own heap.  Handing the program to the dynamic loader as an argument
instead has the dynamic loader map it among the libraries, and a JIT that
calls into its program with a 32-bit displacement whenever the target is
less than 4 GiB ahead then aborts once its code cache lands 2 to 4 GiB below
the program.

With ptrace, the path and the vector of the exec go into memory the tracee
maps for them: the tracer turns the `execve` into an `mmap`, writes them at its
return, and sends the thread back to make the exec (`tracee/scratch.rs`).
Nothing the tracee has is known to be free: below the stack pointer lies the
program's own memory where a thread runs on a small stack, as Go's does for a
child that shares its parent's memory until it execs, and nothing at all past
what the main stack has grown to, which the kernel stopped extending for
writes from outside in Linux 6.5.  An area stays for the next exec, since such
a child's lies in its parent.  Only the entries that go before the caller's
`argv[1..]` are written; the rest of the new pointer array names the caller's
own strings.

A program named by a descriptor, through `AT_EMPTY_PATH` or its `/proc` link,
goes by the path that leads to the open file.  Where none does, for a memfd or a
file deleted since, the supervisor holds the file open for the program's life and
the plan names its own link to it, `/proc/<supervisor>/fd/<n>`, which outlives
the descriptor the exec may close; `/proc/self/exe` resolves to the same file and
reads as the kernel names it.

Programs of another class or machine, and every program where `l` does not
run, have the exec re-targeted at the host path of the guest's dynamic
loader with the program as its argument (`--argv0` on glibc); that loader is
given the resolved program path, since that is where it takes `$ORIGIN`
from (Electron apps started through a `/usr/bin` symlink find their bundled
libraries that way), and glibc's reports the program path in `AT_EXECFN` by
itself, where `l` writes the path the caller named.  Either loader is reached
through an alias named as the tracee named the program, so `comm` reads as
the kernel would set it, a script keeping its own name, and
`/proc/<pid>/cmdline` is served with the loader prefix removed, so `ps` and
`pgrep -f` see the argv the tracee passed.  The guest path of the program is
remembered per process so `readlink(/proc/self/exe)` is answered truthfully.
Known gap: the kernel's own notion of the exe, seen from outside the guest,
is the alias.  A static program the kernel loads itself; with ptrace it is
reached through such an alias where its file has another name than it was
started by, without ptrace it goes by the file's name.

## Looking like nothing is there

A ptrace supervisor is indistinguishable from a debugger unless it works at
it.  Three things learned from Steam's webhelper:

* `/proc/<pid>/status` is served from a read-only memfd with `TracerPid`
  zeroed.  Valve's assert macro checks that field and executes `int3` when a
  debugger seems present; Chromium's crash reporter also keys off it.
* An `int3` breakpoint (SIGTRAP with `si_code == SI_KERNEL`, `0xCC` at
  `rip-1`) is resumed past, as an attached debugger would, unless the program
  has a handler for it.  A genuine crash sequence is `int3; ud2` and still dies
  on the `ud2`.
* `/proc/<pid>/fd/N`, `map_files/*` and `ns/*` links are not canonicalized:
  they name objects (memfds, pipes, deleted files, namespaces) that only the
  kernel can reach, so the walk stops at the link and the host resolves it.
  An `ns/*` link reads as `pid:[n]` and the like, not a path, so a `stat`
  through one only works this way.

Tracees are `PTRACE_SEIZE`d so group-stops arrive as `PTRACE_EVENT_STOP` and
get `PTRACE_LISTEN`; forwarding them as signals re-stops the whole thread
group and storms a multithreaded tracee.

## Fake root

`-0` adds the identity syscalls to the notify tier.  Each process carries a
virtual `Ids` (real, effective, saved and filesystem uid and gid, root to
start) and an optional `setgroups` list; the getters report them and the
setters apply the kernel's rules, so a daemon that drops to an unprivileged
user and verifies the drop, as apt's methods do, sees what it expects.
`chown`, `fchown` and `mknod` refusals read as success, files owned by the
supervisor's ids stat as root's, and the served `/proc/<pid>/status` shows
the virtual ids.

## Tracee memory

`process_vm_readv/writev` when permitted (Docker's default profile allows
them), `/proc/<pid>/mem` otherwise, opened per access so a stale descriptor
never reads a pre-exec address space.

Both, and the `/proc/<pid>/fd` links the handlers resolve descriptors
through, pass the kernel's ptrace access check, which a tracee closes to
everyone without `CAP_SYS_PTRACE` by clearing its dumpable flag
(`prctl(PR_SET_DUMPABLE, 0)`, what Bitwarden's process isolation and
Chromium's sandbox do): every path syscall after it got `EACCES`, Bitwarden
could not open its log or create a thread.  The filter sends that `prctl`
and `PR_GET_DUMPABLE` to the listener, which records the value per process
and answers without clearing anything; an exec resets the record as the
kernel resets the flag.  Every other `prctl` option runs natively.

## Measurements

`bench/run.sh` builds `bench/sysbench.c`, runs it natively and under one or
two proot binaries, and prints ns per operation with the slowdown against
native.  The table is one run on an x86_64 host (Linux 6.12), both binaries
with `-R` on the proot-apps debian-trixie rootfs, PRoot 5.5.0 being the
static x86_64 release from proot-me.  Figures are slowdown over native, so
lower is better.

| test | proot-next | PRoot 5.5.0 |
|---|---|---|
| stat deep path | 18.5x | 24.8x |
| access deep path | 18.3x | 29.6x |
| open+close deep path | 9.1x | 14.3x |
| stat ENOENT | 35.2x | 31.9x |
| readlink | 22.6x | 39.2x |
| readlink /proc/self/exe | 8.9x | 22.3x |
| getcwd | 29.9x | 82.2x |
| unix socket connect | 4.1x | 6.7x |
| uname | 1.3x | 69.2x |
| prctl | 1.5x | 61.7x |
| stat x4 threads | 23.1x | 47.3x |
| stat x16 threads | 53.8x | 110.6x |
| fork+exec /bin/true | 1.5x | 1.6x |

Lookups that fail with `ENOENT` are the one place PRoot is ahead: it lets the
kernel fail the call on the tracee's behalf after a ptrace stop, where
proot-next pays a full notify round trip to learn the same thing.  Exec is
within noise of PRoot, since both have to stop the tracee for it.  Every path
component does a linear prefix scan over the binding table (`-R` installs
about fifteen bindings), and the read-only check detranslates once more per
call; identity (`-r /`) runs at about 6x, so that is the headroom left in
lookups.

## Known gaps

* Hosts: x86_64 (x86_64 + i386 tracees) and aarch64 (aarch64 + 32-bit ARM
  tracees).  x32 gets `ENOSYS`.
* In the guest-stub mode a program with more than a page of program headers, 73
  of a 64-bit one's, is `ENOEXEC`, as it was from every kernel until they began
  to read 64 KB.  Linkers write about a dozen.
* `sendto`, `sendmsg` and `sendmmsg` to a unix address with a path (a
  datagram to `systemd`'s notification socket, say) reach the host's path:
  the address is in memory, where the filter cannot see it, and stopping every
  `sendmsg` would cost each Wayland, X11 and D-Bus message.
* `bind` and `connect` to a unix address whose last name has more than about 80
  bytes fail with `ENAMETOOLONG` where its host path does not fit an address:
  the directory is named through `/proc`, which leaves the name that much.
* Without ptrace a process made with `CLONE_FS` but not `CLONE_VM` or
  `CLONE_THREAD` has a working directory of its own from its first `chdir`,
  where the kernel changes it for both.
* `getpeername` and `recvfrom` name a unix socket by its host path, or by the
  supervisor's descriptor it was bound through; so does `getsockname` through
  i386's `socketcall`, which elsewhere gives the path the guest bound.
* Where the container refuses `process_vm_writev`, the supervisor writes through
  `/proc/<pid>/mem`, which takes no notice of a page's protection: a call that
  names a read-only page for its output succeeds and changes it.
* No link2symlink, no qemu, no sysvipc/ashmem extensions.
* The loader maps a program as an ordinary file, so one that runs can be written to in place,
  which natively is `ETXTBSY`.  An exec of a file open for writing is refused on Linux 6.8 and later.
* A program the guest may run but not read is refused with `EACCES`: its interpreter cannot be
  read, and the kernel closes the memory of its process to the supervisor.
* A lookup does not ask for search permission on a directory it leaves by
  `..`, and one through a cached directory misses an `fchmod` that closed a parent.
* `fchmod`, `fchown`, `fsetxattr` and `fremovexattr` are held to a read-only binding of the first
  launch, whose filter notifies them, but not to one that only a nested launch has; the file
  attributes an `ioctl` sets (`chattr`) to neither.
* A mount point left by a supervisor that was killed stays on a filesystem
  without user extended attributes; elsewhere the next launch removes it.
* Kernel-level `/proc/<pid>/exe` names the loader alias; `readlink` is
  answered from our own record and `cmdline` is served, but a tool outside
  the guest sees the alias.  A glibc older than 2.33 in a rootfs loses
  `--argv0`, and with it the resolved `$ORIGIN`.
* bwrap: `--unshare-*` and the capability options are no-ops, so the network,
  the processes and the terminals (`/dev/pts`) are the host's; `--uid/--gid`
  only fake the ids, and not in a nested launch under an outer one without
  `-0`; `--size` limits nothing; overlays are refused; `--hostname` only
  affects `uname`, and not at all in a nested launch under an outer launch without `-k` or
  `--hostname`.
* Started as real root, a guest process that changes its uid (`setpriv`, `su`, a
  daemon that drops its privileges) gets `EACCES` from every path lookup and
  exec: the kernel closes such a process to a supervisor without
  `CAP_SYS_PTRACE`, which containers do not have, and with it the process still
  cannot enter the supervisor's own directories.  With `-0` the change is
  virtual and the program goes on, its files root's.
* Nested `-0` and `-k` need the outer launch to have them.  A debugger inside
  a ptrace-mode guest still gets `EPERM`: ptrace is not emulated.
* Under ptrace a signal the guest ignores, `SIGCHLD` by default among them,
  still ends `epoll_wait`, `sigtimedwait` and `semtimedop` with `EINTR` where
  they have a timeout, and on aarch64 without one as well: the kernel reports
  every signal of a traced process to its tracer, ignored or not, and never
  restarts these.  Without a timeout the tracer has them made again on x86_64.
* A syscall that waits for the supervisor can still fail with `EINTR` (see
  "Signals") under ptrace on aarch64, whose kernel shows a tracer no planned
  restart, with `PROOT_NO_PTRACE` where the guest's memory can be read, so that no
  stub is there, and for `vfork` without ptrace: of the calls made
  while children end all the time under a `SIGCHLD` handler without
  `SA_RESTART`, up to three in a hundred, more before Linux 5.19.
* Outside the guest-stub mode, whose stub holds signals back, a change is made
  twice where its answer and a signal come at the same moment:
  the kernel tells the supervisor that the answer was taken, drops it, and has
  the call made again.  Under a signal every 100 us that is a few calls in a
  thousand before Linux 5.19, fewer later.
* Under ptrace a 64-bit program that calls `execve`, `chdir`, `bind` and the
  other calls of the trace tier by the 32-bit ABI (`int 0x80`) gets `ENOSYS`.
* `name_to_handle_at` returns `EOPNOTSUPP`.
* In the user namespace used at Yama scope 2, only the caller's uid and gid
  are mapped: other owners read as `nobody` through calls the kernel answers
  (`fstat`), supplementary groups as `nogroup`, and
  `setgroups` is refused without `-0`.
* Without ptrace: a buffer refilled by the program between a rewrite and its
  restore is not restored, and one read back in the microseconds before the
  restore shows the alias; `connect` after a `bind` on the same socket loses
  the bind; a failed `execve` whose failure the kernel reported (not one
  refused here) leaves `e` in the caller's path string.  An `O_PATH |
  O_NOFOLLOW` open of a symlink by a bare name fails with `ENAMETOOLONG`
  when no hard link to the link can be made (a read-only mount, no writable
  directory on it, another owner's link under `fs.protected_hardlinks`), and
  for a name of one or two characters unless the alias directory is on the
  link's mount; `/proc/self/fd/N` of a descriptor opened through such a link
  names the removed link.
