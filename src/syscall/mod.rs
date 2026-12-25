//! Syscall routing: which numbers go where, and the handlers for each tier.

pub mod direct;
pub mod names;
pub mod notify;
pub mod nr;
pub mod rewrites;
pub mod traced;

use nr::*;

/// Syscalls answered by the supervisor through user notification.
///
/// `uname` is appended at runtime only when a kernel release is faked.
pub const NOTIFY_SYSCALLS: &[i64] = &[
    OPEN,
    STAT,
    LSTAT,
    ACCESS,
    GETCWD,
    RENAME,
    MKDIR,
    RMDIR,
    CREAT,
    LINK,
    UNLINK,
    SYMLINK,
    READLINK,
    CHMOD,
    CHOWN,
    LCHOWN,
    TRUNCATE,
    STATFS,
    MKNOD,
    UTIME,
    UTIMES,
    SETXATTR,
    LSETXATTR,
    GETXATTR,
    LGETXATTR,
    LISTXATTR,
    LLISTXATTR,
    REMOVEXATTR,
    LREMOVEXATTR,
    OPENAT,
    MKDIRAT,
    MKNODAT,
    FCHOWNAT,
    FUTIMESAT,
    NEWFSTATAT,
    UNLINKAT,
    RENAMEAT,
    LINKAT,
    SYMLINKAT,
    READLINKAT,
    FCHMODAT,
    FACCESSAT,
    UTIMENSAT,
    NAME_TO_HANDLE_AT,
    GETSOCKNAME,
    UMASK,
    RENAMEAT2,
    STATX,
    FACCESSAT2,
    OPENAT2,
    FCHMODAT2,
];

/// Syscalls added to the notify tier by `-0`: identity queries answered as root,
/// identity changes accepted, descriptor ownership changes forgiven.
pub const FAKE_ROOT_SYSCALLS: &[i64] = &[
    GETUID, GETGID, GETEUID, GETEGID, GETRESUID, GETRESGID, SETUID, SETGID, SETREUID, SETREGID, SETRESUID,
    SETRESGID, SETFSUID, SETFSGID, SETGROUPS, GETGROUPS, CAPSET, FCHOWN,
];

/// Changes to what a descriptor is open on that need no right to write, notified in a launch
/// with a read-only binding: the kernel, which knows of none, would make them there.
pub const HELD_READ_ONLY_SYSCALLS: &[i64] = &[FCHMOD, FCHOWN, FSETXATTR, FREMOVEXATTR];

/// Served syscalls that are not to be made twice, as the second gives another answer, or that may
/// wait for a peer.  Any other one that a signal ends may be made again although the supervisor had
/// it, as happens before Linux 5.19; an open is judged by its flags.
pub const ONCE_SYSCALLS: &[i64] = &[
    MKDIR,
    MKDIRAT,
    MKNOD,
    MKNODAT,
    RMDIR,
    UNLINK,
    UNLINKAT,
    RENAME,
    RENAMEAT,
    RENAMEAT2,
    LINK,
    LINKAT,
    SYMLINK,
    SYMLINKAT,
    SETXATTR,
    LSETXATTR,
    REMOVEXATTR,
    LREMOVEXATTR,
    OPENAT2,
    CONNECT,
    BIND,
    SOCKETCALL,
    EXECVE,
    EXECVEAT,
];

/// Whether syscall `nr` (x86_64 numbering) may be served through a notification in every mode.
pub fn is_notified(nr: i64) -> bool {
    [
        NOTIFY_SYSCALLS,
        FAKE_ROOT_SYSCALLS,
        HELD_READ_ONLY_SYSCALLS,
        DUMPABLE_SYSCALLS,
        &[CLONE3, UNAME],
    ]
    .iter()
    .any(|list| list.contains(&nr))
}

/// Syscalls served through notification instead of a ptrace stop when
/// there is no ptrace: the trace tier plus `fchdir` (the working directory
/// is virtual then) and the `clone` family (the child's state is snapshotted
/// at the fork).
pub const NO_PTRACE_SYSCALLS: &[i64] = &[
    EXECVE,
    EXECVEAT,
    CHDIR,
    FCHDIR,
    CHROOT,
    CONNECT,
    BIND,
    INOTIFY_ADD_WATCH,
    CLONE,
    FORK,
    VFORK,
    CLONE3,
];

/// Syscalls whose namespace flags are refused with `EPERM` by the filter
/// itself, as a default container refuses them: a tracee in a mount
/// namespace of its own could not be served by a supervisor that does the
/// filesystem work in its own.  `clone3` carries its flags in memory and is
/// inspected by a handler instead; `setns` is refused outright.
pub const NAMESPACE_FLAG_SYSCALLS: &[i64] = &[CLONE, UNSHARE];

/// Syscalls whose dumpable-flag operations go to the listener.
///
/// A process that clears its dumpable flag closes `process_vm_readv`,
/// `/proc/<pid>/mem` and `/proc/<pid>/fd` to everyone without
/// `CAP_SYS_PTRACE`, the supervisor included, and every later path syscall
/// would fail with `EACCES`.  The filter routes `prctl(PR_SET_DUMPABLE)` and
/// `PR_GET_DUMPABLE` here, where the flag is remembered instead of changed;
/// every other `prctl` runs natively.
pub const DUMPABLE_SYSCALLS: &[i64] = &[PRCTL];

/// Syscalls refused with `EPERM` unconditionally.
///
/// `fanotify_init` without privilege reports file handles only, and `name_to_handle_at`, which
/// tells what they name, is not served; its marks would be set on the host's paths.  The kernel
/// itself refused it to an unprivileged process before 5.13.
pub const REFUSED_SYSCALLS: &[i64] = &[SETNS, FANOTIFY_INIT];

/// Syscalls refused with `ENOSYS`, which have one number on every ABI: the kernel would run
/// them on the host's paths, or past the supervisor, and all are new enough or optional enough
/// that programs do without them.
///
/// * `io_uring_setup`: a ring opens, stats, renames and connects by path with no syscall to
///   filter.  Container runtimes refuse it as well.
/// * `open_tree`, `open_tree_attr` and `fspick`, which take a path of the mount API.
/// * `landlock_create_ruleset`: the supervisor opens files outside the domain a process enters,
///   which would believe itself confined and is not; and the domain would keep it from the
///   loader every exec goes through.
/// * `setxattrat`, `getxattrat`, `listxattrat`, `removexattrat`, `file_getattr` and
///   `file_setattr`, whose callers fall back to the older calls.
/// * `fchroot`: the kernel's root of a tracee is the host's, whatever `chroot` answered.
pub const UNSERVED_SYSCALLS: &[u32] = &[425, 428, 433, 444, 463, 464, 465, 466, 467, 468, 469, 472];

/// `CLONE_NEW*` bits of `clone`, `clone3` and `unshare` flags.
pub const CLONE_NEWNS_FLAGS: u64 = 0x7e02_0080;

/// Syscalls that take a ptrace stop so their arguments can be edited in place.
///
/// `inotify_add_watch` is here because a watch can only be added to the
/// tracee's own inotify descriptor, so the path is rewritten in place.
pub const TRACE_SYSCALLS: &[i64] = &[EXECVE, EXECVEAT, CHDIR, CHROOT, CONNECT, BIND, INOTIFY_ADD_WATCH];
