//! Builds and installs the classic-BPF seccomp filter.
//!
//! Three tiers: syscalls answered by the supervisor (`USER_NOTIF`), syscalls
//! that need a ptrace stop to edit the tracee in place (`TRACE`), and
//! everything else (`ALLOW`).  Namespace creation is refused with `EPERM`,
//! as a default container refuses it, because a tracee in a mount namespace
//! of its own cannot be served from the supervisor's.  The host's 64-bit ABI
//! and its 32-bit compat ABI each get a number table; any other audit arch, and
//! x32's numbers, are refused with `ENOSYS`.  A compat table may be empty, which
//! refuses that ABI too.
//!
//! The guest-stub restricted mode (see `guest_stub`) traps its trace list
//! into the guest's `SIGSYS` handler instead, behind a prologue that lets
//! the stub's own syscalls through by the gate they are made from.

use crate::abi::Abi;
use crate::guest_stub::layout;
use crate::sys::*;

/// Mirror of `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Mirror of `struct sock_fprog`.
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_JSET_K: u16 = 0x45;
const BPF_JA: u16 = 0x05;
const BPF_RET_K: u16 = 0x06;

/// `SECCOMP_RET_TRAP`: raise `SIGSYS` in the calling thread instead.
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;

/// Offset of the low 32 bits of `seccomp_data.args[i]`.
fn arg_offset(i: usize) -> u32 {
    16 + 8 * i as u32
}

/// One ABI's share of the filter: its audit arch and its number lists.
pub struct Table<'a> {
    pub abi: Abi,
    pub notify: &'a [i64],
    pub trace: &'a [i64],
    /// Syscalls whose first argument is refused with `EPERM` when it carries
    /// a `CLONE_NEW*` bit (`clone`, `unshare`).
    pub ns_flags: &'a [i64],
    /// Syscalls refused with `EPERM` outright (`setns`).
    pub refused: &'a [i64],
    /// `prctl` numbers whose `PR_SET_DUMPABLE` and `PR_GET_DUMPABLE` go to
    /// the listener; every other option is allowed.
    pub dumpable: &'a [i64],
    /// `clone` where its child decides the tier: one with a copy of the memory and the caller's
    /// stack is in the trace tier, any other in the notify tier.
    pub forks: &'a [i64],
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
fn jump(k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter {
        code: BPF_JEQ_K,
        jt,
        jf,
        k,
    }
}

/// A table entry that needs to look at an argument before deciding.
#[derive(Clone, Copy)]
enum Sub {
    /// `open`-family: flags argument `arg` with `O_PATH` set goes to the tracer.
    OPath { arg: usize },
    /// `socketcall`: calls 2 (`bind`) and 3 (`connect`) go to the tracer, the rest are allowed.
    Socketcall,
    /// `clone`/`unshare`: a `CLONE_NEW*` bit in the first argument is refused.
    NsFlags,
    /// `prctl`: `PR_SET_DUMPABLE` and `PR_GET_DUMPABLE` go to the listener, the rest are allowed.
    Dumpable,
    /// `clone`: a `fork` in all but name goes where the trace lists go, the rest to the listener.
    Fork,
}

impl Sub {
    fn len(self) -> usize {
        match self {
            Sub::OPath { .. } => 3,
            Sub::Socketcall => 4,
            Sub::NsFlags => 3,
            Sub::Dumpable => 4,
            Sub::Fork => 7,
        }
    }
}

/// Builds the filter program.
///
/// `O_PATH` opens are routed to the tracer by inspecting the flags argument,
/// because such descriptors cannot be injected with ADDFD; an i386
/// `socketcall` is routed there for `bind` and `connect` only.  Without a
/// tracer (`no_trace`) both go to the listener instead, like every entry of
/// the trace lists.
///
/// # Arguments
/// * `t64` - The host's 64-bit ABI and its syscall lists.
/// * `t32` - The host's 32-bit compat ABI and its lists (may be empty).
/// * `no_trace` - Serve the trace tier through user notification.
///
/// # Returns
/// The instruction list, ready for `seccomp(2)`.
pub fn build(t64: &Table, t32: &Table, no_trace: bool) -> Vec<SockFilter> {
    build_tiers(t64, t32, if no_trace { None } else { Some(SECCOMP_RET_TRACE) })
}

/// Builds the filter of the guest-stub restricted mode.
///
/// A syscall made from one of the stub's gates is decided by the gate: the
/// allow gate's are allowed, the notify gate's go to the listener.  Each ABI
/// has its gate page at its own address.  Every other `clone3` (435 on both
/// ABIs) is refused with `ENOSYS`, which makes a C library fall back to
/// `clone`, whose flags are in a register.  The rest follows [`build`], with
/// the trace lists trapped into the stub (`SECCOMP_RET_TRAP` with
/// [`layout::TAG`]) instead of stopping for a tracer.
///
/// ```text
/// 0   ld arch
/// 1   jeq arch64 -> 3
/// 2   jeq arch32 -> 8, else -> 15
/// 3   ld instruction_pointer (high word)
/// 4   jeq 64-bit gate page -> 5, else -> 15
/// 5   ld instruction_pointer (low word)
/// 6   jeq 64-bit allow gate -> 13
/// 7   jeq 64-bit notify gate -> 14, else -> 15
/// 8   ld instruction_pointer (high word)
/// 9   jeq 0 -> 10, else -> 15
/// 10  ld instruction_pointer (low word)
/// 11  jeq 32-bit allow gate -> 13
/// 12  jeq 32-bit notify gate -> 14, else -> 15
/// 13  ret ALLOW
/// 14  ret USER_NOTIF
/// 15  ld nr
/// 16  jeq clone3 -> 17, else -> T
/// 17  ret ERRNO(ENOSYS)
/// T   [`masked_waits`], then the tiers of [`build`]
/// ```
///
/// # Arguments
/// * `t64` - The 64-bit ABI: `notify` answered directly, `trace` trapped.
/// * `t32` - The compat ABI, likewise.
///
/// # Returns
/// The instruction list, ready for `seccomp(2)`.
pub fn build_trapped(t64: &Table, t32: &Table) -> Vec<SockFilter> {
    let ip = |gate: u64| gate + layout::SYSCALL_LEN as u64;
    let notify = layout::GATE_NOTIFY_OFFSET as u64;
    let hi64 = (ip(layout::GATE64) >> 32) as u32;
    debug_assert_eq!(hi64, (ip(layout::GATE64 + notify) >> 32) as u32);
    let mut f = vec![
        stmt(BPF_LD_W_ABS, 4),
        jump(t64.abi.audit(), 1, 0),
        jump(t32.abi.audit(), 5, 12),
        stmt(BPF_LD_W_ABS, 12),
        jump(hi64, 0, 10),
        stmt(BPF_LD_W_ABS, 8),
        jump(ip(layout::GATE64) as u32, 6, 0),
        jump(ip(layout::GATE64 + notify) as u32, 6, 7),
        stmt(BPF_LD_W_ABS, 12),
        jump(0, 0, 5),
        stmt(BPF_LD_W_ABS, 8),
        jump(ip(layout::GATE32) as u32, 1, 0),
        jump(ip(layout::GATE32 + notify) as u32, 1, 2),
        stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF),
        stmt(BPF_LD_W_ABS, 0),
        jump(crate::syscall::nr::CLONE3 as u32, 0, 1),
        stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
    ];
    f.extend(masked_waits(t64.abi.audit(), &layout::MASKED_WAITS64));
    f.extend(masked_waits(t32.abi.audit(), &layout::MASKED_WAITS32));
    f.extend(build_tiers(t64, t32, Some(SECCOMP_RET_TRAP | layout::TAG)));
    f
}

/// Traps into the stub the calls of one ABI that wait under a signal mask, where they are passed
/// one: it must not have `SIGSYS`, which a trapped call of a handler running meanwhile raises.
///
/// ```text
/// 0      ld arch
/// 1      jeq audit -> 2, else -> end
/// 2      ld nr
/// 3..    jeq number -> its check
/// n      ja end
///        ld argument (low word); jne 0 -> trap; ld argument (high word); jeq 0 -> end, else -> trap
/// end-1  trap: ret TRAP
/// ```
fn masked_waits(audit: u32, calls: &[(i64, layout::MaskAt)]) -> Vec<SockFilter> {
    const CHECK: usize = 4;
    let n = calls.len();
    let trap = 3 + n + 1 + CHECK * n;
    let end = trap + 1;
    let off = |from: usize, to: usize| (to - from - 1) as u8;
    let mut f = vec![
        stmt(BPF_LD_W_ABS, 4),
        jump(audit, 0, off(1, end)),
        stmt(BPF_LD_W_ABS, 0),
    ];
    for (i, (nr, _)) in calls.iter().enumerate() {
        f.push(jump(*nr as u32, off(3 + i, 3 + n + 1 + CHECK * i), 0));
    }
    f.push(stmt(BPF_JA, u32::from(off(3 + n, end))));
    for (_, at) in calls {
        let here = f.len();
        f.push(stmt(BPF_LD_W_ABS, arg_offset(at.arg())));
        f.push(jump(0, 0, off(here + 1, trap)));
        f.push(stmt(BPF_LD_W_ABS, arg_offset(at.arg()) + 4));
        f.push(jump(0, off(here + 3, end), off(here + 3, trap)));
    }
    f.push(stmt(BPF_RET_K, SECCOMP_RET_TRAP | layout::TAG));
    f
}

/// Bit x32 programs set in the numbers of their syscalls, which come with x86_64's audit arch.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Refuses with `ENOSYS`, whatever the ABI, the calls that would act on the host's paths
/// behind the view's back and that a program is prepared to do without
/// ([`crate::syscall::UNSERVED_SYSCALLS`]), and every x32 one.
///
/// ```text
/// 0      ld nr
/// 1      jge first number -> 2, else -> past the refusal
/// 2..    jeq number -> refusal
/// n      jge x32 bit -> refusal, else -> past it
/// n+1    ret ERRNO(ENOSYS)
/// ```
fn unserved() -> Vec<SockFilter> {
    let list = crate::syscall::UNSERVED_SYSCALLS;
    let first = list.iter().copied().min().unwrap_or(X32_SYSCALL_BIT);
    let n = list.len() as u8;
    let jge = |k: u32, jt: u8, jf: u8| SockFilter {
        code: BPF_JGE_K,
        jt,
        jf,
        k,
    };
    let mut f = vec![stmt(BPF_LD_W_ABS, 0), jge(first, 0, n + 2)];
    f.extend(list.iter().zip(0u8..).map(|(nr, i)| jump(*nr, n - i, 0)));
    f.push(jge(X32_SYSCALL_BIT, 0, 1));
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    f
}

/// Builds the tiers shared by every mode, behind the [`unserved`] calls' refusal.
///
/// Each ABI has a program of its own ([`build_table`]), as the jumps of one that had both would
/// not reach across it with every list a launch may ask for.
///
/// ```text
/// 0   ld arch
/// 1   jeq arch32 -> 2, else -> 3
/// 2   ja to the 32-bit program
/// 3   the 64-bit program, which refuses any other arch
///     the 32-bit program
/// ```
///
/// # Arguments
/// * `t64` - The host's 64-bit ABI and its syscall lists.
/// * `t32` - The host's 32-bit compat ABI and its lists (may be empty).
/// * `trace_ret` - What the trace lists return; `None` sends them to the
///   listener like the notify lists.
///
/// # Returns
/// The instruction list.
fn build_tiers(t64: &Table, t32: &Table, trace_ret: Option<u32>) -> Vec<SockFilter> {
    let wide = build_table(t64, trace_ret);
    let narrow = build_table(t32, trace_ret);
    let mut program = unserved();
    program.extend([
        stmt(BPF_LD_W_ABS, 4),
        jump(t32.abi.audit(), 0, 1),
        stmt(BPF_JA, wide.len() as u32),
    ]);
    program.extend(wide);
    program.extend(narrow);
    program
}

/// Builds the tiers of one ABI.
///
/// ```text
/// 0      ld arch
/// 1      jeq the ABI's -> 2, else -> E; an ABI with nothing in its table goes to E as well
/// 2      ld nr
/// 3..    the table: plain notify, trace, refused, sub entries
/// A      ret ALLOW
/// S..    sub-blocks
/// N      ret NOTIF
/// T      ret TRACE
/// E      ret ERRNO(ENOSYS)
/// P      ret ERRNO(EPERM)
/// A2     ret ALLOW (for sub-blocks, which cannot jump backwards)
/// ```
///
/// # Arguments
/// * `t` - The ABI and its syscall lists.
/// * `trace_ret` - What the trace lists return; `None` sends them to the
///   listener like the notify lists.
///
/// # Returns
/// The instruction list.
fn build_table(t: &Table, trace_ret: Option<u32>) -> Vec<SockFilter> {
    // The (nr, sub) entries placed after the plain lists.  A notify entry that has a sub-block is
    // routed through it, not straight to NOTIF.
    let (opens, plain): (Vec<i64>, Vec<i64>) = t
        .notify
        .iter()
        .partition(|nr| t.abi.open_flags_arg(**nr).is_some());
    let mut subs: Vec<(i64, Sub)> = opens
        .iter()
        .filter_map(|&nr| t.abi.open_flags_arg(nr).map(|arg| (nr, Sub::OPath { arg })))
        .collect();
    subs.extend(t.abi.socketcall_nr().map(|nr| (nr, Sub::Socketcall)));
    subs.extend(t.ns_flags.iter().map(|&nr| (nr, Sub::NsFlags)));
    subs.extend(t.dumpable.iter().map(|&nr| (nr, Sub::Dumpable)));
    subs.extend(t.forks.iter().map(|&nr| (nr, Sub::Fork)));
    let entries = plain.len() + t.trace.len() + t.refused.len() + subs.len();
    let sub_base = 3 + entries + 1;
    let n_idx = sub_base + subs.iter().map(|(_, s)| s.len()).sum::<usize>();
    let t_idx = if trace_ret.is_none() { n_idx } else { n_idx + 1 };
    let e_idx = n_idx + 2;
    let p_idx = e_idx + 1;
    let a2_idx = e_idx + 2;
    let total = a2_idx + 1;
    assert!(total < 255, "{total} instructions are too many for 8-bit jumps");
    let off = |from: usize, to: usize| (to - from - 1) as u8;
    let mut f = vec![
        stmt(BPF_LD_W_ABS, 4),
        jump(
            t.abi.audit(),
            if entries == 0 { off(1, e_idx) } else { 0 },
            off(1, e_idx),
        ),
        stmt(BPF_LD_W_ABS, 0),
    ];
    for (list, to) in [(&plain[..], n_idx), (t.trace, t_idx), (t.refused, p_idx)] {
        for nr in list {
            f.push(jump(*nr as u32, off(f.len(), to), 0));
        }
    }
    let mut sub_index = sub_base;
    for (nr, sub) in &subs {
        f.push(jump(*nr as u32, off(f.len(), sub_index), 0));
        sub_index += sub.len();
    }
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    debug_assert_eq!(f.len(), sub_base);
    for (_, sub) in subs {
        let here = f.len();
        match sub {
            Sub::OPath { arg } => {
                f.push(stmt(BPF_LD_W_ABS, arg_offset(arg)));
                f.push(SockFilter {
                    code: BPF_JSET_K,
                    jt: off(here + 1, t_idx),
                    jf: 0,
                    k: libc::O_PATH as u32,
                });
                f.push(SockFilter {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: off(here + 2, n_idx) as u32,
                });
            }
            Sub::Socketcall => {
                f.push(stmt(BPF_LD_W_ABS, arg_offset(0)));
                f.push(jump(2, off(here + 1, t_idx), 0)); // SYS_BIND
                f.push(jump(3, off(here + 2, t_idx), 0)); // SYS_CONNECT
                // BPF cannot jump backwards to the table's ALLOW, so the other
                // calls go forward to the trailing ALLOW.
                f.push(SockFilter {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: off(here + 3, a2_idx) as u32,
                });
            }
            Sub::NsFlags => {
                f.push(stmt(BPF_LD_W_ABS, arg_offset(0)));
                f.push(SockFilter {
                    code: BPF_JSET_K,
                    jt: off(here + 1, p_idx),
                    jf: 0,
                    k: crate::syscall::CLONE_NEWNS_FLAGS as u32,
                });
                f.push(SockFilter {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: off(here + 2, a2_idx) as u32,
                });
            }
            Sub::Dumpable => {
                f.push(stmt(BPF_LD_W_ABS, arg_offset(0)));
                f.push(jump(libc::PR_SET_DUMPABLE as u32, off(here + 1, n_idx), 0));
                f.push(jump(libc::PR_GET_DUMPABLE as u32, off(here + 2, n_idx), 0));
                f.push(SockFilter {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: off(here + 3, a2_idx) as u32,
                });
            }
            Sub::Fork => {
                f.push(stmt(BPF_LD_W_ABS, arg_offset(0)));
                f.push(SockFilter {
                    code: BPF_JSET_K,
                    jt: off(here + 1, n_idx),
                    jf: 0,
                    k: libc::CLONE_VM as u32,
                });
                f.push(stmt(BPF_LD_W_ABS, arg_offset(1)));
                f.push(jump(0, 0, off(here + 3, n_idx)));
                f.push(stmt(BPF_LD_W_ABS, arg_offset(1) + 4));
                f.push(jump(0, 0, off(here + 5, n_idx)));
                f.push(SockFilter {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: off(here + 6, t_idx) as u32,
                });
            }
        }
    }
    f.push(stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF));
    f.push(stmt(BPF_RET_K, trace_ret.unwrap_or(SECCOMP_RET_TRACE)));
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EPERM as u32));
    // Trailing ALLOW for sub-blocks that fall through.
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    debug_assert_eq!(f.len(), a2_idx + 1);
    f
}

/// Whether the kernel knows `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, which [`install`] uses where
/// it does: with no program to read, a call with known flags fails with `EFAULT`.
pub fn holds_signals_back() -> bool {
    let flags = SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    let null = std::ptr::null::<SockFprog>();
    let rc = unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, null) };
    rc < 0 && errno() == libc::EFAULT
}

/// Installs `program` in the calling thread and returns the listener fd.
///
/// Must run in the child, after `PR_SET_NO_NEW_PRIVS` and `PTRACE_TRACEME`,
/// before `execve`.  Async-signal-safe: no allocation.
///
/// A signal handled while a notification waits fails its syscall with
/// `EINTR` where the handler has no `SA_RESTART`, an answer `open` or `fork`
/// never gives natively.  From Linux 5.19 the kernel holds such a signal
/// back once the notification is received; before, the flag is refused.
/// The tracer or the stub sees to the time until then.
///
/// # Arguments
/// * `program` - Filter from [`build`].
///
/// # Errors
/// Errno from `seccomp(2)`; `EINVAL` on a kernel without user notification.
pub fn install(program: &[SockFilter]) -> Result<i32> {
    let prog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };
    let listen = |flags: u64| {
        check(unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER | flags,
                &prog as *const _,
            )
        })
        .map(|fd| fd as i32)
    };
    match listen(SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) {
        Err(libc::EINVAL) => listen(0),
        fd => fd,
    }
}

/// Decodes a raw classic-BPF program as bubblewrap receives it on `--seccomp FD`.
///
/// # Arguments
/// * `bytes` - Concatenated `struct sock_filter` records (8 bytes each).
///
/// # Errors
/// A message when the length is not a multiple of 8, empty, or too long.
pub fn from_bytes(bytes: &[u8]) -> std::result::Result<Vec<SockFilter>, String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) {
        return Err(format!(
            "{} bytes is not a whole number of BPF instructions",
            bytes.len()
        ));
    }
    if bytes.len() / 8 > 4096 {
        return Err("program longer than BPF_MAXINSNS".into());
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| SockFilter {
            code: u16::from_ne_bytes([c[0], c[1]]),
            jt: c[2],
            jf: c[3],
            k: u32::from_ne_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect())
}

/// Installs a caller-supplied program without a listener (stacks on ours).
///
/// Must run in the child before `execve`.  Async-signal-safe.
///
/// # Arguments
/// * `program` - Decoded filter.
pub fn install_plain(program: &[SockFilter]) -> Result<()> {
    let prog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };
    check(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u64,
            &prog as *const _,
        )
    })
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Interprets the subset of BPF we emit, returning the action for (arch, nr, args).
    fn run_args(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        run_from(prog, arch, nr, args, 0x0040_1000)
    }

    /// [`run_args`] for a syscall made at a given instruction pointer.
    ///
    /// # Arguments
    /// * `prog` - The filter.
    /// * `arch` - `AUDIT_ARCH_*` of the call.
    /// * `nr` - Syscall number.
    /// * `args` - Its arguments.
    /// * `ip` - Instruction pointer of the call.
    ///
    /// # Returns
    /// The filter's action.
    fn run_from(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6], ip: u64) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let i = prog[pc];
            match i.code {
                BPF_LD_W_ABS => {
                    acc = match i.k {
                        0 => nr,
                        4 => arch,
                        8 => ip as u32,
                        12 => (ip >> 32) as u32,
                        k => (args[((k - 16) / 8) as usize] >> ((k & 4) * 8)) as u32,
                    }
                }
                BPF_JEQ_K => pc += if acc == i.k { i.jt as usize } else { i.jf as usize },
                BPF_JGE_K => pc += if acc >= i.k { i.jt as usize } else { i.jf as usize },
                BPF_JSET_K => {
                    pc += if acc & i.k != 0 {
                        i.jt as usize
                    } else {
                        i.jf as usize
                    }
                }
                BPF_JA => pc += i.k as usize,
                BPF_RET_K => return i.k,
                _ => panic!("unknown op"),
            }
            pc += 1;
        }
    }

    fn run(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
        run_args(prog, arch, nr, [0; 6])
    }

    /// Every list a launch can ask for fits the program at once: its jumps are eight bits wide.
    #[test]
    fn the_largest_filter_fits() {
        use crate::syscall::*;
        let mut lists: Vec<i64> = [NOTIFY_SYSCALLS, FAKE_ROOT_SYSCALLS, HELD_READ_ONLY_SYSCALLS].concat();
        lists.push(nr::UNAME);
        lists.sort_unstable();
        lists.dedup();
        for (abi64, abi32) in [(Abi::X86_64, Abi::I386), (Abi::Aarch64, Abi::Arm)] {
            for tier in [NO_PTRACE_SYSCALLS, TRACE_SYSCALLS] {
                let numbers = |abi: Abi, list: &[i64]| abi.numbers_for(list);
                let (n64, n32) = (numbers(abi64, &lists), numbers(abi32, &lists));
                let (t64, t32) = (numbers(abi64, tier), numbers(abi32, tier));
                let (d64, d32) = (
                    numbers(abi64, DUMPABLE_SYSCALLS),
                    numbers(abi32, DUMPABLE_SYSCALLS),
                );
                let (r64, r32) = (numbers(abi64, REFUSED_SYSCALLS), numbers(abi32, REFUSED_SYSCALLS));
                let ns: &[i64] = &[1, 2];
                let table = |abi, notify, trace, refused, dumpable| Table {
                    abi,
                    notify,
                    trace,
                    ns_flags: ns,
                    refused,
                    dumpable,
                    forks: &[],
                };
                let p = build(
                    &table(abi64, &n64, &t64, &r64, &d64),
                    &table(abi32, &n32, &t32, &r32, &d32),
                    false,
                );
                let audit = abi32.audit();
                assert_eq!(run(&p, audit, n32[n32.len() - 1] as u32), SECCOMP_RET_USER_NOTIF);
                // In the guest-stub mode, as `launch` has them: all in one list, `clone` apart.
                let all = |abi: Abi, served: &[i64]| {
                    let apart = numbers(abi, &[nr::CLONE, nr::VFORK]);
                    let mut list: Vec<i64> = numbers(abi, served);
                    list.retain(|nr| !apart.contains(nr));
                    list.extend([13, 14]);
                    list
                };
                let mut served = [lists.as_slice(), NO_PTRACE_SYSCALLS].concat();
                served.sort_unstable();
                served.dedup();
                let (a64, a32) = (all(abi64, &served), all(abi32, &served));
                let p = build_trapped(
                    &Table {
                        forks: &[56],
                        ..table(abi64, &[58], &a64, &r64, &d64)
                    },
                    &Table {
                        forks: &[120],
                        ..table(abi32, &[190], &a32, &r32, &d32)
                    },
                );
                assert_eq!(run(&p, audit, a32[0] as u32), SECCOMP_RET_TRAP | layout::TAG);
            }
        }
    }

    /// The calls that would reach the host's paths untranslated are refused on every ABI and in
    /// every mode, x32's numbers with them, and their neighbors are not.
    #[test]
    fn unserved_calls_and_x32_are_refused() {
        let table = |abi| Table {
            abi,
            notify: &[257],
            trace: &[59],
            ns_flags: &[272],
            refused: &[308],
            dumpable: &[],
            forks: &[],
        };
        let enosys = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        for p in [
            build(&table(Abi::X86_64), &table(Abi::I386), false),
            build(&table(Abi::X86_64), &table(Abi::I386), true),
            build_trapped(&table(Abi::X86_64), &table(Abi::I386)),
        ] {
            for arch in [AUDIT_ARCH_X86_64, AUDIT_ARCH_I386] {
                for &nr in crate::syscall::UNSERVED_SYSCALLS {
                    assert_eq!(run(&p, arch, nr), enosys, "{nr}");
                }
                for nr in [0, 424, 426, 434, 462, 470, 471, 473, 1000] {
                    assert_eq!(run(&p, arch, nr), SECCOMP_RET_ALLOW, "{nr}");
                }
            }
            for nr in [0, 2, 257, 59, 545] {
                assert_eq!(run(&p, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | nr), enosys);
            }
        }
    }

    /// In the guest-stub mode the trace lists are trapped into the stub, the
    /// notify lists still reach the listener, each ABI's gates are decided
    /// by the gate whatever the syscall and only from that ABI's page,
    /// `clone3` gets `ENOSYS`, namespace flags and the refused lists keep
    /// their `EPERM`, and i386 `socketcall` traps `bind` and `connect` only.
    #[test]
    fn trap_mode_routes_by_gate_and_traps_the_staged_calls() {
        let p = build_trapped(
            &Table {
                abi: Abi::X86_64,
                notify: &[56, 81],
                trace: &[2, 59, 257],
                ns_flags: &[272],
                refused: &[308],
                dumpable: &[],
                forks: &[],
            },
            &Table {
                abi: Abi::I386,
                notify: &[120, 133],
                trace: &[5, 11, 174],
                ns_flags: &[310],
                refused: &[346],
                dumpable: &[],
                forks: &[],
            },
        );
        let trap = SECCOMP_RET_TRAP | layout::TAG;
        let eperm = SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let enosys = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        let notify = layout::GATE_NOTIFY_OFFSET as u64;
        let len = layout::SYSCALL_LEN as u64;
        let (allow64, notify64) = (layout::GATE64 + len, layout::GATE64 + notify + len);
        let (allow32, notify32) = (layout::GATE32 + len, layout::GATE32 + notify + len);
        let mark = [layout::HELLO_MARK, 0, 0, 0, 0, 0];
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 257), trap);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 59), trap);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 81), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 56), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 0), SECCOMP_RET_ALLOW);
        assert_eq!(
            run_from(&p, AUDIT_ARCH_X86_64, 257, [0; 6], allow64),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_from(&p, AUDIT_ARCH_X86_64, 59, [0; 6], allow64),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_from(&p, AUDIT_ARCH_X86_64, 257, [0; 6], notify64),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_from(&p, AUDIT_ARCH_X86_64, layout::HELLO64 as u32, mark, notify64),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(run_from(&p, AUDIT_ARCH_X86_64, 257, [0; 6], allow64 + 1), trap);
        assert_eq!(
            run_from(&p, AUDIT_ARCH_X86_64, 257, [0; 6], notify64 + (1 << 32)),
            trap
        );
        assert_eq!(run_from(&p, AUDIT_ARCH_X86_64, 257, [0; 6], allow32), trap);
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 257, [0, 0, 0, 0, 0, 0x4321]),
            trap
        );
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 435), enosys);
        let newuser = libc::CLONE_NEWUSER as u64;
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 272, [newuser, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 272), SECCOMP_RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 308), eperm);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 5), trap);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 11), trap);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 174), trap);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 120), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 3), SECCOMP_RET_ALLOW);
        assert_eq!(
            run_from(&p, AUDIT_ARCH_I386, 5, [0; 6], allow32),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_from(&p, AUDIT_ARCH_I386, 5, [0; 6], notify32),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_from(&p, AUDIT_ARCH_I386, layout::HELLO32 as u32, mark, notify32),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(run_from(&p, AUDIT_ARCH_I386, 5, [0; 6], allow64), trap);
        assert_eq!(run_from(&p, AUDIT_ARCH_I386, 5, [0; 6], allow32 + 2), trap);
        assert_eq!(run_args(&p, AUDIT_ARCH_I386, 102, [3, 0, 0, 0, 0, 0]), trap);
        assert_eq!(run_args(&p, AUDIT_ARCH_I386, 102, [2, 0, 0, 0, 0, 0]), trap);
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 102, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(run(&p, AUDIT_ARCH_I386, 435), enosys);
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 310, [newuser, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(run(&p, AUDIT_ARCH_I386, 346), eperm);
    }

    /// A `clone` that is a `fork` is trapped into the stub, which can make it again; one whose
    /// child would run on the handler's stack or away from it is notified.
    #[test]
    fn a_clone_is_trapped_where_its_child_can_leave_the_handler() {
        let table = |abi, forks| Table {
            abi,
            notify: &[],
            trace: &[],
            ns_flags: &[],
            refused: &[],
            dumpable: &[],
            forks,
        };
        let p = build_trapped(&table(Abi::X86_64, &[56]), &table(Abi::I386, &[120]));
        let trap = SECCOMP_RET_TRAP | layout::TAG;
        let child = (libc::CLONE_CHILD_SETTID | libc::CLONE_CHILD_CLEARTID | libc::SIGCHLD) as u64;
        let (vm, vfork) = (libc::CLONE_VM as u64, libc::CLONE_VFORK as u64);
        for (arch, nr) in [(AUDIT_ARCH_X86_64, 56), (AUDIT_ARCH_I386, 120)] {
            for (flags, stack, to) in [
                (child, 0, trap),
                (0, 0, trap),
                (child | vm, 0x1000, SECCOMP_RET_USER_NOTIF),
                (vm | vfork, 0, SECCOMP_RET_USER_NOTIF),
                (child, 0x1000, SECCOMP_RET_USER_NOTIF),
                (child, 1 << 32, SECCOMP_RET_USER_NOTIF),
            ] {
                assert_eq!(
                    run_args(&p, arch, nr, [flags, stack, 0, 0, 0, 0]),
                    to,
                    "{flags:x}"
                );
            }
        }
    }

    #[test]
    fn a_wait_is_trapped_where_it_has_a_mask() {
        let table = |abi| Table {
            abi,
            notify: &[5],
            trace: &[],
            ns_flags: &[],
            refused: &[],
            dumpable: &[],
            forks: &[],
        };
        let p = build_trapped(&table(Abi::X86_64), &table(Abi::I386));
        for (arch, calls) in [
            (AUDIT_ARCH_X86_64, &layout::MASKED_WAITS64[..]),
            (AUDIT_ARCH_I386, &layout::MASKED_WAITS32),
        ] {
            for &(nr, at) in calls {
                for mask in [0, 0x1000, 1 << 32] {
                    let mut args = [7; 6];
                    args[at.arg()] = mask;
                    let to = if mask == 0 {
                        SECCOMP_RET_ALLOW
                    } else {
                        SECCOMP_RET_TRAP | layout::TAG
                    };
                    assert_eq!(run_args(&p, arch, nr as u32, args), to, "{nr} {mask:x}");
                }
            }
        }
    }

    #[test]
    fn routes_each_tier() {
        let p = build(
            &Table {
                abi: Abi::X86_64,
                notify: &[2, 257],
                trace: &[59, 80],
                ns_flags: &[56, 272],
                refused: &[308],
                dumpable: &[157],
                forks: &[],
            },
            &Table {
                abi: Abi::I386,
                notify: &[5, 295],
                trace: &[11, 12],
                ns_flags: &[120, 310],
                refused: &[346],
                dumpable: &[172],
                forks: &[],
            },
            false,
        );
        let eperm = SECCOMP_RET_ERRNO | libc::EPERM as u32;
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 56, [0x1200011, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 56, [0x10000011, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 272, [0x20000, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 272, [0x200, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(run_args(&p, AUDIT_ARCH_X86_64, 308, [0; 6]), eperm);
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 120, [0x10000011, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 102, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 157, [4, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 157, [3, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 157, [15, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 172, [4, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 172, [15, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 2), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 257), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 59), SECCOMP_RET_TRACE);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 80), SECCOMP_RET_TRACE);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 39), SECCOMP_RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 5), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 295), SECCOMP_RET_USER_NOTIF);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 11), SECCOMP_RET_TRACE);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 12), SECCOMP_RET_TRACE);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 2), SECCOMP_RET_ALLOW);
        assert_eq!(run(&p, 0xc000_00b7, 5), SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
        // O_PATH opens are traced, plain opens notified, on both ABIs.
        let opath = libc::O_PATH as u64;
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 257, [0, 0, opath | 2, 0, 0, 0]),
            SECCOMP_RET_TRACE
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 257, [0, 0, 2, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 2, [0, opath, 0, 0, 0, 0]),
            SECCOMP_RET_TRACE
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 295, [0, 0, opath, 0, 0, 0]),
            SECCOMP_RET_TRACE
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 5, [0, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        // aarch64 host: generic numbers, empty compat table refuses 32-bit ARM.
        let q = build(
            &Table {
                abi: Abi::Aarch64,
                notify: &[56, 79],
                trace: &[221],
                ns_flags: &[],
                refused: &[],
                dumpable: &[],
                forks: &[],
            },
            &Table {
                abi: Abi::Arm,
                notify: &[],
                trace: &[],
                ns_flags: &[],
                refused: &[],
                dumpable: &[],
                forks: &[],
            },
            false,
        );
        assert_eq!(
            run_args(&q, AUDIT_ARCH_AARCH64, 56, [0, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&q, AUDIT_ARCH_AARCH64, 56, [0, 0, opath, 0, 0, 0]),
            SECCOMP_RET_TRACE
        );
        assert_eq!(run_args(&q, AUDIT_ARCH_AARCH64, 221, [0; 6]), SECCOMP_RET_TRACE);
        assert_eq!(run_args(&q, AUDIT_ARCH_AARCH64, 63, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(
            run(&q, AUDIT_ARCH_ARM, 5),
            SECCOMP_RET_ERRNO | libc::ENOSYS as u32
        );
    }

    #[test]
    fn without_a_tracer_everything_is_notified() {
        let p = build(
            &Table {
                abi: Abi::X86_64,
                notify: &[2, 59, 257],
                trace: &[],
                ns_flags: &[272],
                refused: &[],
                dumpable: &[],
                forks: &[],
            },
            &Table {
                abi: Abi::I386,
                notify: &[5, 11, 295],
                trace: &[],
                ns_flags: &[],
                refused: &[],
                dumpable: &[],
                forks: &[],
            },
            true,
        );
        let opath = libc::O_PATH as u64;
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 59), SECCOMP_RET_USER_NOTIF);
        assert_eq!(
            run_args(&p, AUDIT_ARCH_X86_64, 257, [0, 0, opath, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 102, [3, 0, 0, 0, 0, 0]),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            run_args(&p, AUDIT_ARCH_I386, 102, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(run(&p, AUDIT_ARCH_I386, 11), SECCOMP_RET_USER_NOTIF);
    }
}
