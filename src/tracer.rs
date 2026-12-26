//! The ptrace event loop.  Runs on the thread that forked the first tracee.
//!
//! Tracees are seized, so stops are unambiguous: seccomp-trace stops for the
//! tier-two syscalls, exec events (to keep `/proc/self/exe` bookkeeping
//! honest), clone/fork events (to copy bookkeeping to the child), and
//! `PTRACE_EVENT_STOP` for group-stops and freshly attached children.  A
//! group-stop gets `PTRACE_LISTEN` so job control keeps working; every other
//! stop is resumed.  An exec whose path and vector the tracer writes may first
//! be turned into an `mmap` of room for them, whose return is the one syscall
//! exit the tracer stops at; the exec is then made again.  Signal-delivery
//! stops are forwarded unchanged, the arguments of the syscall they interrupt
//! the guest's own again.

use crate::exec::{Answer, Exe, Rewritten};
use crate::note;
use crate::signals;
use crate::state::Ctx;
use crate::sys::{errno, strerror};
use crate::syscall::traced;
use crate::tracee::ptrace;
use crate::tracee::regs::{Moved, Regs};
use crate::tracee::scratch::Scratch;
use std::collections::HashMap;
use std::sync::Arc;

/// The signal of a stop at a syscall's return (`PTRACE_O_TRACESYSGOOD`).
const SYSCALL_STOP: i32 = libc::SIGTRAP | 0x80;

/// Runs the loop until every tracee has exited.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `root` - Pid of the first tracee, whose exit status becomes ours.
///
/// # Returns
/// The exit code to report: the root tracee's status, or 128 plus the signal.
pub fn run(ctx: &Arc<Ctx>, root: i32) -> i32 {
    let mut exit_code = 0;
    // Live tracees.  The loop ends when this empties, not when waitpid runs out
    // of children: a non-tracee child (an inherited helper, a pipe reader)
    // must not keep the supervisor alive.
    let mut tracees: std::collections::HashSet<i32> = std::collections::HashSet::new();
    tracees.insert(root);
    // Children whose first stop came before their creator's fork or clone
    // event.  Each waits there until the event copies the creator's state to
    // it: run on, it would exec in no view, and the event would then
    // overwrite what its exec recorded (`/proc/self/exe` read as the parent).
    let mut unregistered: std::collections::HashSet<i32> = std::collections::HashSet::new();
    // Tracees whose last traced syscall had its arguments replaced.
    let mut moved: std::collections::HashMap<i32, Moved> = std::collections::HashMap::new();
    let mut execs = Execs::default();
    let mut events = Events::default();
    loop {
        let (pid, status) = events.next();
        if pid < 0 {
            match errno() {
                libc::EINTR => continue,
                libc::ECHILD => break,
                e => {
                    eprintln!("proot: waitpid: {}", strerror(e));
                    break;
                }
            }
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if pid == root {
                exit_code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    128 + libc::WTERMSIG(status)
                };
                signals::first_ended();
                if ctx.config.kill_on_exit {
                    signals::end_guests();
                }
            }
            ctx.forget(pid);
            tracees.remove(&pid);
            moved.remove(&pid);
            execs.gone(ctx, pid);
            // A creator killed in its fork stop never reports the event: a
            // child left waiting for it goes on with no state copied.
            unregistered.retain(|&child| {
                let waits = creator(child).is_some_and(|c| tracees.contains(&c));
                if !waits {
                    cont(ctx, child, 0);
                }
                waits
            });
            if tracees.is_empty() && !events.has_stops() {
                break;
            }
            continue;
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }
        let sig = libc::WSTOPSIG(status);
        let event = (status >> 16) & 0xff;
        // The stop of a leader that another thread's exec has replaced since: the program that has
        // its id now is served at its own.
        if event != libc::PTRACE_EVENT_EXEC && ptrace::is_at_exec(pid) {
            continue;
        }
        let mut deliver = 0;
        note!(
            ctx,
            3,
            "pid {pid}: stop sig={sig} event={event} status={status:#x}"
        );
        match event {
            libc::PTRACE_EVENT_SECCOMP => match Regs::fetch(pid) {
                Ok(mut regs) => {
                    if execs.entering(ctx, pid, &regs) {
                        cont(ctx, pid, 0);
                        continue;
                    }
                    if regs.crosses_abi() {
                        regs.fail(libc::ENOSYS);
                        if let Err(e) = regs.commit() {
                            note!(ctx, 1, "pid {pid}: setregs: {}", strerror(e));
                        }
                        cont(ctx, pid, 0);
                        continue;
                    }
                    if let Some(answer) = traced::handle(ctx, &mut regs)
                        && execs.start(ctx, &mut regs, answer)
                    {
                        if let Err(e) = ptrace::cont_to_exit(pid)
                            && e != libc::ESRCH
                        {
                            note!(ctx, 1, "pid {pid}: syscall: {}", strerror(e));
                        }
                        continue;
                    }
                    if let Err(e) = regs.commit() {
                        note!(ctx, 1, "pid {pid}: setregs: {}", strerror(e));
                    }
                    match regs.moved() {
                        Some(m) => moved.insert(pid, m),
                        None => moved.remove(&pid),
                    };
                }
                Err(e) => note!(ctx, 1, "pid {pid}: getregs: {}", strerror(e)),
            },
            libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE => {
                if let Ok(child) = ptrace::geteventmsg(pid) {
                    let child = child as i32;
                    tracees.insert(child);
                    ctx.fork(pid, child);
                    execs.forked(ctx.tgid(pid), child, event);
                    if unregistered.remove(&child) {
                        cont(ctx, child, 0);
                    }
                }
            }
            libc::PTRACE_EVENT_EXEC => {
                // Threads other than the leader vanish on exec, and one that made it
                // takes the leader's id with no exit of its own to report; the leader
                // keeps the record set by the execve handler.  The new image has run
                // nothing yet: one that is not the object the view resolved for
                // the exec, a parent swapped since, is killed here.
                let former = ptrace::geteventmsg(pid).map_or(pid, |former| former as i32);
                let expected = execs.done(ctx, pid, former);
                moved.remove(&pid);
                if former != pid {
                    ctx.forget(former);
                    tracees.remove(&former);
                    moved.remove(&former);
                    tracees.insert(pid);
                }
                if let Some(expected) = expected {
                    use std::os::unix::fs::MetadataExt;
                    let loaded = std::fs::metadata(format!("/proc/{pid}/exe"));
                    if loaded.map_or((0, 0), |m| (m.dev(), m.ino())) != expected {
                        note!(
                            ctx,
                            1,
                            "pid {pid}: exec loaded another program than the one resolved; killed"
                        );
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    }
                }
            }
            libc::PTRACE_EVENT_STOP => {
                // A new child may report its first stop before the parent's
                // clone event; it is held until the event registers it.
                if tracees.insert(pid) && sig == libc::SIGTRAP {
                    unregistered.insert(pid);
                    continue;
                }
                // Group-stop: keep the tracee stopped (job control, SIGSTOP from
                // outside) but stay able to hear about it.  Anything else here is
                // a freshly attached child or a PTRACE_INTERRUPT: just resume.
                if matches!(sig, libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU) {
                    if let Err(e) = ptrace::listen(pid)
                        && e != libc::ESRCH
                    {
                        note!(ctx, 1, "pid {pid}: listen: {}", strerror(e));
                    }
                    if pid == root {
                        signals::first_stopped(pid, sig);
                    }
                    continue;
                }
            }
            0 if sig == SYSCALL_STOP => execs.mapped(ctx, pid),
            0 => {
                // Signal-delivery stop: the tracee gets exactly what it was sent.
                deliver = sig;
                if let Ok(mut regs) = Regs::fetch(pid) {
                    if let Some(m) = moved.remove(&pid) {
                        regs.restore(&m);
                    }
                    // The call waits for the supervisor, where the kernel's own has no wait to
                    // interrupt: `open` or `stat` would fail with `EINTR`.
                    if regs.restarts_if_asked()
                        && regs
                            .abi()
                            .to_canonical(regs.sysnum())
                            .is_some_and(|(nr, _)| crate::syscall::is_notified(nr))
                        && !ctx.procs.is_taken(pid, &regs.call())
                    {
                        regs.restart_always();
                    }
                    // Untraced, a signal the guest ignores would not have been sent at all.
                    if regs.wait_ended() && ignored_alone(pid, sig) {
                        regs.wait_again();
                    }
                    if let Err(e) = regs.commit() {
                        note!(ctx, 1, "pid {pid}: setregs: {}", strerror(e));
                    }
                }
                let mut si_code = 0;
                if matches!(
                    sig,
                    libc::SIGTRAP
                        | libc::SIGSEGV
                        | libc::SIGILL
                        | libc::SIGABRT
                        | libc::SIGBUS
                        | libc::SIGSYS
                ) {
                    if let Ok(si) = ptrace::getsiginfo(pid) {
                        si_code = si.si_code;
                        // si_pid/si_addr share a union; both are printed since the
                        // meaning depends on si_code (SI_USER/SI_TKILL: sender pid).
                        let (spid, addr) = unsafe { (si.si_pid(), si.si_addr() as usize) };
                        note!(
                            ctx,
                            1,
                            "pid {pid}: fatal signal {sig} si_code={} si_pid={spid} si_addr={addr:#x}",
                            si.si_code
                        );
                    }
                    // An `int3` breakpoint is what a program executes when it believes a
                    // debugger is attached and wants it to take over.  Behave like that
                    // debugger: resume past it.  A real crash sequence (`int3; ud2`)
                    // still dies on the `ud2`.  A program with a handler has a use of its
                    // own for breakpoints, as language runtimes and debuggers do.
                    if sig == libc::SIGTRAP
                        && si_code == 0x80
                        && !catches(pid, sig)
                        && let Ok(regs) = Regs::fetch(pid)
                    {
                        let mut byte = [0u8; 1];
                        if ctx
                            .mem
                            .read(pid as u32, regs.ip().wrapping_sub(1), &mut byte)
                            .is_ok()
                            && byte[0] == 0xcc
                        {
                            note!(ctx, 1, "pid {pid}: breakpoint at {:#x} swallowed", regs.ip() - 1);
                            deliver = 0;
                        }
                    }
                    if let Ok(regs) = Regs::fetch(pid) {
                        let ip = regs.ip();
                        let where_ = crate::sys::proc_text(format!("/proc/{pid}/maps"))
                            .ok()
                            .and_then(|m| {
                                m.lines().find_map(|l| {
                                    let mut f = l.split_whitespace();
                                    let range = f.next()?;
                                    let (lo, hi) = range.split_once('-')?;
                                    let (lo, hi) = (
                                        u64::from_str_radix(lo, 16).ok()?,
                                        u64::from_str_radix(hi, 16).ok()?,
                                    );
                                    if ip < lo || ip >= hi {
                                        return None;
                                    }
                                    let _perms = f.next()?;
                                    let off = u64::from_str_radix(f.next()?, 16).ok()?;
                                    let path = f.nth(2).unwrap_or("[anon]");
                                    Some(format!("{path}+{:#x}", ip - lo + off))
                                })
                            })
                            .unwrap_or_else(|| "?".into());
                        note!(ctx, 1, "pid {pid}: ip={ip:#x} in {where_}");
                        note!(ctx, 1, "pid {pid}: {}", address_space_summary(pid));
                    }
                }
            }
            _ => {}
        }
        cont(ctx, pid, deliver);
    }
    exit_code
}

/// What the tracees report, in turn.
///
/// `waitpid` for any of them gives the first in the kernel's list that has something to report: a
/// few threads that make one traced call after another would have the tracer to themselves, and the
/// stops of all behind them would never be served.  So all there is gets collected before any is
/// served, and each tracee is let go on once.
#[derive(Default)]
struct Events {
    /// Thread and wait status of each, oldest first.
    waiting: std::collections::VecDeque<(i32, i32)>,
}

impl Events {
    /// The next event, waited for if there is none; the id is negative where `waitpid` failed.
    fn next(&mut self) -> (i32, i32) {
        if let Some(event) = self.waiting.pop_front() {
            return event;
        }
        let first = Self::wait(0);
        if first.0 > 0 {
            loop {
                let event = Self::wait(libc::WNOHANG);
                if event.0 <= 0 {
                    break;
                }
                self.waiting.push_back(event);
            }
        }
        first
    }

    fn wait(flags: i32) -> (i32, i32) {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL | flags) };
        (pid, status)
    }

    /// Whether a tracee that has stopped is still to be served.
    fn has_stops(&self) -> bool {
        self.waiting.iter().any(|&(_, status)| libc::WIFSTOPPED(status))
    }
}

/// Whether the syscall of `regs` is an exec.
fn is_exec(regs: &Regs) -> bool {
    use crate::syscall::nr::{EXECVE, EXECVEAT};
    matches!(
        regs.abi().to_canonical(regs.sysnum()),
        Some((EXECVE | EXECVEAT, _))
    )
}

/// Resumes a stopped tracee, delivering `sig` (0 for none).
fn cont(ctx: &Ctx, pid: i32, sig: i32) {
    if let Err(e) = ptrace::cont(pid, sig)
        && e != libc::ESRCH
    {
        note!(ctx, 1, "pid {pid}: cont: {}", strerror(e));
    }
}

/// The execs under way whose path and vector the tracer writes.
#[derive(Default)]
struct Execs {
    /// Room in the tracees' memory.
    scratch: Scratch,
    /// Threads mapping an area in place of the exec they made, with their registers at its entry.
    mapping: HashMap<i32, (Regs, Rewritten)>,
    /// Threads waiting a moment in place of the exec they made, with their registers at its entry.
    waiting: HashMap<i32, Regs>,
    /// Threads sent back to make the exec again, with the path and vector it now names.
    ready: HashMap<i32, [u64; 3]>,
    /// The program each thread's exec under way loads.
    loading: HashMap<i32, Exe>,
}

impl Execs {
    /// The arguments an exec is told apart by.
    fn args(regs: &Regs) -> [u64; 3] {
        [regs.arg(0), regs.arg(1), regs.arg(2)]
    }

    /// Whether the traced syscall thread `pid` enters is the exec it was sent back to make.
    /// Another one ends what the thread's last exec left, but for a call a signal handler makes
    /// before the thread is back at its exec.
    fn entering(&mut self, ctx: &Ctx, pid: i32, regs: &Regs) -> bool {
        let ready = self.ready.get(&pid);
        let made = ready == Some(&Self::args(regs));
        if ready.is_some() && !made && !is_exec(regs) {
            return false;
        }
        if self.ready.remove(&pid).is_some() {
            ctx.procs.detour(pid, false);
        }
        if made {
            return true;
        }
        self.scratch.release(pid);
        self.loading.remove(&pid);
        false
    }

    /// Lets an exec go on.
    ///
    /// # Arguments
    /// * `ctx` - Shared supervisor state.
    /// * `regs` - Registers at its entry.
    /// * `answer` - How it is to be made.
    ///
    /// # Returns
    /// As [`Execs::place`].
    fn start(&mut self, ctx: &Ctx, regs: &mut Regs, answer: Answer) -> bool {
        match answer {
            Answer::Checked => false,
            Answer::AsAsked(exe) => {
                self.loading.insert(regs.pid(), exe);
                false
            }
            Answer::Instead(exe, exec) => {
                self.loading.insert(regs.pid(), exe);
                self.place(ctx, regs, exec)
            }
            Answer::Later => {
                let entry = regs.clone();
                regs.pause_instead();
                if let Err(e) = regs.commit() {
                    note!(ctx, 1, "pid {}: setregs: {}", regs.pid(), strerror(e));
                }
                self.waiting.insert(entry.pid(), entry);
                true
            }
        }
    }

    /// Writes an exec into an area of the tracee's memory, or has the tracee map one first.
    ///
    /// # Arguments
    /// * `ctx` - Shared supervisor state.
    /// * `regs` - Registers at the entry of the exec.
    /// * `exec` - The path and vector to make it with.
    ///
    /// # Returns
    /// `true` when the thread is to run to the return of the `mmap` it now makes, its registers
    /// set; else the caller sets them.
    fn place(&mut self, ctx: &Ctx, regs: &mut Regs, exec: Rewritten) -> bool {
        let pid = regs.pid();
        let tgid = ctx.tgid(pid);
        while let Some(at) = self.scratch.take(tgid, pid, exec.size()) {
            if exec.place(ctx, regs, at).is_ok() {
                return false;
            }
            self.scratch.drop_area(tgid, at);
        }
        let entry = regs.clone();
        regs.map_instead(Scratch::size(exec.size()));
        if let Err(e) = regs.commit() {
            note!(ctx, 1, "pid {pid}: setregs: {}", strerror(e));
        }
        self.mapping.insert(pid, (entry, exec));
        ctx.procs.detour(pid, true);
        true
    }

    /// Serves the return of the syscall thread `pid` made in place of an exec.  After the wait it
    /// is sent back to make the exec; after the `mmap` the exec is written there first, or fails.
    fn mapped(&mut self, ctx: &Ctx, pid: i32) {
        if let Some(entry) = self.waiting.remove(&pid) {
            let again = Regs::fetch(pid).and_then(|mut regs| {
                regs.make_again(&entry);
                regs.commit()
            });
            if let Err(e) = again {
                note!(ctx, 1, "pid {pid}: exec: {}", strerror(e));
            }
            return;
        }
        let Some((mut entry, exec)) = self.mapping.remove(&pid) else {
            return;
        };
        let done = Regs::fetch(pid).and_then(|mut regs| {
            let placed = regs.result().and_then(|at| {
                self.scratch
                    .add(ctx.tgid(pid), pid, at, Scratch::size(exec.size()));
                exec.place(ctx, &mut entry, at)
            });
            match placed {
                Ok(()) => {
                    self.ready.insert(pid, Self::args(&entry));
                    regs.make_again(&entry);
                }
                Err(e) => {
                    ctx.procs.detour(pid, false);
                    regs.fail_instead(&entry, e);
                }
            }
            regs.commit()
        });
        if let Err(e) = done {
            note!(ctx, 1, "pid {pid}: exec: {}", strerror(e));
        }
    }

    /// Follows a new child into the memory it runs in.
    fn forked(&mut self, parent: i32, child: i32, event: i32) {
        match event {
            libc::PTRACE_EVENT_VFORK => self.scratch.share(parent, child),
            libc::PTRACE_EVENT_FORK => self.scratch.copy(parent, child),
            _ => {}
        }
    }

    /// Ends the exec of process `pid`, made by its thread `former`.
    ///
    /// # Returns
    /// The device and inode of the object it was to load, where that is known.  Other threads may
    /// have had execs of their own under way.
    fn done(&mut self, ctx: &Ctx, pid: i32, former: i32) -> Option<(u64, u64)> {
        let exe = self.loading.remove(&former);
        self.gone(ctx, former);
        self.gone(ctx, pid);
        let expected = exe.as_ref()?.identity;
        exe?.record(ctx, pid);
        expected
    }

    /// Forgets a thread or process that is gone, or whose memory an exec replaced.
    fn gone(&mut self, ctx: &Ctx, pid: i32) {
        ctx.procs.detour(pid, false);
        self.mapping.remove(&pid);
        if self.waiting.remove(&pid).is_some() {
            crate::exec::nested::forget_partial(pid as u32);
        }
        self.ready.remove(&pid);
        self.loading.remove(&pid);
        self.scratch.release(pid);
        self.scratch.forget(pid);
    }
}

/// The tracee whose fork or clone event registers `pid`: its thread group's
/// leader for a new thread, else its parent process.  `None` once it is gone.
///
/// # Arguments
/// * `pid` - A tracee held at its first stop.
fn creator(pid: i32) -> Option<i32> {
    let (tgid, ppid) = crate::procs::read_status(pid)?;
    Some(if tgid != pid { tgid } else { ppid })
}

/// Whether thread `pid` has a handler for signal `sig`.
fn catches(pid: i32, sig: i32) -> bool {
    signal_sets(pid, ["SigCgt:"]).is_some_and(|[caught]| caught & bit(sig) != 0)
}

/// Whether thread `pid` ignores signal `sig`, and no other signal is due to it, which would
/// have ended its wait too.
fn ignored_alone(pid: i32, sig: i32) -> bool {
    let sets = ["SigIgn:", "SigCgt:", "SigBlk:", "SigPnd:", "ShdPnd:"];
    let Some([ignored, caught, blocked, own, shared]) = signal_sets(pid, sets) else {
        return false;
    };
    let by_default = [libc::SIGCHLD, libc::SIGURG, libc::SIGWINCH]
        .iter()
        .fold(0, |set, &s| set | bit(s));
    let ignored = ignored | (by_default & !caught);
    ignored & bit(sig) != 0 && (own | shared) & !blocked & !ignored == 0
}

/// The bit of signal `sig` in the sets of `/proc/<pid>/status`.
fn bit(sig: i32) -> u64 {
    1 << (sig - 1)
}

/// The signal sets of thread `pid` that `/proc/<pid>/status` has under `names`.
fn signal_sets<const N: usize>(pid: i32, names: [&str; N]) -> Option<[u64; N]> {
    let status = crate::sys::proc_text(format!("/proc/{pid}/status")).ok()?;
    let mut sets = [0; N];
    for (set, name) in sets.iter_mut().zip(names) {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        *set = u64::from_str_radix(line.trim(), 16).ok()?;
    }
    Some(sets)
}

/// One line describing a tracee's address space, for fatal-signal reports:
/// where the heap and stack are, how much is mapped, and the largest free gap
/// below 4 GiB (what a 32-bit process has left to allocate from).
///
/// # Arguments
/// * `pid` - Tracee thread id.
fn address_space_summary(pid: i32) -> String {
    let Ok(maps) = crate::sys::proc_text(format!("/proc/{pid}/maps")) else {
        return "maps unavailable".into();
    };
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let (mut heap, mut stack, mut total) = (String::from("none"), String::from("none"), 0u64);
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let Some(range) = f.next() else { continue };
        let Some((lo, hi)) = range.split_once('-') else {
            continue;
        };
        let (Ok(lo), Ok(hi)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16)) else {
            continue;
        };
        total += hi - lo;
        ranges.push((lo, hi));
        match f.nth(4) {
            Some("[heap]") => heap = format!("{lo:#x}-{hi:#x} ({} MiB)", (hi - lo) >> 20),
            Some("[stack]") => stack = format!("{lo:#x}-{hi:#x}"),
            _ => {}
        }
    }
    ranges.sort_unstable();
    let mut gap = 0u64;
    let mut cursor = 0x10000u64;
    for (lo, hi) in &ranges {
        if *lo >= 0xffff_f000 {
            break;
        }
        gap = gap.max(lo.saturating_sub(cursor));
        cursor = cursor.max(*hi);
    }
    gap = gap.max(0xffff_f000u64.saturating_sub(cursor));
    format!(
        "{} mappings, {} MiB mapped, heap {heap}, stack {stack}, largest free gap below 4G {} MiB",
        ranges.len(),
        total >> 20,
        gap >> 20
    )
}

/// Ptrace options for every tracee.
///
/// Tracees always die with the supervisor: once the listener is gone every
/// translated syscall would fail with `ENOSYS`, so an orphaned tracee is
/// never useful.
pub fn options(ctx: &Ctx) -> i64 {
    let _ = ctx;
    ptrace::DEFAULT_OPTIONS | ptrace::OPTION_EXITKILL
}
