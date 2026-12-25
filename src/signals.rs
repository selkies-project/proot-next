//! Signals sent to the supervisor itself.
//!
//! The supervisor shares its caller's process group with the guest, so the
//! terminal's `^C`, `^\` and `^Z` reach both, and a caller that means the
//! program it started knows only the supervisor's pid.  Dying or stopping
//! of them would take the guest along before it could answer: a shell would
//! be killed by a `^C` it catches, an editor stopped before it gave the
//! terminal back.  So these signals are held back in every thread and one
//! thread takes them:
//!
//! * what the terminal sent the whole group is the guest's own business;
//! * what was sent to the supervisor alone goes on to the first tracee;
//! * the supervisor stops once the first tracee has, for the caller's shell
//!   to see its job stopped (see [`first_stopped`]);
//! * when the first tracee is gone and others keep the launch up, a signal
//!   to end ends them.
//!
//! A signal the caller ignores (`nohup`) stays ignored.

use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};

/// The signals taken.
const TAKEN: [i32; 7] = [
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// The first tracee; 0 before it is there and once it is gone.
static FIRST: AtomicI32 = AtomicI32::new(0);

/// When the terminal last asked the job to stop, in milliseconds of the monotonic clock.
static STOP_ASKED: AtomicU64 = AtomicU64::new(0);

/// How long after `^Z` a stop of the first tracee is still the answer to it.
const STOP_ANSWER_MS: u64 = 5000;

/// The signals held back, and the mask from before, which is the guest's.
pub struct Held {
    set: libc::sigset_t,
    before: libc::sigset_t,
}

/// The signal the kernel sends the supervisor when its parent dies, where asked to.
fn parent_died() -> i32 {
    libc::SIGRTMIN()
}

/// Holds the signals back in this thread, and in those it starts, until [`serve`] takes them.
///
/// # Arguments
/// * `die_with_parent` - End the launch when the caller dies.
pub fn hold(die_with_parent: bool) -> Held {
    unsafe {
        let mut held = Held {
            set: std::mem::zeroed(),
            before: std::mem::zeroed(),
        };
        libc::sigemptyset(&mut held.set);
        for signal in TAKEN {
            let mut now: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, std::ptr::null(), &mut now);
            if now.sa_sigaction != libc::SIG_IGN {
                libc::sigaddset(&mut held.set, signal);
            }
        }
        if die_with_parent {
            libc::sigaddset(&mut held.set, parent_died());
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &held.set, &mut held.before);
        if die_with_parent {
            libc::prctl(libc::PR_SET_PDEATHSIG, parent_died() as libc::c_ulong, 0, 0, 0);
        }
        held
    }
}

impl Held {
    /// Puts the caller's mask back, in the first child.  Async-signal-safe.
    pub fn restore(&self) {
        unsafe { libc::sigprocmask(libc::SIG_SETMASK, &self.before, std::ptr::null_mut()) };
    }
}

/// Starts the thread that takes the signals.
///
/// # Arguments
/// * `held` - What [`hold`] returned.
/// * `first` - The first tracee.
pub fn serve(held: Held, first: i32) {
    FIRST.store(first, Ordering::Release);
    let started = std::thread::Builder::new().name("signals".into()).spawn(move || {
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let signal = unsafe { libc::sigwaitinfo(&held.set, &mut info) };
            if signal > 0 {
                take(signal, info.si_code > 0);
            }
        }
    });
    if let Err(e) = started {
        eprintln!("proot: cannot watch signals: {e}");
    }
}

/// Acts on one signal.
///
/// # Arguments
/// * `signal` - Its number.
/// * `from_kernel` - The terminal sent it, not a process.
fn take(signal: i32, from_kernel: bool) {
    let first = FIRST.load(Ordering::Acquire);
    let stops = matches!(signal, libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU);
    if signal == parent_died() || (first == 0 && !stops) {
        end_guests();
        return;
    }
    if first == 0 {
        return;
    }
    if from_kernel && stops {
        STOP_ASKED.store(now_ms(), Ordering::Relaxed);
    }
    // A hangup reaches the leader of the session alone.
    let leads = signal == libc::SIGHUP && unsafe { libc::getsid(0) == libc::getpid() };
    if !from_kernel || leads || !shares_group(first) {
        unsafe { libc::kill(first, signal) };
    }
}

/// Whether the terminal's signals reach the first tracee as they reach the supervisor.
fn shares_group(first: i32) -> bool {
    unsafe { libc::getpgid(first) == libc::getpgrp() }
}

fn now_ms() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

/// The first tracee stopped: stops the supervisor too where that is the job stopping, by the
/// terminal's own signal or by the one a program sends itself in answer to it.  Stopped from
/// elsewhere, by a debugger or a freezer that knows its pid, the guest will be continued by
/// that pid as well, and the supervisor has to be there for it.
///
/// Returns once the job is continued.
///
/// # Arguments
/// * `first` - The first tracee.
/// * `signal` - What stopped it.
pub fn first_stopped(first: i32, signal: i32) {
    let asked = STOP_ASKED.swap(0, Ordering::Relaxed);
    let answer = asked != 0 && now_ms().saturating_sub(asked) < STOP_ANSWER_MS;
    if !shares_group(first) || !(answer || signal != libc::SIGSTOP) {
        return;
    }
    unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
    // Continued by the supervisor's pid alone, the guest is not.
    if state_of(first).is_some_and(|s| matches!(s, b't' | b'T')) {
        unsafe { libc::kill(first, libc::SIGCONT) };
    }
}

/// The state letter of `/proc/<pid>/stat`.
fn state_of(pid: i32) -> Option<u8> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.iter().rposition(|&b| b == b')')? + 2;
    stat.get(after).copied()
}

/// The first tracee is gone: a signal to end now ends what is left.
pub fn first_ended() {
    FIRST.store(0, Ordering::Release);
}

/// Kills every process of the guest there is, and those they start meanwhile.
pub fn end_guests() {
    let me = std::process::id().to_string();
    let filters = |status: &str| field(status, "Seccomp_filters:").and_then(|v| v.parse::<u32>().ok());
    let own = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| filters(&s))
        .unwrap_or(0);
    loop {
        let mut found = false;
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            // A tracee, or without ptrace a child under the guest's filter: the supervisor
            // adopts the guest's orphans then, and may have children of its caller's as well.
            let guest = field(&status, "TracerPid:") == Some(&me)
                || (field(&status, "PPid:") == Some(&me) && filters(&status).is_some_and(|n| n > own));
            if guest && field(&status, "State:").is_some_and(|s| !s.starts_with('Z')) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                found = true;
            }
        }
        if !found {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A field of a `/proc/<pid>/status`.
fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|l| l.strip_prefix(name)).map(str::trim)
}
