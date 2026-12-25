//! The listener pool: leader/followers over one seccomp listener descriptor.
//!
//! The kernel hands a notification to the longest-waiting receiver, which on
//! an idle host means a cold core.  So exactly one thread (the leader) waits
//! at a time, spinning on `poll` for a short while before sleeping.  When it
//! receives it releases the token and serves the request itself; whichever
//! spinning follower grabs the token becomes the next leader.  Idle threads
//! park after `spin_us`.
//!
//! From Linux 6.6 the kernel can wake the leader on the processor the calling
//! thread is leaving, and the caller back on the leader's: warm without
//! spinning.  That is asked for while one thread makes all the calls ([`Caller`]).

use crate::state::Ctx;
use crate::sys::*;
use crate::syscall::undelivered::Answer;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The listener pool; see [`start`].
pub struct Pool {
    listener: i32,
    token: Mutex<Caller>,
    park: Mutex<()>,
    cv: Condvar,
    parked: AtomicUsize,
    closed: AtomicBool,
    /// Current spin budget in microseconds, 0..=spin_us.
    budget: AtomicU64,
}

/// Longest a follower spins for the token before parking, in microseconds.
const FOLLOWER_SPIN_US: u64 = 20;

/// Who makes the calls, which decides where the kernel wakes the leader (Linux 6.6).
///
/// Woken on the processor the calling thread is leaving, and that thread back on the leader's,
/// both are warm and a call takes less time.  With several threads calling it would draw them all
/// to one processor while others idle: a `make -j8` took up to half again as long.
#[derive(Default)]
struct Caller {
    /// The thread that made the last call.
    tid: u32,
    /// Calls it made in a row.
    in_a_row: u32,
    /// Whether the leader is woken on the caller's processor now.
    wakes_here: bool,
    /// Whether the kernel does not know how to.
    refused: bool,
}

/// Calls in a row that show one thread to be the only one calling.
const ALONE: u32 = 64;

impl Caller {
    /// Notes a call of thread `tid`.
    fn called(&mut self, listener: i32, tid: u32) {
        if tid == self.tid {
            self.in_a_row = self.in_a_row.saturating_add(1);
        } else {
            (self.tid, self.in_a_row) = (tid, 0);
        }
        let alone = self.in_a_row >= ALONE;
        if alone != self.wakes_here && !self.refused {
            let flags = if alone {
                SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP
            } else {
                0
            };
            let rc = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_SET_FLAGS as _, flags) };
            self.refused = rc != 0;
            self.wakes_here = alone && !self.refused;
        }
    }
}

/// Blocking receive; `None` once no process uses the filter any more.
///
/// `ENOENT` from `RECV` has two meanings: the filter has no users left, or
/// the notification just queued was withdrawn by a signal (a `SIGCHLD`
/// landing on a shell in a `stat`) before it was received.  Only the former
/// ends the pool, and only it raises `POLLHUP` on the listener, which is how
/// the two are told apart.
fn recv(listener: i32) -> Option<SeccompNotif> {
    loop {
        let mut req = SeccompNotif::default();
        if unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV as _, &mut req as *mut _) } == 0 {
            return Some(req);
        }
        match errno() {
            libc::EINTR => continue,
            libc::ENOENT => {
                let mut pfd = libc::pollfd {
                    fd: listener,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && pfd.revents & libc::POLLHUP != 0 {
                    return None;
                }
                continue;
            }
            _ => return None,
        }
    }
}

/// Spins on `poll(0)` for up to `budget` microseconds, then blocks until readable.
///
/// # Returns
/// True when a request was found while spinning, false when we had to block.
fn wait_ready(listener: i32, budget: u64) -> bool {
    let mut pfd = libc::pollfd {
        fd: listener,
        events: libc::POLLIN,
        revents: 0,
    };
    if budget > 0 {
        let start = Instant::now();
        loop {
            pfd.revents = 0;
            if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 {
                return true;
            }
            if start.elapsed().as_micros() >= budget as u128 {
                break;
            }
            std::hint::spin_loop();
        }
    }
    unsafe { libc::poll(&mut pfd, 1, -1) };
    false
}

fn thread_main(listener: i32, pool: Arc<Pool>, ctx: Arc<Ctx>, spin_us: u64) {
    loop {
        if pool.closed.load(Ordering::Acquire) {
            return;
        }
        let mut caller = 'tok: loop {
            let start = Instant::now();
            let follower_spin = FOLLOWER_SPIN_US.min(pool.budget.load(Ordering::Relaxed));
            loop {
                if let Ok(g) = pool.token.try_lock() {
                    break 'tok g;
                }
                if start.elapsed().as_micros() >= follower_spin as u128 {
                    break;
                }
                std::hint::spin_loop();
            }
            // Park until the leader steps down.  Re-check the token under the
            // park lock so a notify sent just before we parked is not lost.
            let pg = pool.park.lock().unwrap();
            if let Ok(g) = pool.token.try_lock() {
                break 'tok g;
            }
            pool.parked.fetch_add(1, Ordering::AcqRel);
            let _ = pool.cv.wait_timeout(pg, Duration::from_secs(1)).unwrap();
            pool.parked.fetch_sub(1, Ordering::AcqRel);
            if pool.closed.load(Ordering::Acquire) {
                return;
            }
        };
        let budget = pool.budget.load(Ordering::Relaxed);
        let hit = wait_ready(listener, if caller.wakes_here { 0 } else { budget });
        if !caller.wakes_here {
            pool.budget
                .store(if hit { spin_us } else { budget / 2 }, Ordering::Relaxed);
        }
        let req = recv(listener);
        if let Some(r) = &req {
            caller.called(listener, r.pid);
        }
        drop(caller);
        if pool.parked.load(Ordering::Acquire) > 0 {
            let _pg = pool.park.lock().unwrap();
            pool.cv.notify_one();
        }
        match req {
            Some(r) => crate::syscall::notify::handle(&ctx, listener, &r),
            None => {
                pool.closed.store(true, Ordering::Release);
                pool.cv.notify_all();
                return;
            }
        }
    }
}

impl Pool {
    /// Blocks until the pool has shut down, i.e. no process uses the filter any more.
    ///
    /// The wait is on the listener's `POLLHUP`, which closes the pool too: a thread already
    /// blocked in `RECV` when the last process left the filter is not woken by the hangup on
    /// every kernel (6.8 wakes a receiver only for `EPOLLIN` or `EPOLLERR`), and would hold
    /// the supervisor up for good.  A `poll` for no events wakes for the hangup alone.
    pub fn wait_closed(&self) {
        while !self.closed.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd: self.listener,
                events: 0,
                revents: 0,
            };
            if unsafe { libc::poll(&mut pfd, 1, 200) } > 0 && pfd.revents & libc::POLLHUP != 0 {
                self.closed.store(true, Ordering::Release);
                self.cv.notify_all();
                break;
            }
        }
    }
}

/// Starts the supervisor threads.  They run until the listener closes.
///
/// # Arguments
/// * `listener` - Seccomp listener descriptor received from the first tracee.
/// * `ctx` - Shared supervisor state.
///
/// # Returns
/// The pool, to wait for its shutdown.
pub fn start(listener: i32, ctx: Arc<Ctx>) -> Arc<Pool> {
    let spin_us = ctx.config.spin_us;
    let pool = Arc::new(Pool {
        listener,
        token: Mutex::new(Caller::default()),
        park: Mutex::new(()),
        cv: Condvar::new(),
        parked: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
        budget: AtomicU64::new(spin_us),
    });
    let threads = ctx.config.threads.max(1);
    for i in 0..threads {
        let (pool, ctx) = (pool.clone(), ctx.clone());
        std::thread::Builder::new()
            .name(format!("notify-{i}"))
            .spawn(move || thread_main(listener, pool, ctx, spin_us))
            .expect("spawn supervisor thread");
    }
    pool
}

/// Answers a notification with a plain result or an error.
///
/// # Arguments
/// * `listener` - Listener descriptor.
/// * `id` - Notification id.
/// * `result` - `Ok(value)` becomes the syscall's return value, `Err(errno)` its error.
///
/// # Returns
/// Whether the thread was still waiting for it.
pub fn reply(listener: i32, id: u64, result: Result<i64>) -> bool {
    let resp = match result {
        Ok(v) => SeccompNotifResp {
            id,
            val: v,
            error: 0,
            flags: 0,
        },
        Err(e) => SeccompNotifResp {
            id,
            val: 0,
            error: -e,
            flags: 0,
        },
    };
    unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND as _, &resp as *const _) == 0 }
}

/// Lets the kernel execute the syscall unchanged.
pub fn reply_continue(listener: i32, id: u64) {
    let resp = SeccompNotifResp {
        id,
        val: 0,
        error: 0,
        flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    };
    unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND as _, &resp as *const _) };
}

/// Threads between installing a descriptor in a tracee, which then runs on, and having closed
/// their own.
static HANDING_OVER: AtomicUsize = AtomicUsize::new(0);

/// Held while a descriptor is handed over, until this process has closed its own.
pub struct HandOver(());

impl HandOver {
    /// Begins one.
    pub fn begin() -> HandOver {
        HANDING_OVER.fetch_add(1, Ordering::SeqCst);
        HandOver(())
    }
}

impl Drop for HandOver {
    fn drop(&mut self) {
        HANDING_OVER.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether a file a tracee was given may still be open here.
///
/// The count is taken down when the `close` has returned, by which time the kernel has let go of
/// the file; `/proc/self/fd` loses the descriptor before that.
pub fn hands_over() -> bool {
    HANDING_OVER.load(Ordering::SeqCst) != 0
}

/// Installs `fd` into the tracee and completes the syscall with its number.
///
/// Closes the supervisor's copy of `fd` afterwards.
///
/// # Arguments
/// * `listener` - Listener descriptor.
/// * `id` - Notification id.
/// * `fd` - Supervisor-side descriptor to hand over.
/// * `cloexec` - Set `O_CLOEXEC` on the tracee's copy.
///
/// # Returns
/// The answer where the thread was no longer waiting for it: the descriptor, or the number it has
/// in the tracee already, as before Linux 5.14 installing and telling are separate steps.
pub fn reply_fd(listener: i32, id: u64, fd: i32, cloexec: bool) -> Option<Answer> {
    let _handing_over = HandOver::begin();
    let add = SeccompNotifAddfd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: fd as u32,
        newfd: 0,
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    // The thread is gone from the call: withdrawn before, or while the descriptor was on its way.
    let withdrawn = |e: Errno| e == libc::ENOENT || e == libc::ESRCH;
    let rc = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &add as *const _) };
    if rc < 0 {
        let mut e = errno();
        if e == libc::EINVAL {
            // Kernel older than 5.14: install first, then answer with the number.
            let add2 = SeccompNotifAddfd { flags: 0, ..add };
            let newfd = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &add2 as *const _) };
            if newfd >= 0 {
                let number = Ok(i64::from(newfd));
                let told = reply(listener, id, number);
                unsafe { libc::close(fd) };
                return (!told).then_some(Answer::Value(number));
            }
            e = errno();
        }
        if withdrawn(e) {
            return Some(Answer::Fd(unsafe { OwnedFd::from_raw_fd(fd) }, cloexec));
        }
        // The tracee must never be left waiting: EBADF here means the
        // descriptor cannot be injected (e.g. O_PATH), report it as such.
        reply(
            listener,
            id,
            Err(if e == libc::EBADF { libc::EOPNOTSUPP } else { e }),
        );
    }
    unsafe { libc::close(fd) };
    None
}

/// Installs `fd` into the tracee at descriptor number `newfd`, closing what
/// was there, without answering the notification.
///
/// Used before a `CONTINUE` so the continued syscall finds a different
/// object behind one of its descriptor arguments.  Closes the supervisor's
/// copy of `fd` afterwards.
///
/// # Arguments
/// * `listener` - Listener descriptor.
/// * `id` - Notification id.
/// * `fd` - Supervisor-side descriptor to hand over.
/// * `newfd` - Descriptor number in the tracee to install it at.
/// * `cloexec` - Set `O_CLOEXEC` on the tracee's copy.
///
/// # Errors
/// Errno from the ioctl.
pub fn addfd_at(listener: i32, id: u64, fd: i32, newfd: i32, cloexec: bool) -> Result<()> {
    let add = SeccompNotifAddfd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SETFD,
        srcfd: fd as u32,
        newfd: newfd as u32,
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    let rc = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &add as *const _) };
    let e = errno();
    unsafe { libc::close(fd) };
    if rc < 0 { Err(e) } else { Ok(()) }
}

/// Installs `fd` into the tracee at the lowest free descriptor number,
/// without answering the notification.  Closes the supervisor's copy.
///
/// # Arguments
/// * `listener` - Listener descriptor.
/// * `id` - Notification id.
/// * `fd` - Supervisor-side descriptor to hand over.
/// * `cloexec` - Set `O_CLOEXEC` on the tracee's copy.
///
/// # Returns
/// The descriptor number in the tracee.
///
/// # Errors
/// Errno from the ioctl.
pub fn addfd(listener: i32, id: u64, fd: i32, cloexec: bool) -> Result<i32> {
    let add = SeccompNotifAddfd {
        id,
        flags: 0,
        srcfd: fd as u32,
        newfd: 0,
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    let rc = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &add as *const _) };
    let e = errno();
    unsafe { libc::close(fd) };
    if rc < 0 { Err(e) } else { Ok(rc) }
}

/// Checks that the tracee is still blocked in this notification.
///
/// Call after reading tracee memory and before acting on it.
pub fn still_valid(listener: i32, id: u64) -> bool {
    unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &id as *const _) == 0 }
}
