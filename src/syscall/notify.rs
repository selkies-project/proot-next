//! Handlers for syscalls answered through seccomp user notification.
//!
//! Each handler reads its path arguments out of the tracee, translates them
//! into the guest filesystem view, performs the real syscall in the
//! supervisor, and answers with a value, an error, or an injected
//! descriptor.  The kernel never sees an untranslated guest path for the
//! syscalls routed here.
//!
//! The syscall is made on what the walk resolved, not on a host path string
//! the kernel would walk again: the `*at` form relative to the pinned parent
//! directory with `O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW`, since the walk already
//! followed a final symlink when asked to.  A symlink found at that point was
//! swapped in by the guest after the walk; the handler then walks again, a
//! few times, so the link is resolved inside the guest namespace, and gives
//! up with `ELOOP`.  Syscalls without a `dirfd` form act on the object's
//! `/proc/self/fd/<n>`, which the kernel resolves to the open inode.
//!
//! Every notification is answered exactly once.  After tracee memory has been
//! read and before anything irreversible happens, the notification id is
//! re-validated; a stale id (the tracee died or was interrupted by a signal)
//! is dropped silently.

use crate::abi::{Abi, Variant};
use crate::fs::Fs;
use crate::fs::canon::{
    At, CREATES, Entry, RETRY, Resolved, fd_path, lexical_clean, own_proc_link, readlinkat,
};
use crate::fs::translate::{detranslate_path, guest_cwd, link_target, read_link, translate_within};
use crate::note;
use crate::seccomp::notify::{reply, reply_continue, reply_fd, still_valid};
use crate::state::{Ctx, View};
use crate::sys::{Errno, Result, SeccompNotif, check};
use crate::syscall::nr::*;
use crate::syscall::undelivered::{Answer, Made};
use crate::syscall::{direct, names};
use std::cell::OnceCell;
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::time::Duration;

/// Sentinel errno meaning "the notification is stale, do not answer".
pub(super) const DROPPED: Errno = -1;

/// Walks of one call after a swapped-in symlink was found where the walk
/// had followed none, before the call fails with `ELOOP`.
const RETRIES: u32 = 3;

/// Largest extended attribute value or list we shuttle through.
const XATTR_MAX: usize = 65536;

/// Whether `open(2)` flags may make a file, whose mode argument then counts.
fn creates(flags: i64) -> bool {
    flags & libc::O_CREAT as i64 != 0 || temporary(flags)
}

/// Whether `open(2)` flags make a file without a name.
fn temporary(flags: i64) -> bool {
    flags & libc::O_TMPFILE as i64 == libc::O_TMPFILE as i64
}

/// Whether they make one that could not be written, which the kernel refuses before a look.
fn temporary_for_reading(flags: i64) -> bool {
    temporary(flags) && flags & libc::O_ACCMODE as i64 == libc::O_RDONLY as i64
}

/// Whether `open(2)` flags ask for a file that was not there.
fn exclusive(flags: i64) -> bool {
    let both = (libc::O_CREAT | libc::O_EXCL) as i64;
    flags & both == both
}

/// Whether `open(2)` flags change an existing file, by writing to it or emptying it.
fn writes(flags: i64) -> bool {
    flags & (libc::O_ACCMODE | libc::O_TRUNC) as i64 != 0
}

/// The `AT_*` flags the walk answers.
const AT_FLAGS: i32 = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;

/// `IN_DONT_FOLLOW` for `inotify_add_watch(2)`.
const IN_DONT_FOLLOW: u64 = 0x0200_0000;

/// How a handler wants the notification answered.
pub(crate) enum Outcome {
    /// Plain return value or errno.
    Value(Result<i64>),
    /// Install this supervisor descriptor into the tracee and return its number.
    Fd { fd: i32, cloexec: bool },
    /// Let the kernel run the syscall untouched.
    Continue,
    /// The handler answered the notification itself.
    Replied,
    /// The call is to be served once no other thread of its process has an exec under way.
    Later,
}

/// One notification plus the shared state needed to serve it.
pub(crate) struct Req<'a> {
    pub ctx: &'a Arc<Ctx>,
    pub listener: i32,
    pub id: u64,
    pub pid: u32,
    pub args: [u64; 6],
    /// Syscall number as the tracee issued it, in its own ABI.
    pub raw_nr: i32,
    /// ABI the request came through; 32-bit pointers are already zero-extended.
    /// Whether an exec has waited for its turn, and has it unless one is under way.
    pub waited: bool,
    pub abi: Abi,
    /// How an i386 request differs from the x86_64 number it was mapped to.
    pub variant: Variant,
    /// The caller's view, looked up once per request.
    view: OnceCell<Arc<View>>,
}

impl<'a> Req<'a> {
    pub fn arg(&self, i: usize) -> u64 {
        self.args[i]
    }

    /// The call as the thread made it.
    pub fn call(&self) -> crate::procs::Call {
        (self.raw_nr as i64, self.args)
    }

    /// Notes that `EINTR` is an answer of this call from here on, as it may wait.  Until then the
    /// tracer or the stub makes a call again that a signal ended.
    pub fn taken(&self) {
        self.ctx.procs.taken(self.pid as i32, self.id, self.call());
        self.ctx.mem.taken(self.abi, self.raw_nr as i64, &self.args);
    }

    /// The view the calling process lives in.
    pub fn view(&self) -> &View {
        self.view.get_or_init(|| self.ctx.view(self.pid as i32))
    }

    /// The calling process's filesystem view.
    pub fn fs(&self) -> &Fs {
        &self.view().fs
    }

    fn arg_i64(&self, i: usize) -> i64 {
        self.args[i] as i64
    }

    fn dirfd(&self, i: usize) -> i32 {
        self.args[i] as i32
    }

    /// Thread-group id of the calling thread.
    pub fn tgid(&self) -> i32 {
        self.ctx.tgid(self.pid as i32)
    }

    /// Reads the NUL-terminated path in argument `i`.
    pub fn path(&self, i: usize) -> Result<Vec<u8>> {
        self.ctx.read_string(self.pid, self.arg(i), crate::sys::PATH_MAX)
    }

    /// Translates `path` relative to `dirfd` into the object to act on.
    pub fn translate(&self, dirfd: i32, path: &[u8], deref_final: bool) -> Result<Resolved> {
        self.translate_within(dirfd, path, deref_final, 0)
    }

    /// [`Req::translate`] held to `openat2`'s `RESOLVE_*` limits.
    fn translate_within(&self, dirfd: i32, path: &[u8], deref_final: bool, limits: u64) -> Result<Resolved> {
        let resolved = translate_within(self.fs(), self.pid, dirfd, path, deref_final, limits)?;
        note!(
            self.ctx,
            2,
            "pid {} {} -> {}",
            self.pid,
            String::from_utf8_lossy(path),
            String::from_utf8_lossy(&resolved.host)
        );
        Ok(resolved)
    }

    /// Resolves the entry a call makes, removes or renames.
    ///
    /// # Arguments
    /// * `dirfd` - Base descriptor for a relative path, or `libc::AT_FDCWD`.
    /// * `path` - Path bytes as read from the tracee, without NUL.
    /// * `dots` - What the call answers for a path that ends in `.` and in `..`, which name
    ///   no entry.
    ///
    /// # Errors
    /// As [`Req::translate`], or one of `dots`.
    fn entry(&self, dirfd: i32, path: &[u8], dots: [Errno; 2]) -> Result<Entry> {
        let end = path
            .iter()
            .rposition(|&b| b != b'/')
            .map_or(path.len(), |i| i + 1);
        let refusal = match path[..end].rsplit(|&b| b == b'/').next() {
            Some(b".") => Some(dots[0]),
            Some(b"..") => Some(dots[1]),
            _ => None,
        };
        if let Some(e) = refusal {
            self.translate(dirfd, path, true)?;
            return Err(e);
        }
        Ok(Entry {
            resolved: self.translate(dirfd, &path[..end], false)?,
            slash: end < path.len(),
        })
    }

    /// Translates like [`Req::translate`], except that an empty path names `dirfd` itself,
    /// whatever it is open on, as `AT_EMPTY_PATH` asks; for `AT_FDCWD` it is the tracee's
    /// working directory.
    ///
    /// # Arguments
    /// * `dirfd` - Base descriptor for a relative path, or `libc::AT_FDCWD`.
    /// * `path` - Path bytes as read from the tracee, without NUL.
    /// * `deref_final` - Follow a symlink in the final component.
    ///
    /// # Errors
    /// As [`Req::translate`], or `EBADF` for a descriptor that is not open.
    pub fn translate_or_dirfd(&self, dirfd: i32, path: &[u8], deref_final: bool) -> Result<Resolved> {
        if !path.is_empty() {
            return self.translate(dirfd, path, deref_final);
        }
        if dirfd == libc::AT_FDCWD {
            return self.translate(dirfd, b".", true);
        }
        let host = self.fd_link(dirfd)?;
        Ok(Resolved {
            guest: detranslate_path(self.fs(), &host),
            host,
            at: At::Object(Arc::new(self.open_fd_link(dirfd)?)),
        })
    }

    /// What the `/proc` link of the tracee's descriptor `fd` names.
    fn fd_link(&self, fd: i32) -> Result<Vec<u8>> {
        link_target(format!("/proc/{}/fd/{fd}", self.pid).as_bytes())
            .map(|(host, _)| host)
            .map_err(|e| if e == libc::ENOENT { libc::EBADF } else { e })
    }

    /// Opens the object the tracee's descriptor `fd` is open on, as a path alone.
    fn open_fd_link(&self, fd: i32) -> Result<OwnedFd> {
        let c = cstr(format!("/proc/{}/fd/{fd}", self.pid).as_bytes())?;
        let fd = check(unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) } as i64)?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    /// Re-validates the notification; `Err(DROPPED)` when the tracee is gone.
    pub fn valid(&self) -> Result<()> {
        if still_valid(self.listener, self.id) {
            Ok(())
        } else {
            Err(DROPPED)
        }
    }

    /// Refuses with `EROFS` when the resolved path lies under a read-only binding, or is a
    /// `/proc` descriptor link to an object that does.
    pub fn check_writable(&self, resolved: &Resolved) -> Result<()> {
        match self.fs().binding_for_guest(&resolved.guest) {
            Some(b) if b.read_only => Err(libc::EROFS),
            _ if resolved.is_proc_fd_link() => self.check_link_writable(&resolved.host),
            _ => Ok(()),
        }
    }

    /// [`Req::check_writable`] for something about to be changed: where nothing is there the
    /// answer is its lookup's, as it comes first.
    fn check_changeable(&self, resolved: &Resolved) -> Result<()> {
        self.check_writable(resolved)
            .map_err(|e| resolved.mode_nofollow().err().unwrap_or(e))
    }

    /// [`Req::check_writable`] for a name about to be made: where something has it already the
    /// answer is `EEXIST`, read-only or not.
    pub(super) fn check_creatable(&self, resolved: &Resolved) -> Result<()> {
        self.check_writable(resolved).map_err(|e| {
            if resolved.mode_nofollow().is_ok() {
                libc::EEXIST
            } else {
                e
            }
        })
    }

    /// [`Req::check_writable`] for the object the tracee's descriptor `fd` is open on.
    pub fn check_fd_writable(&self, fd: i32) -> Result<()> {
        if fd == libc::AT_FDCWD {
            return self.check_link_writable(format!("/proc/{}/cwd", self.pid).as_bytes());
        }
        self.check_link_writable(format!("/proc/{}/fd/{fd}", self.pid).as_bytes())
    }

    /// The check on the object a `/proc` descriptor link leads to. One with no path, such as a
    /// pipe or a memfd, is under no binding.
    fn check_link_writable(&self, link: &[u8]) -> Result<()> {
        if !self.fs().bindings.iter().any(|b| b.read_only) {
            return Ok(());
        }
        match read_link(link) {
            Ok(host) if self.fs().read_only_everywhere(&host) => Err(libc::EROFS),
            _ => Ok(()),
        }
    }

    pub fn write(&self, addr: u64, data: &[u8]) -> Result<()> {
        self.ctx.mem.write(self.pid, addr, data)
    }

    pub fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = self.ctx.mem.read(self.pid, addr, &mut buf)?;
        if n != len {
            return Err(libc::EFAULT);
        }
        Ok(buf)
    }
}

/// Serves one notification.  Always answers exactly once, unless the
/// notification turned out to be stale.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `listener` - Listener descriptor to answer on.
/// * `req` - The notification as received.
pub fn handle(ctx: &Arc<Ctx>, listener: i32, req: &SeccompNotif) {
    serve(ctx, listener, req, false);
}

/// As [`handle`]; `waited` is set for an exec that has waited for its turn.
fn serve(ctx: &Arc<Ctx>, listener: i32, req: &SeccompNotif, waited: bool) {
    // A thread's notification comes after its previous call, which what it held was for.
    ctx.procs.called_again(req.pid as i32, Some(req.id));
    if !ctx.procs.admit(req.pid as i32) {
        reply(listener, req.id, Err(libc::ESRCH));
        return;
    }
    let Some(abi) = Abi::from_audit(req.data.arch) else {
        reply(listener, req.id, Err(libc::ENOSYS));
        return;
    };
    let raw_nr = req.data.nr as i64;
    let hello = match abi {
        Abi::X86_64 | Abi::Aarch64 => crate::guest_stub::layout::HELLO64,
        Abi::I386 | Abi::Arm => crate::guest_stub::layout::HELLO32,
    };
    if ctx.trap_mode() && raw_nr == hello && req.data.args[0] == crate::guest_stub::layout::HELLO_MARK {
        direct::hello(ctx, req.pid, req.data.args[1]);
        reply(listener, req.id, Ok(0));
        return;
    }
    if ctx.mem.is_anothers(req.pid, abi, raw_nr, &req.data.args) {
        reply(listener, req.id, Err(crate::guest_stub::layout::NOT_YOURS));
        return;
    }
    let (nr, variant) = if ctx.no_ptrace && abi.socketcall_nr() == Some(raw_nr) {
        (SOCKETCALL, Variant::Same)
    } else {
        match abi.to_canonical(raw_nr) {
            Some(x) => x,
            None => {
                // Not a syscall we serve for this ABI: let the kernel run it.
                reply_continue(listener, req.id);
                return;
            }
        }
    };
    let r = Req {
        ctx,
        listener,
        id: req.id,
        pid: req.pid,
        args: req.data.args,
        raw_nr: req.data.nr,
        abi,
        variant,
        waited,
        view: OnceCell::new(),
    };
    if crate::syscall::WAITING_SYSCALLS.contains(&nr) {
        r.taken();
    }
    let made = (!ctx.signals_wait).then(|| Made::of(&r, nr)).flatten();
    let undelivered = match made
        .as_ref()
        .and_then(|made| ctx.procs.undelivered.begin(req.pid as i32, made))
    {
        Some(kept) => deliver(&r, kept),
        // Withdrawn before it was begun, the call may have been made again and answered already.
        None if made.is_some() && r.valid().is_err() => None,
        None => carry_out(&r, nr, req),
    };
    if let Some(made) = made {
        ctx.procs.undelivered.end(req.pid as i32, made, undelivered);
    }
}

/// Carries a call out and answers it.
///
/// # Arguments
/// * `r` - The notification.
/// * `nr` - Canonical syscall number.
/// * `req` - The notification as received.
///
/// # Returns
/// The answer where the thread was no longer waiting for it.
fn carry_out(r: &Req, nr: i64, req: &SeccompNotif) -> Option<Answer> {
    // A handler that panics answers too: the tracee would wait for good, and the worker be lost.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(r, nr)));
    match outcome.unwrap_or(Err(libc::EIO)) {
        Ok(Outcome::Value(v)) => deliver(r, Answer::Value(v)),
        Ok(Outcome::Fd { fd, cloexec }) => {
            deliver(r, Answer::Fd(unsafe { OwnedFd::from_raw_fd(fd) }, cloexec))
        }
        Ok(Outcome::Continue) => {
            // From here a signal interrupts the kernel's own wait, for a FIFO's other end.
            if matches!(nr, OPEN | CREAT | OPENAT | OPENAT2) {
                r.ctx.mem.taken(r.abi, r.raw_nr as i64, &r.args);
            }
            reply_continue(r.listener, r.id);
            None
        }
        Ok(Outcome::Replied) | Err(DROPPED) => None,
        Ok(Outcome::Later) => match serve_later(r, *req) {
            Ok(()) => None,
            Err(e) => deliver(r, Answer::Value(Err(e))),
        },
        Err(e) => {
            note!(
                r.ctx,
                2,
                "pid {} {}: {}",
                r.pid,
                name(nr),
                crate::sys::strerror(e)
            );
            deliver(r, Answer::Value(Err(e)))
        }
    }
}

/// Puts an exec in the queue of its process, to be served anew when it is its turn, which one thread
/// of its own sees to: a few that wait would otherwise hold every worker, and the call that ends the
/// wait with them.
///
/// # Errors
/// `EAGAIN` where no thread can be started.
fn serve_later(r: &Req, req: SeccompNotif) -> Result<()> {
    let (ctx, listener, tgid) = (r.ctx.clone(), r.listener, r.tgid());
    let mut queues = r.ctx.procs.exec_queues.lock().unwrap();
    if let Some(queue) = queues.get_mut(&tgid) {
        if r.waited {
            queue.push_front(req);
        } else {
            queue.push_back(req);
        }
        return Ok(());
    }
    let started = std::thread::Builder::new()
        .name("exec".into())
        .spawn(move || serve_queue(&ctx, listener, tgid));
    started.map_err(|_| libc::EAGAIN)?;
    queues.insert(tgid, VecDeque::from([req]));
    Ok(())
}

/// Serves the execs that wait in process `tgid`, the oldest first, until none is left.
fn serve_queue(ctx: &Arc<Ctx>, listener: i32, tgid: i32) {
    loop {
        let mut queues = ctx.procs.exec_queues.lock().unwrap();
        let Some(req) = queues.get_mut(&tgid).and_then(VecDeque::pop_front) else {
            queues.remove(&tgid);
            return;
        };
        drop(queues);
        while still_valid(listener, req.id) && direct::exec_under_way(ctx, tgid, req.pid as i32) {
            std::thread::sleep(Duration::from_micros(250));
        }
        if still_valid(listener, req.id) {
            serve(ctx, listener, &req, true);
        }
    }
}

/// Answers a call; returns the answer where the thread was no longer waiting for it.
fn deliver(r: &Req, answer: Answer) -> Option<Answer> {
    match answer {
        Answer::Value(v) => (!reply(r.listener, r.id, v)).then_some(Answer::Value(v)),
        Answer::Fd(fd, cloexec) => reply_fd(r.listener, r.id, fd.into_raw_fd(), cloexec),
    }
}

/// Routes a syscall number to its handler.
fn dispatch(r: &Req, nr: i64) -> Result<Outcome> {
    if let Some(o) = direct::shim_passthrough(r, nr) {
        return Ok(o);
    }
    if r.ctx.no_ptrace {
        if nr == SOCKETCALL {
            return direct::do_socketcall(r);
        }
        if let Some(o) = direct::dispatch(r, nr) {
            return o;
        }
    }
    match nr {
        OPEN => do_open(
            r,
            libc::AT_FDCWD,
            &r.path(0)?,
            r.arg(0),
            r.arg_i64(1),
            r.arg_i64(2),
        ),
        CREAT => {
            let flags = (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as i64;
            do_open(r, libc::AT_FDCWD, &r.path(0)?, r.arg(0), flags, r.arg_i64(1))
        }
        OPENAT => do_open(r, r.dirfd(0), &r.path(1)?, r.arg(1), r.arg_i64(2), r.arg_i64(3)),
        OPENAT2 => do_openat2(r),
        STAT => do_stat(r, libc::AT_FDCWD, &r.path(0)?, r.arg(1), 0),
        LSTAT => do_stat(
            r,
            libc::AT_FDCWD,
            &r.path(0)?,
            r.arg(1),
            libc::AT_SYMLINK_NOFOLLOW as i64,
        ),
        NEWFSTATAT => do_stat(r, r.dirfd(0), &r.path(1)?, r.arg(2), r.arg_i64(3)),
        STATX => do_statx(r),
        STATFS => do_statfs(r),
        ACCESS => do_access(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1), 0),
        FACCESSAT => do_access(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2), 0),
        FACCESSAT2 => do_access(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2), r.arg_i64(3)),
        READLINK => do_readlink(r, libc::AT_FDCWD, &r.path(0)?, r.arg(1), r.arg(2) as usize),
        READLINKAT => do_readlink(r, r.dirfd(0), &r.path(1)?, r.arg(2), r.arg(3) as usize),
        GETCWD => do_getcwd(r),
        UNAME => do_uname(r),
        FCHOWN if r.view().fake_root => do_fchown(r),
        FCHMOD | FCHOWN | FSETXATTR | FREMOVEXATTR => {
            r.check_fd_writable(r.arg(0) as i32)?;
            Ok(Outcome::Continue)
        }
        // -0: the tracee is root as far as it can tell, with a virtual identity it can drop.
        // A nested view without -0 inside a launch with it is left to the kernel.
        GETUID | GETGID | GETEUID | GETEGID | GETRESUID | GETRESGID | SETUID | SETGID | SETREUID
        | SETREGID | SETRESUID | SETRESGID | SETFSUID | SETFSGID | SETGROUPS | GETGROUPS | CAPSET
            if !r.view().fake_root =>
        {
            Ok(Outcome::Continue)
        }
        GETUID | GETGID | GETEUID | GETEGID | GETRESUID | GETRESGID | SETUID | SETGID | SETREUID
        | SETREGID | SETRESUID | SETRESGID | SETFSUID | SETFSGID => do_identity(r, nr),
        SETGROUPS => do_setgroups(r),
        GETGROUPS => do_getgroups(r),
        CAPSET => Ok(Outcome::Value(Ok(0))),
        MKDIR => do_mkdir(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1)),
        MKDIRAT => do_mkdir(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2)),
        RMDIR => do_unlink(r, libc::AT_FDCWD, &r.path(0)?, libc::AT_REMOVEDIR as i64),
        UNLINK => do_unlink(r, libc::AT_FDCWD, &r.path(0)?, 0),
        UNLINKAT => do_unlink(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2)),
        RENAME => do_rename(r, libc::AT_FDCWD, &r.path(0)?, libc::AT_FDCWD, &r.path(1)?, 0),
        RENAMEAT => do_rename(r, r.dirfd(0), &r.path(1)?, r.dirfd(2), &r.path(3)?, 0),
        RENAMEAT2 => do_rename(r, r.dirfd(0), &r.path(1)?, r.dirfd(2), &r.path(3)?, r.arg_i64(4)),
        LINK => do_link(r, libc::AT_FDCWD, &r.path(0)?, libc::AT_FDCWD, &r.path(1)?, 0),
        LINKAT => do_link(r, r.dirfd(0), &r.path(1)?, r.dirfd(2), &r.path(3)?, r.arg_i64(4)),
        SYMLINK => do_symlink(r, &r.path(0)?, libc::AT_FDCWD, &r.path(1)?),
        SYMLINKAT => do_symlink(r, &r.path(0)?, r.dirfd(1), &r.path(2)?),
        CHMOD => do_chmod(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1), 0),
        FCHMODAT => do_chmod(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2), 0),
        FCHMODAT2 => do_chmod(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2), r.arg_i64(3)),
        CHOWN => do_chown(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1), r.arg_i64(2), 0),
        LCHOWN => {
            let flags = libc::AT_SYMLINK_NOFOLLOW as i64;
            do_chown(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1), r.arg_i64(2), flags)
        }
        FCHOWNAT => do_chown(
            r,
            r.dirfd(0),
            &r.path(1)?,
            r.arg_i64(2),
            r.arg_i64(3),
            r.arg_i64(4),
        ),
        TRUNCATE => do_truncate(r),
        MKNOD => do_mknod(r, libc::AT_FDCWD, &r.path(0)?, r.arg_i64(1), r.arg_i64(2)),
        MKNODAT => do_mknod(r, r.dirfd(0), &r.path(1)?, r.arg_i64(2), r.arg_i64(3)),
        UTIME => do_utime(r),
        UTIMES => do_utimes(r, libc::AT_FDCWD, 0, 1),
        FUTIMESAT => do_utimes(r, r.dirfd(0), 1, 2),
        UTIMENSAT => do_utimensat(r),
        SETXATTR | LSETXATTR => do_setxattr(r, nr == LSETXATTR),
        GETXATTR | LGETXATTR => do_getxattr(r, nr == LGETXATTR),
        LISTXATTR | LLISTXATTR => do_listxattr(r, nr == LLISTXATTR),
        REMOVEXATTR | LREMOVEXATTR => do_removexattr(r, nr == LREMOVEXATTR),
        INOTIFY_ADD_WATCH => do_inotify_add_watch(r),
        CLONE3 => direct::do_clone(r, CLONE3),
        PRCTL => do_prctl(r),
        GETSOCKNAME => do_getsockname(r),
        UMASK => {
            r.ctx.procs.umask_changes(r.pid as i32);
            Ok(Outcome::Continue)
        }
        NAME_TO_HANDLE_AT => Ok(Outcome::Value(Err(libc::EOPNOTSUPP))),
        _ => Ok(Outcome::Continue),
    }
}

// ---- helpers ---------------------------------------------------------------

/// Builds a C string from path bytes.
fn cstr(path: &[u8]) -> Result<CString> {
    CString::new(path.to_vec()).map_err(|_| libc::EINVAL)
}

/// Classifies a guest path as a `/proc/<pid>/...` magic link.
///
/// # Returns
/// `Some((pid, true))` for an `exe` link, `Some((pid, false))` for `cwd`,
/// `root`, `fd/N` or `map_files/X`, `None` for anything else.
fn proc_magic_link(guest: &[u8]) -> Option<(i32, bool)> {
    let rest = guest.strip_prefix(b"/proc/")?;
    let mut parts = rest.split(|&c| c == b'/');
    let pid: i32 = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    let mut tail: Vec<&[u8]> = parts.collect();
    if tail.len() >= 3 && tail[0] == b"task" {
        tail.drain(0..2);
    }
    match tail.as_slice() {
        [b"exe"] => Some((pid, true)),
        [b"cwd"] | [b"root"] => Some((pid, false)),
        [b"fd", _] | [b"map_files", _] => Some((pid, false)),
        _ => None,
    }
}

/// Runs a handler again while it reports a swapped-in symlink ([`RETRY`]).
fn retrying<T>(mut f: impl FnMut() -> Result<T>) -> Result<T> {
    for _ in 0..RETRIES {
        match f() {
            Err(RETRY) => continue,
            r => return r,
        }
    }
    Err(libc::ELOOP)
}

/// Bits of `flags` an `*at` syscall takes besides the ones the walk answered, unknown ones
/// included, which the kernel refuses.
fn other_flags(flags: i64, answered: i32) -> i64 {
    flags as i32 as i64 & !(answered as i64)
}

/// The errno of a lookup that failed, or `EINVAL` for `flags` the kernel refuses before it looks
/// anything up.  What is found is left to the kernel, which may know more flags than `known`.
fn flags_first<T>(looked: Result<T>, flags: i64, known: i32) -> Result<T> {
    looked.map_err(|e| {
        if other_flags(flags, known) == 0 {
            e
        } else {
            libc::EINVAL
        }
    })
}

/// Reads all of an open descriptor without taking ownership of it.
fn read_all(fd: i32) -> Result<Vec<u8>> {
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let mut out = Vec::new();
    (&*file)
        .read_to_end(&mut out)
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    Ok(out)
}

/// The `AT_SYMLINK_NOFOLLOW` bit to pass for an act on a resolved path.
fn nofollow_flag(nofollow: bool) -> i64 {
    if nofollow {
        libc::AT_SYMLINK_NOFOLLOW as i64
    } else {
        0
    }
}

/// Reads a `struct timeval[2]` from the tracee and converts it to 64-bit timespecs.
///
/// An i386 caller (`Variant::Time32`) supplies 32-bit seconds and microseconds.
fn timevals_to_timespecs(r: &Req, addr: u64) -> Result<Option<[u8; 32]>> {
    if addr == 0 {
        return Ok(None);
    }
    let (word, read_word): (usize, fn(&[u8]) -> i64) = match r.variant {
        Variant::Time32 => (4, |b| i32::from_ne_bytes(b.try_into().unwrap()) as i64),
        _ => (8, |b| i64::from_ne_bytes(b.try_into().unwrap())),
    };
    let tv = r.read(addr, 4 * word)?;
    let mut ts = [0u8; 32];
    for i in 0..2 {
        let sec = read_word(&tv[i * 2 * word..i * 2 * word + word]);
        let usec = read_word(&tv[i * 2 * word + word..i * 2 * word + 2 * word]);
        ts[i * 16..i * 16 + 8].copy_from_slice(&sec.to_ne_bytes());
        ts[i * 16 + 8..i * 16 + 16].copy_from_slice(&(usec * 1000).to_ne_bytes());
    }
    Ok(Some(ts))
}

/// Reads a `struct timespec[2]` from the tracee, widening 32-bit fields for i386 `utimensat`.
///
/// `UTIME_NOW`/`UTIME_OMIT` are positive values below 2^30 and survive the widening.
fn timespecs_from_tracee(r: &Req, addr: u64) -> Result<Option<[u8; 32]>> {
    if addr == 0 {
        return Ok(None);
    }
    if r.variant != Variant::Timespec32 {
        return Ok(Some(r.read(addr, 32)?.try_into().map_err(|_| libc::EFAULT)?));
    }
    let raw = r.read(addr, 16)?;
    let mut ts = [0u8; 32];
    for i in 0..4 {
        let v = i32::from_ne_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) as i64;
        ts[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
    }
    Ok(Some(ts))
}

/// Runs `utimensat(2)` on a resolved path with an optional timespec pair.
fn host_utimensat(r: &Req, resolved: &Resolved, times: Option<&[u8; 32]>, flags: i64) -> Result<i64> {
    r.check_changeable(resolved)?;
    let (dfd, c, nofollow) = resolved.at(!follow(flags))?;
    let flags = other_flags(flags, libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH) | nofollow_flag(nofollow);
    let tp = times.map(|t| t.as_ptr()).unwrap_or(std::ptr::null());
    check(unsafe { libc::syscall(libc::SYS_utimensat, dfd, c.as_ptr(), tp, flags) })
}

/// `O_NOFOLLOW` when the host open must not follow a final symlink.
///
/// The tracee's own `O_NOFOLLOW` is dropped first: a mount point is opened
/// through its pinned descriptor's `/proc/self/fd` link, which the flag
/// would refuse with `ELOOP` (libpulse opens `PULSE_RUNTIME_PATH` that way
/// before connecting).
///
/// # Arguments
/// * `nofollow` - What [`Resolved::at`] reported for the path.
///
/// # Returns
/// `O_NOFOLLOW` or `0`.
fn nofollow_open_flag(nofollow: bool) -> i64 {
    if nofollow { libc::O_NOFOLLOW as i64 } else { 0 }
}

/// Deref policy derived from `AT_SYMLINK_NOFOLLOW`.
fn follow(flags: i64) -> bool {
    flags & libc::AT_SYMLINK_NOFOLLOW as i64 == 0
}

/// Whether a path argument is empty with `AT_EMPTY_PATH`, i.e. targets the fd itself.
fn targets_fd(path: &[u8], flags: i64) -> bool {
    path.is_empty() && flags & libc::AT_EMPTY_PATH as i64 != 0
}

// ---- open family -----------------------------------------------------------

/// An open of a resolved path as the supervisor is to make it, or its answer.
enum Opening {
    /// Open with these flags.
    Here(i64),
    /// The call is answered.
    Answered(Outcome),
}

/// Whether the open of a device may wait, as that of a serial line without a carrier does: all but
/// the memory devices, `/dev/tty` and its like, and pseudoterminals.
///
/// # Arguments
/// * `path` - The device's host path.
fn may_wait(path: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let device = std::fs::metadata(std::ffi::OsStr::from_bytes(path)).map(|m| libc::major(m.rdev()));
    !matches!(device, Ok(1 | 5 | 136..=143))
}

/// What is decided of an open before it is made: who opens the object, and whether the view
/// lets it be opened that way.
///
/// A device is opened by the tracee itself where the kernel takes its path as it is: a
/// terminal becomes the controlling one of the process that opens it, `/dev/tty` is the
/// opener's own, and a serial line may wait for its carrier.  So is a FIFO that waits for
/// its other end; where the tracee cannot, a thread of its own waits for it, and never a worker.
///
/// # Arguments
/// * `r` - The notification.
/// * `resolved` - What is opened.
/// * `path` - The path as the tracee passed it.
/// * `path_addr` - Where that string lives in the tracee; `None` for an open whose path may
///   not be replaced.
/// * `flags` - Host-form open flags.
/// * `deref` - Whether a final symlink is followed.
///
/// # Errors
/// `EROFS` for a write beneath a read-only binding, or what the kernel says before that, and the
/// errno of reaching a FIFO.
fn prepare_open(
    r: &Req,
    resolved: &Resolved,
    path: &[u8],
    path_addr: Option<u64>,
    flags: i64,
    deref: bool,
) -> Result<Opening> {
    // A descriptor's `/proc` link is opened as what the descriptor is open on.
    let looked = if deref && resolved.is_proc_fd_link() {
        resolved.object(true).map(|(_, mode)| mode)
    } else {
        resolved.mode_nofollow()
    };
    let kind = looked.map(|m| m & libc::S_IFMT);
    match kind {
        Ok(libc::S_IFCHR | libc::S_IFBLK) => {
            if path_addr.is_some() && resolved.host == path {
                if may_wait(path) {
                    r.taken();
                }
                return Ok(Opening::Answered(Outcome::Continue));
            }
            return Ok(Opening::Here(flags));
        }
        Ok(libc::S_IFIFO) => {
            // It is not to be there: the kernel says so before it waits.
            if exclusive(flags) {
                return Ok(Opening::Here(flags));
            }
            // Opened for both, a FIFO waits for no one.
            if flags & libc::O_NONBLOCK as i64 != 0 || flags & libc::O_ACCMODE as i64 == libc::O_RDWR as i64 {
                return Ok(Opening::Here(flags & !(libc::O_CREAT as i64)));
            }
            if let Some(addr) = path_addr {
                if resolved.host == path {
                    r.taken();
                    return Ok(Opening::Answered(Outcome::Continue));
                }
                if r.ctx.trap_mode()
                    && let Ok(outcome) = direct::open_fifo_in_tracee(r, addr, &resolved.host)
                {
                    return Ok(Opening::Answered(outcome));
                }
            }
            return direct::open_fifo_waiting(r, resolved, flags as i32).map(Opening::Answered);
        }
        _ => {}
    }
    if !writes(flags) && !creates(flags) {
        return Ok(Opening::Here(flags));
    }
    let Err(refusal) = r.check_writable(resolved) else {
        return Ok(Opening::Here(flags));
    };
    // The kernel sees the name, and what it names, before the mount.
    Err(match kind {
        Err(missing) if flags & libc::O_CREAT as i64 == 0 => missing,
        Err(_) => refusal,
        Ok(_) if exclusive(flags) => libc::EEXIST,
        // What exists may be opened for reading, whether or not it was to be made.
        Ok(_) if !writes(flags) => return Ok(Opening::Here(flags & !(libc::O_CREAT as i64))),
        Ok(libc::S_IFLNK) => libc::ELOOP,
        Ok(libc::S_IFDIR) if !temporary(flags) => libc::EISDIR,
        Ok(kind) if kind != libc::S_IFDIR && flags & libc::O_DIRECTORY as i64 != 0 => libc::ENOTDIR,
        Ok(_) => refusal,
    })
}

/// Refuses with `EISDIR` an open that would make a file and has a slash after its name.
fn refuse_directory_name(r: &Req, dirfd: i32, path: &[u8], flags: i64) -> Result<()> {
    if flags & libc::O_CREAT as i64 == 0 || !path.ends_with(b"/") {
        return Ok(());
    }
    let dots = if exclusive(flags) {
        libc::EEXIST
    } else {
        libc::EISDIR
    };
    r.entry(dirfd, path, [dots; 2])?;
    Err(libc::EISDIR)
}

/// What an open's flags add to the limits of its lookup.
fn creating(flags: i64) -> u64 {
    if flags & libc::O_CREAT as i64 != 0 {
        CREATES
    } else {
        0
    }
}

/// `open`/`creat`/`openat`: open in the supervisor and inject the descriptor.
///
/// `path_addr` is where the path string lives in the tracee, for the
/// in-place rewrite an `O_PATH` open needs without ptrace.
fn do_open(r: &Req, dirfd: i32, path: &[u8], path_addr: u64, flags: i64, mode: i64) -> Result<Outcome> {
    let flags = r.abi.open_flags_to_host(flags);
    if flags & libc::O_PATH as i64 != 0 && r.ctx.no_ptrace {
        return direct::do_open_path(r, dirfd, path, path_addr, flags);
    }
    if temporary_for_reading(flags) {
        return Err(libc::EINVAL);
    }
    refuse_directory_name(r, dirfd, path, flags)?;
    let deref = flags & libc::O_NOFOLLOW as i64 == 0 && !exclusive(flags);
    let cloexec = flags & libc::O_CLOEXEC as i64 != 0;
    retrying(|| {
        let resolved = r.translate_within(dirfd, path, deref, creating(flags))?;
        r.valid()?;
        let flags = match prepare_open(r, &resolved, path, Some(path_addr), flags, deref)? {
            Opening::Here(flags) => flags,
            Opening::Answered(outcome) => return Ok(outcome),
        };
        let (dfd, c, nofollow) = resolved.at(!deref)?;
        // A terminal the supervisor opens is never to become its own controlling one.
        let host_flags = (flags & !(libc::O_NOFOLLOW as i64))
            | (libc::O_CLOEXEC | libc::O_NOCTTY) as i64
            | nofollow_open_flag(nofollow);
        let mode = if creates(flags) {
            created_mode(r, dfd, &c, flags, mode)
        } else {
            0
        };
        let fd = match check(unsafe { libc::syscall(libc::SYS_openat, dfd, c.as_ptr(), host_flags, mode) }) {
            // A symlink where the walk followed none: swapped in since.
            Err(libc::ELOOP) if deref && resolved.pinned() => return Err(RETRY),
            rc => rc? as i32,
        };
        refuse_own_mem(r, &resolved.host, fd)?;
        if !writes(flags) {
            match fake_proc_file(r, &resolved.host, fd) {
                Ok(Some(fake)) => {
                    unsafe { libc::close(fd) };
                    return Ok(Outcome::Fd { fd: fake, cloexec });
                }
                Ok(None) => {}
                Err(e) => {
                    unsafe { libc::close(fd) };
                    return Err(e);
                }
            }
        }
        Ok(Outcome::Fd { fd, cloexec })
    })
}

/// Closes and refuses an opened `/proc/<pid>/mem` of the supervisor itself where the kernel
/// refuses it to a tracee.
///
/// The supervisor opens on a tracee's behalf, and the kernel lets a process open its own memory
/// whatever it lets others: a tracee gets what it would get opening the file itself.  The object
/// opened is what is checked, so a binding, a symlink or a reopened descriptor that reaches it is
/// refused as well.  Only a path ending in `mem` or naming a `/proc` descriptor is looked at.
///
/// # Arguments
/// * `r` - The notification.
/// * `host` - Host path that was opened.
/// * `fd` - The open descriptor, closed when refused.
///
/// # Errors
/// The kernel's answer to a tracee, `EACCES` under Yama, for the supervisor's own memory.
pub(super) fn refuse_own_mem(r: &Req, host: &[u8], fd: i32) -> Result<()> {
    let Err(e) = r.ctx.own_mem else {
        return Ok(());
    };
    if !host.ends_with(b"/mem") && !(host.starts_with(b"/proc/") && host.windows(4).any(|w| w == b"/fd/")) {
        return Ok(());
    }
    let Ok(opened) = read_link(format!("/proc/self/fd/{fd}").as_bytes()) else {
        return Ok(());
    };
    let Some(rest) = opened
        .strip_prefix(b"/proc/")
        .and_then(|p| p.strip_suffix(b"/mem"))
    else {
        return Ok(());
    };
    let id = match rest.split(|&c| c == b'/').collect::<Vec<_>>().as_slice() {
        [id] | [_, b"task", id] => std::str::from_utf8(id).ok().and_then(|s| s.parse::<u32>().ok()),
        _ => None,
    };
    let ours = id.is_some_and(|id| {
        id == std::process::id() || std::path::Path::new(&format!("/proc/self/task/{id}")).exists()
    });
    if !ours {
        return Ok(());
    }
    unsafe { libc::close(fd) };
    Err(e)
}

/// Serves an opened `/proc/<pid>/status` or `cmdline` from a rewritten copy.
///
/// # Arguments
/// * `host` - Host path of the opened file, which tells which it is.
/// * `fd` - The open descriptor, read and left at its start when no copy is made.
///
/// # Returns
/// A descriptor on the copy, or `None` when the file is neither or needs no rewrite.
fn fake_proc_file(r: &Req, host: &[u8], fd: i32) -> Result<Option<i32>> {
    let Some(rest) = host.strip_prefix(b"/proc/") else {
        return Ok(None);
    };
    let (rest, status) = match (rest.strip_suffix(b"/status"), rest.strip_suffix(b"/cmdline")) {
        (Some(p), _) => (p, true),
        (_, Some(p)) => (p, false),
        _ => return Ok(None),
    };
    let is_num = |b: &[u8]| !b.is_empty() && b.iter().all(|c| c.is_ascii_digit());
    let ok = match rest.splitn(3, |&c| c == b'/').collect::<Vec<_>>().as_slice() {
        [pid] => is_num(pid),
        [pid, b"task", tid] => is_num(pid) && is_num(tid),
        _ => false,
    };
    if !ok {
        return Ok(None);
    }
    let text = read_all(fd)?;
    let fake = if status {
        Some(fake_proc_status(&text, fake_ids_for_status(r, host))?)
    } else {
        fake_proc_cmdline(r.ctx, rest, &text)?
    };
    if fake.is_none() {
        unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    }
    Ok(fake)
}

/// Serves `/proc/<pid>/status` with our own pid hidden from `TracerPid` and,
/// under `-0`, root in the `Uid`/`Gid` lines.
///
/// Programs read that field to decide whether a debugger is attached and may
/// change behaviour or trap when it is.  A transparent supervisor must not
/// show up there, so the file is copied into a memfd with the field zeroed.
///
/// # Arguments
/// * `text` - The file as the kernel gives it.
/// * `fake_root` - The virtual identity to show, under `-0`.
///
/// # Returns
/// A descriptor on the rewritten copy.
fn fake_proc_status(text: &[u8], fake_root: Option<crate::procs::Ids>) -> Result<i32> {
    let me = format!("TracerPid:\t{}\n", std::process::id()).into_bytes();
    let mut out = Vec::with_capacity(text.len());
    for line in text.split_inclusive(|&c| c == b'\n') {
        if line == me.as_slice() {
            out.extend_from_slice(b"TracerPid:\t0\n");
        } else if let Some(ids) = fake_root
            && (line.starts_with(b"Uid:") || line.starts_with(b"Gid:"))
        {
            let (a, b, c, d) = if line.starts_with(b"Uid:") {
                (ids.ruid, ids.euid, ids.suid, ids.fsuid)
            } else {
                (ids.rgid, ids.egid, ids.sgid, ids.fsgid)
            };
            out.extend_from_slice(&line[..4]);
            out.extend_from_slice(format!("\t{a}\t{b}\t{c}\t{d}\n").as_bytes());
        } else {
            out.extend_from_slice(line);
        }
    }
    readonly_memfd("proc-status", &out)
}

/// Serves `/proc/<pid>/cmdline` as the process was started, without the
/// loader the exec was retargeted at.
///
/// The kernel's file names the dynamic loader's alias, `--argv0`, the name
/// and the program before the real arguments, or the shim loader's alias,
/// the program and its `AT_EXECFN` before the whole argv; `ps`, `pgrep -f`
/// and programs reading their own command line expect the argv the tracee
/// passed.  A process in
/// the no-ptrace trampoline, or one that rewrote its own argv, is left as is.
///
/// In the guest-stub restricted mode no loader is exec'd, so the kernel's
/// file is the vector the program was exec'd with, which is right but for a
/// `#!` script: there the interpreter, its argument and the script recorded
/// at the exec take the place of `argv[0]`, as the kernel would show them.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `rest` - The `<pid>` or `<pid>/task/<tid>` of the path.
/// * `text` - The file as the kernel gives it.
///
/// # Returns
/// A descriptor on the rewritten copy, or `None` when the file carries no
/// loader prefix.
///
/// # Errors
/// An errno when the copy cannot be made.
fn fake_proc_cmdline(ctx: &Ctx, rest: &[u8], text: &[u8]) -> Result<Option<i32>> {
    let args: Vec<&[u8]> = text.split(|&c| c == 0).collect();
    if ctx.trap_mode() {
        let pid: i32 = std::str::from_utf8(rest.split(|&c| c == b'/').next().unwrap_or_default())
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        let Some(prefix) = ctx
            .procs
            .named(pid)
            .and_then(|t| t.cmdline_prefix)
            .filter(|_| !text.is_empty())
        else {
            return Ok(None);
        };
        let out: Vec<u8> = prefix
            .iter()
            .map(|a| a.as_slice())
            .chain(args.iter().skip(1).copied())
            .collect::<Vec<_>>()
            .join(&0u8);
        return Ok(Some(readonly_memfd("proc-cmdline", &out)?));
    }
    let alias_dir = crate::exec::alias_dir();
    let in_alias = args
        .first()
        .is_some_and(|a| crate::fs::binding::is_prefix(alias_dir.as_os_str().as_bytes(), a));
    if !in_alias {
        return Ok(None);
    }
    let tail: Vec<&[u8]> = match args.as_slice() {
        [alias, ..] if crate::exec::is_loader_alias(alias) => {
            let Some(rest) = args.get(crate::exec::LOADER_ARGS..) else {
                return Ok(None);
            };
            rest.to_vec()
        }
        [_, b"--argv0", argv0, _, rest @ ..] => std::iter::once(*argv0).chain(rest.iter().copied()).collect(),
        [_, prog, rest @ ..] => std::iter::once(*prog).chain(rest.iter().copied()).collect(),
        _ => return Ok(None),
    };
    let out: Vec<u8> = tail.join(&0u8);
    Ok(Some(readonly_memfd("proc-cmdline", &out)?))
}

/// A read-only descriptor on a memfd holding `content`.
///
/// The caller asked for a read-only file and a memfd is read-write, so the
/// writable descriptor is re-opened read-only through `/proc/self/fd` and
/// dropped, which keeps `F_GETFL` truthful.
///
/// # Arguments
/// * `name` - Name of the memfd, for diagnostics.
/// * `content` - Bytes the file holds.
fn readonly_memfd(name: &str, content: &[u8]) -> Result<i32> {
    let name = CString::new(name).unwrap();
    let fd =
        check(unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) })? as i32;
    let mut off = 0;
    while off < content.len() {
        let n = unsafe { libc::write(fd, content[off..].as_ptr() as *const _, content.len() - off) };
        if n <= 0 {
            unsafe { libc::close(fd) };
            return Err(crate::sys::errno());
        }
        off += n as usize;
    }
    let link = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
    let ro = unsafe { libc::open(link.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    unsafe { libc::close(fd) };
    if ro < 0 {
        return Err(crate::sys::errno());
    }
    Ok(ro)
}

/// The mode a file created in `parent` gets of the `mode` the tracee asked for: without its
/// umask's bits, except in a directory with a default access control list, which stands in
/// for the umask.
///
/// # Arguments
/// * `r` - The notification.
/// * `parent` - Descriptor of the directory `name` is in, or `AT_FDCWD`.
/// * `name` - What is made, or the directory a file of `O_TMPFILE` is made in.
/// * `flags` - Those of an `open`, else 0.
/// * `mode` - The mode argument.
fn created_mode(r: &Req, parent: i32, name: &CStr, flags: i64, mode: i64) -> i64 {
    let mask = r.ctx.procs.umask(r.pid as i32) as i64;
    if mode & mask & 0o777 == 0 {
        return mode;
    }
    let mut dir = format!("/proc/self/fd/{parent}").into_bytes();
    if temporary(flags) {
        dir.push(b'/');
        dir.extend_from_slice(name.to_bytes());
        // A mount point, or a path of the host's, is named from the root.
        if parent < 0 {
            dir = name.to_bytes().to_vec();
        }
    } else if parent < 0 {
        return mode & !mask;
    }
    let dir = CString::new(dir).unwrap();
    let acl = c"system.posix_acl_default";
    let has_acl = unsafe { libc::getxattr(dir.as_ptr(), acl.as_ptr(), std::ptr::null_mut(), 0) } > 0;
    if has_acl { mode } else { mode & !mask }
}

/// Reads the `struct open_how` of an `openat2`, a size the kernel takes.
///
/// # Returns
/// Its flags, mode and `RESOLVE_*` bits.
///
/// # Errors
/// `EINVAL` for one shorter than the first version, `E2BIG` for one with more in it than
/// this version knows.
fn open_how(r: &Req) -> Result<[u64; 3]> {
    const VERSION_0: usize = 24;
    let size = r.arg(3) as usize;
    if size < VERSION_0 {
        return Err(libc::EINVAL);
    }
    if size > 4096 {
        return Err(libc::E2BIG);
    }
    let raw = r.read(r.arg(2), size)?;
    if raw[VERSION_0..].iter().any(|&b| b != 0) {
        return Err(libc::E2BIG);
    }
    Ok([0, 8, 16].map(|i| u64::from_ne_bytes(raw[i..i + 8].try_into().unwrap())))
}

/// `openat2`: like `openat` with a `struct open_how`.
///
/// What `RESOLVE_*` holds the lookup to is held to by the walk, in the guest's own
/// namespace; the supervisor's open is left the mount crossing, and bits the kernel is to
/// refuse.
fn do_openat2(r: &Req) -> Result<Outcome> {
    const SCOPED: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_IN_ROOT;
    const WALKED: u64 = SCOPED | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    let path = r.path(1)?;
    let [flags, mode, resolve] = open_how(r)?;
    let unknown = flags & !0xffff_ffff;
    let mut flags = r.abi.open_flags_to_host((flags & 0xffff_ffff) as i64);
    let limits = WALKED | libc::RESOLVE_NO_XDEV | libc::RESOLVE_CACHED;
    let permissions = if creates(flags) { 0o7777 } else { 0 };
    if resolve & SCOPED == SCOPED
        || resolve & !limits != 0
        || unknown != 0
        || mode & !permissions != 0
        || temporary_for_reading(flags)
    {
        return Err(libc::EINVAL);
    }
    // Asks for an answer from the kernel's cache alone, which it may always decline.
    if resolve & libc::RESOLVE_CACHED != 0 {
        return Err(libc::EAGAIN);
    }
    let mut stands_in = false;
    if flags & libc::O_PATH as i64 != 0 {
        // An O_PATH descriptor cannot be injected; ENOSYS makes callers fall
        // back to openat(2), which the filter routes to the ptrace tier. A
        // restricted lookup has no openat(2) to fall back to, so a directory
        // is opened for reading instead, which names what is below it as well.
        if resolve == 0 || flags & libc::O_DIRECTORY as i64 == 0 {
            return Err(libc::ENOSYS);
        }
        stands_in = true;
        flags &= !(libc::O_PATH as i64);
    }
    refuse_directory_name(r, r.dirfd(0), &path, flags)?;
    let deref = flags & libc::O_NOFOLLOW as i64 == 0 && !exclusive(flags);
    // A lookup the caller restricted keeps its own path, which an alias would take outside it.
    let path_addr = (resolve == 0 && !stands_in).then(|| r.arg(1));
    retrying(|| {
        let resolved = r.translate_within(r.dirfd(0), &path, deref, resolve | creating(flags))?;
        r.valid()?;
        let flags = match prepare_open(r, &resolved, &path, path_addr, flags, deref)? {
            Opening::Here(flags) => flags,
            Opening::Answered(outcome) => return Ok(outcome),
        };
        let (dfd, c, nofollow) = resolved.at(!deref)?;
        let host_flags = (flags & !(libc::O_NOFOLLOW as i64))
            | (libc::O_CLOEXEC | libc::O_NOCTTY) as i64
            | nofollow_open_flag(nofollow);
        let mode = if creates(flags) {
            created_mode(r, dfd, &c, flags, mode as i64) as u64
        } else {
            // What is there already is opened without the flag, and the kernel takes no mode then.
            0
        };
        let mut limits = resolve & !WALKED;
        if resolved.is_mount_point() {
            limits &= !libc::RESOLVE_NO_XDEV;
        }
        let how: [u64; 3] = [host_flags as u64, mode, limits];
        let fd = match check(unsafe {
            libc::syscall(libc::SYS_openat2, dfd, c.as_ptr(), how.as_ptr(), 24usize)
        }) {
            // O_PATH asks for no right to read the directory.
            Err(libc::EACCES) if stands_in => return Err(libc::ENOSYS),
            Err(libc::ELOOP) if deref && resolved.pinned() => return Err(RETRY),
            rc => rc? as i32,
        };
        refuse_own_mem(r, &resolved.host, fd)?;
        Ok(Outcome::Fd {
            fd,
            cloexec: flags & libc::O_CLOEXEC as i64 != 0,
        })
    })
}

// ---- stat family -----------------------------------------------------------

/// `stat`/`lstat`/`newfstatat`: fill the host's `struct stat` in the tracee
/// (144 bytes on x86_64, 128 on aarch64), converted for i386 callers.
fn do_stat(r: &Req, dirfd: i32, path: &[u8], buf: u64, flags: i64) -> Result<Outcome> {
    if targets_fd(path, flags) {
        return Ok(Outcome::Continue);
    }
    let known = AT_FLAGS | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_SYNC_TYPE;
    let st = retrying(|| {
        let resolved = flags_first(r.translate(dirfd, path, follow(flags)), flags, known)?;
        r.valid()?;
        let (dfd, c, nofollow) = resolved.at(!follow(flags))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let answered = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
        let host_flags = other_flags(flags, answered) | nofollow_flag(nofollow);
        check(unsafe {
            libc::syscall(
                libc::SYS_newfstatat,
                dfd,
                c.as_ptr(),
                &mut st as *mut libc::stat,
                host_flags,
            )
        })?;
        if follow(flags) && resolved.pinned() && st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(RETRY);
        }
        Ok(st)
    })?;
    let mut st = st;
    fake_owner(r, &mut st.st_uid, &mut st.st_gid);
    match r.variant {
        Variant::Stat64 => r.write(buf, &crate::abi::stat_to_stat64(&st))?,
        Variant::ArmStat64 => r.write(buf, &crate::abi::stat_to_arm_stat64(&st))?,
        Variant::OldStat => r.write(buf, &crate::abi::stat_to_old_stat(&st)?)?,
        _ => r.write(buf, unsafe {
            std::slice::from_raw_parts(
                &st as *const libc::stat as *const u8,
                std::mem::size_of::<libc::stat>(),
            )
        })?,
    }
    Ok(Outcome::Value(Ok(0)))
}

/// `statx`: fill a 256-byte `struct statx` in the tracee.
fn do_statx(r: &Req) -> Result<Outcome> {
    const STATX_TYPE: u32 = 0x1;
    const STATX_RESERVED: i32 = i32::MIN;
    let flags = r.arg_i64(2);
    if r.arg(1) == 0 {
        return Ok(Outcome::Continue);
    }
    let path = r.path(1)?;
    if targets_fd(&path, flags) {
        return Ok(Outcome::Continue);
    }
    let both = libc::AT_STATX_SYNC_TYPE as i64;
    if flags & both == both || r.arg(3) as i32 & STATX_RESERVED != 0 {
        return Err(libc::EINVAL);
    }
    let known = AT_FLAGS | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_SYNC_TYPE;
    let mut st = retrying(|| {
        let resolved = flags_first(r.translate(r.dirfd(0), &path, follow(flags)), flags, known)?;
        r.valid()?;
        let (dfd, c, nofollow) = resolved.at(!follow(flags))?;
        let mut st = [0u8; 256];
        let answered = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
        let host_flags = other_flags(flags, answered) | nofollow_flag(nofollow);
        // The type is asked for as well, to tell a swapped-in symlink.
        check(unsafe {
            libc::syscall(
                libc::SYS_statx,
                dfd,
                c.as_ptr(),
                host_flags,
                r.arg(3) as u32 | STATX_TYPE,
                st.as_mut_ptr(),
            )
        })?;
        let mode = u16::from_ne_bytes(st[28..30].try_into().unwrap()) as u32;
        if follow(flags) && resolved.pinned() && mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(RETRY);
        }
        Ok(st)
    })?;
    let (mut uid, mut gid) = (
        u32::from_ne_bytes(st[20..24].try_into().unwrap()),
        u32::from_ne_bytes(st[24..28].try_into().unwrap()),
    );
    fake_owner(r, &mut uid, &mut gid);
    st[20..24].copy_from_slice(&uid.to_ne_bytes());
    st[24..28].copy_from_slice(&gid.to_ne_bytes());
    r.write(r.arg(4), &st)?;
    Ok(Outcome::Value(Ok(0)))
}

/// `statfs`: fill a 120-byte `struct statfs` in the tracee.
fn do_statfs(r: &Req) -> Result<Outcome> {
    let path = r.path(0)?;
    let st = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, true)?;
        r.valid()?;
        let (fd, _) = resolved.object(true)?;
        let c = fd_path(&fd);
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        check(unsafe { libc::syscall(libc::SYS_statfs, c.as_ptr(), &mut st as *mut libc::statfs) })?;
        if r.check_writable(&resolved).is_err() {
            crate::abi::statfs_set_read_only(&mut st);
        }
        Ok(st)
    })?;
    match r.variant {
        // statfs64(path, size, buf)
        Variant::Statfs64 => r.write(r.arg(2), &crate::abi::statfs_to_statfs64(&st))?,
        Variant::OldStatfs => r.write(r.arg(1), &crate::abi::statfs_to_old_statfs(&st))?,
        _ => r.write(r.arg(1), unsafe {
            std::slice::from_raw_parts(
                &st as *const libc::statfs as *const u8,
                std::mem::size_of::<libc::statfs>(),
            )
        })?,
    }
    Ok(Outcome::Value(Ok(0)))
}

/// `access`/`faccessat`/`faccessat2`.
fn do_access(r: &Req, dirfd: i32, path: &[u8], mode: i64, flags: i64) -> Result<Outcome> {
    if mode as i32 & !(libc::R_OK | libc::W_OK | libc::X_OK) != 0 {
        return Err(libc::EINVAL);
    }
    let looked = if flags & libc::AT_EMPTY_PATH as i64 != 0 {
        r.translate_or_dirfd(dirfd, path, follow(flags))
    } else {
        r.translate(dirfd, path, follow(flags))
    };
    let resolved = flags_first(looked, flags, AT_FLAGS | libc::AT_EACCESS)?;
    r.valid()?;
    let (dfd, c, nofollow) = resolved.at(!follow(flags))?;
    let answered = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
    let host_flags = other_flags(flags, answered) | nofollow_flag(nofollow);
    let rc = check(unsafe { libc::syscall(libc::SYS_faccessat2, dfd, c.as_ptr(), mode, host_flags) })?;
    // A device or a FIFO is written to whatever its mount is.
    if mode & libc::W_OK as i64 != 0
        && let Err(e) = r.check_writable(&resolved)
        && resolved
            .mode_nofollow()
            .is_ok_and(|m| matches!(m & libc::S_IFMT, libc::S_IFREG | libc::S_IFDIR | libc::S_IFLNK))
    {
        return Err(e);
    }
    Ok(Outcome::Value(Ok(rc)))
}

// ---- links and names ---------------------------------------------------------

/// `readlink`/`readlinkat`: raw target, except `/proc` magic links are detranslated.
///
/// An empty path names the link `dirfd` was opened on.  Where that is no
/// link, the answer is `ENOENT`, as the kernel's is.
fn do_readlink(r: &Req, dirfd: i32, path: &[u8], buf: u64, bufsiz: usize) -> Result<Outcome> {
    if bufsiz as i32 <= 0 {
        return Err(libc::EINVAL);
    }
    let bufsiz = bufsiz as i32 as usize;
    let target = readlink_target(r, dirfd, path)?;
    let len = target.len().min(bufsiz);
    if len > 0 {
        r.write(buf, &target[..len])?;
    }
    Ok(Outcome::Value(Ok(len as i64)))
}

/// The target of the link `path` names, or `dirfd` was opened on for an empty path.
///
/// # Arguments
/// * `r` - The notification.
/// * `dirfd` - Base descriptor for a relative path, or `libc::AT_FDCWD`.
/// * `path` - Path bytes as read from the tracee, without NUL.
///
/// # Errors
/// As the translation, or the errno of reading the link.
fn readlink_target(r: &Req, dirfd: i32, path: &[u8]) -> Result<Vec<u8>> {
    let resolved = r.translate_or_dirfd(dirfd, path, false)?;
    r.valid()?;
    let read = || -> Result<Vec<u8>> {
        match &resolved.at {
            At::Child { parent, name } => readlinkat(parent, name),
            // Read from the link itself, whether or not its name still leads to it.
            At::Object(fd) if path.is_empty() => {
                readlinkat(fd, b"").map_err(|e| if e == libc::EINVAL { libc::ENOENT } else { e })
            }
            // A directory walked to, or a mount point, whose host side is never a symlink.
            At::Object(_) => Err(libc::EINVAL),
            At::Path => read_link(&resolved.host),
        }
    };
    let guest = lexical_clean(&resolved.guest);
    if let Some(target) = own_proc_link(r.fs(), r.pid, &guest) {
        return Ok(target);
    }
    Ok(match proc_magic_link(&guest) {
        Some((pid, true)) => match r.fs().exe_of(pid) {
            // A program without a path goes by our descriptor, whose link names it.
            Some(exe) if crate::exec::program::is_held(&exe) => detranslate_path(r.fs(), &read_link(&exe)?),
            Some(exe) => exe,
            None => detranslate_path(r.fs(), &read()?),
        },
        Some((pid, false)) => match r.fs().named_cwd(pid).filter(|_| guest.ends_with(b"/cwd")) {
            Some(cwd) => cwd.now(r.fs()).guest,
            None => detranslate_path(r.fs(), &read()?),
        },
        None => read()?,
    })
}

/// `getcwd`: the tracee's cwd as a guest path, NUL-terminated.
fn do_getcwd(r: &Req) -> Result<Outcome> {
    let mut cwd = guest_cwd(r.fs(), r.pid)?;
    r.valid()?;
    cwd.push(0);
    if cwd.len() > r.arg(1) as usize {
        return Err(libc::ERANGE);
    }
    r.write(r.arg(0), &cwd)?;
    Ok(Outcome::Value(Ok(cwd.len() as i64)))
}

/// `getsockname` of a unix socket: the path the guest bound it to (see `names`).
///
/// The kernel answers wherever no socket was bound by a path other than the guest's.
fn do_getsockname(r: &Req) -> Result<Outcome> {
    if r.ctx.names.is_empty() {
        return Ok(Outcome::Continue);
    }
    let name = names::unix_socket(r.pid, r.arg(0) as i32).and_then(|inode| r.ctx.names.of(r.fs(), inode));
    let Some(path) = name else {
        return Ok(Outcome::Continue);
    };
    let room = i32::from_ne_bytes(r.read(r.arg(2), 4)?.try_into().map_err(|_| libc::EFAULT)?);
    let room = usize::try_from(room).map_err(|_| libc::EINVAL)?;
    let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
    address.extend_from_slice(&path);
    address.push(0);
    r.valid()?;
    r.write(r.arg(1), &address[..room.min(address.len())])?;
    r.write(r.arg(2), &(address.len() as i32).to_ne_bytes())?;
    Ok(Outcome::Value(Ok(0)))
}

/// `uname`: the host's answer with `release` and/or `nodename` replaced.
fn do_uname(r: &Req) -> Result<Outcome> {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    check(unsafe { libc::uname(&mut u) } as i64)?;
    let mut bytes = [0u8; 390];
    let src = unsafe { std::slice::from_raw_parts(&u as *const _ as *const u8, 390) };
    bytes.copy_from_slice(src);
    if let Some(rel) = &r.view().kernel_release {
        let n = rel.len().min(64);
        bytes[130..195].fill(0);
        bytes[130..130 + n].copy_from_slice(&rel[..n]);
    }
    if let Some(host) = &r.view().hostname {
        // utsname.nodename sits at offset 65.
        let n = host.len().min(64);
        bytes[65..130].fill(0);
        bytes[65..65 + n].copy_from_slice(&host[..n]);
    }
    r.valid()?;
    r.write(r.arg(0), &bytes)?;
    Ok(Outcome::Value(Ok(0)))
}

/// `prctl(PR_SET_DUMPABLE)` and `PR_GET_DUMPABLE`.
///
/// The flag is remembered for the process and never cleared in the kernel:
/// a non-dumpable tracee is unreachable through `process_vm_readv`,
/// `/proc/<pid>/mem` and `/proc/<pid>/fd` for a supervisor without
/// `CAP_SYS_PTRACE`, and every path syscall it made would fail with `EACCES`.
/// Other options reach the handler only through a filter without the
/// argument check and run natively.
///
/// # Returns
/// `0` for a set of `0` or `1`, the remembered flag for a get.
///
/// # Errors
/// `EINVAL` for a value the kernel refuses.
fn do_prctl(r: &Req) -> Result<Outcome> {
    let tgid = r.tgid();
    match r.arg(0) as i32 {
        libc::PR_SET_DUMPABLE => match r.arg(1) {
            v @ (0 | 1) => {
                r.ctx.set_dumpable(tgid, v == 1);
                Ok(Outcome::Value(Ok(0)))
            }
            _ => Ok(Outcome::Value(Err(libc::EINVAL))),
        },
        libc::PR_GET_DUMPABLE => Ok(Outcome::Value(Ok(r.ctx.dumpable(tgid) as i64))),
        _ => Ok(Outcome::Continue),
    }
}

/// The identity syscalls under `-0`, over the process's virtual [`crate::procs::Ids`].
///
/// Getters report the virtual ids.  Setters follow the kernel's rules: with a
/// virtual effective id of 0 any value is accepted, otherwise only the real,
/// effective and saved ids may be chosen; a 32-bit `-1` leaves a field alone.
fn do_identity(r: &Req, nr: i64) -> Result<Outcome> {
    let tgid = r.tgid();
    let mut ids = r.ctx.ids(tgid);
    let id16 = r.variant == Variant::Id16;
    let write_three = |a: u32, b: u32, c: u32| -> Result<()> {
        for (i, v) in [a, b, c].into_iter().enumerate() {
            if r.arg(i) != 0 {
                if id16 {
                    r.write(r.arg(i), &(v as u16).to_ne_bytes())?
                } else {
                    r.write(r.arg(i), &v.to_ne_bytes())?
                }
            }
        }
        Ok(())
    };
    let arg = |i: usize| r.arg(i) as u32;
    let keep = |v: u32| v == u32::MAX;
    let allowed = |v: u32, (a, b, c): (u32, u32, u32)| v == a || v == b || v == c;
    let uids = (ids.ruid, ids.euid, ids.suid);
    let gids = (ids.rgid, ids.egid, ids.sgid);
    let root = ids.euid == 0;
    let rc: i64 = match nr {
        GETUID => ids.ruid as i64,
        GETEUID => ids.euid as i64,
        GETGID => ids.rgid as i64,
        GETEGID => ids.egid as i64,
        GETRESUID => {
            write_three(ids.ruid, ids.euid, ids.suid)?;
            0
        }
        GETRESGID => {
            write_three(ids.rgid, ids.egid, ids.sgid)?;
            0
        }
        SETUID => {
            let v = arg(0);
            if root {
                (ids.ruid, ids.euid, ids.suid) = (v, v, v);
            } else if allowed(v, uids) {
                ids.euid = v;
            } else {
                return Err(libc::EPERM);
            }
            ids.fsuid = ids.euid;
            0
        }
        SETGID => {
            let v = arg(0);
            if root {
                (ids.rgid, ids.egid, ids.sgid) = (v, v, v);
            } else if allowed(v, gids) {
                ids.egid = v;
            } else {
                return Err(libc::EPERM);
            }
            ids.fsgid = ids.egid;
            0
        }
        SETREUID | SETRESUID => {
            let (nr_, ne, ns) = if nr == SETREUID {
                (arg(0), arg(1), u32::MAX)
            } else {
                (arg(0), arg(1), arg(2))
            };
            for v in [nr_, ne, ns] {
                if !keep(v) && !root && !allowed(v, uids) {
                    return Err(libc::EPERM);
                }
            }
            if !keep(nr_) {
                ids.ruid = nr_;
            }
            if !keep(ne) {
                ids.euid = ne;
            }
            if !keep(ns) {
                ids.suid = ns;
            } else if nr == SETREUID && (!keep(nr_) || (!keep(ne) && ne != uids.0)) {
                ids.suid = ids.euid;
            }
            ids.fsuid = ids.euid;
            0
        }
        SETREGID | SETRESGID => {
            let (ng, ne, ns) = if nr == SETREGID {
                (arg(0), arg(1), u32::MAX)
            } else {
                (arg(0), arg(1), arg(2))
            };
            for v in [ng, ne, ns] {
                if !keep(v) && !root && !allowed(v, gids) {
                    return Err(libc::EPERM);
                }
            }
            if !keep(ng) {
                ids.rgid = ng;
            }
            if !keep(ne) {
                ids.egid = ne;
            }
            if !keep(ns) {
                ids.sgid = ns;
            } else if nr == SETREGID && (!keep(ng) || (!keep(ne) && ne != gids.0)) {
                ids.sgid = ids.egid;
            }
            ids.fsgid = ids.egid;
            0
        }
        SETFSUID => {
            let prev = ids.fsuid;
            let v = arg(0);
            if root || allowed(v, uids) || v == ids.fsuid {
                ids.fsuid = v;
            }
            prev as i64
        }
        SETFSGID => {
            let prev = ids.fsgid;
            let v = arg(0);
            if root || allowed(v, gids) || v == ids.fsgid {
                ids.fsgid = v;
            }
            prev as i64
        }
        _ => return Ok(Outcome::Continue),
    };
    r.ctx.set_ids(tgid, ids);
    Ok(Outcome::Value(Ok(rc)))
}

/// `setgroups(size, list)` under `-0`: recorded for `getgroups`, never applied.
fn do_setgroups(r: &Req) -> Result<Outcome> {
    let tgid = r.tgid();
    if r.ctx.ids(tgid).euid != 0 {
        return Err(libc::EPERM);
    }
    let n = (r.arg(0) as usize).min(65536);
    let width = if r.variant == Variant::Id16 { 2 } else { 4 };
    let raw = if n > 0 {
        r.read(r.arg(1), n * width)?
    } else {
        Vec::new()
    };
    let groups: Vec<u32> = raw
        .chunks_exact(width)
        .map(|c| {
            if width == 2 {
                u16::from_ne_bytes([c[0], c[1]]) as u32
            } else {
                u32::from_ne_bytes(c.try_into().unwrap())
            }
        })
        .collect();
    r.ctx.set_groups(tgid, groups);
    Ok(Outcome::Value(Ok(0)))
}

/// `getgroups(size, list)` under `-0`: the recorded list, or the kernel's when none was set.
fn do_getgroups(r: &Req) -> Result<Outcome> {
    let tgid = r.tgid();
    let Some(groups) = r.ctx.groups(tgid) else {
        return Ok(Outcome::Continue);
    };
    let size = r.arg(0) as usize;
    if size == 0 {
        return Ok(Outcome::Value(Ok(groups.len() as i64)));
    }
    if size < groups.len() {
        return Err(libc::EINVAL);
    }
    let mut out = Vec::with_capacity(groups.len() * 4);
    for g in &groups {
        if r.variant == Variant::Id16 {
            out.extend_from_slice(&(*g as u16).to_ne_bytes())
        } else {
            out.extend_from_slice(&g.to_ne_bytes())
        }
    }
    if !out.is_empty() {
        r.write(r.arg(1), &out)?;
    }
    Ok(Outcome::Value(Ok(groups.len() as i64)))
}

/// `fchown` under `-0`: through the descriptor's `/proc` link; a refusal is forgiven.
fn do_fchown(r: &Req) -> Result<Outcome> {
    r.check_fd_writable(r.arg(0) as i32)?;
    let c = cstr(format!("/proc/{}/fd/{}", r.pid, r.arg(0) as i32).as_bytes())?;
    let rc = check(unsafe {
        libc::syscall(
            libc::SYS_fchownat,
            libc::AT_FDCWD,
            c.as_ptr(),
            r.arg_i64(1),
            r.arg_i64(2),
            0,
        )
    });
    Ok(Outcome::Value(forgive_as_root(r, rc)))
}

/// Under `-0`, an ownership or device-node refusal reads as success, like PRoot's fake_id0.
fn forgive_as_root(r: &Req, rc: Result<i64>) -> Result<i64> {
    match rc {
        Err(libc::EPERM) | Err(libc::EACCES) if r.view().fake_root => Ok(0),
        other => other,
    }
}

/// Under `-0`, files owned by the supervisor's own ids belong to root, under `-i` to its user.
fn fake_owner(r: &Req, uid: &mut u32, gid: &mut u32) {
    if r.view().fake_root {
        let ids = r.view().fake_ids;
        if *uid == unsafe { libc::getuid() } {
            *uid = ids.0;
        }
        if *gid == unsafe { libc::getgid() } {
            *gid = ids.1;
        }
    }
}

/// Under `-0`, the virtual identity to show in a `/proc/<pid>/status` being opened.
fn fake_ids_for_status(r: &Req, host: &[u8]) -> Option<crate::procs::Ids> {
    if !r.view().fake_root {
        return None;
    }
    let pid: i32 = host
        .strip_prefix(b"/proc/")?
        .split(|&c| c == b'/')
        .next()
        .and_then(|p| std::str::from_utf8(p).ok()?.parse().ok())?;
    r.ctx.procs.named(pid).map(|t| r.ctx.ids_in(&t))
}

/// `mkdir`/`mkdirat`.
fn do_mkdir(r: &Req, dirfd: i32, path: &[u8], mode: i64) -> Result<Outcome> {
    let entry = r.entry(dirfd, path, [libc::EEXIST; 2])?;
    r.valid()?;
    r.check_creatable(&entry.resolved)?;
    let (dfd, c) = entry.at()?;
    let mode = created_mode(r, dfd, &c, 0, mode);
    let rc = check(unsafe { libc::syscall(libc::SYS_mkdirat, dfd, c.as_ptr(), mode) });
    r.fs().flush_cache();
    Ok(Outcome::Value(rc))
}

/// `unlink`/`unlinkat`/`rmdir`.  A mount point of the view is busy, as a
/// mount point is.
fn do_unlink(r: &Req, dirfd: i32, path: &[u8], flags: i64) -> Result<Outcome> {
    let dots = if flags & libc::AT_REMOVEDIR as i64 != 0 {
        [libc::EINVAL, libc::ENOTEMPTY]
    } else {
        [libc::EISDIR; 2]
    };
    let entry = flags_first(r.entry(dirfd, path, dots), flags, libc::AT_REMOVEDIR)?;
    r.valid()?;
    r.check_writable(&entry.resolved)?;
    if entry.resolved.is_mount_point() {
        return Err(libc::EBUSY);
    }
    let (dfd, c) = entry.at()?;
    let rc = check(unsafe { libc::syscall(libc::SYS_unlinkat, dfd, c.as_ptr(), flags) });
    r.fs().flush_cache();
    Ok(Outcome::Value(rc))
}

/// `rename`/`renameat`/`renameat2`.  A mount point of the view is busy, as a
/// mount point is.
fn do_rename(r: &Req, olddirfd: i32, old: &[u8], newdirfd: i32, new: &[u8], flags: i64) -> Result<Outcome> {
    let known = (libc::RENAME_NOREPLACE | libc::RENAME_EXCHANGE | libc::RENAME_WHITEOUT) as i32;
    let alone = (libc::RENAME_NOREPLACE | libc::RENAME_WHITEOUT) as i64;
    if flags & libc::RENAME_EXCHANGE as i64 != 0 && flags & alone != 0 {
        return Err(libc::EINVAL);
    }
    // Both directories are looked up before a name in either is judged.
    let from = r.entry(olddirfd, old, [libc::EBUSY; 2]);
    if let Err(e) = from
        && e != libc::EBUSY
    {
        return flags_first(Err(e), flags, known);
    }
    let taken = flags & libc::RENAME_NOREPLACE as i64 != 0;
    let to = r.entry(newdirfd, new, [if taken { libc::EEXIST } else { libc::EBUSY }; 2]);
    let (from, to) = match (from, to) {
        (_, Err(e)) if e != libc::EBUSY && e != libc::EEXIST => return flags_first(Err(e), flags, known),
        (from, to) => (from?, to?),
    };
    r.valid()?;
    // A read-only binding is a mount of its own, which nothing is renamed out of or into.
    let [old_mount, new_mount] = [&from, &to].map(|entry| r.fs().binding_for_guest(&entry.resolved.guest));
    if [old_mount, new_mount].iter().flatten().any(|b| b.read_only) {
        let one = match (old_mount, new_mount) {
            (Some(old), Some(new)) => std::ptr::eq(old, new),
            _ => false,
        };
        return Err(if one { libc::EROFS } else { libc::EXDEV });
    }
    if from.resolved.is_mount_point() || to.resolved.is_mount_point() {
        return Err(libc::EBUSY);
    }
    let (dfo, co) = from.at()?;
    let (dfn, cn) = to.at()?;
    let rc = check(unsafe { libc::syscall(libc::SYS_renameat2, dfo, co.as_ptr(), dfn, cn.as_ptr(), flags) });
    r.fs().flush_cache();
    Ok(Outcome::Value(rc))
}

/// `link`/`linkat`.  An empty old path with `AT_EMPTY_PATH` links the tracee's
/// descriptor via its `/proc` entry.  The walk followed the old side when
/// asked to, so the kernel is never asked to follow it again.
fn do_link(r: &Req, olddirfd: i32, old: &[u8], newdirfd: i32, new: &[u8], flags: i64) -> Result<Outcome> {
    let known = libc::AT_SYMLINK_FOLLOW | libc::AT_EMPTY_PATH;
    let from = if targets_fd(old, flags) {
        None
    } else {
        let from = r
            .translate(olddirfd, old, flags & libc::AT_SYMLINK_FOLLOW as i64 != 0)
            // What is linked is looked up, and missed, before where it goes.
            .and_then(|from| from.mode_nofollow().map(|_| from));
        Some(flags_first(from, flags, known)?)
    };
    let to = flags_first(r.entry(newdirfd, new, [libc::EEXIST; 2]), flags, known)?;
    r.valid()?;
    r.check_creatable(&to.resolved)?;
    // A read-only binding is a mount of its own, which no link leaves: what it
    // holds would be writable by the new name.
    let held = match &from {
        Some(from) => r.check_writable(from),
        None => r.check_fd_writable(olddirfd),
    };
    if held.is_err() {
        return Err(libc::EXDEV);
    }
    let (dfo, co, host_flags) = match &from {
        None => (
            libc::AT_FDCWD,
            cstr(format!("/proc/{}/fd/{}", r.pid, olddirfd).as_bytes())?,
            libc::AT_SYMLINK_FOLLOW as i64,
        ),
        Some(from) => {
            let (dfd, c, _) = from.at(true)?;
            // A mount point needs following through its /proc/self/fd link, and a
            // /proc fd link the caller follows (an O_TMPFILE published) to its object.
            let follow = if from.is_mount_point()
                || (flags & libc::AT_SYMLINK_FOLLOW as i64 != 0 && from.is_proc_fd_link())
            {
                libc::AT_SYMLINK_FOLLOW as i64
            } else {
                0
            };
            (dfd, c, follow)
        }
    };
    let (dfn, cn) = to.at()?;
    let host_flags = host_flags | other_flags(flags, known);
    let rc =
        check(unsafe { libc::syscall(libc::SYS_linkat, dfo, co.as_ptr(), dfn, cn.as_ptr(), host_flags) });
    r.fs().flush_cache();
    Ok(Outcome::Value(rc))
}

/// `symlink`/`symlinkat`: the target is stored verbatim, only the link path is translated.
fn do_symlink(r: &Req, target: &[u8], newdirfd: i32, linkpath: &[u8]) -> Result<Outcome> {
    let entry = r.entry(newdirfd, linkpath, [libc::EEXIST; 2])?;
    r.valid()?;
    r.check_creatable(&entry.resolved)?;
    let (dfd, cl) = entry.at()?;
    let ct = cstr(target)?;
    let rc = check(unsafe { libc::syscall(libc::SYS_symlinkat, ct.as_ptr(), dfd, cl.as_ptr()) });
    r.fs().flush_cache();
    Ok(Outcome::Value(rc))
}

// ---- attributes --------------------------------------------------------------

/// `chmod`/`fchmodat`/`fchmodat2`, on the object's `/proc/self/fd` link.
///
/// A symlink itself has no mode to change: `EOPNOTSUPP`, as `fchmodat2`
/// says of `AT_SYMLINK_NOFOLLOW` on one.
fn do_chmod(r: &Req, dirfd: i32, path: &[u8], mode: i64, flags: i64) -> Result<Outcome> {
    if flags & !((libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH) as i64) != 0 {
        return Err(libc::EINVAL);
    }
    let rc = retrying(|| {
        let resolved = if flags & libc::AT_EMPTY_PATH as i64 != 0 {
            r.translate_or_dirfd(dirfd, path, follow(flags))?
        } else {
            r.translate(dirfd, path, follow(flags))?
        };
        r.valid()?;
        r.check_changeable(&resolved)?;
        let (fd, st_mode) = resolved.object(follow(flags))?;
        if st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Ok(Err(libc::EOPNOTSUPP));
        }
        let c = fd_path(&fd);
        let rc = check(unsafe { libc::syscall(libc::SYS_fchmodat, libc::AT_FDCWD, c.as_ptr(), mode) });
        // What was reached through a directory now closed is to be looked up again.
        if rc.is_ok() && st_mode & libc::S_IFMT == libc::S_IFDIR && st_mode as i64 & !mode & 0o111 != 0 {
            r.fs().flush_cache();
        }
        Ok(rc)
    })?;
    Ok(Outcome::Value(rc))
}

/// `chown`/`lchown`/`fchownat`.
fn do_chown(r: &Req, dirfd: i32, path: &[u8], uid: i64, gid: i64, flags: i64) -> Result<Outcome> {
    if targets_fd(path, flags) {
        // On the descriptor's object, held to a read-only binding as its path would be.
        r.check_fd_writable(dirfd)?;
        return Ok(Outcome::Continue);
    }
    let resolved = flags_first(r.translate(dirfd, path, follow(flags)), flags, AT_FLAGS)?;
    r.valid()?;
    r.check_changeable(&resolved)?;
    let (dfd, c, nofollow) = resolved.at(!follow(flags))?;
    let rc = check(unsafe {
        libc::syscall(
            libc::SYS_fchownat,
            dfd,
            c.as_ptr(),
            uid,
            gid,
            other_flags(flags, libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH) | nofollow_flag(nofollow),
        )
    });
    Ok(Outcome::Value(forgive_as_root(r, rc)))
}

/// `truncate`, on the object's `/proc/self/fd` link.
fn do_truncate(r: &Req) -> Result<Outcome> {
    let path = r.path(0)?;
    // truncate64(path, len_lo, len_hi) on i386; ARM pads to an even register pair.
    let len = match r.variant {
        Variant::Truncate64 => (r.arg(1) | (r.arg(2) << 32)) as i64,
        Variant::Truncate64Arm => (r.arg(2) | (r.arg(3) << 32)) as i64,
        // A 32-bit `long`, sign and all.
        _ if r.abi.ptr_size() == 4 => r.arg(1) as i32 as i64,
        _ => r.arg_i64(1),
    };
    if len < 0 {
        return Err(libc::EINVAL);
    }
    let rc = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, true)?;
        r.valid()?;
        let (fd, mode) = resolved.object(true)?;
        r.check_writable(&resolved)
            .map_err(|e| match mode & libc::S_IFMT {
                libc::S_IFREG => e,
                libc::S_IFDIR => libc::EISDIR,
                _ => libc::EINVAL,
            })?;
        let c = fd_path(&fd);
        Ok(check(unsafe {
            libc::syscall(libc::SYS_truncate, c.as_ptr(), len)
        }))
    })?;
    Ok(Outcome::Value(rc))
}

/// `mknod`/`mknodat`.
fn do_mknod(r: &Req, dirfd: i32, path: &[u8], mode: i64, dev: i64) -> Result<Outcome> {
    let entry = r.entry(dirfd, path, [libc::EEXIST; 2])?;
    r.valid()?;
    r.check_creatable(&entry.resolved)?;
    let (dfd, c) = entry.at()?;
    let mode = created_mode(r, dfd, &c, 0, mode);
    let rc = check(unsafe { libc::syscall(libc::SYS_mknodat, dfd, c.as_ptr(), mode, dev) });
    Ok(Outcome::Value(forgive_as_root(r, rc)))
}

/// `utime`: `struct utimbuf` (two seconds fields) to timespecs.
fn do_utime(r: &Req) -> Result<Outcome> {
    let path = r.path(0)?;
    let times = if r.arg(1) == 0 {
        None
    } else {
        let mut ts = [0u8; 32];
        if r.variant == Variant::Time32 {
            let ub = r.read(r.arg(1), 8)?;
            for (dst, src) in [(0usize, 0usize), (16, 4)] {
                let v = i32::from_ne_bytes(ub[src..src + 4].try_into().unwrap()) as i64;
                ts[dst..dst + 8].copy_from_slice(&v.to_ne_bytes());
            }
        } else {
            let ub = r.read(r.arg(1), 16)?;
            ts[0..8].copy_from_slice(&ub[0..8]);
            ts[16..24].copy_from_slice(&ub[8..16]);
        }
        Some(ts)
    };
    let resolved = r.translate(libc::AT_FDCWD, &path, true)?;
    r.valid()?;
    Ok(Outcome::Value(host_utimensat(r, &resolved, times.as_ref(), 0)))
}

/// `utimes`/`futimesat`: `struct timeval[2]` to timespecs.
fn do_utimes(r: &Req, dirfd: i32, path_idx: usize, times_idx: usize) -> Result<Outcome> {
    let path = r.path(path_idx)?;
    let times = timevals_to_timespecs(r, r.arg(times_idx))?;
    let resolved = r.translate(dirfd, &path, true)?;
    r.valid()?;
    Ok(Outcome::Value(host_utimensat(r, &resolved, times.as_ref(), 0)))
}

/// `utimensat`.  A NULL path targets the descriptor itself and is passed through.
fn do_utimensat(r: &Req) -> Result<Outcome> {
    // `futimens` and an empty path act on the descriptor's object, held to a read-only binding
    // as its path would be.
    if r.arg(1) == 0 {
        r.check_fd_writable(r.dirfd(0))?;
        return Ok(Outcome::Continue);
    }
    let flags = r.arg_i64(3);
    let path = r.path(1)?;
    if targets_fd(&path, flags) {
        r.check_fd_writable(r.dirfd(0))?;
        return Ok(Outcome::Continue);
    }
    let times = timespecs_from_tracee(r, r.arg(2))?;
    let omitted = |part: &[u8]| part == libc::UTIME_OMIT.to_ne_bytes();
    if times.is_some_and(|t| omitted(&t[8..16]) && omitted(&t[24..32])) {
        // Nothing to do, and the kernel does not even look the path up.
        return Ok(Outcome::Value(Ok(0)));
    }
    let resolved = flags_first(r.translate(r.dirfd(0), &path, follow(flags)), flags, AT_FLAGS)?;
    r.valid()?;
    Ok(Outcome::Value(host_utimensat(
        r,
        &resolved,
        times.as_ref(),
        flags,
    )))
}

/// The path an extended-attribute syscall acts on.
///
/// The `l` variants act on the name as it is now, through the pinned parent
/// (`/proc/self/fd/<parent>/<name>`), since a symlink is what they are for.
/// The others act on the object's own `/proc/self/fd` link, which the
/// kernel resolves to the inode, once the object is seen not to be a symlink
/// swapped in after the walk.
///
/// # Returns
/// The path, and the descriptor that keeps it valid.
fn xattr_target(resolved: &Resolved, nofollow: bool) -> Result<(CString, Option<Arc<std::os::fd::OwnedFd>>)> {
    if nofollow && !resolved.is_mount_point() {
        return Ok((resolved.parent_path()?, None));
    }
    let (fd, _) = resolved.object(true)?;
    Ok((fd_path(&fd), Some(fd)))
}

/// `setxattr`/`lsetxattr`.
fn do_setxattr(r: &Req, nofollow: bool) -> Result<Outcome> {
    let path = r.path(0)?;
    let name = cstr(&r.ctx.mem.read_cstr(r.pid, r.arg(1))?)?;
    let size = r.arg(3) as usize;
    if size > XATTR_MAX {
        return Err(libc::E2BIG);
    }
    let value = r.read(r.arg(2), size)?;
    let rc = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, !nofollow)?;
        r.valid()?;
        r.check_changeable(&resolved)?;
        let (c, _keep) = xattr_target(&resolved, nofollow)?;
        let nr = if nofollow && !resolved.is_mount_point() {
            libc::SYS_lsetxattr
        } else {
            libc::SYS_setxattr
        };
        Ok(check(unsafe {
            libc::syscall(nr, c.as_ptr(), name.as_ptr(), value.as_ptr(), size, r.arg_i64(4))
        }))
    })?;
    Ok(Outcome::Value(rc))
}

/// `getxattr`/`lgetxattr`.
fn do_getxattr(r: &Req, nofollow: bool) -> Result<Outcome> {
    let path = r.path(0)?;
    let name = cstr(&r.ctx.mem.read_cstr(r.pid, r.arg(1))?)?;
    let size = (r.arg(3) as usize).min(XATTR_MAX);
    let mut buf = vec![0u8; size];
    let rc = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, !nofollow)?;
        r.valid()?;
        let (c, _keep) = xattr_target(&resolved, nofollow)?;
        let nr = if nofollow && !resolved.is_mount_point() {
            libc::SYS_lgetxattr
        } else {
            libc::SYS_getxattr
        };
        check(unsafe { libc::syscall(nr, c.as_ptr(), name.as_ptr(), buf.as_mut_ptr(), size) })
    })?;
    if size > 0 && rc > 0 {
        r.write(r.arg(2), &buf[..rc as usize])?;
    }
    Ok(Outcome::Value(Ok(rc)))
}

/// `listxattr`/`llistxattr`.
fn do_listxattr(r: &Req, nofollow: bool) -> Result<Outcome> {
    let path = r.path(0)?;
    let size = (r.arg(2) as usize).min(XATTR_MAX);
    let mut buf = vec![0u8; size];
    let rc = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, !nofollow)?;
        r.valid()?;
        let (c, _keep) = xattr_target(&resolved, nofollow)?;
        let nr = if nofollow && !resolved.is_mount_point() {
            libc::SYS_llistxattr
        } else {
            libc::SYS_listxattr
        };
        check(unsafe { libc::syscall(nr, c.as_ptr(), buf.as_mut_ptr(), size) })
    })?;
    if size > 0 && rc > 0 {
        r.write(r.arg(1), &buf[..rc as usize])?;
    }
    Ok(Outcome::Value(Ok(rc)))
}

/// `removexattr`/`lremovexattr`.
fn do_removexattr(r: &Req, nofollow: bool) -> Result<Outcome> {
    let path = r.path(0)?;
    let name = cstr(&r.ctx.mem.read_cstr(r.pid, r.arg(1))?)?;
    let rc = retrying(|| {
        let resolved = r.translate(libc::AT_FDCWD, &path, !nofollow)?;
        r.valid()?;
        r.check_changeable(&resolved)?;
        let (c, _keep) = xattr_target(&resolved, nofollow)?;
        let nr = if nofollow && !resolved.is_mount_point() {
            libc::SYS_lremovexattr
        } else {
            libc::SYS_removexattr
        };
        Ok(check(unsafe { libc::syscall(nr, c.as_ptr(), name.as_ptr()) }))
    })?;
    Ok(Outcome::Value(rc))
}

/// `inotify_add_watch`.
///
/// The watch must be added to the tracee's own inotify descriptor, which the
/// supervisor cannot reach without `pidfd_getfd`.  Paths that translate to
/// themselves are passed through; translated paths fail with `ENOENT` so
/// watchers fall back to polling.  Moving this to the ptrace tier would fix it.
fn do_inotify_add_watch(r: &Req) -> Result<Outcome> {
    let path = r.path(1)?;
    let deref = r.arg(2) & IN_DONT_FOLLOW == 0;
    let resolved = r.translate(libc::AT_FDCWD, &path, deref)?;
    r.valid()?;
    if resolved.host == path {
        return Ok(Outcome::Continue);
    }
    note!(
        r.ctx,
        1,
        "pid {} inotify_add_watch on translated path {} unsupported",
        r.pid,
        String::from_utf8_lossy(&path)
    );
    Ok(Outcome::Value(Err(libc::ENOENT)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_magic_links() {
        assert_eq!(proc_magic_link(b"/proc/12/exe"), Some((12, true)));
        assert_eq!(proc_magic_link(b"/proc/12/task/13/exe"), Some((12, true)));
        assert_eq!(proc_magic_link(b"/proc/12/fd/3"), Some((12, false)));
        assert_eq!(proc_magic_link(b"/proc/12/cwd"), Some((12, false)));
        assert_eq!(proc_magic_link(b"/proc/12/status"), None);
        assert_eq!(proc_magic_link(b"/etc/passwd"), None);
    }
}
