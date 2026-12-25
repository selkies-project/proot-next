//! Supervisor-wide shared state.

use crate::config::Config;
use crate::fs::Fs;
use crate::fs::binding::DirCache;
use crate::fs::glue::{self, Placeholder};
use crate::procs::{Cwd, Ids, ProcTable, TraceeInfo};
use crate::syscall::names::SocketNames;
use crate::tracee::mem::Mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One guest: a filesystem view and the launch options that go with it.
///
/// The first tracee gets the view the command line describes.  A tracee
/// that execs proot or bwrap gets a view of its own, composed through the
/// one it asked from, which its descendants inherit (see `exec::nested`).
#[derive(Debug)]
pub struct View {
    /// Root and bindings, in host terms.
    pub fs: Fs,
    /// Value reported by `uname(2)` in the `release` field, if faked.
    pub kernel_release: Option<Vec<u8>>,
    /// Value reported by `uname(2)` in the `nodename` field, if faked.
    pub hostname: Option<Vec<u8>>,
    /// Pretend to be another user (`-0`, `-i`).
    pub fake_root: bool,
    /// That user's uid and gid, a process's until it changes them.
    pub fake_ids: (u32, u32),
    /// Whether a process that enters the view takes that identity on, whatever it had.
    pub changes_ids: bool,
    /// Directories removed once the last process of the view is gone (a
    /// nested bwrap's materialized root).
    cleanup_dirs: Vec<Vec<u8>>,
    /// Mount points created for the bindings, removed with the view.
    placeholders: Mutex<Vec<Placeholder>>,
}

impl View {
    /// Builds a view from a configuration whose paths are host paths, and
    /// creates the mount points its bindings are missing (see [`glue`]).
    ///
    /// # Arguments
    /// * `config` - Root, bindings and flags.
    /// * `procs` - Process table shared with the supervisor.
    /// * `cache` - Directory cache shared with the supervisor's other views.
    /// * `cleanup` - Remove `config.cleanup_dirs` when the view is dropped.
    pub fn new(config: &Config, procs: Arc<ProcTable>, cache: Arc<DirCache>, cleanup: bool) -> View {
        let fs = Fs::with_cache(config, procs, cache);
        let placeholders = Mutex::new(glue::create(&fs));
        View {
            fs,
            kernel_release: config.kernel_release.clone(),
            hostname: config.hostname.clone(),
            fake_root: config.fake_root,
            fake_ids: config.fake_ids,
            changes_ids: config.changes_ids,
            cleanup_dirs: if cleanup {
                config.cleanup_dirs.clone()
            } else {
                Vec::new()
            },
            placeholders,
        }
    }

    /// Removes the mount points created for this view's bindings.
    ///
    /// Called when the guest is done; later calls do nothing.
    pub fn remove_placeholders(&self) {
        let placeholders = std::mem::take(&mut *self.placeholders.lock().unwrap_or_else(|e| e.into_inner()));
        if !placeholders.is_empty() {
            glue::remove(&placeholders);
            self.fs.flush_cache();
        }
    }
}

impl Drop for View {
    fn drop(&mut self) {
        use std::os::unix::ffi::OsStrExt;
        self.remove_placeholders();
        for dir in &self.cleanup_dirs {
            crate::scratch::remove(std::path::Path::new(std::ffi::OsStr::from_bytes(dir)));
        }
    }
}

/// Everything handlers need, shared read-mostly between all threads.
pub struct Ctx {
    pub config: Config,
    /// The view of the first tracee, and of every process without one of its own.
    pub root: Arc<View>,
    /// Directory cache shared by every view.
    pub cache: Arc<DirCache>,
    pub mem: Mem,
    /// Per-process bookkeeping, shared with `fs` for `/proc` magic links.
    pub procs: Arc<ProcTable>,
    /// True when running without ptrace: the former ptrace tier is served
    /// through notifications with in-place rewrites (see `syscall::direct`).
    pub no_ptrace: bool,
    /// The mailbox descriptor of the guest-stub restricted mode, installed
    /// into every process that execs (see `guest_stub`); `None` elsewhere.
    pub mailbox: Option<i32>,
    /// What the kernel answers a tracee that opens the supervisor's own
    /// `/proc/<pid>/mem` (see `access`).
    pub own_mem: Result<(), i32>,
    /// Set once any process has a view of its own; until then every lookup
    /// answers the root view without touching the process table.
    nested: AtomicBool,
    /// What guests bound their unix sockets to.
    pub names: SocketNames,
    /// Objects a thread's rewritten call names through `/proc/<supervisor>/fd`, held open
    /// until the thread's next stop or notification, by when that call was made.
    held: Mutex<std::collections::HashMap<i32, Vec<Arc<std::os::fd::OwnedFd>>>>,
}

impl Ctx {
    /// Builds the shared state from a configuration.
    ///
    /// # Arguments
    /// * `config` - Parsed command line.
    /// * `no_ptrace` - Run without a ptrace tier.
    pub fn new(config: Config, no_ptrace: bool) -> Ctx {
        let procs = Arc::new(ProcTable::new(no_ptrace));
        let cache = Arc::new(DirCache::new());
        let root = Arc::new(View::new(&config, procs.clone(), cache.clone(), false));
        Ctx {
            config,
            root,
            cache,
            mem: Mem,
            procs,
            no_ptrace,
            mailbox: None,
            own_mem: Ok(()),
            nested: AtomicBool::new(false),
            names: SocketNames::default(),
            held: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Holds `fd` open for the call thread `tid` is about to make.
    pub fn hold(&self, tid: i32, fd: Arc<std::os::fd::OwnedFd>) {
        self.held.lock().unwrap().entry(tid).or_default().push(fd);
    }

    /// Lets go of what thread `tid`'s previous call held: it stopped again, so that call is made.
    pub fn release(&self, tid: i32) {
        let mut held = self.held.lock().unwrap();
        if !held.is_empty() {
            held.remove(&tid);
        }
    }

    /// Reads the string a program has at `addr`, of fewer than `max` bytes, whatever stands
    /// there for a call of another thread (see `syscall::rewrites`).
    ///
    /// # Errors
    /// As [`Mem::read_string`].
    pub fn read_string(&self, tid: u32, addr: u64, max: usize) -> crate::sys::Result<Vec<u8>> {
        self.procs.rewrites.read(
            || self.procs.string_place(tid as i32, addr),
            || self.mem.read_string(tid, addr, max),
        )
    }

    /// Whether guests run the stub of the guest-stub restricted mode.
    ///
    /// # Returns
    /// `true` when a mailbox was set up.
    pub fn trap_mode(&self) -> bool {
        self.mailbox.is_some()
    }

    /// The view the process of thread `tid` lives in.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    pub fn view(&self, tid: i32) -> Arc<View> {
        if !self.nested.load(Ordering::Relaxed) {
            return self.root.clone();
        }
        self.procs.view_of(tid).unwrap_or_else(|| self.root.clone())
    }

    /// Moves the process of thread `tid` into `view`, with `cwd` as its
    /// working directory there when the working directory is virtual.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    /// * `view` - The view to enter.
    /// * `cwd` - Working directory as a guest path of `view`.
    pub fn enter_view(&self, tid: i32, view: Arc<View>, cwd: Vec<u8>) {
        self.nested.store(true, Ordering::Relaxed);
        self.procs.update(tid, |t| {
            if view.changes_ids {
                (t.ids, t.groups) = (None, None);
            }
            t.view = Some(view);
            if t.cwd.is_some() {
                t.cwd = Some(Cwd {
                    guest: cwd,
                    dir: None,
                });
            }
        });
    }

    /// Returns a copy of what is known about the process of thread `tid`.
    pub fn tracee(&self, tid: i32) -> TraceeInfo {
        self.procs.info(tid)
    }

    /// The virtual identity of the process of thread `tid` (its view's until changed).
    pub fn ids(&self, tid: i32) -> Ids {
        self.procs.ids(tid).unwrap_or_else(|| {
            let (uid, gid) = self.view(tid).fake_ids;
            Ids::of(uid, gid)
        })
    }

    /// Replaces the virtual identity of the process of thread `tid`.
    pub fn set_ids(&self, tid: i32, ids: Ids) {
        self.procs.set_ids(tid, ids);
    }

    /// Whether the process of thread `tid` still reads as dumpable.
    pub fn dumpable(&self, tid: i32) -> bool {
        self.procs.dumpable(tid)
    }

    /// Records the dumpable flag the process of thread `tid` set.
    pub fn set_dumpable(&self, tid: i32, dumpable: bool) {
        self.procs.set_dumpable(tid, dumpable);
    }

    /// Supplementary groups of the process of thread `tid`, if `setgroups` was called.
    pub fn groups(&self, tid: i32) -> Option<Vec<u32>> {
        self.procs.groups(tid)
    }

    /// Records the supplementary groups of the process of thread `tid`.
    pub fn set_groups(&self, tid: i32, groups: Vec<u32>) {
        self.procs.set_groups(tid, groups);
    }

    /// Copies the bookkeeping of the process of `parent` to a newly forked `child`.
    pub fn fork(&self, parent: i32, child: i32) {
        self.procs.fork(parent, child);
    }

    /// Forgets a process or thread that exited.
    pub fn forget(&self, pid: i32) {
        self.release(pid);
        self.procs.forget(pid);
    }

    /// Thread-group id of a thread.
    pub fn tgid(&self, tid: i32) -> i32 {
        self.procs.tgid(tid)
    }
}
