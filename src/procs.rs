//! Per-process bookkeeping shared by every handler: the program a process
//! runs, the identity it believes it has under `-0` and, without ptrace, the
//! working directory it believes it is in.
//!
//! With ptrace the tracer registers every child at its fork event and
//! forgets it at exit.  Without ptrace (see `launch`) nothing announces a new
//! process, so the table is lazy: a process is discovered at its first
//! notification and inherits the state of its parent, read from `/proc`.  To
//! make that inheritance exact when the parent changed state between the
//! fork and the child's first syscall, `clone` is notified too and a snapshot
//! of the parent is queued for the child; a parent that exits first leaves
//! its snapshots on an orphan list.  Exits are observed through pidfds by a
//! reaper thread so the table does not grow without bound.
//!
//! Notifications carry thread ids; the thread-to-process map is cached and
//! re-read from `/proc` once a second, which keeps a reused id from naming
//! the wrong process for longer than that.

use crate::fs::canon::fd_path;
use crate::fs::translate::{Base, detranslate_path, read_link, split_deleted};
use crate::state::View;
use crate::sys::{Result, errno};
use crate::syscall::rewrites::{Place, Rewrites};
use std::collections::{HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How long a cached thread-to-process mapping is trusted.
const TID_TTL: Duration = Duration::from_secs(1);

/// How long after a `umask` call the umasks read are not kept: the kernel does the call some
/// time after its notification is answered.
const UMASK_SETTLES: Duration = Duration::from_millis(50);
/// How long an orphaned fork snapshot stays claimable.
const ORPHAN_TTL: Duration = Duration::from_secs(10);
/// Longest parent chain walked when discovering a process.
const MAX_ANCESTRY: usize = 64;

/// The identity a process believes it has under `-0`.
///
/// Starts as root; `setuid` and friends move it with the kernel's rules
/// (anything goes while the effective id is 0, otherwise only among the
/// real, effective and saved ids).  Inherited across fork, kept across exec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ids {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
}

impl Ids {
    /// The identity of a process started as `uid` and `gid`.
    pub fn of(uid: u32, gid: u32) -> Ids {
        Ids {
            ruid: uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            rgid: gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
        }
    }
}

/// A process's working directory where the kernel's own is pinned elsewhere (no ptrace).
#[derive(Clone, Debug, Default)]
pub struct Cwd {
    /// Its canonical guest path when the process entered it.
    pub guest: Vec<u8>,
    /// The directory, held open, and its host path at that time.
    pub dir: Option<(Arc<OwnedFd>, Vec<u8>)>,
}

impl Cwd {
    /// A working directory held open, so that it is followed where it is moved to.
    ///
    /// # Arguments
    /// * `guest` - Canonical guest path.
    /// * `dir` - `O_PATH` descriptor of the directory.
    pub fn held(guest: Vec<u8>, dir: Arc<OwnedFd>) -> Cwd {
        let host = read_link(fd_path(&dir).as_bytes()).ok();
        Cwd {
            guest,
            dir: host.map(|h| (dir, h)),
        }
    }

    /// Where the directory is now.
    ///
    /// # Arguments
    /// * `fs` - The process's filesystem view.
    pub fn now(&self, fs: &crate::fs::Fs) -> Base {
        let Some((dir, entered)) = &self.dir else {
            return Base {
                guest: self.guest.clone(),
                dir: None,
                removed: false,
            };
        };
        let link = read_link(fd_path(dir).as_bytes()).unwrap_or_else(|_| entered.clone());
        let (host, removed) = split_deleted(link);
        Base {
            guest: if host == *entered {
                self.guest.clone()
            } else {
                detranslate_path(fs, &host)
            },
            dir: Some(dir.clone()),
            removed,
        }
    }
}

/// What the supervisor remembers about one tracee process.
#[derive(Clone, Debug, Default)]
pub struct TraceeInfo {
    /// Virtual identity under `-0`; `None` until the process changes it.
    pub ids: Option<Ids>,
    /// Supplementary groups set with `setgroups` under `-0`.
    pub groups: Option<Vec<u32>>,
    /// Canonical guest path of the running executable, for `/proc/self/exe`.
    pub exe_guest: Option<Vec<u8>>,
    /// Host path actually executed, for diagnostics.
    pub exe_host: Option<Vec<u8>>,
    /// The executable, or the script it runs, held open where no path leads to it: a memfd, or a
    /// file deleted before its exec, which then goes by the supervisor's `/proc` link to it.
    pub exe_file: Option<Arc<OwnedFd>>,
    /// Working directory, kept here without ptrace (the kernel's own cwd is then
    /// pinned to the supervisor's alias directory).
    pub cwd: Option<Cwd>,
    /// The process this one was `vfork`ed from and still shares memory with,
    /// until it execs; a rewritten exec path then has to be restored there.
    pub vfork_parent: Option<i32>,
    /// The view this process lives in; `None` for the root view.
    pub view: Option<Arc<View>>,
    /// On a fork snapshot, the boot clock's tick of the fork, which the child's start time in
    /// `/proc` matches: what attributes the snapshot to a child whose parent exited first.
    pub forked_at: Option<u64>,
    /// What the exec under way may load, checked at its ptrace exec stop.
    pub exec_expect: ExecExpect,
    /// Set when the process cleared its dumpable flag with `prctl`, which the
    /// supervisor answers without doing; an exec resets it as the kernel
    /// resets the flag.
    pub undumpable: bool,
    /// Arguments that stand in `/proc/<pid>/cmdline` before the kernel's
    /// `argv[1..]`: the interpreter, its argument and the script of a `#!`
    /// program the guest-stub trampoline loaded, where the kernel's file
    /// keeps the vector the script was exec'd with.
    pub cmdline_prefix: Option<Vec<Vec<u8>>>,
    /// Set between a rewritten exec and the trampoline's exec of the real
    /// target.  Inherited by a child the trampoline forks, which then carries
    /// out the exec itself.
    pub pending: Option<PendingExec>,
}

/// The program a process is about to run through the exec shim.
#[derive(Clone, Debug)]
pub struct PendingExec {
    /// The thread that made the exec.  Its process's other threads run on until the kernel
    /// has replaced them, and their calls say nothing about the exec.
    pub by: i32,
    /// Canonical guest path of the program.
    pub guest: Vec<u8>,
    /// Host path handed to the kernel.
    pub host: Vec<u8>,
    /// What becomes [`TraceeInfo::exe_file`].
    pub file: Option<Arc<OwnedFd>>,
    /// The path string rewritten for the exec, in the process's own memory or in that of
    /// the parent it was `vfork`ed from.
    pub restore: Option<Place>,
    /// The view the process enters at the real exec, with its working
    /// directory there (a nested proot or bwrap launch).
    pub enter: Option<(Arc<View>, Vec<u8>)>,
    /// What becomes [`TraceeInfo::cmdline_prefix`].
    pub cmdline_prefix: Option<Vec<Vec<u8>>>,
}

/// The reaper's epoll descriptor and the pidfd it watches for each process.
#[derive(Debug)]
struct Reaper {
    epoll: i32,
    pidfds: HashMap<i32, i32>,
}

/// The process table.
#[derive(Debug)]
pub struct ProcTable {
    /// True without ptrace: processes are discovered at their first syscall.
    pub lazy: bool,
    procs: RwLock<HashMap<i32, TraceeInfo>>,
    tids: RwLock<HashMap<i32, (i32, Instant)>>,
    /// Umasks of threads, each with the time it was read.
    umasks: RwLock<HashMap<i32, (u32, Instant)>>,
    /// The latest `umask` call of any tracee.  A thread, or a process made with `CLONE_FS`,
    /// changes the umask of all that share it, so the call ends what is known of every one.
    umask_called: RwLock<Option<Instant>>,
    /// State given to a process whose ancestry leads nowhere known.
    defaults: RwLock<TraceeInfo>,
    /// Snapshots taken at `clone`, waiting for the child, keyed by parent, each with the
    /// thread that forked.  A thread has one at most: its next call finds the child of the
    /// one before, or finds it gone.
    forks: Mutex<HashMap<i32, VecDeque<(i32, TraceeInfo)>>>,
    /// Snapshots whose parent exited before the child was seen.
    orphans: Mutex<VecDeque<(Instant, TraceeInfo)>>,
    /// At least the number of processes with a pending exec, so the check
    /// on every notification costs nothing while there is none.
    shim: AtomicUsize,
    reaper: Mutex<Option<Reaper>>,
    /// Path strings of tracees that stand rewritten.
    pub rewrites: Rewrites,
}

impl ProcTable {
    /// Creates an empty table.
    ///
    /// # Arguments
    /// * `lazy` - Discover processes at their first syscall (no ptrace).
    pub fn new(lazy: bool) -> ProcTable {
        ProcTable {
            lazy,
            procs: RwLock::new(HashMap::new()),
            tids: RwLock::new(HashMap::new()),
            umasks: RwLock::new(HashMap::new()),
            umask_called: RwLock::new(None),
            defaults: RwLock::new(TraceeInfo::default()),
            forks: Mutex::new(HashMap::new()),
            orphans: Mutex::new(VecDeque::new()),
            shim: AtomicUsize::new(0),
            reaper: Mutex::new(None),
            rewrites: Rewrites::default(),
        }
    }

    /// Sets the state handed to processes with no known ancestor, and
    /// registers `root` with it.
    ///
    /// # Arguments
    /// * `root` - Pid of the first tracee.
    /// * `info` - Its initial state.
    pub fn register_root(&self, root: i32, info: TraceeInfo) {
        *self.defaults.write().unwrap() = info.clone();
        self.procs.write().unwrap().insert(root, info);
        self.watch(root);
    }

    /// Thread-group id of thread `tid`, cached for [`TID_TTL`].
    ///
    /// A thread that is gone, or not visible, maps to itself.
    ///
    /// # Arguments
    /// * `tid` - Thread id as a notification reports it.
    pub fn tgid(&self, tid: i32) -> i32 {
        if let Some((tgid, at)) = self.tids.read().unwrap().get(&tid)
            && at.elapsed() < TID_TTL
        {
            return *tgid;
        }
        let tgid = read_status(tid).map(|(t, _)| t).unwrap_or(tid);
        self.tids.write().unwrap().insert(tid, (tgid, Instant::now()));
        tgid
    }

    /// Umask of thread `tid`, cached for [`TID_TTL`] while no tracee calls `umask`.
    ///
    /// # Arguments
    /// * `tid` - Thread id.
    pub fn umask(&self, tid: i32) -> u32 {
        let settled = self.umask_called.read().unwrap().map(|at| at + UMASK_SETTLES);
        if let Some((umask, at)) = self.umasks.read().unwrap().get(&tid)
            && at.elapsed() < TID_TTL
            && settled.is_none_or(|settled| *at > settled)
        {
            return *umask;
        }
        let at = Instant::now();
        let umask = crate::sys::umask_of(tid as u32);
        self.umasks.write().unwrap().insert(tid, (umask, at));
        umask
    }

    /// Notes that a tracee is about to change its umask.
    pub fn umask_changes(&self) {
        *self.umask_called.write().unwrap() = Some(Instant::now());
    }

    /// A copy of what is known about the process of thread `tid`.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    pub fn info(&self, tid: i32) -> TraceeInfo {
        let tgid = self.tgid(tid);
        self.ensure(tgid);
        self.procs.read().unwrap().get(&tgid).cloned().unwrap_or_default()
    }

    /// Changes the state of the process of thread `tid` in place.
    ///
    /// Without ptrace, children forked since the last change are registered
    /// first, with the state the parent had when it forked them.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    /// * `f` - The change.
    pub fn update(&self, tid: i32, f: impl FnOnce(&mut TraceeInfo)) {
        let tgid = self.tgid(tid);
        self.ensure(tgid);
        if self.lazy {
            self.settle_forks(tgid, tid);
        }
        let mut p = self.procs.write().unwrap();
        f(p.entry(tgid).or_default());
    }

    /// Registers `child` with a copy of `parent`'s state (ptrace fork event).
    ///
    /// # Arguments
    /// * `parent` - Thread id of the forking thread.
    /// * `child` - New process (or thread) id.
    pub fn fork(&self, parent: i32, child: i32) {
        let tgid = self.tgid(parent);
        let mut p = self.procs.write().unwrap();
        let info = p.get(&tgid).cloned().unwrap_or_default();
        if info.pending.is_some() {
            self.shim.fetch_add(1, Ordering::Relaxed);
        }
        p.insert(child, info);
    }

    /// The view of the process of thread `tid`, if it has one of its own.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    pub fn view_of(&self, tid: i32) -> Option<Arc<View>> {
        let tgid = self.tgid(tid);
        self.ensure(tgid);
        self.procs.read().unwrap().get(&tgid).and_then(|t| t.view.clone())
    }

    /// Takes a snapshot of the forking process for the child to inherit (no ptrace).
    ///
    /// # Arguments
    /// * `tid` - Thread calling `clone`, `fork` or `vfork`.
    /// * `vfork` - The child shares the parent's memory until it execs.
    pub fn forked(&self, tid: i32, vfork: bool) {
        let tgid = self.tgid(tid);
        self.settle_forks(tgid, tid);
        let mut info = self.info(tgid);
        if let Some(pending) = &mut info.pending {
            pending.restore = None;
        }
        info.vfork_parent = if vfork { Some(tgid) } else { None };
        info.forked_at = boot_ticks();
        self.forks
            .lock()
            .unwrap()
            .entry(tgid)
            .or_default()
            .push_back((tid, info));
    }

    /// Forgets a process or thread that exited.
    ///
    /// Snapshots it left for unborn children move to the orphan list.
    ///
    /// # Arguments
    /// * `pid` - Thread or process id.
    pub fn forget(&self, pid: i32) {
        self.tids
            .write()
            .unwrap()
            .retain(|t, (g, _)| *t != pid && *g != pid);
        self.umasks
            .write()
            .unwrap()
            .retain(|t, (_, at)| *t != pid && at.elapsed() < TID_TTL);
        let Some(gone) = self.procs.write().unwrap().remove(&pid) else {
            return;
        };
        if let Some(pending) = gone.pending {
            self.shim.fetch_sub(1, Ordering::Relaxed);
            if let Some(place) = pending.restore {
                self.rewrites.release(place);
            }
        }
        self.rewrites.forget(pid);
        if let Some(q) = self.forks.lock().unwrap().remove(&pid) {
            let now = Instant::now();
            let mut orphans = self.orphans.lock().unwrap();
            orphans.extend(q.into_iter().map(|(_, s)| (now, s)));
        }
        let mut r = self.reaper.lock().unwrap();
        if let Some(r) = r.as_mut()
            && let Some(fd) = r.pidfds.remove(&pid)
        {
            unsafe { libc::close(fd) };
        }
    }

    /// Records the executable the process of `tid` now runs.
    ///
    /// # Arguments
    /// * `tid` - Thread or process id.
    /// * `guest` - Canonical guest path of the executable.
    /// * `host` - Its host path.
    /// * `file` - What of the exec is held open, see [`TraceeInfo::exe_file`].
    pub fn set_exe(&self, tid: i32, guest: Vec<u8>, host: Vec<u8>, file: Option<Arc<OwnedFd>>) {
        self.update(tid, |t| {
            t.exe_file = file;
            t.exe_guest = Some(guest);
            t.exe_host = Some(host);
            t.undumpable = false;
            t.vfork_parent = None;
        });
    }

    /// Records what the exec thread `tid` makes may load (see `ExecPlan::identity`).
    pub fn expect_exec(&self, tid: i32, identity: Option<(u64, u64)>) {
        let expect = match identity {
            Some(id) => ExecExpect::Object(id),
            None => ExecExpect::Any,
        };
        self.update(tid, |t| t.exec_expect = expect);
    }

    /// What the exec of the process of `tid` could load, taken.
    pub fn take_exec_expectation(&self, tid: i32) -> ExecExpect {
        let mut found = ExecExpect::Any;
        self.update(tid, |t| found = std::mem::take(&mut t.exec_expect));
        found
    }

    /// Where the string at `addr` of thread `tid`'s memory is counted in [`ProcTable::rewrites`]:
    /// under the process it was `vfork`ed from while it shares that one's memory.
    pub fn string_place(&self, tid: i32, addr: u64) -> Place {
        let mut owner = self.tgid(tid);
        for _ in 0..MAX_ANCESTRY {
            match self.info(owner).vfork_parent {
                Some(parent) => owner = parent,
                None => break,
            }
        }
        (owner, addr)
    }

    /// Whether the process of thread `tid` still reads as dumpable.
    pub fn dumpable(&self, tid: i32) -> bool {
        !self.info(tid).undumpable
    }

    /// Records the dumpable flag the process of thread `tid` set.
    pub fn set_dumpable(&self, tid: i32, dumpable: bool) {
        self.update(tid, |t| t.undumpable = !dumpable);
    }

    /// The recorded guest program of thread `tid`, if any.
    pub fn exe_of(&self, tid: i32) -> Option<Vec<u8>> {
        self.info(tid).exe_guest
    }

    /// The virtual working directory of the process of `tid` (no ptrace).
    pub fn cwd_of(&self, tid: i32) -> Option<Cwd> {
        self.info(tid).cwd
    }

    /// Replaces the virtual working directory of the process of `tid`.
    pub fn set_cwd(&self, tid: i32, cwd: Cwd) {
        self.update(tid, |t| t.cwd = Some(cwd));
    }

    /// The virtual identity of the process of `tid` (root until changed).
    pub fn ids(&self, tid: i32) -> Option<Ids> {
        self.info(tid).ids
    }

    /// Replaces the virtual identity of the process of `tid`.
    pub fn set_ids(&self, tid: i32, ids: Ids) {
        self.update(tid, |t| t.ids = Some(ids));
    }

    /// Supplementary groups of the process of `tid`, if `setgroups` was called.
    pub fn groups(&self, tid: i32) -> Option<Vec<u32>> {
        self.info(tid).groups
    }

    /// Records the supplementary groups of the process of `tid`.
    pub fn set_groups(&self, tid: i32, groups: Vec<u32>) {
        self.update(tid, |t| t.groups = Some(groups));
    }

    /// Marks process `tgid` as about to run the exec shim for `pending`.
    pub fn shim_enter(&self, tgid: i32, pending: PendingExec) {
        self.shim.fetch_add(1, Ordering::Relaxed);
        self.update(tgid, |t| {
            t.pending = Some(pending);
        });
    }

    /// The pending exec of process `tgid`, if it is in the shim.
    pub fn shim_pending(&self, tgid: i32) -> Option<PendingExec> {
        if self.shim.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.ensure(tgid);
        self.procs
            .read()
            .unwrap()
            .get(&tgid)
            .and_then(|t| t.pending.clone())
    }

    /// Takes the string the pending exec of process `tgid` left rewritten, for the caller to
    /// put back.
    pub fn shim_string(&self, tgid: i32) -> Option<Place> {
        let mut p = self.procs.write().unwrap();
        p.get_mut(&tgid)?.pending.as_mut()?.restore.take()
    }

    /// Clears the shim mark of process `tgid`.
    pub fn shim_leave(&self, tgid: i32) {
        let mut p = self.procs.write().unwrap();
        if let Some(t) = p.get_mut(&tgid)
            && t.pending.take().is_some()
        {
            self.shim.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Makes sure process `tgid` has an entry, discovering its ancestry if needed.
    fn ensure(&self, tgid: i32) {
        if !self.lazy || self.procs.read().unwrap().contains_key(&tgid) {
            return;
        }
        self.discover(tgid, 0);
    }

    /// Registers `tgid` with the state of its parent, walking up as needed.
    ///
    /// A parent that is still known contributes the snapshot it took at the
    /// fork, or its current state.  A process whose parent is gone (reparented
    /// to init or to the supervisor) takes the oldest orphaned snapshot, or
    /// the defaults.
    fn discover(&self, tgid: i32, depth: usize) {
        let me = std::process::id() as i32;
        let ppid = read_status(tgid).map(|(_, p)| p).unwrap_or(0);
        let state = if ppid > 1 && ppid != me && depth < MAX_ANCESTRY {
            if !self.procs.read().unwrap().contains_key(&ppid) {
                self.discover(ppid, depth + 1);
            }
            match self.take_fork(ppid, None, tgid) {
                Some(s) => s,
                None => {
                    let mut s = self.procs.read().unwrap().get(&ppid).cloned().unwrap_or_default();
                    s.vfork_parent = None;
                    s
                }
            }
        } else {
            let mut orphans = self.orphans.lock().unwrap();
            while let Some((at, _)) = orphans.front()
                && at.elapsed() > ORPHAN_TTL
            {
                orphans.pop_front();
            }
            match orphan_for(&orphans, start_ticks(tgid)) {
                Attribution::Snapshot(i) => orphans.remove(i).map(|(_, s)| s).unwrap_or_default(),
                Attribution::None => self.defaults.read().unwrap().clone(),
                Attribution::Ambiguous => {
                    // Forks of different views a child could be any of: it gets none of them,
                    // as another branch's view would let it reach what its own does not.
                    drop(orphans);
                    unsafe { libc::kill(tgid, libc::SIGKILL) };
                    return;
                }
            }
        };
        let pending = state.pending.is_some();
        let inserted = self.procs.write().unwrap().try_insert_entry(tgid, state);
        if inserted {
            if pending {
                self.shim.fetch_add(1, Ordering::Relaxed);
            }
            self.watch(tgid);
        }
    }

    /// Takes the snapshot of the fork that made `child`, if one is queued.
    ///
    /// # Arguments
    /// * `parent` - The process that forked.
    /// * `forker` - The thread of it that did, where that is known.
    /// * `child` - The new process.
    fn take_fork(&self, parent: i32, forker: Option<i32>, child: i32) -> Option<TraceeInfo> {
        // Threads that fork at once have a snapshot each: the child's is its own forker's.
        let forker = forker.or_else(|| {
            let forkers: Vec<i32> = {
                let forks = self.forks.lock().unwrap();
                forks.get(&parent)?.iter().map(|(tid, _)| *tid).collect()
            };
            if forkers.len() < 2 {
                return None;
            }
            let forked = |tid: &i32| children(parent, *tid).is_some_and(|c| c.contains(&child));
            forkers.into_iter().find(forked)
        });
        let mut forks = self.forks.lock().unwrap();
        let queue = forks.get_mut(&parent).filter(|q| !q.is_empty())?;
        let start = start_ticks(child);
        let i = queue.iter().position(|(tid, s)| {
            forker.is_none_or(|f| f == *tid)
                && match (start, s.forked_at) {
                    (Some(start), Some(at)) => {
                        start + FORK_SLACK_TICKS >= at && start <= at + FORK_LATEST_TICKS
                    }
                    _ => true,
                }
        })?;
        queue.remove(i).map(|(_, s)| s)
    }

    /// Settles the snapshot thread `tid` of process `tgid` left at its last fork: that fork is
    /// over, as the thread is making another call.  The child is registered with it if there
    /// is one, and the snapshot is dropped otherwise, or it would go to a later child, which
    /// would start in the working directory and view of then.
    fn settle_forks(&self, tgid: i32, tid: i32) {
        let left = |forks: &HashMap<i32, VecDeque<(i32, TraceeInfo)>>| {
            forks
                .get(&tgid)
                .is_some_and(|q| q.iter().any(|(forker, _)| *forker == tid))
        };
        if !left(&self.forks.lock().unwrap()) {
            return;
        }
        // The latest child is the last fork's: one before it that ended may still be listed.
        if let Some(pid) = latest_child(tgid, tid)
            && !self.procs.read().unwrap().contains_key(&pid)
            && let Some(state) = self.take_fork(tgid, Some(tid), pid)
        {
            let pending = state.pending.is_some();
            if self.procs.write().unwrap().try_insert_entry(pid, state) {
                if pending {
                    self.shim.fetch_add(1, Ordering::Relaxed);
                }
                self.watch(pid);
            }
        }
        if let Some(queue) = self.forks.lock().unwrap().get_mut(&tgid) {
            queue.retain(|(forker, _)| *forker != tid);
        }
    }

    /// Starts watching `tgid` for exit, if a reaper is running.
    fn watch(&self, tgid: i32) {
        let mut r = self.reaper.lock().unwrap();
        let Some(r) = r.as_mut() else { return };
        if r.pidfds.contains_key(&tgid) {
            return;
        }
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, tgid, 0) } as i32;
        if pidfd < 0 {
            return;
        }
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: tgid as u32 as u64,
        };
        if unsafe { libc::epoll_ctl(r.epoll, libc::EPOLL_CTL_ADD, pidfd, &mut ev) } < 0 {
            unsafe { libc::close(pidfd) };
            return;
        }
        r.pidfds.insert(tgid, pidfd);
    }

    /// Starts the reaper thread, which forgets processes as they exit.
    ///
    /// Processes registered before the reaper started are watched from here on.
    ///
    /// # Arguments
    /// * `table` - The table to reap; the thread holds a reference for its life.
    ///
    /// # Errors
    /// Errno from `epoll_create1`.
    pub fn start_reaper(table: &Arc<ProcTable>) -> Result<()> {
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(errno());
        }
        *table.reaper.lock().unwrap() = Some(Reaper {
            epoll,
            pidfds: HashMap::new(),
        });
        let known: Vec<i32> = table.procs.read().unwrap().keys().copied().collect();
        for pid in known {
            table.watch(pid);
        }
        let t = table.clone();
        std::thread::Builder::new()
            .name("reaper".into())
            .spawn(move || {
                let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
                loop {
                    let n = unsafe { libc::epoll_wait(epoll, events.as_mut_ptr(), 64, -1) };
                    if n < 0 {
                        if errno() == libc::EINTR {
                            continue;
                        }
                        return;
                    }
                    for ev in &events[..n as usize] {
                        t.forget(ev.u64 as u32 as i32);
                    }
                }
            })
            .map_err(|_| libc::EAGAIN)?;
        Ok(())
    }
}

/// Inserts only when the key is absent; true when inserted.
trait TryInsert {
    fn try_insert_entry(&mut self, key: i32, value: TraceeInfo) -> bool;
}

impl TryInsert for HashMap<i32, TraceeInfo> {
    fn try_insert_entry(&mut self, key: i32, value: TraceeInfo) -> bool {
        if self.contains_key(&key) {
            return false;
        }
        self.insert(key, value);
        true
    }
}

/// What an exec under way may load, as its plan found it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum ExecExpect {
    /// Whatever the kernel loads (no plan, or a format only `binfmt_misc` runs).
    #[default]
    Any,
    /// The object of this device and inode.
    Object((u64, u64)),
}

/// Which orphaned fork snapshot a process whose parent exited first takes.
#[derive(Debug, PartialEq)]
enum Attribution {
    /// The snapshot at this index of the orphan list.
    Snapshot(usize),
    /// None is left: the process takes the defaults.
    None,
    /// Snapshots of different views could each be its parent's.
    Ambiguous,
}

/// Ticks of the boot clock the fork snapshot and the child's start time may differ by: the
/// child starts within the fork, a tick boundary between the two moving it by one.
const FORK_SLACK_TICKS: u64 = 2;

/// Longest a fork takes from its notification to the child's start.
const FORK_LATEST_TICKS: u64 = 200;

/// The processes thread `tid` of process `tgid` forked and that are not reaped, in that order;
/// `None` on a kernel without the list.
fn children(tgid: i32, tid: i32) -> Option<Vec<i32>> {
    let list = crate::sys::proc_text(format!("/proc/{tgid}/task/{tid}/children")).ok()?;
    Some(list.split_whitespace().filter_map(|p| p.parse().ok()).collect())
}

/// The latest process thread `tid` of process `tgid` forked, of those not reaped, or the
/// process's latest child on a kernel without the thread's list.
fn latest_child(tgid: i32, tid: i32) -> Option<i32> {
    if let Some(children) = children(tgid, tid) {
        return children.last().copied();
    }
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| read_status(pid).is_some_and(|(_, parent)| parent == tgid))
        .max_by_key(|&pid| start_ticks(pid))
}

/// Picks the orphan snapshot of the fork that made a process started at `start` (boot ticks):
/// the snapshots of forks at that moment, the oldest of them where they all name one view.
/// Without a start time to go by, the orphans are its candidates as a whole.
fn orphan_for(orphans: &VecDeque<(Instant, TraceeInfo)>, start: Option<u64>) -> Attribution {
    let candidates: Vec<usize> = orphans
        .iter()
        .enumerate()
        .filter(|(_, (_, s))| match (start, s.forked_at) {
            (Some(start), Some(at)) => start.abs_diff(at) <= FORK_SLACK_TICKS,
            _ => true,
        })
        .map(|(i, _)| i)
        .collect();
    let Some(&first) = candidates.first() else {
        return if orphans.is_empty()
            || orphans
                .iter()
                .all(|(_, s)| same_view(&s.view, &orphans[0].1.view))
        {
            orphans
                .front()
                .map_or(Attribution::None, |_| Attribution::Snapshot(0))
        } else {
            Attribution::Ambiguous
        };
    };
    if candidates
        .iter()
        .all(|&i| same_view(&orphans[i].1.view, &orphans[first].1.view))
    {
        Attribution::Snapshot(first)
    } else {
        Attribution::Ambiguous
    }
}

/// Whether two processes' views are one.
fn same_view(a: &Option<Arc<View>>, b: &Option<Arc<View>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// The boot clock now, in the clock ticks `/proc/<pid>/stat` counts a start time in.
fn boot_ticks() -> Option<u64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    Some(ts.tv_sec as u64 * hz + ts.tv_nsec as u64 * hz / 1_000_000_000)
}

/// The start time of process `pid`, in boot clock ticks.
fn start_ticks(pid: i32) -> Option<u64> {
    let s = crate::sys::proc_text(format!("/proc/{pid}/stat")).ok()?;
    s[s.rfind(')')? + 2..].split(' ').nth(19)?.parse().ok()
}

/// `(Tgid, PPid)` of a thread from `/proc/<tid>/status`.
///
/// # Arguments
/// * `tid` - Thread id.
pub fn read_status(tid: i32) -> Option<(i32, i32)> {
    let s = crate::sys::proc_text(format!("/proc/{tid}/status")).ok()?;
    let (mut tgid, mut ppid) = (None, None);
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("Tgid:") {
            tgid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        }
        if tgid.is_some() && ppid.is_some() {
            break;
        }
    }
    Some((tgid?, ppid?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eager_table_copies_on_fork_and_forgets() {
        let me = std::process::id() as i32;
        let t = ProcTable::new(false);
        t.set_exe(me, b"/bin/x".to_vec(), b"/host/x".to_vec(), None);
        t.fork(me, 4_000_001);
        assert_eq!(t.exe_of(4_000_001), Some(b"/bin/x".to_vec()));
        t.forget(4_000_001);
        assert_eq!(t.exe_of(4_000_001), None);
        assert_eq!(t.tgid(me), me);
    }

    /// A name cut in the middle of a character hides nothing else of the thread's.
    #[test]
    fn a_thread_with_any_name_is_known() {
        let me = std::process::id() as i32;
        let named = std::thread::spawn(|| {
            unsafe { libc::prctl(libc::PR_SET_NAME, c"\xed\x95\x9c\xea".as_ptr()) };
            let tid = unsafe { libc::gettid() };
            (
                tid,
                read_status(tid).map(|(tgid, _)| tgid),
                start_ticks(tid).is_some(),
            )
        });
        let (tid, tgid, started) = named.join().unwrap();
        assert!(tid != me && started);
        assert_eq!(tgid, Some(me));
    }

    /// A umask is kept until a tracee changes one, and read again until that call is done.
    #[test]
    fn a_umask_is_read_again_after_a_call() {
        let me = std::process::id() as i32;
        let t = ProcTable::new(true);
        let real = t.umask(me);
        let stands = |t: &ProcTable| {
            t.umasks
                .write()
                .unwrap()
                .insert(me, (real ^ 0o111, Instant::now()));
            t.umask(me) != real
        };
        assert!(stands(&t));
        t.umask_changes();
        assert!(!stands(&t));
        std::thread::sleep(UMASK_SETTLES);
        assert!(stands(&t));
        t.forget(me);
        assert_eq!(t.umask(me), real);
    }

    #[test]
    fn lazy_table_inherits_from_the_parent_and_takes_snapshots() {
        let me = std::process::id() as i32;
        let (_, parent) = read_status(me).unwrap();
        let t = ProcTable::new(true);
        let at = |guest: &str| Cwd {
            guest: guest.into(),
            dir: None,
        };
        let path = |cwd: Option<Cwd>| cwd.map(|c| String::from_utf8(c.guest).unwrap());
        t.register_root(
            parent,
            TraceeInfo {
                cwd: Some(at("/start")),
                ..Default::default()
            },
        );
        assert_eq!(path(t.cwd_of(me)).as_deref(), Some("/start"));
        // Forked by this thread, and settled by its next call: the child has the state of then,
        // and a fork whose child is gone, or that failed, leaves nothing to a later one.
        let tid = unsafe { libc::gettid() };
        t.forked(tid, false);
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        t.set_cwd(tid, at("/later"));
        assert_eq!(path(t.cwd_of(child.id() as i32)).as_deref(), Some("/start"));
        t.forked(tid, false);
        t.set_cwd(tid, at("/last"));
        assert!(t.forks.lock().unwrap()[&me].is_empty());
        child.kill().unwrap();
        child.wait().unwrap();
        t.forked(tid, false);
        t.forget(me);
        let orphan = t.orphans.lock().unwrap().front().cloned();
        assert_eq!(path(orphan.and_then(|(_, s)| s.cwd)).as_deref(), Some("/last"));
    }

    /// An orphan takes the snapshot of the fork its start time matches, any of several of one
    /// view, and none where forks of different views could each have made it.
    #[test]
    fn orphans_are_attributed_by_fork_time_and_never_across_views() {
        let procs = Arc::new(ProcTable::new(true));
        let cache = Arc::new(crate::fs::binding::DirCache::new());
        let config = crate::config::Config::default();
        let a = Some(Arc::new(View::new(&config, procs.clone(), cache.clone(), false)));
        let b = Some(Arc::new(View::new(&config, procs, cache, false)));
        let snap = |view: &Option<Arc<View>>, at: u64| {
            (
                Instant::now(),
                TraceeInfo {
                    view: view.clone(),
                    forked_at: Some(at),
                    ..Default::default()
                },
            )
        };
        let q: VecDeque<_> = [snap(&a, 100), snap(&b, 500)].into();
        assert_eq!(
            orphan_for(&q, Some(501)),
            Attribution::Snapshot(1),
            "the fork it started at"
        );
        assert_eq!(orphan_for(&q, Some(100)), Attribution::Snapshot(0));
        let q: VecDeque<_> = [snap(&a, 100), snap(&b, 101)].into();
        assert_eq!(
            orphan_for(&q, Some(100)),
            Attribution::Ambiguous,
            "two views at one moment"
        );
        let q: VecDeque<_> = [snap(&a, 100), snap(&a, 101)].into();
        assert_eq!(
            orphan_for(&q, Some(101)),
            Attribution::Snapshot(0),
            "one view: the oldest"
        );
        assert_eq!(orphan_for(&VecDeque::new(), Some(5)), Attribution::None);
        let q: VecDeque<_> = [snap(&a, 100), snap(&b, 900)].into();
        assert_eq!(
            orphan_for(&q, Some(5000)),
            Attribution::Ambiguous,
            "no fork at its start, and two views"
        );
    }

    #[test]
    fn shim_marks_are_per_process() {
        let t = ProcTable::new(false);
        assert!(t.shim_pending(7).is_none());
        t.shim_enter(
            7,
            PendingExec {
                by: 7,
                guest: b"/bin/true".to_vec(),
                host: b"/r/bin/true".to_vec(),
                file: None,
                restore: None,
                enter: None,
                cmdline_prefix: None,
            },
        );
        assert_eq!(t.shim_pending(7).map(|p| p.guest), Some(b"/bin/true".to_vec()));
        t.fork(7, 8);
        assert_eq!(t.shim_pending(8).map(|p| p.host), Some(b"/r/bin/true".to_vec()));
        t.shim_leave(7);
        assert!(t.shim_pending(7).is_none());
        assert!(t.shim_pending(8).is_some());
        t.forget(8);
        assert_eq!(t.shim.load(Ordering::Relaxed), 0);
    }
}
