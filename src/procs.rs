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
use crate::fs::translate::{Base, detranslate_path, read_link, unmarked};
use crate::state::View;
use crate::sys::{Result, SeccompNotif, errno};
use crate::syscall::rewrites::{Place, Rewrites};
use crate::syscall::undelivered::Undelivered;
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How long a cached thread-to-process mapping is trusted.
const TID_TTL: Duration = Duration::from_secs(1);

/// Longest a `umask` call is taken to be under way: the kernel does it some time after its
/// notification is answered, and a thread's next call says that it is done.
const UMASK_LATEST: Duration = Duration::from_secs(5);
/// Threads with a descriptor held for their call before those that are gone are looked for.
const HELD_MANY: usize = 64;
/// How long an orphaned fork snapshot stays claimable.
const ORPHAN_TTL: Duration = Duration::from_secs(10);
/// Times the snapshot of an orphan is looked for, 200 us apart.
const ORPHAN_TRIES: u32 = 100;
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
        let (host, removed) = unmarked(fd_path(dir).as_bytes(), link);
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

/// A syscall as the thread made it: its number and arguments.
pub type Call = (i64, [u64; 6]);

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
    /// On a fork snapshot, the process whose memory the child has a copy of: what stood
    /// rewritten there for a call is so in the copy too, and put back at the child's first call.
    pub copied_from: Option<i32>,
    /// The view this process lives in; `None` for the root view.
    pub view: Option<Arc<View>>,
    /// On a fork snapshot, the boot clock's tick of the fork, which the child's start time in
    /// `/proc` matches: what attributes the snapshot to a child whose parent exited first.
    pub forked_at: Option<u64>,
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
    /// When it was let through.
    pub at: Instant,
    /// Canonical guest path of the program.
    pub guest: Vec<u8>,
    /// Host path handed to the kernel.
    pub host: Vec<u8>,
    /// What becomes [`TraceeInfo::exe_file`].
    pub file: Option<Arc<OwnedFd>>,
    /// The path string rewritten for the exec, in the process's own memory or in that of
    /// the parent it was `vfork`ed from.
    pub restore: Vec<Place>,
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
    /// Goes off when the orphaned snapshots are to be looked through.
    timer: i32,
}

/// What the reaper's epoll reports for its timer, where it has the pid for a process.
const TIMER: u64 = u64::MAX;

/// When a snapshot orphaned now is first looked at, and how long after that again.
const CHILDLESS_AFTER: Duration = Duration::from_millis(100);
const CHILDLESS_AGAIN: Duration = Duration::from_secs(1);

/// A fork notified without ptrace, whose child is not known yet.
#[derive(Clone, Debug)]
struct Fork {
    /// The thread that forks.
    tid: i32,
    /// The children it had before; `None` on a kernel that does not list them.  The list is in
    /// the order they came, so the first one new to it is the fork's, and an orphan the process
    /// adopts comes after.
    siblings: Option<Vec<i32>>,
    /// The process's state.
    state: TraceeInfo,
}

impl Fork {
    /// The child, of process `parent`.
    ///
    /// # Returns
    /// `None` where the kernel does not tell, `Some(None)` where there is none any more.
    fn child(&self, parent: i32) -> Option<Option<i32>> {
        let now = children(parent, self.tid)?;
        let before = self.siblings.as_ref()?;
        Some(now.into_iter().find(|pid| !before.contains(pid)))
    }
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
    /// Threads whose `umask` call may not be done yet, since when, and their number.
    umask_calls: Mutex<HashMap<i32, Instant>>,
    umask_open: AtomicUsize,
    /// Objects a thread's rewritten call names through `/proc/<supervisor>/fd`, held open
    /// until the thread's next stop or notification, by when that call was made, or its end.
    held: Mutex<HashMap<i32, Vec<Arc<OwnedFd>>>>,
    /// The execs of each process that wait for another thread's to be over, oldest first; there is
    /// an entry as long as a thread serves them.
    pub exec_queues: Mutex<HashMap<i32, VecDeque<SeccompNotif>>>,
    /// Threads that make another call before their exec, for the tracer.
    detoured: Mutex<HashSet<i32>>,
    /// Threads whose call is not to be made again (see [`ProcTable::taken`]).
    taken: Mutex<HashMap<i32, (u64, Call)>>,
    /// Answers that signals kept from their threads.
    pub undelivered: Undelivered,
    /// Set once any process has a view of its own.
    nested: AtomicBool,
    /// Locked while a fork's snapshot is on its way to the child, so that no other thread finds
    /// it in neither place.
    attributing: Mutex<()>,
    /// State given to a process whose ancestry leads nowhere known.
    defaults: RwLock<TraceeInfo>,
    /// Snapshots taken at `clone`, waiting for the child, keyed by parent, each with the
    /// thread that forked.  A thread has one at most: its next call finds the child of the
    /// one before, or finds it gone.
    forks: Mutex<HashMap<i32, VecDeque<Fork>>>,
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
            umask_calls: Mutex::new(HashMap::new()),
            umask_open: AtomicUsize::new(0),
            held: Mutex::new(HashMap::new()),
            exec_queues: Mutex::new(HashMap::new()),
            detoured: Mutex::new(HashSet::new()),
            taken: Mutex::new(HashMap::new()),
            undelivered: Undelivered::default(),
            nested: AtomicBool::new(false),
            attributing: Mutex::new(()),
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
        let tgid = if leads(tid) {
            tid
        } else {
            read_status(tid).map_or(tid, |(tgid, _)| tgid)
        };
        self.tids.write().unwrap().insert(tid, (tgid, Instant::now()));
        tgid
    }

    /// Umask of thread `tid`, cached for [`TID_TTL`] while no tracee calls `umask`.
    ///
    /// # Arguments
    /// * `tid` - Thread id.
    pub fn umask(&self, tid: i32) -> u32 {
        let called = *self.umask_called.read().unwrap();
        if !self.umask_changing()
            && let Some((umask, at)) = self.umasks.read().unwrap().get(&tid)
            && at.elapsed() < TID_TTL
            && called.is_none_or(|called| *at > called)
        {
            return *umask;
        }
        let at = Instant::now();
        let umask = crate::sys::umask_of(tid as u32);
        self.umasks.write().unwrap().insert(tid, (umask, at));
        umask
    }

    /// Notes that thread `tid` is about to change its umask.
    pub fn umask_changes(&self, tid: i32) {
        let mut calls = self.umask_calls.lock().unwrap();
        calls.insert(tid, Instant::now());
        self.umask_open.store(calls.len(), Ordering::SeqCst);
        *self.umask_called.write().unwrap() = Some(Instant::now());
    }

    /// Whether any thread's `umask` call may still be under way.
    fn umask_changing(&self) -> bool {
        if self.umask_open.load(Ordering::SeqCst) == 0 {
            return false;
        }
        self.umasks_settle(|_, since| since.elapsed() > UMASK_LATEST);
        self.umask_open.load(Ordering::SeqCst) != 0
    }

    /// Ends the `umask` calls `done` names: what was read before now does not count.
    fn umasks_settle(&self, done: impl Fn(i32, Instant) -> bool) {
        let mut calls = self.umask_calls.lock().unwrap();
        let before = calls.len();
        calls.retain(|&tid, &mut since| !done(tid, since));
        if calls.len() != before {
            *self.umask_called.write().unwrap() = Some(Instant::now());
            self.umask_open.store(calls.len(), Ordering::SeqCst);
        }
    }

    /// Holds `fd` open for the call thread `tid` is about to make.
    pub fn hold(&self, tid: i32, fd: Arc<OwnedFd>) {
        let mut held = self.held.lock().unwrap();
        held.entry(tid).or_default().push(fd);
        // A thread that ended after such a call says nothing any more.
        if held.len() >= HELD_MANY && held.len().is_power_of_two() {
            held.retain(|&t, _| t == tid || std::path::Path::new(&format!("/proc/{t}")).exists());
        }
    }

    /// Notes that `EINTR` is an answer of the call thread `tid` makes, one let into the kernel that
    /// may wait there, such as the open of a FIFO.
    ///
    /// # Arguments
    /// * `tid` - The thread.
    /// * `id` - Its notification's id, which grows from call to call.
    /// * `call` - The call.
    pub fn taken(&self, tid: i32, id: u64, call: Call) {
        self.taken.lock().unwrap().insert(tid, (id, call));
    }

    /// Whether thread `tid`'s `call` is one of [`ProcTable::taken`], and not one after it that the
    /// supervisor has yet to receive.
    pub fn is_taken(&self, tid: i32, call: &Call) -> bool {
        self.taken
            .lock()
            .unwrap()
            .get(&tid)
            .is_some_and(|(_, taken)| taken == call)
    }

    /// Notes that thread `tid` stopped or made another call: its previous one is made.
    ///
    /// # Arguments
    /// * `tid` - The thread.
    /// * `id` - The new notification's id, or `None` for a stop.  One that comes late, for a call
    ///   a signal ended, says nothing of the calls after it.
    pub fn called_again(&self, tid: i32, id: Option<u64>) {
        if self.umask_open.load(Ordering::SeqCst) != 0 {
            self.umasks_settle(|t, _| t == tid);
        }
        let mut held = self.held.lock().unwrap();
        if !held.is_empty() {
            held.remove(&tid);
        }
        drop(held);
        let mut taken = self.taken.lock().unwrap();
        if taken
            .get(&tid)
            .is_some_and(|(made, _)| id.is_none_or(|id| id > *made))
        {
            taken.remove(&tid);
        }
    }

    /// Notes that a process is about to get a view of its own.
    pub fn nest(&self) {
        self.nested.store(true, Ordering::Relaxed);
    }

    /// Whether any process has a view of its own.
    pub fn is_nested(&self) -> bool {
        self.nested.load(Ordering::Relaxed)
    }

    /// A copy of what is known about process `pid`, which a call names and did not make.
    ///
    /// # Returns
    /// `None` for a process that is not the guest's: the pids of a guest are the host's, so it
    /// can name any.
    pub fn named(&self, pid: i32) -> Option<TraceeInfo> {
        let tgid = self.tgid(pid);
        let known = || self.procs.read().unwrap().get(&tgid).cloned();
        known().or_else(|| (self.lazy && self.is_guest(tgid) && self.discover(tgid)).then(known)?)
    }

    /// Registers the process of thread `tid`, which makes a call, if it is not known.
    ///
    /// # Returns
    /// `false` for one that is killed for it (see [`ProcTable::ensure`]): its call is not to be
    /// served, as no view is its own.
    pub fn admit(&self, tid: i32) -> bool {
        if !self.lazy {
            return true;
        }
        let tgid = self.tgid(tid);
        self.ensure(tgid);
        self.procs.read().unwrap().contains_key(&tgid)
    }

    /// Whether process `tgid`, not known yet, descends from the first tracee.
    fn is_guest(&self, tgid: i32) -> bool {
        let me = std::process::id() as i32;
        let mut pid = tgid;
        for _ in 0..MAX_ANCESTRY {
            if self.procs.read().unwrap().contains_key(&pid) {
                return true;
            }
            match read_status(pid) {
                // The orphans are ours, and so may be children of the program that became us.
                Some((_, ppid)) if ppid == me => return filters(pid) > filters(me),
                Some((_, ppid)) if ppid > 1 => pid = ppid,
                _ => return false,
            }
        }
        false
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
            pending.restore.clear();
        }
        let memory = self.string_place(tgid, 0).0;
        info.vfork_parent = vfork.then_some(tgid);
        info.copied_from = (!vfork).then_some(memory);
        info.forked_at = boot_ticks();
        self.forks
            .lock()
            .unwrap()
            .entry(tgid)
            .or_default()
            .push_back(Fork {
                tid,
                siblings: children(tgid, tid),
                state: info,
            });
    }

    /// Forgets a process or thread that exited.
    ///
    /// Snapshots it left for unborn children move to the orphan list.
    ///
    /// # Arguments
    /// * `pid` - Thread or process id.
    pub fn forget(&self, pid: i32) {
        let mut threads = vec![pid];
        self.tids.write().unwrap().retain(|&t, (g, _)| {
            if *g == pid && t != pid {
                threads.push(t);
            }
            t != pid && *g != pid
        });
        self.held.lock().unwrap().retain(|t, _| !threads.contains(t));
        self.taken.lock().unwrap().retain(|t, _| !threads.contains(t));
        self.undelivered.forget(|t| threads.contains(&t));
        if self.umask_open.load(Ordering::SeqCst) != 0 {
            self.umasks_settle(|t, _| threads.contains(&t));
        }
        self.umasks
            .write()
            .unwrap()
            .retain(|t, (_, at)| *t != pid && at.elapsed() < TID_TTL);
        let attributing = self.attributing.lock().unwrap();
        let Some(gone) = self.procs.write().unwrap().remove(&pid) else {
            return;
        };
        if let Some(pending) = gone.pending {
            self.shim.fetch_sub(1, Ordering::Relaxed);
            for place in pending.restore {
                self.rewrites.release(place);
            }
        }
        self.rewrites.forget(pid);
        let left = self.forks.lock().unwrap().remove(&pid);
        for Fork { state, .. } in left.into_iter().flatten() {
            // Its orphans are ours by now, or a guest's that adopts them.
            let me = std::process::id() as i32;
            match self.uncalled(me, me, state.forked_at)[..] {
                [child] => self.adopt(child, state),
                _ => self.orphans.lock().unwrap().push_back((Instant::now(), state)),
            }
        }
        drop(attributing);
        if !self.orphans.lock().unwrap().is_empty() {
            self.look_through_orphans(CHILDLESS_AFTER);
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

    /// The virtual working directory of the process of `tid` (no ptrace).
    pub fn cwd_of(&self, tid: i32) -> Option<Cwd> {
        self.info(tid).cwd
    }

    /// Replaces the virtual working directory of the process of `tid`.
    pub fn set_cwd(&self, tid: i32, cwd: Cwd) {
        self.update(tid, |t| t.cwd = Some(cwd));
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
    ///
    /// Where another of its threads has an exec under way, whichever the kernel carries out ends
    /// both, and puts back what either had rewritten.
    pub fn shim_enter(&self, tgid: i32, mut pending: PendingExec) {
        self.shim.fetch_add(1, Ordering::Relaxed);
        self.update(tgid, |t| {
            if let Some(other) = t.pending.take() {
                self.shim.fetch_sub(1, Ordering::Relaxed);
                pending.restore.extend(other.restore);
            }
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

    /// Takes the strings the pending exec of process `tgid` left rewritten, for the caller to
    /// put back.
    pub fn shim_strings(&self, tgid: i32) -> Vec<Place> {
        let mut p = self.procs.write().unwrap();
        p.get_mut(&tgid)
            .and_then(|t| t.pending.as_mut())
            .map(|pending| std::mem::take(&mut pending.restore))
            .unwrap_or_default()
    }

    /// Notes whether thread `tid` has another call to make before its exec.
    pub fn detour(&self, tid: i32, on: bool) {
        let mut detoured = self.detoured.lock().unwrap();
        if on {
            detoured.insert(tid);
        } else {
            detoured.remove(&tid);
        }
    }

    /// Whether the exec of thread `tid` is still to be made.
    pub fn is_detoured(&self, tid: i32) -> bool {
        self.detoured.lock().unwrap().contains(&tid)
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

    /// Makes sure process `tgid`, which made a call, has an entry, discovering its ancestry if
    /// needed.
    ///
    /// One that cannot be told from children of processes in other views gets none of theirs,
    /// as it could reach there what its own does not show: it is killed.
    fn ensure(&self, tgid: i32) {
        if !self.lazy || self.procs.read().unwrap().contains_key(&tgid) {
            return;
        }
        if !self.discover(tgid) && filters(tgid) > filters(std::process::id() as i32) {
            unsafe { libc::kill(tgid, libc::SIGKILL) };
        }
    }

    /// Registers `tgid`, a process of the guest's.
    ///
    /// # Returns
    /// `false` where its state cannot be told.
    fn discover(&self, tgid: i32) -> bool {
        let _attributing = self.attributing.lock().unwrap();
        self.register(tgid, 0)
    }

    /// Registers `tgid` with the state of its parent, walking up as needed.
    fn register(&self, tgid: i32, depth: usize) -> bool {
        if self.procs.read().unwrap().contains_key(&tgid) {
            return true;
        }
        let Some(state) = self.state_at_fork(tgid, depth) else {
            return false;
        };
        self.adopt(tgid, state);
        true
    }

    /// The state `tgid` was forked with.
    ///
    /// A parent that is still known contributes the snapshot it took at the
    /// fork, or its current state.  A process whose parent is gone (reparented
    /// to the supervisor, or to a guest that adopts orphans) takes the orphaned
    /// snapshot of its start, and the defaults where there is only one view.
    fn state_at_fork(&self, tgid: i32, depth: usize) -> Option<TraceeInfo> {
        let me = std::process::id() as i32;
        let (_, ppid) = read_status(tgid)?;
        let mut parent = ppid > 1 && ppid != me && depth < MAX_ANCESTRY;
        if parent && !self.register(ppid, depth + 1) {
            if !has_ended(ppid) {
                return None;
            }
            // It ended since its pid was read, and was forgotten.
            parent = false;
        }
        if parent && let Some(state) = self.take_fork(ppid, tgid) {
            return Some(state);
        }
        let start = start_ticks(tgid);
        let forked_now = |orphans: &VecDeque<(Instant, TraceeInfo)>| {
            start.is_some_and(|start| orphans.iter().any(|(_, s)| started_in(start, s.forked_at)))
        };
        // An orphan's parent has ended, but may not show it for a moment yet.
        let mut tries = if parent { 1 } else { ORPHAN_TRIES };
        let mut orphans = loop {
            self.orphan_the_forks_of_the_dead();
            let mut orphans = self.orphans.lock().unwrap();
            while let Some((at, _)) = orphans.front()
                && at.elapsed() > ORPHAN_TTL
            {
                orphans.pop_front();
            }
            tries -= 1;
            if tries == 0 || forked_now(&orphans) {
                break orphans;
            }
            drop(orphans);
            std::thread::sleep(Duration::from_micros(200));
        };
        if parent && !forked_now(&orphans) {
            let procs = self.procs.read().unwrap();
            let mut state = procs.get(&ppid).cloned()?;
            let sharer = |&pid: &i32| procs.get(&pid).and_then(|t| t.vfork_parent);
            let owner = std::iter::successors(Some(ppid), sharer)
                .take(MAX_ANCESTRY)
                .last();
            state.vfork_parent = None;
            state.copied_from = owner;
            return Some(state);
        }
        match orphan_for(&orphans, start) {
            Attribution::Snapshot(i) => orphans.remove(i).map(|(_, s)| s),
            Attribution::None if !self.is_nested() => Some(self.defaults.read().unwrap().clone()),
            Attribution::None | Attribution::Ambiguous => None,
        }
    }

    /// Moves the snapshots of parents that have ended to the orphans': a child is reparented
    /// before the reaper hears of its parent's end.
    fn orphan_the_forks_of_the_dead(&self) {
        let parents: Vec<i32> = self.forks.lock().unwrap().keys().copied().collect();
        for parent in parents.into_iter().filter(|&p| has_ended(p)) {
            let left = self.forks.lock().unwrap().remove(&parent);
            let mut orphans = self.orphans.lock().unwrap();
            orphans.extend(left.into_iter().flatten().map(|f| (Instant::now(), f.state)));
            drop(orphans);
            self.look_through_orphans(CHILDLESS_AFTER);
        }
    }

    /// Has the reaper drop the snapshots without a child `after` a while, or sooner if it is to
    /// already.
    fn look_through_orphans(&self, after: Duration) {
        let Some(timer) = self.reaper.lock().unwrap().as_ref().map(|r| r.timer) else {
            return;
        };
        let mut set: libc::itimerspec = unsafe { std::mem::zeroed() };
        unsafe { libc::timerfd_gettime(timer, &mut set) };
        let left = Duration::new(set.it_value.tv_sec as u64, set.it_value.tv_nsec as u32);
        if left.is_zero() || left > after {
            set.it_value.tv_sec = after.as_secs() as _;
            set.it_value.tv_nsec = after.subsec_nanos() as _;
            unsafe { libc::timerfd_settime(timer, 0, &set, std::ptr::null_mut()) };
        }
    }

    /// Drops the orphaned snapshots whose child has ended without a call: no process is left that
    /// started as it did and is not known.  One holds its view, with the locks and descriptors of
    /// a nested sandbox, and nothing else may ever ask for it.
    fn drop_the_childless(&self) {
        let _attributing = self.attributing.lock().unwrap();
        if self.orphans.lock().unwrap().is_empty() {
            return;
        }
        // Ours last: a child whose adopter ends meanwhile comes to us.
        let mut parents: Vec<i32> = self.procs.read().unwrap().keys().copied().collect();
        parents.push(std::process::id() as i32);
        let starts: Vec<u64> = parents
            .into_iter()
            .flat_map(all_children)
            .filter(|pid| !self.procs.read().unwrap().contains_key(pid) && !has_ended(*pid))
            .filter_map(start_ticks)
            .collect();
        let now = boot_ticks();
        let mut orphans = self.orphans.lock().unwrap();
        orphans.retain(|(since, s)| {
            // Nor did it start after its parent was seen to have ended.
            let ended = now.map(|now| now.saturating_sub(ticks(since.elapsed())) + FORK_SLACK_TICKS);
            let mut starts = starts.iter();
            starts.any(|&start| started_in(start, s.forked_at) && ended.is_none_or(|end| start <= end))
        });
        let left = !orphans.is_empty();
        drop(orphans);
        if left {
            self.look_through_orphans(CHILDLESS_AGAIN);
        }
    }

    /// The children thread `tid` of process `parent` has, its own and orphans it adopts, that
    /// started as a fork at `forked_at` would and made no call yet, the nearest in time alone.
    ///
    /// One that ended needs no state, and may have had it.
    fn uncalled(&self, parent: i32, tid: i32, forked_at: Option<u64>) -> Vec<i32> {
        let known = |pid: i32| self.procs.read().unwrap().contains_key(&pid);
        let listed = children(parent, tid).unwrap_or_else(|| children_by_parent(parent));
        let found: Vec<(i32, u64)> = listed
            .into_iter()
            .filter(|&pid| !known(pid) && !has_ended(pid))
            .filter_map(|pid| Some((pid, start_ticks(pid)?)))
            .filter(|&(_, start)| started_in(start, forked_at))
            .map(|(pid, start)| (pid, forked_at.map_or(0, |at| start.abs_diff(at))))
            .collect();
        let nearest = found.iter().map(|&(_, apart)| apart).min().unwrap_or(0);
        let near = |&&(_, apart): &&(i32, u64)| apart <= nearest + FORK_SLACK_TICKS;
        found.iter().filter(near).map(|&(pid, _)| pid).collect()
    }

    /// Registers process `tgid` with `state`, unless it is by now.
    fn adopt(&self, tgid: i32, mut state: TraceeInfo) {
        let pending = state.pending.is_some();
        // Before it is known, as its calls are served from then on.
        if let Some(parent) = state.copied_from.take() {
            self.rewrites.mend(parent, tgid);
        }
        if self.procs.write().unwrap().try_insert_entry(tgid, state) {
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
    /// * `child` - The new process.
    fn take_fork(&self, parent: i32, child: i32) -> Option<TraceeInfo> {
        let queued: Vec<Fork> = self.forks.lock().unwrap().get(&parent)?.iter().cloned().collect();
        let start = start_ticks(child);
        // Threads that fork at once have a snapshot each: the child's is its own forker's.
        let made = queued.iter().find(|f| match f.child(parent) {
            Some(made) => made == Some(child),
            None => start.is_none_or(|start| started_in(start, f.state.forked_at)),
        })?;
        let mut forks = self.forks.lock().unwrap();
        let queue = forks.get_mut(&parent)?;
        let i = queue.iter().position(|f| f.tid == made.tid)?;
        queue.remove(i).map(|f| f.state)
    }

    /// Settles the snapshot thread `tid` of process `tgid` left at its last fork: that fork is
    /// over, as the thread is making another call.  The child is registered with it if there
    /// is one, and the snapshot is dropped otherwise, or it would go to a later child, which
    /// would start in the working directory and view of then.
    fn settle_forks(&self, tgid: i32, tid: i32) {
        let left = || {
            let forks = self.forks.lock().unwrap();
            forks.get(&tgid)?.iter().find(|f| f.tid == tid).cloned()
        };
        if left().is_none() {
            return;
        }
        let _attributing = self.attributing.lock().unwrap();
        // The child may have made a call, and taken it, meanwhile.
        let Some(fork) = left() else { return };
        if let Some(queue) = self.forks.lock().unwrap().get_mut(&tgid) {
            queue.retain(|f| f.tid != tid);
        }
        let child = fork
            .child(tgid)
            .unwrap_or_else(|| self.uncalled(tgid, tid, fork.state.forked_at).first().copied());
        if let Some(pid) = child {
            self.adopt(pid, fork.state);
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
        let timer =
            unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK) };
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: TIMER,
        };
        if timer < 0 || unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, timer, &mut ev) } < 0 {
            return Err(errno());
        }
        *table.reaper.lock().unwrap() = Some(Reaper {
            epoll,
            pidfds: HashMap::new(),
            timer,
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
                        if ev.u64 == TIMER {
                            let mut times = 0u64;
                            unsafe { libc::read(timer, (&raw mut times).cast(), 8) };
                            t.drop_the_childless();
                        } else {
                            t.forget(ev.u64 as u32 as i32);
                        }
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

/// The children of every thread of process `tgid`.
fn all_children(tgid: i32) -> Vec<i32> {
    let threads = std::fs::read_dir(format!("/proc/{tgid}/task")).into_iter();
    let threads = threads
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
    let listed: Option<Vec<Vec<i32>>> = threads.map(|tid| children(tgid, tid)).collect();
    match listed {
        Some(lists) => lists.concat(),
        // No such list, or a thread that ended meanwhile.
        None => children_by_parent(tgid),
    }
}

/// The children of process `tgid`, for a kernel without the list of [`children`].
fn children_by_parent(tgid: i32) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| read_status(pid).is_some_and(|(_, parent)| parent == tgid))
        .collect()
}

/// Whether a process that started at `start` can be the child of a fork notified at `at`.
fn started_in(start: u64, at: Option<u64>) -> bool {
    at.is_none_or(|at| start + FORK_SLACK_TICKS >= at && start <= at + FORK_LATEST_TICKS)
}

/// Whether process `pid` is gone, or a zombie, whose children have another parent.
fn has_ended(pid: i32) -> bool {
    let Ok(stat) = crate::sys::proc_text(format!("/proc/{pid}/stat")) else {
        return true;
    };
    let state = stat.rfind(')').and_then(|end| stat.as_bytes().get(end + 2));
    matches!(state, None | Some(b'Z' | b'X'))
}

/// The seccomp filters on process `pid`; a tracee has ours beside those of the supervisor.
fn filters(pid: i32) -> u32 {
    crate::sys::proc_text(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Seccomp_filters:")?.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// Picks the orphan snapshot of the fork that made a process started at `start` (boot ticks):
/// that of the nearest fork, the oldest of several as near where they all name one view.
/// Without a start time to go by, or a fork it could be, the orphans are its candidates as a whole.
fn orphan_for(orphans: &VecDeque<(Instant, TraceeInfo)>, start: Option<u64>) -> Attribution {
    let far = |s: &TraceeInfo| match (start, s.forked_at) {
        (Some(start), at) if !started_in(start, at) => u64::MAX,
        (Some(start), Some(at)) => start.abs_diff(at),
        _ => 0,
    };
    let nearest = orphans.iter().map(|(_, s)| far(s)).min().unwrap_or(0);
    let within = nearest.saturating_add(FORK_SLACK_TICKS);
    let candidates: Vec<usize> = (0..orphans.len())
        .filter(|&i| far(&orphans[i].1) <= within)
        .collect();
    let Some(&first) = candidates.first() else {
        return Attribution::None;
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
    Some(ticks(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)))
}

/// A time in the clock ticks of `/proc`.
fn ticks(time: Duration) -> u64 {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    time.as_secs() * hz + u64::from(time.subsec_nanos()) * hz / 1_000_000_000
}

/// The start time of process `pid`, in boot clock ticks.
fn start_ticks(pid: i32) -> Option<u64> {
    let s = crate::sys::proc_text(format!("/proc/{pid}/stat")).ok()?;
    s[s.rfind(')')? + 2..].split(' ').nth(19)?.parse().ok()
}

/// Whether thread `tid` is its process's first, whose id the process has: most that ask are, and
/// `/proc/<tid>/status` takes ten times as long to read.
fn leads(tid: i32) -> bool {
    let rc = unsafe { libc::syscall(libc::SYS_tgkill, tid, tid, 0) };
    rc == 0 || errno() == libc::EPERM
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
        assert_eq!(
            t.named(4_000_001).and_then(|t| t.exe_guest),
            Some(b"/bin/x".to_vec())
        );
        t.forget(4_000_001);
        assert_eq!(t.named(4_000_001).and_then(|t| t.exe_guest), None);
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
        t.umask_changes(1);
        assert!(!stands(&t), "the call may be done at any moment");
        t.called_again(2, None);
        assert!(!stands(&t), "another thread's call says nothing");
        t.called_again(1, None);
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
        assert_eq!(
            orphan_for(&q, Some(150)),
            Attribution::Snapshot(0),
            "a fork a busy machine kept waiting"
        );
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
                at: Instant::now(),
                by: 7,
                guest: b"/bin/true".to_vec(),
                host: b"/r/bin/true".to_vec(),
                file: None,
                restore: Vec::new(),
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
