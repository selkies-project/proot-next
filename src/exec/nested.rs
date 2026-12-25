//! Nested proot and bwrap: a view of their own instead of a supervisor of
//! their own.
//!
//! The kernel allows one tracer per process and one seccomp listener per
//! filter chain, so a proot started inside the guest could never supervise
//! anything.  It does not have to: the supervisor already serves every
//! descendant, and all a nested launch needs is a different translation
//! table for one subtree.  So an `execve` of the supervisor's own binary, or
//! of any ELF named `proot` or `bwrap` (the latter unless `PROOT_NEST=0`),
//! is not carried out.  The command line is parsed here, on the tracee's
//! behalf, with the tracee's view, working directory, environment and
//! descriptors; every path in it is composed through that view into a
//! [`View`] in host terms, which the process enters at the exec of the
//! real command and its descendants inherit.  The process that called
//! `proot` becomes the command, so the caller's child, exit status and
//! signals are the kernel's own.
//!
//! What only the process itself can do (`chdir`, `setsid`, the death signal,
//! the caller's seccomp programs, the status descriptors, a replaced
//! environment, a usage message on its own stderr) is handed to the exec
//! trampoline through its record, see [`super::shim`].
//!
//! A nested view can see no more than the view it was asked from: `-r /`
//! inside a guest is that guest's root.  Options that would change which
//! syscalls the filter notifies (`-0`, `-k`) cannot be served unless the
//! outer launch already notifies them, and are refused with a message.

use super::elf::FileKind;
use super::program::Named;
use super::{ArgSource, ExecPlan, Trampoline};
use crate::cli::{self, CliError, host::Host};
use crate::config::{Binding, Config, trim_slashes};
use crate::fs::binding::{is_prefix, join_prefix, rest_after};
use crate::fs::translate::{detranslate_path, guest_cwd, read_link, translate_path};
use crate::note;
use crate::state::{Ctx, View};
use crate::sys::Result;
use crate::tracee::mem::MAX_ARG_STRLEN;
use std::ffi::{CString, OsString};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::{Arc, OnceLock};

/// Upper bound on environment entries read from the tracee.
const MAX_ENV: usize = 1 << 16;

/// Which command-line dialect a nested launch speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontEnd {
    Proot,
    Bwrap,
}

/// Program names intercepted by name (the supervisor's own binary is
/// intercepted by inode, whatever it is called).
const NAMES: &[&[u8]] = &[b"proot", b"proot-next", b"bwrap"];

/// Decides whether an exec is a nested launch, and in which dialect.
///
/// # Arguments
/// * `host_prog` - Host path of the ELF about to run (after `#!` expansion).
/// * `user_path` - Program path as the tracee passed it.
/// * `guest_prog` - Canonical guest path of the program.
/// * `argv0` - The tracee's `argv[0]`, which selects the dialect as `main` does.
/// * `is_elf` - The program is an ELF the tracee named directly, not a script.
///
/// # Returns
/// The dialect, or `None` for an ordinary exec.
pub fn detect(
    host_prog: &[u8],
    user_path: &[u8],
    guest_prog: &[u8],
    argv0: &[u8],
    is_elf: bool,
) -> Option<FrontEnd> {
    let name = super::exec_name(user_path, guest_prog);
    let ours = is_elf && same_file_as_us(host_prog);
    let by_name = is_elf && by_name_enabled() && NAMES.contains(&name);
    if !ours && !by_name {
        return None;
    }
    let argv0_name = argv0.rsplit(|&b| b == b'/').next().unwrap_or(argv0);
    Some(if argv0_name.ends_with(b"bwrap") || name.ends_with(b"bwrap") {
        FrontEnd::Bwrap
    } else {
        FrontEnd::Proot
    })
}

/// Whether programs named `proot` or `bwrap` are intercepted; `PROOT_NEST=0` turns it off.
fn by_name_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("PROOT_NEST").is_none_or(|v| v != "0"))
}

/// Whether `host` is the file the supervisor itself is running from.
fn same_file_as_us(host: &[u8]) -> bool {
    static US: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    let us = US.get_or_init(|| dev_ino(b"/proc/self/exe"));
    us.is_some() && *us == dev_ino(host)
}

/// Device and inode of a host path, symlinks followed.
fn dev_ino(host: &[u8]) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(std::ffi::OsStr::from_bytes(host)).ok()?;
    Some((m.dev(), m.ino()))
}

/// Where a nested launch takes its environment from.
pub enum EnvSource {
    /// The `envp` the tracee passed to `execve`: its address (0 for none)
    /// and the pointer width of the tracee's ABI.
    Address { envp: u64, ptr_size: usize },
    /// An environment already in hand (a launch nested inside a nested one).
    Given(Vec<(Vec<u8>, Vec<u8>)>),
}

/// The requesting tracee, as the command-line parsers see it.
/// A host path the requester's view gave, with the device and inode of the object it reached
/// and the path as the requester named it.
type Source = (Vec<u8>, (u64, u64), Vec<u8>);

struct Tracee<'a> {
    view: &'a View,
    pid: u32,
    env: Vec<(Vec<u8>, Vec<u8>)>,
    /// Each host path [`Host::host_path`] gave, with the identity of the object the requester's
    /// view reached for it: a nested binding is checked to hold that object (`check_sources`).
    sources: std::cell::RefCell<Vec<Source>>,
    /// The parse runs on the tracer's thread, which the writer of a pipe may need to get on.
    tracing: bool,
    /// A descriptor had no more to read yet, for a `tracing` parse to be made again.
    unread: std::cell::Cell<bool>,
}

/// What [`plan`] fails with where a descriptor of the command line has more to come.
pub const NOT_YET: i32 = libc::ERESTART;

/// What was read of a requester's descriptor so far, and whether that is all of it.
type Partial = std::collections::HashMap<(u32, i32), (Vec<u8>, bool)>;

/// The descriptors of launches that are asked again.
static PARTIAL: std::sync::Mutex<Option<Partial>> = std::sync::Mutex::new(None);

/// Drops what was read for the launch of process `pid`, planned or gone.
pub fn forget_partial(pid: u32) {
    if let Some(p) = PARTIAL.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        p.retain(|(of, _), _| *of != pid);
    }
}

impl Host for Tracee<'_> {
    fn is_dir(&self, path: &[u8]) -> Result<bool> {
        let host = translate_path(&self.view.fs, self.pid, libc::AT_FDCWD, path, true)?;
        std::fs::metadata(std::ffi::OsStr::from_bytes(&host))
            .map(|m| m.is_dir())
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    fn read_only(&self, path: &[u8]) -> bool {
        translate_guest(self, path)
            .and_then(|guest| self.view.fs.binding_for_guest(&guest).map(|b| b.read_only))
            .unwrap_or(false)
    }

    fn read_only_host(&self, host: &[u8]) -> bool {
        self.view.fs.read_only_everywhere(host)
    }

    fn carry(&self, config: &mut Config) {
        compose_sub_bindings(self, config);
    }

    fn host_path(&self, path: &[u8]) -> Vec<u8> {
        if let Ok(r) = crate::fs::translate::translate(&self.view.fs, self.pid, libc::AT_FDCWD, path, true) {
            if let Ok(id) = r.identity() {
                self.sources
                    .borrow_mut()
                    .push((r.host.clone(), id, path.to_vec()));
            }
            return r.host;
        }
        let mut guest = if path.first() == Some(&b'/') {
            Vec::new()
        } else {
            self.cwd()
        };
        if guest != b"/" && !guest.is_empty() {
            guest.push(b'/');
        }
        guest.extend_from_slice(path);
        self.view.fs.substitute_guest_to_host(&guest)
    }

    fn cwd(&self) -> Vec<u8> {
        guest_cwd(&self.view.fs, self.pid).unwrap_or_else(|_| b"/".to_vec())
    }

    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    fn vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.env.clone()
    }

    fn read_fd(&self, fd: i32) -> std::io::Result<Vec<u8>> {
        if fd < 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        let path = format!("/proc/{}/fd/{fd}", self.pid);
        let read = if self.tracing {
            let mut partial = PARTIAL.lock().unwrap_or_else(|e| e.into_inner());
            let (data, all) = partial.get_or_insert_default().entry((self.pid, fd)).or_default();
            let read = if *all {
                Ok(())
            } else {
                read_bounded(path, data, false)
            };
            match read {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.unread.set(true);
                    return Err(e);
                }
                read => read.map(|()| {
                    *all = true;
                    data.clone()
                }),
            }
        } else {
            let mut data = Vec::new();
            read_bounded(path, &mut data, true).map(|()| data)
        };
        read.map_err(|e| match e.raw_os_error() {
            Some(libc::ENOENT) => std::io::Error::from_raw_os_error(libc::EBADF),
            _ => e,
        })
    }

    fn fd_path(&self, fd: i32) -> std::io::Result<Vec<u8>> {
        let link = read_link(format!("/proc/{}/fd/{fd}", self.pid).as_bytes())
            .map_err(std::io::Error::from_raw_os_error)?;
        if link.first() != Some(&b'/') {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(link)
    }
}

impl Tracee<'_> {
    /// The path in the requester's view that host path `host` was named by on the command
    /// line, or one of those it has there.
    fn guest_source(&self, host: &[u8]) -> Vec<u8> {
        let named = self
            .sources
            .borrow()
            .iter()
            .find(|(h, ..)| *h == host)
            .map(|(_, _, named)| named.clone());
        named
            .and_then(|path| translate_guest(self, &path))
            .unwrap_or_else(|| detranslate_path(&self.view.fs, host))
    }
}

/// The canonical path of `path` in the requester's view, where it leads somewhere.
fn translate_guest(tracee: &Tracee, path: &[u8]) -> Option<Vec<u8>> {
    crate::fs::translate::translate(&tracee.view.fs, tracee.pid, libc::AT_FDCWD, path, true)
        .ok()
        .map(|r| r.guest)
}

/// The most a descriptor a nested command line names is read for (`--args`, `--file`, the
/// seccomp programs), and how long a read may wait for more.
const FD_READ_MAX: usize = 16 << 20;
const FD_READ_STALL: std::time::Duration = std::time::Duration::from_secs(5);

/// Reads what `path`, a requester's descriptor, holds to its end into `data`: without blocking on
/// the open, waiting at most `FD_READ_STALL` for each further byte, or with `wait` unset failing
/// with `EAGAIN` instead, and at most `FD_READ_MAX` in all. The parse runs on the worker that
/// serves every tracee, which a pipe whose writer never writes or never closes, or one that never
/// ends, would otherwise hold.
fn read_bounded(path: String, data: &mut Vec<u8>, wait: bool) -> std::io::Result<()> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let mut chunk = [0u8; 65536];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if data.len() + n > FD_READ_MAX {
                    return Err(std::io::Error::from_raw_os_error(libc::E2BIG));
                }
                data.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if wait && e.kind() == std::io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd: file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ms = FD_READ_STALL.as_millis() as i32;
                match unsafe { libc::poll(&mut pfd, 1, ms) } {
                    0 => return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT)),
                    n if n < 0
                        && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted =>
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    _ => {}
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// The first binding of the nested launch whose source the requester's view reached as one
/// object and whose host side now holds another, as a parent swapped between the two walks
/// makes it: the source as the requester named it, never the host path it reached.  Each such
/// binding's object is pinned here, so what is checked is what the nested view uses.
fn changed_source(tracee: &Tracee, config: &Config, nested: &View) -> Option<Vec<u8>> {
    let sources = tracee.sources.borrow();
    for b in &config.bindings {
        let Some((_, id, named)) = sources.iter().find(|(h, ..)| *h == b.host) else {
            continue;
        };
        let held = nested
            .fs
            .binding_identity(&crate::fs::binding::resolve_host(&b.host));
        if held != Some(*id) {
            return Some(named.clone());
        }
    }
    None
}

/// Plans a nested launch: the command of the nested command line, run in a
/// view composed from the requester's.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `view` - The requester's view.
/// * `pid` - Requesting tracee thread id.
/// * `front` - Dialect of the command line.
/// * `argv` - The tracee's full argument vector (`argv[0]` is the program).
/// * `env` - The tracee's environment.
///
/// # Returns
/// A plan that always goes through the trampoline: for the real command,
/// or to print a message on the tracee's own stdout or stderr and exit.
///
/// # Errors
/// Errno from reading the tracee.
pub fn plan(
    ctx: &Ctx,
    view: &View,
    pid: u32,
    front: FrontEnd,
    argv: Vec<Vec<u8>>,
    env: EnvSource,
) -> Result<ExecPlan> {
    let env = match env {
        EnvSource::Address { envp, ptr_size } => read_env(ctx, pid, envp, ptr_size)?,
        EnvSource::Given(e) => e,
    };
    let tracee = Tracee {
        view,
        pid,
        env,
        sources: Default::default(),
        tracing: !ctx.no_ptrace,
        unread: Default::default(),
    };
    let args: Vec<OsString> = argv
        .iter()
        .skip(1)
        .map(|a| OsString::from_vec(a.clone()))
        .collect();
    let parsed = match front {
        FrontEnd::Proot => cli::parse(args, &tracee),
        FrontEnd::Bwrap => cli::bwrap::parse(args, &tracee),
    };
    if tracee.unread.get() {
        return Err(NOT_YET);
    }
    if tracee.tracing {
        forget_partial(pid);
    }
    let message = |code: i32, text: String, to_stdout: bool| -> Result<ExecPlan> {
        note!(ctx, 1, "pid {pid} nested launch: {}", text.trim_end());
        Ok(ExecPlan::message(Trampoline {
            exit: Some((code, text.into_bytes(), to_stdout)),
            ..Trampoline::default()
        }))
    };
    let config = match parsed {
        Ok(c) => c,
        Err(CliError::Exit { code, text }) => return message(code, text, true),
        Err(CliError::Usage(msg)) => return message(125, format!("proot: {msg}\n"), false),
        Err(CliError::Bwrap(msg)) => return message(1, format!("{msg}\n"), false),
    };
    let mut config = config;
    let uname_served = ctx.config.kernel_release.is_some() || ctx.config.hostname.is_some();
    // What only the filter of the outer launch could serve: bubblewrap's options go without,
    // PRoot's say so.
    if config.bwrap_mode && !ctx.root.fake_root {
        config.fake_root = false;
    }
    if config.fake_root && !ctx.root.fake_root {
        return message(
            1,
            "proot: -0 inside proot-next needs the outer proot started with -0\n".into(),
            false,
        );
    }
    if config.kernel_release.is_some() && !uname_served {
        return message(
            1,
            "proot: -k inside proot-next needs the outer proot started with -k\n".into(),
            false,
        );
    }
    if !uname_served {
        config.hostname = None;
    }
    // Who and where the requester is, it stays where the command line does not say otherwise.
    if !config.fake_root {
        (config.fake_root, config.fake_ids) = (view.fake_root, view.fake_ids);
    }
    config.kernel_release = config.kernel_release.or_else(|| view.kernel_release.clone());
    config.hostname = config.hostname.or_else(|| view.hostname.clone());
    compose_sub_bindings(&tracee, &mut config);
    let keep = std::env::var_os("PROOT_BWRAP_KEEP").is_some();
    let nested = Arc::new(View::new(&config, ctx.procs.clone(), ctx.cache.clone(), !keep));
    if let Some(source) = changed_source(&tracee, &config, &nested) {
        return message(
            1,
            format!(
                "{}: Can't bind {}: it changed while it was bound\n",
                if config.bwrap_mode { "bwrap" } else { "proot" },
                String::from_utf8_lossy(&source)
            ),
            false,
        );
    }
    note!(
        ctx,
        1,
        "pid {pid} nested {:?} launch: root {} with {} bindings",
        front,
        String::from_utf8_lossy(&nested.fs.root),
        nested.fs.bindings.len()
    );
    let (cwd, pwd, warning) = nested_cwd(&tracee, &nested, &config);
    if let Some(refused) = warning.as_ref().filter(|_| config.bwrap_mode) {
        return message(1, refused.clone(), false);
    }
    let cwd_host = translate_path(&nested.fs, pid, libc::AT_FDCWD, &cwd, true)
        .unwrap_or_else(|_| nested.fs.root.clone());
    if config.bwrap_mode {
        // bubblewrap exports the directory it entered.
        config.env = config.env.map(|env| cli::bwrap::with_pwd(&env, &pwd));
    }
    let refused = |e: i32| {
        let name = config
            .command
            .first()
            .map(|c| c.as_bytes().to_vec())
            .unwrap_or_default();
        let reason = std::io::Error::from_raw_os_error(e);
        let reason = reason.to_string();
        let reason = reason.split(" (os error").next().unwrap_or(&reason).to_string();
        let name = String::from_utf8_lossy(&name);
        if config.bwrap_mode {
            return message(1, format!("bwrap: execvp {name}: {reason}\n"), false);
        }
        let code = if e == libc::ENOENT { 127 } else { 126 };
        message(code, format!("proot: cannot execute {name}: {reason}\n"), false)
    };
    let command = match resolve_command(&nested, pid, &config, &tracee, &cwd) {
        Ok(c) => c,
        Err(e) => return refused(e),
    };
    let mut cmd_argv: Vec<Vec<u8>> = config.command.iter().map(|c| c.as_bytes().to_vec()).collect();
    if let Some(a0) = &config.argv0 {
        cmd_argv[0] = a0.as_bytes().to_vec();
    }
    let mut command = command;
    let host = translate_path(&nested.fs, pid, libc::AT_FDCWD, &command, true)?;
    if matches!(super::elf::classify_file(&host), Ok(FileKind::Other))
        && !crate::syscall::direct::binfmt_misc_matches(&host)
    {
        // What execvp(3) does with a file the kernel does not know: `/bin/sh` reads it.
        cmd_argv[0] = std::mem::replace(&mut command, b"/bin/sh".to_vec());
        cmd_argv.insert(0, command.clone());
    }
    let inner_env: Vec<(Vec<u8>, Vec<u8>)> = match &config.env {
        Some(e) => e
            .iter()
            .map(|c| {
                let b = c.as_bytes();
                match b.iter().position(|&x| x == b'=') {
                    Some(i) => (b[..i].to_vec(), b[i + 1..].to_vec()),
                    None => (b.to_vec(), Vec::new()),
                }
            })
            .collect(),
        None => tracee.env.clone(),
    };
    let planned = super::plan_in(
        ctx,
        &nested,
        pid,
        Named::path(&command),
        ArgSource::Given(cmd_argv),
        EnvSource::Given(inner_env),
    );
    let mut plan = match planned {
        Ok(plan) => plan,
        Err(e) => return refused(e),
    };
    let kept = match hold(&tracee, &nested, &config) {
        Ok(kept) => kept,
        Err(text) => return message(1, format!("bwrap: {text}\n"), false),
    };
    if let Some(t) = plan.trampoline.as_mut() {
        if t.exit.is_some() {
            return Ok(plan);
        }
        t.close_fds.extend(kept);
        merge_setup(t, &config, warning);
        return Ok(plan);
    }
    let mut setup = Trampoline {
        close_fds: kept,
        enter: Some((nested, cwd)),
        chdir: if ctx.no_ptrace { None } else { Some(cwd_host) },
        ..Trampoline::default()
    };
    merge_setup(&mut setup, &config, warning);
    plan.trampoline = Some(setup);
    plan.prefix = plan.argv.len();
    plan.changed = true;
    Ok(plan)
}

/// Adds what the nested command line asks the trampoline to do before the exec.
///
/// Carries the requester's bindings beneath a nested bind along with it, the
/// way a recursive bind mount carries the submounts under its source.
///
/// The front ends translate the host side of every nested binding through
/// the requester's view, which flattens the table to one host path per entry
/// and drops whatever the requester had bound further down.  pressure-vessel
/// binds the host `/` at `/run/host` and, finding a 32-bit loader at the
/// host's `/usr/lib/ld-linux.so.2` (one the outer launch bound there),
/// symlinks the container's `/lib/ld-linux.so.2` to it; without the outer
/// binding carried under `/run/host` that link dangles and no 32-bit program
/// in the container can execute.  The root PRoot's command line names is a
/// bind like any other: `-r /` is the requester's own root with everything
/// mounted in it, where the bare directory would show what a mount hides
/// and let a read-only root be written.
///
/// What a bind carries is hidden where the command line mounts over it: at
/// the same path, or at one between the bind and it.
///
/// # Arguments
/// * `tracee` - The requester.
/// * `config` - The parsed nested launch, whose bindings already name host
///   paths; bindings found beneath them are appended.
fn compose_sub_bindings(tracee: &Tracee, config: &mut Config) {
    let outer = &tracee.view.fs;
    let mut binds = std::mem::take(&mut config.bindings);
    let root = trim_slashes(config.root.clone());
    let rooted = binds.iter().any(|b| b.guest == b"/");
    if !rooted {
        binds.insert(
            0,
            Binding {
                host: root,
                guest: b"/".to_vec(),
                read_only: config.root_read_only,
            },
        );
    }
    let mut carried = Vec::new();
    for binding in &binds {
        // What the launch made for itself lies in no directory of the requester's.
        if config.cleanup_dirs.iter().any(|d| is_prefix(d, &binding.host)) {
            continue;
        }
        let source = tracee.guest_source(&binding.host);
        for b in &outer.bindings {
            if b.guest == source || !is_prefix(&source, &b.guest) {
                continue;
            }
            let guest = join_prefix(&binding.guest, rest_after(&source, &b.guest));
            let hidden = binds.iter().any(|o| {
                o.guest.len() > binding.guest.len()
                    && is_prefix(&binding.guest, &o.guest)
                    && is_prefix(&o.guest, &guest)
            });
            if !hidden {
                carried.push(Binding {
                    host: b.host.clone(),
                    guest,
                    read_only: binding.read_only || b.read_only,
                });
            }
        }
    }
    if !rooted && !config.root_read_only {
        binds.remove(0);
    }
    config.bindings = binds;
    config.bindings.append(&mut carried);
}

/// Has a nested view hold what bubblewrap's own process holds to the end of the sandbox, the
/// `--sync-fd` descriptors and the `--lock-file` locks: they last as long as the view.
///
/// # Returns
/// The descriptors the command does not get.  One that cannot be opened again, a socket's, stays
/// open in the command, which holds it as long.
///
/// # Errors
/// bubblewrap's message for a file that cannot be locked.
fn hold(tracee: &Tracee, nested: &View, config: &Config) -> std::result::Result<Vec<i32>, String> {
    let mut kept = Vec::new();
    for &fd in &config.sync_fds {
        let link = CString::new(format!("/proc/{}/fd/{fd}", tracee.pid)).unwrap();
        // The end it is of a pipe: a reader finds its end once no writer has it open.
        let flags = open_mode(tracee.pid, fd) | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
        let ours = unsafe { libc::open(link.as_ptr(), flags) };
        if ours >= 0 {
            nested.keep(unsafe { OwnedFd::from_raw_fd(ours) });
            kept.push(fd);
        }
    }
    for file in crate::launch::lock_files(&nested.fs, tracee.pid, &config.lock_files)? {
        nested.keep(file.into());
    }
    Ok(kept)
}

/// The access mode a tracee's descriptor was opened with, read-only where it cannot be read.
fn open_mode(pid: u32, fd: i32) -> i32 {
    std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}"))
        .ok()
        .and_then(|info| {
            let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
            i32::from_str_radix(flags.trim(), 8).ok()
        })
        .map_or(libc::O_RDONLY, |flags| flags & libc::O_ACCMODE)
}

/// A plan that already carries a trampoline (a launch nested inside the
/// nested one) keeps the innermost view and gets the outer launch's
/// process setup on top; the innermost environment wins when both set one.
fn merge_setup(t: &mut Trampoline, config: &Config, warning: Option<String>) {
    if t.env.is_none() {
        t.env = config
            .env
            .as_ref()
            .map(|e| e.iter().map(|c| c.as_bytes().to_vec()).collect());
    }
    t.new_session |= config.new_session;
    t.die_with_parent |= config.die_with_parent;
    t.seccomp_programs.extend(config.seccomp_programs.iter().cloned());
    t.info_fds.extend(config.info_fds.iter().copied());
    t.json_status_fds.extend(config.json_status_fds.iter().copied());
    t.close_fds.extend(config.consumed_fds.iter().copied());
    t.wait_fds
        .extend(config.userns_block_fd.iter().chain(&config.block_fd).copied());
    t.umask = t.umask.or(config.umask);
    t.warnings
        .extend(config.warnings.iter().map(|w| format!("{w}\n").into_bytes()));
    if let Some(w) = warning {
        t.warnings.push(w.into_bytes());
    }
}

/// The working directory the nested command starts in, as a guest path of
/// the nested view, and a warning when it is not the one asked for.
///
/// A directory given on the command line is a path of the nested view.
/// Without one, PRoot starts in the caller's working directory when it is
/// visible in the new view, else in `/`; bwrap mode tries `$HOME` before `/`,
/// as bubblewrap does.
///
/// # Returns
/// The canonical guest directory, the path as it was named (bwrap mode's
/// `PWD`), and the message for a directory the command line named in vain, which ends a bwrap
/// launch and is a warning in PRoot's.
fn nested_cwd(tracee: &Tracee, nested: &View, config: &Config) -> (Vec<u8>, Vec<u8>, Option<String>) {
    let wanted: Option<Vec<u8>> = if config.cwd_default {
        let host = tracee.host_path(&tracee.cwd());
        nested.fs.substitute_host_to_guest(&host)
    } else if config.cwd.first() == Some(&b'/') {
        Some(config.cwd.clone())
    } else {
        let mut p = b"/".to_vec();
        p.extend_from_slice(&config.cwd);
        Some(p)
    };
    let canonical = |guest: &[u8]| -> Result<Vec<u8>> {
        let host = translate_path(&nested.fs, tracee.pid, libc::AT_FDCWD, guest, true)?;
        match std::fs::metadata(std::ffi::OsStr::from_bytes(&host)) {
            Ok(m) if m.is_dir() => Ok(detranslate_path(&nested.fs, &host)),
            Ok(_) => Err(libc::ENOTDIR),
            Err(e) => Err(e.raw_os_error().unwrap_or(libc::EIO)),
        }
    };
    let found = wanted.as_deref().map_or(Err(libc::ENOENT), canonical);
    if let (Some(wanted), Ok(c)) = (&wanted, &found) {
        return (c.clone(), wanted.clone(), None);
    }
    if config.cwd_default {
        let home = config.env.as_deref().and_then(|env| {
            env.iter()
                .find_map(|e| e.as_bytes().strip_prefix(b"HOME=").map(<[u8]>::to_vec))
        });
        if let Some(home) = home.filter(|_| config.bwrap_mode)
            && let Ok(c) = canonical(&home)
        {
            return (c, home, None);
        }
        return (b"/".to_vec(), b"/".to_vec(), None);
    }
    let wanted = wanted.unwrap_or_default();
    let reason = found.err().unwrap_or(libc::ENOENT);
    let text = if config.bwrap_mode {
        format!(
            "bwrap: {}\n",
            cli::layout::failed("Can't chdir to", &wanted, reason)
        )
    } else {
        format!(
            "proot: can't chdir to {} in the guest rootfs, using /\n",
            String::from_utf8_lossy(&wanted)
        )
    };
    (b"/".to_vec(), b"/".to_vec(), Some(text))
}

/// The guest path of the nested command: as given when it has a slash
/// (relative to the nested working directory), else found in `PATH`.
///
/// # Errors
/// `ENOENT` when nothing by that name is executable, or the errno of what was found.
fn resolve_command(nested: &View, pid: u32, config: &Config, tracee: &Tracee, cwd: &[u8]) -> Result<Vec<u8>> {
    let name = config
        .command
        .first()
        .map(|c| c.as_bytes().to_vec())
        .ok_or(libc::ENOENT)?;
    if name.is_empty() {
        return Err(libc::ENOENT);
    }
    let candidates: Vec<Vec<u8>> = if name.contains(&b'/') {
        if name.first() == Some(&b'/') {
            vec![name]
        } else {
            let mut p = cwd.to_vec();
            if p != b"/" {
                p.push(b'/');
            }
            p.extend_from_slice(&name);
            vec![p]
        }
    } else {
        let path_var = config
            .env
            .as_ref()
            .and_then(|e| {
                e.iter()
                    .find_map(|c| c.as_bytes().strip_prefix(b"PATH=").map(|v| v.to_vec()))
            })
            .or_else(|| tracee.var(b"PATH"))
            .unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
        path_var
            .split(|&c| c == b':')
            .map(|d| {
                // An empty element, or a relative one, starts at the working directory.
                let mut p = if d.first() == Some(&b'/') {
                    d.to_vec()
                } else {
                    join_prefix(cwd, &[b"/", d].concat())
                };
                if !p.ends_with(b"/") {
                    p.push(b'/');
                }
                p.extend_from_slice(&name);
                p
            })
            .collect()
    };
    let mut last = libc::ENOENT;
    for guest in candidates {
        let Ok(host) = translate_path(&nested.fs, pid, libc::AT_FDCWD, &guest, true) else {
            continue;
        };
        match executable(&host) {
            Ok(()) => return Ok(guest),
            Err(e) => {
                if e != libc::ENOENT {
                    last = e;
                }
            }
        }
    }
    Err(last)
}

/// `execve`'s own checks on a host path: it exists, is not a directory, and
/// is executable.
pub fn executable(host: &[u8]) -> Result<()> {
    let c = std::ffi::CString::new(host.to_vec()).map_err(|_| libc::ENOENT)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c.as_ptr(), &mut st) } < 0 {
        return Err(crate::sys::errno());
    }
    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        return Err(libc::EACCES);
    }
    if unsafe { libc::access(c.as_ptr(), libc::X_OK) } < 0 {
        return Err(crate::sys::errno());
    }
    Ok(())
}

/// Reads the tracee's environment as `(name, value)` pairs.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `pid` - Tracee thread id.
/// * `envp` - Address of the pointer array, or 0 for an empty environment.
/// * `ptr_size` - Pointer width of the tracee's ABI.
fn read_env(ctx: &Ctx, pid: u32, envp: u64, ptr_size: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    if envp == 0 {
        return Ok(Vec::new());
    }
    let ptrs = ctx.mem.read_ptr_array_sized(pid, envp, MAX_ENV, ptr_size)?;
    let mut out = Vec::with_capacity(ptrs.len());
    for p in ptrs {
        let entry = ctx.mem.read_string(pid, p, MAX_ARG_STRLEN)?;
        match entry.iter().position(|&b| b == b'=') {
            Some(i) => out.push((entry[..i].to_vec(), entry[i + 1..].to_vec())),
            None => out.push((entry, Vec::new())),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A nested binding whose source was swapped for another directory between the requester's
    /// walk and the nested view's is found, named as the requester named it, and one left alone
    /// is not.
    #[test]
    fn a_source_swapped_after_the_requesters_walk_is_found() {
        let tmp = tempfile::Builder::new()
            .prefix("proot-nested-swap-")
            .tempdir()
            .unwrap();
        let t = tmp.path().to_path_buf();
        for d in ["inside", "outside"] {
            std::fs::create_dir_all(t.join(d)).unwrap();
        }
        let procs = Arc::new(crate::procs::ProcTable::new(true));
        let cache = Arc::new(crate::fs::binding::DirCache::new());
        let outer_config = Config {
            bindings: vec![Binding {
                host: t.as_os_str().as_bytes().to_vec(),
                guest: b"/pn-outer".to_vec(),
                read_only: false,
            }],
            ..Config::default()
        };
        let outer = View::new(&outer_config, procs.clone(), cache.clone(), false);
        let nested_with = |host: Vec<u8>| {
            let config = Config {
                bindings: vec![Binding {
                    host,
                    guest: b"/nested".to_vec(),
                    read_only: false,
                }],
                ..Config::default()
            };
            (View::new(&config, procs.clone(), cache.clone(), false), config)
        };
        let walk = |swap: bool| {
            let tracee = Tracee {
                view: &outer,
                pid: std::process::id(),
                env: Vec::new(),
                sources: Default::default(),
                tracing: false,
                unread: Default::default(),
            };
            let host = tracee.host_path(b"/pn-outer/inside");
            if swap {
                std::fs::rename(t.join("inside"), t.join("was-inside")).unwrap();
                std::fs::rename(t.join("outside"), t.join("inside")).unwrap();
            }
            let (nested, config) = nested_with(host);
            changed_source(&tracee, &config, &nested)
        };
        assert_eq!(walk(false), None, "an unchanged source binds");
        assert_eq!(
            walk(true),
            Some(b"/pn-outer/inside".to_vec()),
            "a swapped source is refused"
        );
    }

    #[test]
    fn detects_our_binary_by_inode_and_others_by_name() {
        let us = std::fs::read_link("/proc/self/exe").unwrap();
        let us = us.as_os_str().as_bytes();
        assert_eq!(
            detect(us, b"/x/anything", b"/x/anything", b"anything", true),
            Some(FrontEnd::Proot)
        );
        assert_eq!(
            detect(us, b"/x/anything", b"/x/anything", b"bwrap", true),
            Some(FrontEnd::Bwrap)
        );
        assert_eq!(
            detect(us, b"/x/anything", b"/x/anything", b"anything", false),
            None
        );
        assert_eq!(
            detect(b"/bin/true", b"/usr/bin/bwrap", b"/usr/bin/bwrap", b"bwrap", true),
            Some(FrontEnd::Bwrap)
        );
        assert_eq!(
            detect(b"/bin/true", b"proot", b"/usr/bin/proot", b"proot", true),
            Some(FrontEnd::Proot)
        );
        assert_eq!(
            detect(b"/bin/true", b"/usr/bin/true", b"/usr/bin/true", b"true", true),
            None
        );
        assert_eq!(
            detect(
                b"/bin/true",
                b"/usr/bin/bwrap",
                b"/usr/bin/bwrap",
                b"bwrap",
                false
            ),
            None
        );
    }
}
