//! Starting the first tracee and wiring supervisor, listener and tracer.
//!
//! The child installs the seccomp filter and hands the listener back over a
//! socketpair, then waits for one byte.  The parent seizes it with ptrace,
//! starts the notification pool and sends the byte, so the child's first
//! traced syscall already has a tracer and no `SIGSTOP` handshake is needed.
//!
//! Where the ptrace syscall is filtered out (a hardened container profile),
//! or when `PROOT_NO_PTRACE` is set, there is no tracer: the filter sends the
//! trace tier to the listener as well, the child's kernel working directory
//! is pinned to the alias directory holding the exec shim, and the handlers
//! in `syscall::direct` do the rest.  The process table is then lazy and a
//! reaper thread watches pidfds for exits.
//!
//! Where the kernel's ptrace access check refuses the supervisor even
//! towards its own child (Yama's `ptrace_scope` of 2), the first tracee
//! enters a user namespace of its own before installing the filter; see
//! `access`.  Where that is refused too, the guest-stub restricted mode
//! (see `guest_stub`) traps the served syscalls into a stub inside each
//! guest, and the first tracee execs the trampoline that arms it, with a
//! plan the supervisor wrote before letting it go.

use crate::access;
use crate::cli::bwrap;
use crate::cli::layout::failed;
use crate::config::Config;
use crate::exec::elf::{self, FileKind};
use crate::exec::shim;
use crate::fs::translate::{detranslate_path, translate_path};
use crate::guest_stub::{self, layout};
use crate::note;
use crate::procs::{Cwd, ProcTable, TraceeInfo};
use crate::scratch;
use crate::seccomp::{filter, notify};
use crate::signals;
use crate::state::Ctx;
use crate::sys::{errno, strerror};
use crate::syscall::{
    DUMPABLE_SYSCALLS, HELD_READ_ONLY_SYSCALLS, NAMESPACE_FLAG_SYSCALLS, NO_PTRACE_SYSCALLS, NOTIFY_SYSCALLS,
    REFUSED_SYSCALLS, TRACE_SYSCALLS, direct, nr,
};
use crate::tracee::ptrace;
use crate::tracer;
use std::ffi::CString;
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

unsafe extern "C" {
    static environ: *const *const libc::c_char;
}

/// What the caller handed over that Rust's runtime replaces before `main`: bit N for a
/// closed descriptor N of the standard three, which it opens on `/dev/null`, and
/// [`SIGPIPE_IGNORED`] for the signal it ignores.
static STARTED_WITH: AtomicU32 = AtomicU32::new(0);

/// The bit of [`STARTED_WITH`] set where the caller ignored `SIGPIPE` itself.
const SIGPIPE_IGNORED: u32 = 1 << 3;

/// Records what the runtime is about to replace, for the guest to get as the caller had it.
///
/// Called from the program's `.init_array`, before the runtime starts.
pub fn note_start() {
    let mut bits = 0;
    unsafe {
        for fd in 0..=2 {
            if libc::fcntl(fd, libc::F_GETFD) < 0 {
                bits |= 1 << fd;
            }
        }
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
        {
            bits |= SIGPIPE_IGNORED;
        }
    }
    STARTED_WITH.store(bits, Ordering::Relaxed);
}

/// Undoes in the first child what the runtime replaced (see [`note_start`]).  Allocation free.
fn restore_start() {
    let bits = STARTED_WITH.load(Ordering::Relaxed);
    unsafe {
        if bits & SIGPIPE_IGNORED == 0 {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
        for fd in 0..=2 {
            if bits & (1 << fd) != 0 {
                libc::close(fd);
            }
        }
    }
}

/// The descriptors above the standard three that an exec passes on: the caller's, for the guest.
fn inherited_fds() -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&fd| {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            fd > 2 && flags >= 0 && flags & libc::FD_CLOEXEC == 0
        })
        .collect()
}

/// Runs the configured command under supervision and returns its exit code.
///
/// The child installs the seccomp filter and hands the listener back over a
/// socketpair before stopping itself; the parent then becomes the tracer and
/// starts the notification pool.
///
/// # Arguments
/// * `config` - Fully parsed configuration.
///
/// # Errors
/// A message describing why the command could not be started.
pub fn run(config: Config) -> Result<i32, String> {
    let made = config.cleanup_dirs.clone();
    let ended = supervise(config);
    crate::exec::remove_alias_dir();
    if let Some(dir) = shim::path().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        scratch::remove(&dir);
    }
    // PROOT_BWRAP_KEEP=1 leaves the materialized root behind for inspection.
    let keep = std::env::var_os("PROOT_BWRAP_KEEP").is_some();
    for dir in made.iter().filter(|_| !keep) {
        scratch::remove(std::path::Path::new(std::ffi::OsStr::from_bytes_hack(dir)));
    }
    ended
}

/// [`run`], but for the directories made for the launch.
fn supervise(config: Config) -> Result<i32, String> {
    if config.command.is_empty() {
        return Err("no command given".into());
    }
    let inherited = inherited_fds();
    let mut config = config;
    let resolved = match resolve_command_in_path(&mut config) {
        Ok(resolved) => resolved,
        Err(e) => {
            let name = config.command[0].as_bytes();
            if config.bwrap_mode {
                return Err(failed("execvp", name, e));
            }
            eprintln!("{}", failed("proot: cannot execute", name, e));
            return Ok(if e == libc::ENOENT { 127 } else { 126 });
        }
    };
    let access = match access::probe(
        !no_ptrace_forced() && direct::ptrace_usable(),
        guest_stub_choice(),
    ) {
        Ok(a) => a,
        Err(e) if config.bwrap_mode => return Err(no_namespaces(&e)),
        Err(e) => return Err(e),
    };
    let no_ptrace = !access.ptrace;
    let mut ctx = Ctx::new(config, no_ptrace);
    ctx.own_mem = access.own_mem;
    if access.trap_mode {
        ctx.mailbox = Some(guest_stub::Mailbox::create()?.fd);
    }
    let ctx = Arc::new(ctx);
    let trap_mode = ctx.trap_mode();
    if no_ptrace {
        note!(
            ctx,
            1,
            "running without ptrace: the trace tier is served through notifications"
        );
    }
    if trap_mode {
        note!(
            ctx,
            1,
            "running in the guest-stub mode: a stub in each guest stages syscall memory through a shared mailbox"
        );
    }
    if access.userns.is_some() {
        note!(
            ctx,
            1,
            "the guest runs in a user namespace of its own: the ptrace access check refuses a plain child"
        );
    }
    let mut notify_list: Vec<i64> = NOTIFY_SYSCALLS.to_vec();
    notify_list.push(nr::CLONE3);
    let trace_list: &[i64] = if no_ptrace {
        notify_list.extend_from_slice(NO_PTRACE_SYSCALLS);
        &[]
    } else {
        TRACE_SYSCALLS
    };
    if ctx.config.kernel_release.is_some() || ctx.config.hostname.is_some() {
        notify_list.push(nr::UNAME);
    }
    if ctx.config.fake_root {
        notify_list.extend_from_slice(crate::syscall::FAKE_ROOT_SYSCALLS);
    }
    if ctx.root.fs.bindings.iter().any(|b| b.read_only) {
        let missing = HELD_READ_ONLY_SYSCALLS
            .iter()
            .filter(|nr| !notify_list.contains(nr));
        let missing: Vec<i64> = missing.copied().collect();
        notify_list.extend(missing);
    }
    let (native, compat) = (crate::abi::Abi::native(), crate::abi::Abi::compat());
    let (notify64, trace64) = (native.numbers_for(&notify_list), native.numbers_for(trace_list));
    let (notify32, trace32) = (compat.numbers_for(&notify_list), compat.numbers_for(trace_list));
    let ns_list: Vec<i64> = NAMESPACE_FLAG_SYSCALLS
        .iter()
        .copied()
        .filter(|nr| !notify_list.contains(nr))
        .collect();
    let (ns64, ns32) = (native.numbers_for(&ns_list), compat.numbers_for(&ns_list));
    let (dumpable64, dumpable32) = (
        native.numbers_for(DUMPABLE_SYSCALLS),
        compat.numbers_for(DUMPABLE_SYSCALLS),
    );
    let (refused64, refused32) = (
        native.numbers_for(REFUSED_SYSCALLS),
        compat.numbers_for(REFUSED_SYSCALLS),
    );
    let program = if trap_mode {
        // Everything served goes through the stub, which makes a call again that a signal ended
        // before the supervisor had it, but for the calls whose child runs in the caller's memory
        // or on a stack of its own: it could not leave the stub's signal handler.
        let trapped = |list: &[i64], abi: crate::abi::Abi, signals: [i64; 2]| -> Vec<i64> {
            let apart = abi.numbers_for(&[nr::CLONE, nr::VFORK]);
            let served = list.iter().copied().filter(|nr| !apart.contains(nr));
            served.chain(signals).collect()
        };
        let trapped64 = trapped(&notify64, native, layout::SIGNAL_CALLS64);
        let trapped32 = trapped(&notify32, compat, layout::SIGNAL_CALLS32);
        let (vfork64, vfork32) = (native.numbers_for(&[nr::VFORK]), compat.numbers_for(&[nr::VFORK]));
        let (clone64, clone32) = (native.numbers_for(&[nr::CLONE]), compat.numbers_for(&[nr::CLONE]));
        filter::build_trapped(
            &filter::Table {
                abi: native,
                notify: &vfork64,
                trace: &trapped64,
                ns_flags: &ns64,
                refused: &refused64,
                dumpable: &dumpable64,
                forks: &clone64,
            },
            &filter::Table {
                abi: compat,
                notify: &vfork32,
                trace: &trapped32,
                ns_flags: &ns32,
                refused: &refused32,
                dumpable: &dumpable32,
                forks: &clone32,
            },
        )
    } else {
        filter::build(
            &filter::Table {
                abi: native,
                notify: &notify64,
                trace: &trace64,
                ns_flags: &ns64,
                refused: &refused64,
                dumpable: &dumpable64,
                forks: &[],
            },
            &filter::Table {
                abi: compat,
                notify: &notify32,
                trace: &trace32,
                ns_flags: &ns32,
                refused: &refused32,
                dumpable: &dumpable32,
                forks: &[],
            },
            no_ptrace,
        )
    };

    // argv[0] may be overridden (bwrap --argv0); the program path is always command[0].
    let program_path = ctx.config.command[0].as_ptr();
    let argv: Vec<*const libc::c_char> = std::iter::once(
        ctx.config
            .argv0
            .as_ref()
            .unwrap_or(&ctx.config.command[0])
            .as_ptr(),
    )
    .chain(ctx.config.command.iter().skip(1).map(|c| c.as_ptr()))
    .chain(std::iter::once(std::ptr::null()))
    .collect();
    // The initial cwd is a guest path; the child's chdir(2) is a traced syscall
    // so the tracer translates it like any other.
    let find_dir = |guest: &[u8]| -> crate::sys::Result<()> {
        let host = translate_path(&ctx.root.fs, std::process::id(), libc::AT_FDCWD, guest, true)?;
        match std::fs::metadata(std::ffi::OsStr::from_bytes_hack(&host)) {
            Ok(m) if m.is_dir() => Ok(()),
            Ok(_) => Err(libc::ENOTDIR),
            Err(e) => Err(e.raw_os_error().unwrap_or(libc::EIO)),
        }
    };
    let start = bwrap::start_dir(&ctx.config, |guest| find_dir(guest).is_ok());
    let host_cwd_exists = start.is_some();
    if !(host_cwd_exists || (ctx.config.bwrap_mode && ctx.config.cwd_default)) {
        if ctx.config.bwrap_mode {
            let reason = find_dir(&ctx.config.cwd).err().unwrap_or(libc::ENOENT);
            return Err(failed("Can't chdir to", &ctx.config.cwd, reason));
        }
        eprintln!(
            "proot: can't chdir to {} in the guest rootfs, using /",
            String::from_utf8_lossy(&ctx.config.cwd)
        );
    }
    let start = start.unwrap_or_else(|| b"/".to_vec());
    let cwd = CString::new(start.clone()).map_err(|_| "cwd contains NUL")?;
    let env = ctx.config.env.as_ref().map(|e| {
        if ctx.config.bwrap_mode {
            bwrap::with_pwd(e, &start)
        } else {
            e.clone()
        }
    });
    let env_storage: Option<Vec<*const libc::c_char>> = env.as_ref().map(|e| {
        e.iter()
            .map(|c| c.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect()
    });
    let envp: *const *const libc::c_char = match &env_storage {
        Some(v) => v.as_ptr(),
        None => unsafe { environ },
    };
    // What execvp(3) does with a file the kernel does not know: `/bin/sh` reads it.  Not a
    // program for another machine, which it could only call a syntax error.
    let command = ctx.config.command[0].as_bytes();
    let elf = translate_path(&ctx.root.fs, std::process::id(), libc::AT_FDCWD, command, true)
        .and_then(|host| elf::classify_file(&host))
        .is_ok_and(|kind| matches!(kind, FileKind::Elf64(_) | FileKind::Elf32(_)));
    let shell = CString::new("/bin/sh").unwrap();
    let shell_argv: Vec<*const libc::c_char> = [shell.as_ptr(), program_path]
        .into_iter()
        .chain(argv.iter().skip(1).copied())
        .collect();
    let bwrap_mode = ctx.config.bwrap_mode;
    let named = ctx.config.argv0.as_ref().unwrap_or(&ctx.config.command[0]);
    let exec_failure = [
        if bwrap_mode {
            &b"bwrap: execvp "[..]
        } else {
            b"proot: cannot execute "
        },
        if resolved {
            named.as_bytes()
        } else {
            ctx.config.command[0].as_bytes()
        },
        b": ",
    ]
    .concat();
    let slash = CString::new("/").unwrap();
    let mailbox = ctx.mailbox;
    let alias = shim::install();
    if let Ok(dir) = &alias {
        scratch::claim(dir);
        if let Some(base) = dir.parent() {
            scratch::sweep(base, is_alias_dir);
        }
    }
    let pinned_cwd: Option<CString> = if no_ptrace {
        let dir = alias?;
        become_subreaper();
        Some(CString::new(dir.into_os_string().into_vec()).map_err(|_| "alias directory contains NUL")?)
    } else {
        None
    };
    let initial_cwd: Vec<u8> = if host_cwd_exists {
        translate_path(&ctx.root.fs, std::process::id(), libc::AT_FDCWD, &start, true)
            .map(|h| detranslate_path(&ctx.root.fs, &h))
            .unwrap_or_else(|_| b"/".to_vec())
    } else {
        b"/".to_vec()
    };
    // Caller-supplied seccomp programs (bwrap --seccomp): converted before fork so the child does not allocate.
    let extra_programs: Vec<Vec<filter::SockFilter>> = ctx
        .config
        .seccomp_programs
        .iter()
        .map(|bytes| filter::from_bytes(bytes))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| refused_program())?;

    let mut sv = [0i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } < 0
    {
        return Err(format!("socketpair: {}", strerror(errno())));
    }
    let own_fds: Vec<i32> = [
        &ctx.config.consumed_fds,
        &ctx.config.sync_fds,
        &ctx.config.info_fds,
        &ctx.config.json_status_fds,
    ]
    .into_iter()
    .flatten()
    .chain(&ctx.config.userns_block_fd)
    .copied()
    .collect();
    // Held to the end, when the process closes them.
    let _locks = lock_files(&ctx.root.fs, std::process::id(), &ctx.config.lock_files)?;
    for warning in &ctx.config.warnings {
        eprintln!("{warning}");
    }
    let signals = signals::hold(ctx.config.die_with_parent);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", strerror(errno())));
    }
    if pid == 0 {
        // Child: nothing here may allocate.
        unsafe {
            libc::close(sv[0]);
            // Before the filter, which may trap these calls.
            restore_start();
            signals.restore();
            if let Some(mask) = ctx.config.umask {
                libc::umask(mask);
            }
            if let Some(dir) = &pinned_cwd {
                if libc::chdir(dir.as_ptr()) < 0 {
                    libc::_exit(121);
                }
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            }
            if let Some(ns) = &access.userns
                && ns.enter().is_err()
            {
                libc::_exit(118);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                libc::_exit(120);
            }
            let fd = match filter::install(&program) {
                Ok(fd) => fd,
                Err(libc::EBUSY) => libc::_exit(119),
                Err(_) => libc::_exit(122),
            };
            if !send_fd(sv[1], fd) {
                libc::_exit(123);
            }
            libc::close(fd);
            // Descriptors the command line used up, and those only the supervisor keeps.
            for &fd in own_fds.iter() {
                libc::close(fd);
            }
            if ctx.config.new_session {
                libc::setsid();
            }
            for prog in &extra_programs {
                if filter::install_plain(prog).is_err() {
                    libc::_exit(SECCOMP_REFUSED);
                }
            }
            // Wait for the parent to seize us before the first traced syscall.
            let mut go = 0u8;
            if libc::read(sv[1], &mut go as *mut u8 as *mut _, 1) != 1 {
                libc::_exit(125);
            }
            if go != GO && go != GO_SHELL {
                exec_failed(sv[1], &exec_failure, go as i32, bwrap_mode);
            }
            // A caller holds the command back until its own part of the set-up is done.
            if let Some(fd) = ctx.config.block_fd {
                wait_for_byte(fd);
                libc::close(fd);
            }
            // From here on every traced syscall is served by the parent.
            if pinned_cwd.is_none() && (!host_cwd_exists || libc::chdir(cwd.as_ptr()) < 0) {
                libc::chdir(slash.as_ptr());
            }
            let argv = if go == GO_SHELL { &shell_argv } else { &argv };
            if let Some(mail) = mailbox {
                guest_stub::exec_trampoline(
                    mail,
                    guest_stub::layout::SHIM_PATH.as_ptr().cast(),
                    argv.as_ptr(),
                    envp,
                );
            }
            libc::execve(program_path, argv.as_ptr(), envp);
            if *libc::__errno_location() == libc::ENOEXEC && !elf {
                libc::execve(shell.as_ptr(), shell_argv.as_ptr(), envp);
            }
            exec_failed(sv[1], &exec_failure, *libc::__errno_location(), bwrap_mode);
        }
    }
    crate::sys::clear_umask();
    crate::sys::raise_descriptor_limit();
    // The guest has its own copies.  One kept here would hold a pipe open that the guest
    // closed, and its reader would wait for the end of the launch.
    let held = [
        &ctx.config.sync_fds,
        &ctx.config.info_fds,
        &ctx.config.json_status_fds,
    ];
    for fd in inherited {
        if !held.iter().any(|list| list.contains(&fd)) && ctx.config.userns_block_fd != Some(fd) {
            unsafe { libc::close(fd) };
        }
    }
    unsafe { libc::close(sv[1]) };
    let listener = match recv_fd(sv[0]) {
        Some(fd) => fd,
        None => {
            unsafe { libc::close(sv[0]) };
            let mut st = 0;
            unsafe { libc::waitpid(pid, &mut st, libc::__WALL) };
            return Err(match libc::WEXITSTATUS(st) {
                119 if ctx.config.bwrap_mode => {
                    no_namespaces("proot-next cannot run under another supervisor")
                }
                118 => "cannot enter the user namespace the probe entered".into(),
                119 => "the seccomp filter chain already has a listener (a supervisor other than proot-next)"
                    .into(),
                120 => "PR_SET_NO_NEW_PRIVS refused".into(),
                121 => "cannot enter the alias directory".into(),
                122 => "seccomp user notification is not available on this kernel or is filtered".into(),
                _ => "child failed before handing over the seccomp listener".into(),
            });
        }
    };
    if no_ptrace {
        ctx.procs.register_root(
            pid,
            TraceeInfo {
                cwd: Some(Cwd {
                    guest: initial_cwd,
                    dir: None,
                }),
                ..Default::default()
            },
        );
        if let Err(e) = ProcTable::start_reaper(&ctx.procs) {
            eprintln!("proot: cannot watch process exits: {}", strerror(e));
        }
    } else if let Err(e) = ptrace::seize(pid, tracer::options(&ctx)) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::close(sv[0]);
            libc::close(listener);
            let mut st = 0;
            libc::waitpid(pid, &mut st, libc::__WALL);
        }
        if e == libc::EPERM && ctx.config.bwrap_mode {
            return Err(no_namespaces("proot-next cannot run under another supervisor"));
        }
        return Err(match e {
            libc::EPERM => "ptrace(PTRACE_SEIZE) refused: this process is already traced (a debugger, or a supervisor other than proot-next) or ptrace is disallowed here".into(),
            e => format!("ptrace(PTRACE_SEIZE): {}", strerror(e)),
        });
    }
    report_status(
        &ctx.config.info_fds,
        &format!("{{\n    \"child-pid\": {pid}\n}}\n"),
    );
    // Its reader reads to the end.
    for &fd in &ctx.config.info_fds {
        unsafe { libc::close(fd) };
    }
    report_status(
        &ctx.config.json_status_fds,
        &format!("{{ \"child-pid\": {pid} }}\n"),
    );
    if let Some(fd) = ctx.config.userns_block_fd {
        wait_for_byte(fd);
        unsafe { libc::close(fd) };
    }
    let go = if trap_mode {
        match plan_first_trapped(&ctx, pid, env.as_deref(), false) {
            Err(libc::ENOEXEC) if !elf => {
                plan_first_trapped(&ctx, pid, env.as_deref(), true).map_or_else(|e| e as u8, |()| GO_SHELL)
            }
            planned => planned.map_or_else(|e| e as u8, |()| GO),
        }
    } else {
        GO
    };
    signals::serve(signals, pid);
    let pool = notify::start(listener, ctx.clone());
    if unsafe { libc::write(sv[0], &go as *const u8 as *const _, 1) } != 1 {
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, libc::__WALL) };
        return Err(match libc::WEXITSTATUS(st) {
            SECCOMP_REFUSED => refused_program(),
            _ => "could not release the first tracee".into(),
        });
    }
    let code = if no_ptrace {
        let code = wait_root(pid);
        signals::first_ended();
        if ctx.config.kill_on_exit {
            signals::end_guests();
        }
        pool.wait_closed();
        code
    } else {
        tracer::run(&ctx, pid)
    };
    unsafe { libc::close(listener) };
    // The exec closes the child's end; a byte in it says there was none, and no status either.
    let mut byte = 0u8;
    let failed = unsafe { libc::recv(sv[0], (&raw mut byte).cast(), 1, libc::MSG_DONTWAIT) } == 1;
    unsafe { libc::close(sv[0]) };
    if !failed {
        report_status(
            &ctx.config.json_status_fds,
            &format!("{{ \"exit-code\": {code} }}\n"),
        );
    }
    ctx.root.remove_placeholders();
    if no_ptrace {
        direct::remove_staging();
    }
    Ok(code)
}

/// The byte that releases the first tracee, to exec the command or `/bin/sh` on it; any other
/// is the errno its exec would fail with.
const GO: u8 = 0;
const GO_SHELL: u8 = 255;

/// The first child's exit status where the kernel refuses a `--seccomp` program.
const SECCOMP_REFUSED: i32 = 124;

/// bubblewrap's message for a `--seccomp` program the kernel refuses.
fn refused_program() -> String {
    "Unable to set up system call filtering as requested: prctl(PR_SET_SECCOMP) reported EINVAL. \
     (Hint: this requires a kernel configured with CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER.)"
        .into()
}

/// Ends the first child whose exec failed: the reason on stderr, a byte to the parent, and the
/// status the front end gives.  Allocation free.
///
/// # Arguments
/// * `parent` - The child's end of the socketpair.
/// * `what` - The message up to the reason.
/// * `e` - The errno.
/// * `bwrap_mode` - Exit as bubblewrap does, with 1, and not as a shell.
fn exec_failed(parent: i32, what: &[u8], e: i32, bwrap_mode: bool) -> ! {
    let mut reason = [0u8; 128];
    unsafe {
        libc::write(parent, [1u8].as_ptr().cast(), 1);
        libc::strerror_r(e, reason.as_mut_ptr().cast(), reason.len());
        let len = libc::strlen(reason.as_ptr().cast());
        let parts = [what, &reason[..len], b"\n"].map(|part| libc::iovec {
            iov_base: part.as_ptr() as *mut _,
            iov_len: part.len(),
        });
        libc::writev(2, parts.as_ptr(), parts.len() as i32);
        libc::_exit(match e {
            _ if bwrap_mode => 1,
            libc::ENOENT => 127,
            _ => 126,
        })
    }
}

/// Waits until `fd` has a byte, or ends.  Allocation free.
fn wait_for_byte(fd: i32) {
    let mut byte = 0u8;
    while unsafe { libc::read(fd, (&raw mut byte).cast(), 1) } < 0
        && unsafe { *libc::__errno_location() } == libc::EINTR
    {}
}

/// Opens the `--lock-file` files, as the guest names them, and takes a read lock on each.
///
/// The lock belongs to the open file and not to the process, which opens and closes files for
/// the guest, maybe that one; one of the process would go with the first of those closed.
///
/// # Errors
/// bubblewrap's message for a file that cannot be opened or locked.
///
/// # Arguments
/// * `fs` - The guest's view.
/// * `pid` - A process that lives in it, or is about to.
/// * `paths` - The files.
pub fn lock_files(fs: &crate::fs::Fs, pid: u32, paths: &[Vec<u8>]) -> Result<Vec<std::fs::File>, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut held = Vec::new();
    for path in paths {
        let mut guest = b"/".to_vec();
        guest.extend_from_slice(path);
        let file = translate_path(fs, pid, libc::AT_FDCWD, &guest, true)
            .and_then(|host| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOCTTY)
                    .open(std::ffi::OsStr::from_bytes_hack(&host))
                    .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
            })
            .map_err(|e| failed("Unable to open lock file", path, e))?;
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_RDLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) } < 0 {
            return Err(failed("Unable to lock file", path, errno()));
        }
        held.push(file);
    }
    Ok(held)
}

/// Plans the first tracee's exec in the guest-stub restricted mode: its
/// command, argument vector and environment as the child will exec them.
///
/// # Arguments
/// * `ctx` - Shared supervisor state, with the first tracee registered.
/// * `pid` - The first tracee.
/// * `env` - The environment the child execs with, `None` for the supervisor's.
/// * `shell` - The command is a file for `/bin/sh` to read.
///
/// # Errors
/// The errno the exec would have failed with.
fn plan_first_trapped(ctx: &Ctx, pid: i32, env: Option<&[CString]>, shell: bool) -> crate::sys::Result<()> {
    let command = &ctx.config.command;
    let mut argv: Vec<Vec<u8>> = std::iter::once(ctx.config.argv0.as_ref().unwrap_or(&command[0]))
        .chain(command.iter().skip(1))
        .map(|c| c.as_bytes().to_vec())
        .collect();
    let mut program = command[0].as_bytes();
    if shell {
        argv[0] = program.to_vec();
        argv.insert(0, b"/bin/sh".to_vec());
        program = b"/bin/sh";
    }
    let split = |e: &[u8]| match e.iter().position(|&b| b == b'=') {
        Some(i) => (e[..i].to_vec(), e[i + 1..].to_vec()),
        None => (e.to_vec(), Vec::new()),
    };
    let env: Vec<(Vec<u8>, Vec<u8>)> = match env {
        Some(e) => e.iter().map(|c| split(c.as_bytes())).collect(),
        None => std::env::vars_os()
            .map(|(k, v)| (k.into_vec(), v.into_vec()))
            .collect(),
    };
    direct::plan_first_trapped(ctx, pid, program, argv, env)
}

/// When the guest-stub restricted mode may be used, from `PROOT_GUEST_STUB`:
/// as the fallback where nothing else reaches the guest's memory (unset, or
/// any other value), anywhere (`force`), or never (`0`).
///
/// # Returns
/// `Some(false)` for the fallback, `Some(true)` for `force`, `None` for `0`.
fn guest_stub_choice() -> Option<bool> {
    match std::env::var_os("PROOT_GUEST_STUB") {
        Some(v) if v == "0" => None,
        Some(v) => Some(v == "force"),
        None => Some(false),
    }
}

/// Whether `name` is that of a launch's alias directory.
fn is_alias_dir(name: &str) -> bool {
    name.strip_prefix("proot-next-")
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `PROOT_NO_PTRACE` forces the mode without a ptrace tier (any
/// value but `0`).
///
/// # Returns
/// `true` when the mode is forced.
fn no_ptrace_forced() -> bool {
    std::env::var_os("PROOT_NO_PTRACE").is_some_and(|v| v != "0")
}

/// What bubblewrap says when it cannot create its namespaces.
///
/// A supervisor cannot start under another tracer or another listener, nor
/// on a host that refuses it access to its own child.  Inside proot-next
/// the first never happens, since an exec of bwrap is served as a nested
/// launch (see `exec::nested`); otherwise the caller is a program that
/// started us as bubblewrap, and those programs know this message (GTK's
/// glycin runs its image loaders unsandboxed on seeing it).
///
/// # Arguments
/// * `reason` - Why proot-next cannot start, appended to the message.
fn no_namespaces(reason: &str) -> String {
    format!("No permissions to create a new namespace: {reason}")
}

/// Makes the supervisor the parent of every orphan among its descendants.
///
/// Without ptrace the supervisor reads and writes tracee memory on its own
/// authority, which Yama's default `ptrace_scope` of 1 grants only towards
/// descendants.  A daemon that double-forks would be reparented to init and
/// lose that standing; as a child subreaper the supervisor adopts it
/// instead, and [`wait_root`] reaps it.
fn become_subreaper() {
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
}

/// Waits for the first tracee and returns the exit code to report, reaping
/// every other child along the way.
///
/// Without ptrace the first tracee is the supervisor's own child and, with
/// [`become_subreaper`], so is every orphaned descendant.  Once the first
/// tracee is gone a thread keeps reaping until the process exits; the pool
/// closes when no process uses the filter any more, the point at which the
/// tracer loop would have run out of tracees.
///
/// # Arguments
/// * `pid` - The first tracee.
fn wait_root(pid: i32) -> i32 {
    let code = loop {
        let mut status = 0;
        let got = unsafe { libc::waitpid(-1, &mut status, libc::WUNTRACED) };
        if got < 0 {
            match errno() {
                libc::EINTR => continue,
                _ => break 1,
            }
        }
        if got != pid {
            continue;
        }
        if libc::WIFEXITED(status) {
            break libc::WEXITSTATUS(status);
        }
        if libc::WIFSIGNALED(status) {
            break 128 + libc::WTERMSIG(status);
        }
        if libc::WIFSTOPPED(status) {
            signals::first_stopped(pid, libc::WSTOPSIG(status));
        }
    };
    std::thread::Builder::new()
        .name("subreaper".into())
        .spawn(|| {
            loop {
                let mut status = 0;
                if unsafe { libc::waitpid(-1, &mut status, 0) } < 0 && errno() == libc::ECHILD {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        })
        .expect("spawn subreaper thread");
    code
}

/// Writes one status line to each of bubblewrap's `--info-fd`/`--json-status-fd` descriptors.
///
/// # Arguments
/// * `fds` - Descriptor numbers inherited from the caller; write errors are ignored.
/// * `line` - Text to write, newline included.
fn report_status(fds: &[i32], line: &str) {
    for &fd in fds {
        unsafe { libc::write(fd, line.as_ptr() as *const _, line.len()) };
    }
}

/// Resolves a bare command name through `PATH`, as seen from inside the guest.
///
/// bubblewrap and the shells exec with PATH search; the kernel does not, and
/// would take the name for one in the working directory.  The search uses the
/// `PATH` of the environment the command will receive and checks each
/// candidate on the host side of the translation, going on past what cannot
/// be run as execvp(3) does.
///
/// # Arguments
/// * `config` - Configuration whose `command[0]` may be a bare name.
///
/// # Returns
/// Whether the command was a bare name, now replaced by the path found.
///
/// # Errors
/// `EACCES` where only something that cannot be run was found, else `ENOENT`.
fn resolve_command_in_path(config: &mut Config) -> crate::sys::Result<bool> {
    let name = config.command[0].as_bytes().to_vec();
    if name.is_empty() || name.contains(&b'/') {
        return Ok(false);
    }
    let path_var = match &config.env {
        Some(env) => env
            .iter()
            .find_map(|e| e.as_bytes().strip_prefix(b"PATH=").map(|v| v.to_vec())),
        None => std::env::var_os("PATH").map(|p| p.into_vec()),
    };
    // Without the variable the C library searches the system's own directories.
    let path_var = path_var.unwrap_or_else(|| b"/bin:/usr/bin".to_vec());
    let fs = crate::fs::Fs::new(config);
    let mut refused = libc::ENOENT;
    for dir in path_var.split(|&c| c == b':') {
        // An empty element, or a relative one, starts at the working directory.
        let mut guest = match dir.first() {
            Some(b'/') => Vec::new(),
            _ => config.cwd.clone(),
        };
        for part in [dir, &name] {
            if !(guest.ends_with(b"/") || part.starts_with(b"/") || part.is_empty()) {
                guest.push(b'/');
            }
            guest.extend_from_slice(part);
        }
        let found = translate_path(&fs, std::process::id(), libc::AT_FDCWD, &guest, true)
            .and_then(|host| crate::exec::nested::executable(&host));
        match found {
            Ok(()) => {
                // execvp semantics: argv[0] stays the name as typed.
                if config.argv0.is_none() {
                    config.argv0 = Some(config.command[0].clone());
                }
                config.command[0] = CString::new(guest).map_err(|_| libc::ENOENT)?;
                return Ok(true);
            }
            Err(libc::EACCES) => refused = libc::EACCES,
            Err(_) => {}
        }
    }
    Err(refused)
}

/// Sends a descriptor over a unix socket with `SCM_RIGHTS`.  Allocation free.
fn send_fd(sock: i32, fd: i32) -> bool {
    let mut byte = 1u8;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut _,
        iov_len: 1,
    };
    let mut cbuf = [0u8; 24];
    cbuf[0..8].copy_from_slice(&20u64.to_ne_bytes());
    cbuf[8..12].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
    cbuf[12..16].copy_from_slice(&libc::SCM_RIGHTS.to_ne_bytes());
    cbuf[16..20].copy_from_slice(&fd.to_ne_bytes());
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut _;
    msg.msg_controllen = 24;
    unsafe { libc::sendmsg(sock, &msg, 0) == 1 }
}

/// Receives a descriptor sent by [`send_fd`].
fn recv_fd(sock: i32) -> Option<i32> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut _,
        iov_len: 1,
    };
    let mut cbuf = [0u8; 24];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut _;
    msg.msg_controllen = 24;
    let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if n != 1 || msg.msg_controllen < 20 {
        return None;
    }
    Some(i32::from_ne_bytes(cbuf[16..20].try_into().unwrap()))
}

/// Byte-slice to `OsStr` helper kept local to avoid a trait import at call sites.
trait FromBytesHack {
    fn from_bytes_hack(b: &[u8]) -> &std::ffi::OsStr;
}
impl FromBytesHack for std::ffi::OsStr {
    fn from_bytes_hack(b: &[u8]) -> &std::ffi::OsStr {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(b)
    }
}
