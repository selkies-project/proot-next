//! `execve` handling at the ptrace stop.
//!
//! The kernel resolves the program path and its `PT_INTERP` on the host, so
//! both must be rewritten before the syscall proceeds:
//!
//! 1. the program path is translated, and `#!` scripts are expanded into
//!    interpreter plus argument, repeatedly, until an ELF is reached;
//! 2. a dynamically linked ELF is not executed directly.  One of the host's
//!    machine is exec'd through the loader the exec shim installs (see
//!    [`shim::loader_path`]), with the program's guest path as an argument:
//!    the loader opens the program and the interpreter its `PT_INTERP` names
//!    through `openat`, which the handlers translate, maps them where the
//!    kernel would and jumps to the interpreter, which then runs as if the
//!    kernel had loaded the program.  Any other, a 32-bit one or one where
//!    the loader cannot run, is re-targeted at the host copy of its dynamic
//!    loader, with the program's guest path as the dynamic loader's argument;
//! 3. the new path, the entries that go before the caller's `argv[1..]` and a
//!    pointer array of these and of the caller's own strings are written to an
//!    area of the tracee's memory mapped for it (see `tracee::scratch`), and
//!    the registers point at them.  `envp` is untouched.
//!
//! Set `PROOT_EXEC_DEBUG=1` to print every rewritten exec on stderr.
//!
//! Without ptrace the same plan is carried out by a trampoline inside the
//! tracee instead of a register rewrite, see [`shim`].  An exec of proot or
//! bwrap themselves is a nested launch, planned by [`nested`] and carried out
//! by the trampoline in both modes.
//!
//! Known gaps: at the kernel level `/proc/<pid>/exe` names the loader, or
//! the dynamic loader; the supervisor answers `readlink` on `/proc/self/exe`
//! from the record kept here.  A program the loader started reads the path
//! its caller named as `AT_EXECFN`; one started by its dynamic loader reads
//! the alias it was exec'd through.
//!
//! Both ABIs are handled: argv is read and written with the *caller's* pointer
//! width (the kernel interprets `execve` arguments in the caller's ABI), and a
//! 32-bit ELF is re-targeted at its own 32-bit loader.

pub mod elf;
pub mod nested;
pub mod program;
pub mod shebang;
pub mod shim;

use crate::fs::translate::translate;
use crate::procs::PendingExec;
use crate::state::{Ctx, View};
use crate::sys::Result;
use crate::syscall::nr::EXECVEAT;
use crate::tracee::mem::MAX_ARG_STRLEN;
use crate::tracee::regs::Regs;
use elf::FileKind;
use nested::EnvSource;
use program::{Named, Program};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Component;
use std::sync::{Arc, Mutex};

/// Upper bound on argv entries read from the tracee.
const MAX_ARGV: usize = 1 << 20;
/// `e_machine` of the host's programs, the ones the loader maps.
#[cfg(target_arch = "x86_64")]
const HOST_MACHINE: u16 = 62;
/// `e_machine` of the host's programs, the ones the loader maps.
#[cfg(target_arch = "aarch64")]
const HOST_MACHINE: u16 = 183;
/// `e_machine` of the 32-bit programs the host's processor may run as well.
#[cfg(target_arch = "x86_64")]
const NARROW_MACHINE: u16 = 3;
/// `e_machine` of the 32-bit programs the host's processor may run as well.
#[cfg(target_arch = "aarch64")]
const NARROW_MACHINE: u16 = 40;
/// Number of entries the loader takes before the program's own argument vector: its alias, the
/// program and the path to report as `AT_EXECFN`.
pub const LOADER_ARGS: usize = 3;

/// Whether a file is a program for the host's processor.
///
/// # Arguments
/// * `kind` - What the file is.
///
/// # Returns
/// `false` for a script, a program for another machine, and anything else.
pub fn runs_here(kind: &FileKind) -> bool {
    match kind {
        FileKind::Elf64(info) => info.machine == HOST_MACHINE,
        FileKind::Elf32(info) => info.machine == NARROW_MACHINE,
        _ => false,
    }
}

/// Most scripts in a row, each the interpreter of the one before, as the kernel has it.
const MAX_SHEBANG_DEPTH: usize = 5;

/// What the kernel should load in place of what the tracee asked for.
#[derive(Clone, Debug)]
pub struct ExecPlan {
    /// Host path to exec.
    pub exec_path: Vec<u8>,
    /// The argument vector to exec it with, whole where the caller's was in hand
    /// ([`ArgSource::Given`]), else the first `prefix` entries.
    pub argv: Vec<Vec<u8>>,
    /// Entries at the front of `argv` that did not come from the caller's
    /// `argv[1..]`, which follows them unchanged.
    pub prefix: usize,
    /// Whether `exec_path` or `argv` differ from what the tracee asked.
    pub changed: bool,
    /// Canonical guest path of the program (after `#!` expansion).
    pub guest_prog: Vec<u8>,
    /// Host path of the program (after `#!` expansion).
    pub host_prog: Vec<u8>,
    /// Files the paths above lead to through the supervisor's own descriptors, held open for
    /// the program's life: a program without a path, or a script whose interpreter reads it.
    pub file: Option<Arc<OwnedFd>>,
    /// Whether the program is of a format and for a machine that run here by themselves, see
    /// [`runs_here`]; `binfmt_misc` may have a handler for others.
    pub understood: bool,
    /// Process setup the trampoline carries out before the exec (a nested
    /// launch); `None` for an ordinary exec, which only takes the trampoline
    /// without ptrace.
    pub trampoline: Option<Trampoline>,
    /// The program path as its exec named it: the caller's for an ordinary
    /// exec, the inner command's for a nested launch, empty for a plan that
    /// only prints a message.  What the kernel reports as `AT_EXECFN`.
    pub user_path: Vec<u8>,
    /// The device and inode of the object the requester's view reached for `exec_path`, where
    /// the kernel walks that path again on the host to exec it: the exec is checked to load that
    /// object (at the ptrace exec stop, or by the exec shim before it execs), so a parent swapped
    /// between the two walks runs nothing.  `None` where the shim's loader opens the program
    /// through the view.
    pub identity: Option<(u64, u64)>,
}

/// What the trampoline does inside the tracee before exec'ing the plan.
#[derive(Clone, Debug, Default)]
pub struct Trampoline {
    /// The view the process enters at the real exec, with its working
    /// directory there as a guest path.
    pub enter: Option<(Arc<View>, Vec<u8>)>,
    /// Host directory to `chdir` to first (with ptrace, where the kernel's
    /// cwd is the real one).
    pub chdir: Option<Vec<u8>>,
    /// Environment to exec with, replacing the inherited one.
    pub env: Option<Vec<Vec<u8>>>,
    /// `setsid` before the exec.
    pub new_session: bool,
    /// Die with `SIGKILL` when the parent dies.
    pub die_with_parent: bool,
    /// Classic BPF programs (raw `sock_filter` bytes) to install before the exec.
    pub seccomp_programs: Vec<Vec<u8>>,
    /// Descriptors that receive the command's pid and are closed.
    pub info_fds: Vec<i32>,
    /// Descriptors that receive the command's pid, then its exit code:
    /// the trampoline forks, and its parent stays to report.
    pub json_status_fds: Vec<i32>,
    /// Descriptors the command does not get.
    pub close_fds: Vec<i32>,
    /// Descriptors to wait for a byte on, in order, before the command runs.
    pub wait_fds: Vec<i32>,
    /// The command's umask, where it is not the caller's.
    pub umask: Option<u32>,
    /// Lines printed on stderr before anything else.
    pub warnings: Vec<Vec<u8>>,
    /// Print this and exit with the code instead of exec'ing: on stdout when
    /// the flag is set, else stderr.
    pub exit: Option<(i32, Vec<u8>, bool)>,
}

impl ExecPlan {
    /// The program as its exec named it, or its canonical guest path where the exec named none.
    ///
    /// # Returns
    /// What the kernel reports as `AT_EXECFN`, a guest path.
    pub fn execfn(&self) -> &[u8] {
        if self.user_path.is_empty() {
            &self.guest_prog
        } else {
            &self.user_path
        }
    }

    /// A plan that only runs the trampoline for its message and exit code.
    ///
    /// # Arguments
    /// * `trampoline` - The setup, with `exit` set.
    pub fn message(trampoline: Trampoline) -> ExecPlan {
        ExecPlan {
            exec_path: Vec::new(),
            argv: Vec::new(),
            prefix: 0,
            changed: true,
            guest_prog: Vec::new(),
            host_prog: Vec::new(),
            file: None,
            understood: true,
            trampoline: Some(trampoline),
            user_path: Vec::new(),
            identity: None,
        }
    }
}

/// Where an exec's argument vector is.
pub enum ArgSource {
    /// The `argv` the tracee passed: its address (0 for none) and the pointer width of the
    /// tracee's ABI.
    Address { argv: u64, ptr_size: usize },
    /// A vector already in hand.
    Given(Vec<Vec<u8>>),
}

impl ArgSource {
    /// The first entry, which is what a plan needs of the vector of an ordinary exec.
    ///
    /// # Returns
    /// The string; `None` for a NULL or an empty vector.
    fn first(&self, ctx: &Ctx, pid: u32) -> Result<Option<Vec<u8>>> {
        match self {
            ArgSource::Address { argv: 0, .. } => Ok(None),
            ArgSource::Address { argv, ptr_size } => match ctx.mem.read_ptr(pid, *argv, *ptr_size)? {
                0 => Ok(None),
                p => read_arg(ctx, pid, p).map(Some),
            },
            ArgSource::Given(v) => Ok(v.first().cloned()),
        }
    }

    /// The whole vector, never empty: the kernel runs a program with an empty one as if
    /// `argv[0]` were `""`.
    fn all(self, ctx: &Ctx, pid: u32) -> Result<Vec<Vec<u8>>> {
        let mut argv = match self {
            ArgSource::Address { argv: 0, .. } => Vec::new(),
            ArgSource::Address { argv, ptr_size } => ctx
                .mem
                .read_ptr_array_sized(pid, argv, MAX_ARGV, ptr_size)?
                .iter()
                .map(|&p| read_arg(ctx, pid, p))
                .collect::<Result<_>>()?,
            ArgSource::Given(v) => v,
        };
        if argv.is_empty() {
            argv.push(Vec::new());
        }
        Ok(argv)
    }
}

/// Reads one argument string, too long a one failing as the kernel fails it.
fn read_arg(ctx: &Ctx, pid: u32, addr: u64) -> Result<Vec<u8>> {
    ctx.read_string(pid, addr, MAX_ARG_STRLEN)
        .map_err(|e| if e == libc::ENAMETOOLONG { libc::E2BIG } else { e })
}

/// Works out what to exec for a program the tracee named.
///
/// `#!` scripts are expanded into interpreter plus argument, repeatedly,
/// until an ELF is reached.  A dynamically linked ELF of the host's machine
/// is re-targeted at the shim's loader, given its alias, the program's
/// canonical guest path, the path to report as `AT_EXECFN` (the one the
/// caller named) and then the caller's argument vector whole; the loader
/// maps the program where the kernel would, below the break, far from the
/// libraries and from what the program maps later.  The dynamic loader then
/// takes `$ORIGIN` from `/proc/self/exe`, answered with the canonical path.
///
/// Any other dynamically linked ELF is re-targeted at the host copy of its
/// dynamic loader with the program's guest path as the dynamic loader's
/// argument.  The dynamic loader takes the program's `$ORIGIN` from the
/// path it is given, where the kernel would take it from the resolved
/// executable, so one that accepts `--argv0` gets the canonical path and the
/// name as typed separately; one without it uses the path as `argv[0]`, on
/// which multi-call binaries (busybox) dispatch, so it gets the name as
/// typed.
///
/// Either loader is reached through an alias named as the tracee named the
/// program, which is where the kernel takes `comm` from, so a script keeps
/// its own name rather than its interpreter's.  In the guest-stub restricted
/// mode the program itself is the plan: the trampoline loads it and its
/// interpreter the way the kernel would.
///
/// An exec of proot or bwrap is a nested launch and is planned by
/// [`nested::plan`] in the view it describes.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `pid` - Tracee thread id.
/// * `named` - The program as the tracee named it.
/// * `argv` - The tracee's argument vector.
/// * `env` - The tracee's environment, read only for a nested launch.
///
/// # Errors
/// The errno the kernel would refuse the exec with, but for a format the plan does not
/// understand: `understood` is false then, and the kernel is left to judge it.
pub fn plan(ctx: &Ctx, pid: u32, named: Named, argv: ArgSource, env: EnvSource) -> Result<ExecPlan> {
    let view = ctx.view(pid as i32);
    plan_in(ctx, &view, pid, named, argv, env)
}

/// [`plan`] in a given view.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `view` - The view to translate in.
/// * `pid` - Tracee thread id.
/// * `named` - The program as the tracee named it.
/// * `args` - The tracee's argument vector.
/// * `env` - The tracee's environment, read only for a nested launch.
///
/// # Errors
/// As [`plan`].
pub fn plan_in(
    ctx: &Ctx,
    view: &View,
    pid: u32,
    named: Named,
    args: ArgSource,
    env: EnvSource,
) -> Result<ExecPlan> {
    let fs = &view.fs;
    let first = args.first(ctx, pid)?;
    let argv_was_null = first.is_none();
    // What goes before the caller's `argv[1..]`; `argv[0]` is `""` where there is none.
    let mut argv = vec![first.unwrap_or_default()];

    // 1. Program path, then #! expansion.
    let mut prog = named.find(fs, pid)?;
    let user_path = match &prog.file {
        // Named by its descriptor alone, and nameless: what a script's interpreter can open.
        Some(_) if named.path.is_empty() && matches!(prog.kind, FileKind::Shebang(_)) => prog.host.clone(),
        _ => named.name(fs, pid)?,
    };
    let mut file = prog.file.take();
    let mut argv0_user = user_path.clone();
    let mut depth = 0;
    while let FileKind::Shebang(line) = &prog.kind {
        if depth == MAX_SHEBANG_DEPTH {
            return Err(libc::ELOOP);
        }
        depth += 1;
        let sb = shebang::parse(line)?;
        // argv becomes: interp [arg] script argv[1..]
        let mut new_argv = vec![sb.interp.clone()];
        if let Some(a) = &sb.arg {
            new_argv.push(a.clone());
        }
        new_argv.push(argv0_user.clone());
        new_argv.extend(argv.drain(1..));
        argv = new_argv;
        argv0_user = sb.interp.clone();
        prog = Program::find(fs, pid, libc::AT_FDCWD, &sb.interp, true)?;
        file = file.or(prog.file.take());
    }
    let Program {
        host: host_prog,
        guest: guest_prog,
        identity: prog_identity,
        kind,
        ..
    } = prog;

    // 2. Decide what the kernel should load.
    let elf = matches!(kind, FileKind::Elf64(_) | FileKind::Elf32(_));
    let understood = runs_here(&kind);
    if let Some(front) = nested::detect(&host_prog, &user_path, &guest_prog, &argv[0], elf && depth == 0) {
        return nested::plan(ctx, view, pid, front, args.all(ctx, pid)?, env);
    }
    // The kernel judges the machine before it looks for the interpreter.
    if elf && !understood && !crate::syscall::direct::binfmt_misc_matches(&host_prog) {
        return Err(libc::ENOEXEC);
    }
    let mut changed = depth > 0 || argv_was_null;
    let native = matches!(&kind, FileKind::Elf64(info) if info.machine == HOST_MACHINE);
    let loader = shim::loader_path().filter(|_| native && !fs.identity && !ctx.trap_mode());
    let mut identity = None;
    let (exec_path, mut new_argv): (Vec<u8>, Vec<Vec<u8>>) = match kind {
        FileKind::Elf64(info) | FileKind::Elf32(info) => match (info.interp, loader) {
            (Some(interp), Some(loader)) => {
                program::check(&translate(fs, pid, libc::AT_FDCWD, &interp, true)?.host)?;
                let alias = loader_alias(loader.as_os_str().as_bytes(), exec_name(&user_path, &guest_prog))
                    .unwrap_or_else(|| loader.as_os_str().as_bytes().to_vec());
                let mut v = vec![
                    alias.clone(),
                    guest_prog.clone(),
                    user_path.clone(),
                    argv[0].clone(),
                ];
                v.extend(argv[1..].iter().cloned());
                changed = true;
                (alias, v)
            }
            (Some(interp), None) if !fs.identity && !ctx.trap_mode() => {
                let interp = translate(fs, pid, libc::AT_FDCWD, &interp, true)?;
                identity = interp.identity().ok();
                let host_interp = interp.host;
                program::check(&host_interp)?;
                let mut v = vec![host_interp.clone()];
                let argv0_supported = loader_supports_argv0(&host_interp);
                if argv0_supported {
                    v.push(b"--argv0".to_vec());
                    v.push(argv[0].clone());
                }
                v.push(if argv0_supported {
                    guest_prog.clone()
                } else {
                    argv0_user.clone()
                });
                v.extend(argv[1..].iter().cloned());
                changed = true;
                let exec_as = loader_alias(&host_interp, exec_name(&user_path, &guest_prog))
                    .unwrap_or_else(|| host_interp.clone());
                v[0] = exec_as.clone();
                (exec_as, v)
            }
            (Some(interp), None) if ctx.trap_mode() => {
                program::check(&translate(fs, pid, libc::AT_FDCWD, &interp, true)?.host)?;
                identity = prog_identity;
                (host_prog.clone(), argv)
            }
            // Static, or identity translation where the interpreter resolves as is: an ELF the
            // kernel loads from the host path, checked to be the object the view resolved.
            _ => {
                identity = prog_identity;
                (host_prog.clone(), argv)
            }
        },
        // Not something we understand: the kernel decides.  A format `binfmt_misc` runs loads its
        // handler, so what is loaded is not checked.
        _ => (host_prog.clone(), argv),
    };
    if exec_path != user_path {
        changed = true;
    }
    let prefix = new_argv.len();
    if let ArgSource::Given(given) = args {
        new_argv.extend(given.into_iter().skip(1));
    }
    Ok(ExecPlan {
        prefix,
        exec_path,
        argv: new_argv,
        changed,
        guest_prog,
        host_prog,
        file,
        understood,
        trampoline: None,
        user_path,
        identity,
    })
}

/// What becomes of an exec at its ptrace stop.
pub enum Answer {
    /// It only asked whether it could be made, and could.
    Checked,
    /// It is made as it is.
    AsAsked(Exe),
    /// It is made with another path and vector.
    Instead(Exe, Rewritten),
    /// It is asked again in a moment: what it needs is still being written, by a process that
    /// may need the tracer for it.
    Later,
}

/// The program an exec replaces the process's with.
pub struct Exe {
    /// Canonical guest path.
    guest: Vec<u8>,
    /// Host path.
    host: Vec<u8>,
    /// The file, see [`ExecPlan::file`].
    file: Option<Arc<OwnedFd>>,
    /// The device and inode of the object the kernel is to load, see [`ExecPlan::identity`].
    pub identity: Option<(u64, u64)>,
}

impl Exe {
    /// Records that process `pid` now runs the program.
    pub fn record(self, ctx: &Ctx, pid: i32) {
        ctx.procs.set_exe(pid, self.guest, self.host, self.file);
    }
}

/// Plans an `execve`/`execveat` so the kernel loads host-side files only.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `regs` - Registers at the stop.
///
/// # Errors
/// The errno of reading the tracee, or as [`plan`].
pub fn handle_execve(ctx: &Ctx, regs: &Regs) -> Result<Answer> {
    let pid = regs.pid() as u32;
    let abi = regs.abi();
    let is_at = matches!(abi.to_canonical(regs.sysnum()), Some((EXECVEAT, _)));
    let ptr_size = abi.ptr_size();
    let (dirfd, path_idx, argv_idx) = if is_at {
        (regs.arg(0) as i32, 1, 2)
    } else {
        (libc::AT_FDCWD, 0, 1)
    };
    let user_path = ctx.mem.read_cstr(pid, regs.arg(path_idx))?;
    let named = Named {
        dirfd,
        path: &user_path,
        flags: if is_at { regs.arg(4) as i32 } else { 0 },
    };
    let argv = ArgSource::Address {
        argv: regs.arg(argv_idx),
        ptr_size,
    };
    let env = EnvSource::Address {
        envp: regs.arg(argv_idx + 1),
        ptr_size,
    };
    let plan = match plan(ctx, pid, named, argv, env) {
        Err(nested::NOT_YET) => return Ok(Answer::Later),
        plan => plan?,
    };
    if named.is_check() {
        return Ok(Answer::Checked);
    }
    let exe = Exe {
        guest: plan.guest_prog.clone(),
        host: plan.host_prog.clone(),
        file: plan.file.clone(),
        // Checked at the exec stop where the kernel loads the plan's program itself; through the
        // trampoline, which the kernel loads first, the trampoline checks it.
        identity: plan.identity.filter(|_| plan.trampoline.is_none()),
    };

    // 3. What to materialize in the tracee, unless nothing changed.
    if !is_at && !plan.changed {
        return Ok(Answer::AsAsked(exe));
    }
    debug_exec(pid, &plan);
    let (path, front, tail) = if plan.trampoline.is_some() {
        let shim_path = shim::install().map_err(|_| libc::ENOENT)?.join(shim::SHIM_NAME);
        let shim_path = shim_path.as_os_str().as_bytes().to_vec();
        shim::write_record(ctx.tgid(pid as i32), &plan, None)?;
        ctx.procs.shim_enter(pid as i32, pending_of(&plan, regs.pid()));
        (shim_path.clone(), vec![shim_path], Vec::new())
    } else {
        let argv = regs.arg(argv_idx);
        let mut tail = if argv == 0 {
            Vec::new()
        } else {
            ctx.mem.read_ptr_array_sized(pid, argv, MAX_ARGV, ptr_size)?
        };
        tail.drain(..tail.len().min(1));
        (named_path(&plan), plan.argv, tail)
    };
    Ok(Answer::Instead(
        exe,
        Rewritten {
            path,
            front,
            tail,
            is_at,
            ptr_size,
        },
    ))
}

/// The path to exec a plan by at the ptrace stop: that of a program the kernel loads itself, a
/// static one, through an alias where it would take another name from it than the program was
/// asked for by, a symlink's or a script's.  The exec stop sees what the alias led to.
fn named_path(plan: &ExecPlan) -> Vec<u8> {
    let base = |p: &[u8]| p.rsplit(|&b| b == b'/').next().map(<[u8]>::to_vec);
    let name = exec_name(&plan.user_path, &plan.guest_prog);
    if !plan.understood || plan.exec_path != plan.host_prog || base(name) == base(&plan.host_prog) {
        return plan.exec_path.clone();
    }
    loader_alias(&plan.host_prog, name).unwrap_or_else(|| plan.exec_path.clone())
}

/// An exec to be made with another path and vector than the tracee's.
pub struct Rewritten {
    /// The program for the kernel.
    path: Vec<u8>,
    /// The entries before the caller's.
    front: Vec<Vec<u8>>,
    /// Addresses of the caller's own `argv[1..]`, which stay where they are.
    tail: Vec<u64>,
    /// `execveat` rather than `execve`.
    is_at: bool,
    /// Pointer width of the tracee's ABI (4 or 8).
    ptr_size: usize,
}

impl Rewritten {
    /// Bytes [`Rewritten::place`] writes.
    pub fn size(&self) -> usize {
        let strings: usize = self.front.iter().map(|a| a.len() + 1).sum();
        self.table() + strings + self.path.len() + 1
    }

    /// Bytes of the pointer array, its terminator included.
    fn table(&self) -> usize {
        (self.front.len() + self.tail.len() + 1) * self.ptr_size
    }

    /// Writes the vector and the path into the tracee's memory, the NUL-terminated pointer array
    /// first, and points the syscall's arguments at them.
    ///
    /// # Arguments
    /// * `ctx` - Shared supervisor state.
    /// * `regs` - Registers at the entry of the exec.
    /// * `at` - Address of [`Rewritten::size`] bytes, aligned to a pointer.
    pub fn place(&self, ctx: &Ctx, regs: &mut Regs, at: u64) -> Result<()> {
        let mut buf = vec![0u8; self.size()];
        let mut entry = 0;
        let mut point = |buf: &mut [u8], addr: u64| {
            buf[entry..entry + self.ptr_size].copy_from_slice(&addr.to_le_bytes()[..self.ptr_size]);
            entry += self.ptr_size;
        };
        let mut off = self.table();
        for a in &self.front {
            point(&mut buf, at + off as u64);
            buf[off..off + a.len()].copy_from_slice(a);
            off += a.len() + 1;
        }
        for &addr in &self.tail {
            point(&mut buf, addr);
        }
        buf[off..off + self.path.len()].copy_from_slice(&self.path);
        ctx.mem.write(regs.pid() as u32, at, &buf)?;
        let path = at + off as u64;
        if self.is_at {
            regs.set_arg(0, libc::AT_FDCWD as i64 as u64);
            regs.set_arg(1, path);
            regs.set_arg(2, at);
            let flags = (libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) as u64;
            regs.set_arg(4, regs.arg(4) & !flags);
        } else {
            regs.set_arg(0, path);
            regs.set_arg(1, at);
        }
        Ok(())
    }
}

/// What to remember about a process between its exec of the trampoline and
/// the trampoline's exec of the real target.
///
/// # Arguments
/// * `plan` - The exec being carried out.
/// * `by` - The thread that makes it.
pub fn pending_of(plan: &ExecPlan, by: i32) -> PendingExec {
    PendingExec {
        by,
        at: std::time::Instant::now(),
        guest: plan.guest_prog.clone(),
        host: plan.host_prog.clone(),
        file: plan.file.clone(),
        restore: Vec::new(),
        enter: plan
            .trampoline
            .as_ref()
            .filter(|t| t.exit.is_none())
            .and_then(|t| t.enter.clone()),
        cmdline_prefix: None,
    }
}

/// Completes a pending exec at the trampoline's exec of the real target:
/// records the program and moves the process into its new view, if any.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `tgid` - The process.
/// * `pending` - What was recorded at the rewritten exec.
pub fn finish_pending(ctx: &Ctx, tgid: i32, pending: PendingExec) {
    ctx.procs.set_exe(tgid, pending.guest, pending.host, pending.file);
    ctx.procs
        .update(tgid, |t| t.cmdline_prefix = pending.cmdline_prefix);
    if let Some((view, cwd)) = pending.enter {
        ctx.enter_view(tgid, view, cwd);
    }
}

/// Prints the rewritten exec when `PROOT_EXEC_DEBUG` is set.
///
/// # Arguments
/// * `pid` - Tracee thread id.
/// * `plan` - The exec about to happen.
pub fn debug_exec(pid: u32, plan: &ExecPlan) {
    if std::env::var_os("PROOT_EXEC_DEBUG").is_some() {
        eprintln!(
            "proot: exec pid {pid}: {} argv={:?}",
            String::from_utf8_lossy(&plan.exec_path),
            plan.argv
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect::<Vec<_>>()
        );
    }
}

/// The name the kernel would give a process exec'd as `user_path`: the last
/// component of that path, or of `guest_prog` when the path is empty
/// (`execveat` of a descriptor) or ends in a slash.
///
/// # Arguments
/// * `user_path` - Program path as the tracee passed it.
/// * `guest_prog` - Canonical guest path of what will run.
pub(super) fn exec_name<'a>(user_path: &'a [u8], guest_prog: &'a [u8]) -> &'a [u8] {
    let base = |p: &'a [u8]| p.rsplit(|&b| b == b'/').next().unwrap_or(p);
    match base(user_path) {
        b"" => guest_prog,
        name => name,
    }
}

/// A symlink to `host_interp` whose basename is the program's, for `execve`.
///
/// The kernel names a process after the basename of the path it exec'd and
/// exposes that path as `AT_EXECFN`.  Exec'ing a loader directly would make
/// every dynamic program show up as `ld-linux-x86-64.so.2` or `l`, so the
/// loader is reached through `<alias dir>/<hash of loader>/<program name>`
/// instead.  One
/// alias per (loader, name), created on first use; the directory lives for
/// the supervisor's life (see [`alias_dir`]).
///
/// # Arguments
/// * `host_interp` - Host path of the loader or the dynamic loader.
/// * `name` - Name to give the alias, or a path whose last component is taken.
///
/// # Returns
/// The alias path, or `None` when the directory or link cannot be created or
/// the directory's path is not absolute and free of `..`.
fn loader_alias(host_interp: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let name = name.rsplit(|&b| b == b'/').next().filter(|n| !n.is_empty())?;
    let dir = alias_subdir(host_interp);
    if !(dir.is_absolute() && !dir.components().any(|c| c == Component::ParentDir)) {
        return None;
    }
    let aliases = dir.parent()?;
    let link = dir.join(std::ffi::OsStr::from_bytes(name));
    match std::fs::read_link(&link) {
        Ok(target) if target.as_os_str().as_bytes() == host_interp => {}
        Ok(_) => {
            crate::sys::make_private_dir(aliases).ok()?;
            let _ = std::fs::remove_file(&link);
            crate::sys::make_dirs(&dir).ok()?;
            std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(host_interp), &link).ok()?;
        }
        Err(_) => {
            crate::sys::make_private_dir(aliases).ok()?;
            crate::sys::make_dirs(&dir).ok()?;
            if let Err(e) = std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(host_interp), &link)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return None;
            }
        }
    }
    Some(link.as_os_str().as_bytes().to_vec())
}

/// The directory of the aliases of one target, named by a hash of its path.
///
/// # Arguments
/// * `target` - Host path the aliases point to.
///
/// # Returns
/// `<alias dir>/<hash of target>`.
fn alias_subdir(target: &[u8]) -> std::path::PathBuf {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    target.hash(&mut h);
    alias_dir().join(format!("{:016x}", h.finish()))
}

/// Whether `path` is an alias of the loader, the `argv[0]` of a program it loaded.
///
/// # Arguments
/// * `path` - A path, typically the first entry of a process's command line.
///
/// # Returns
/// `true` when `path` lies in the loader's alias directory.
pub fn is_loader_alias(path: &[u8]) -> bool {
    let Some(loader) = shim::loader_path() else {
        return false;
    };
    let dir = alias_subdir(loader.as_os_str().as_bytes());
    std::path::Path::new(std::ffi::OsStr::from_bytes(path)).parent() == Some(dir.as_path())
}

static ALIAS_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Directory holding the loader aliases, private to this supervisor.
///
/// Created under `$XDG_RUNTIME_DIR` or the temp dir, named by our pid, as a
/// directory of this user's alone (see [`crate::sys::make_private_dir`]),
/// and removed by the launcher when the supervisor exits.  Without ptrace the
/// same directory holds the exec shim and is every tracee's kernel cwd, see
/// [`shim`].
pub fn alias_dir() -> std::path::PathBuf {
    ALIAS_DIR
        .get_or_init(|| {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            base.join(format!("proot-next-{}", std::process::id()))
        })
        .clone()
}

/// Removes the alias directory, when its path is absolute and free of `..` as
/// [`loader_alias`] requires of it.
pub fn remove_alias_dir() {
    let dir = alias_dir();
    if !(dir.is_absolute() && !dir.components().any(|c| c == Component::ParentDir)) {
        return;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fixes the alias directory before anything used it (the shim installer).
///
/// # Arguments
/// * `dir` - The directory to use from now on.
pub fn set_alias_dir(dir: std::path::PathBuf) {
    let _ = ALIAS_DIR.set(dir);
}

/// Whether the loader at `host_interp` understands `--argv0`.
///
/// glibc (>= 2.33) stores the option as `--argv0`; musl parses the leading
/// dashes itself and stores `argv0`.  Probed once per loader by scanning the
/// file; the result is cached for the life of the supervisor.
///
/// # Arguments
/// * `host_interp` - Host path of the dynamic loader.
fn loader_supports_argv0(host_interp: &[u8]) -> bool {
    static CACHE: Mutex<Option<HashMap<Vec<u8>, bool>>> = Mutex::new(None);
    if let Some(&v) = CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .get(host_interp)
    {
        return v;
    }
    // Read without the cache held, without blocking, a regular file alone, and at most
    // `LOADER_MAX`: a loader is well under that, and a FIFO or an endless file named as
    // the interpreter would otherwise hold the read and every exec waiting on the cache.
    let data = read_loader(host_interp).unwrap_or_default();
    let supported = data.windows(8).any(|w| w == b"--argv0\0") || data.windows(7).any(|w| w == b"\0argv0\0");
    CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(host_interp.to_vec(), supported);
    supported
}

/// The most of a dynamic loader `loader_supports_argv0` reads.
const LOADER_MAX: u64 = 16 << 20;

/// The first `LOADER_MAX` bytes of the regular file at `path`, opened without blocking.
fn read_loader(path: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(std::ffi::OsStr::from_bytes(path))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    let mut data = Vec::new();
    file.take(LOADER_MAX).read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_loader_argv0_probe_is_cached() {
        let ld = b"/lib64/ld-linux-x86-64.so.2";
        if std::path::Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
            let a = loader_supports_argv0(ld);
            let b = loader_supports_argv0(ld);
            assert_eq!(a, b);
        }
    }
}
