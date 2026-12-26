//! The exec trampoline: a static binary installed in the alias directory as
//! `e`, and the record files that tell it what to run.
//!
//! Without ptrace every tracee has the alias directory as its kernel working
//! directory, so the two-byte path `e` names the trampoline from any
//! process, whatever length the original path string had.  The supervisor
//! writes `r<pid>` next to it with the plan (see [`write_record`]), rewrites
//! the path string to `e`, lets the exec proceed, and the trampoline execs
//! the real target with the arguments rebuilt from the record and its own,
//! untouched, `argv[1..]`.  A nested launch (see [`super::nested`]) takes
//! the trampoline in both modes, exec'd by its full path with ptrace, and
//! its record carries the process setup as well: a complete argument vector,
//! an environment, a directory to enter, session and death-signal flags,
//! seccomp programs, status descriptors, or a message to print and exit with.
//!
//! In the guest-stub restricted mode every exec takes the trampoline, which
//! arms the guest stub and loads the program in place rather than exec'ing
//! it (see `guest_stub`); its record then names the program by its guest
//! path, which the trampoline opens in the view, and also the mailbox
//! descriptor and the process name, see [`Trapped`].  Every record names the
//! program as the caller did, for `AT_EXECFN` and for the trampoline's
//! messages, which reach the guest and so never carry a host path.
//!
//! Outside the guest-stub mode a dynamically linked program of the host's
//! machine is exec'd through a copy of the trampoline installed as `l`, the
//! loader, which maps the program where the kernel would and its interpreter
//! after it (see [`loader_path`] and `ExecPlan`).
//!
//! The binaries under `shim/bin/` are built by `shim/build.sh` from the
//! `no_std` crate in `shim/` and embedded here; one per host architecture.

use crate::exec::ExecPlan;
use crate::scratch;
use crate::sys::Result;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "x86_64")]
const SHIM: &[u8] = include_bytes!("shim/bin/shim-x86_64");
#[cfg(target_arch = "aarch64")]
const SHIM: &[u8] = include_bytes!("shim/bin/shim-aarch64");
/// The 32-bit trampoline, which loads the compat ABI's programs in the
/// guest-stub mode: i386 on x86_64, 32-bit ARM on aarch64.
#[cfg(target_arch = "x86_64")]
const SHIM32: Option<&[u8]> = Some(include_bytes!("shim/bin/shim-i686"));
/// The 32-bit trampoline, which loads the compat ABI's programs in the
/// guest-stub mode: i386 on x86_64, 32-bit ARM on aarch64.
#[cfg(target_arch = "aarch64")]
const SHIM32: Option<&[u8]> = Some(include_bytes!("shim/bin/shim-armv7"));

/// Name of the trampoline inside the alias directory.
pub const SHIM_NAME: &str = "e";

static INSTALLED: OnceLock<PathBuf> = OnceLock::new();

/// Whether the i386 trampoline was installed and runs here.
static HAS_32BIT: OnceLock<bool> = OnceLock::new();

/// Whether the loader was installed and runs here.
static HAS_LOADER: OnceLock<bool> = OnceLock::new();

/// Installs the trampoline and returns the directory holding it.
///
/// The directory becomes every tracee's kernel working directory.  A base
/// where the trampoline cannot be executed (a `noexec` mount) is skipped for
/// the next candidate.  In each it lies in a directory of this user's own, so
/// that looking for those of killed launches does not read a full `/tmp`; where
/// somebody else has that name it goes beside it.
///
/// # Errors
/// A message when no candidate directory can hold an executable file.
pub fn install() -> std::result::Result<PathBuf, String> {
    if let Some(dir) = INSTALLED.get() {
        return Ok(dir.clone());
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        candidates.push(p);
    }
    candidates.push(std::env::temp_dir());
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".cache"));
    }
    // The other three come from the environment, which may be meant for the guest.
    candidates.push(PathBuf::from("/tmp"));
    let mut last = String::from("no candidate directory");
    // By its real path: `running` compares it with what `/proc` names.
    for base in candidates
        .iter()
        .filter_map(|b| b.canonicalize().ok())
        .filter(|b| b.is_dir())
    {
        for make in [scratch::create_own, beside] {
            let dir = match make(&base) {
                Ok(dir) => dir,
                Err(e) => {
                    last = format!("{}: {e}", base.display());
                    continue;
                }
            };
            match install_in(&dir) {
                Ok(()) => {
                    let _ = INSTALLED.set(dir.clone());
                    crate::exec::set_alias_dir(dir.clone());
                    return Ok(dir);
                }
                Err(e) => {
                    last = format!("{}: {e}", dir.display());
                    scratch::remove_own(&dir);
                }
            }
        }
    }
    Err(format!("cannot install the exec shim ({last})"))
}

/// Makes a directory named by this process in `base`.
fn beside(base: &Path) -> std::io::Result<PathBuf> {
    let dir = base.join(format!("proot-next-{}", std::process::id()));
    crate::sys::make_private_dir(&dir)?;
    scratch::claim(&dir);
    scratch::sweep(base, |name| {
        let pid = name.strip_prefix("proot-next-");
        pid.is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
    });
    Ok(dir)
}

/// Writes the trampoline into `dir` and checks it runs there.
///
/// Run without a record the trampoline exits 126 after one line on stderr;
/// any other outcome means it did not run at all (a `noexec` mount, the
/// wrong architecture).
///
/// # Arguments
/// * `dir` - Directory to install into.
fn install_in(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let runs = |name: &str, bytes: &[u8]| -> std::io::Result<std::process::Output> {
        let path = dir.join(name);
        std::fs::write(&path, bytes)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        std::process::Command::new(&path)
            .current_dir(dir)
            .stdin(std::process::Stdio::null())
            .output()
    };
    let out = runs(SHIM_NAME, SHIM)?;
    if out.status.code() != Some(126) {
        return Err(std::io::Error::other(format!("trampoline did not run: {out:?}")));
    }
    if let Some(bytes) = SHIM32 {
        let ok =
            runs(crate::guest_stub::layout::SHIM32_NAME, bytes).is_ok_and(|o| o.status.code() == Some(126));
        let _ = HAS_32BIT.set(ok);
    }
    let ok = loader_bytes(SHIM).is_some_and(|bytes| {
        runs(crate::guest_stub::layout::LOADER_NAME, &bytes).is_ok_and(|o| o.status.code() == Some(126))
    });
    let _ = HAS_LOADER.set(ok);
    Ok(())
}

/// The loader: a copy of the trampoline `shim` with the last byte of its role marker rewritten.
///
/// # Arguments
/// * `shim` - The trampoline's file.
///
/// # Returns
/// The copy, or `None` when the marker is not in the file exactly once.
fn loader_bytes(shim: &[u8]) -> Option<Vec<u8>> {
    use crate::guest_stub::layout::{ROLE_LOADER, ROLE_MARK};
    let mut at = shim
        .windows(ROLE_MARK.len())
        .enumerate()
        .filter(|(_, w)| *w == ROLE_MARK);
    let (first, _) = at.next()?;
    if at.next().is_some() {
        return None;
    }
    let mut bytes = shim.to_vec();
    bytes[first + ROLE_MARK.len() - 1] = ROLE_LOADER;
    Some(bytes)
}

/// Path of the installed loader, when it runs here.
///
/// # Returns
/// The loader's path, or `None` before [`install`] or where it did not run.
pub fn loader_path() -> Option<PathBuf> {
    if !HAS_LOADER.get().copied().unwrap_or(false) {
        return None;
    }
    INSTALLED
        .get()
        .map(|d| d.join(crate::guest_stub::layout::LOADER_NAME))
}

/// Whether the 32-bit trampoline is installed and runs here, which takes a
/// kernel with ia32 emulation, or a CPU and kernel with AArch32.
///
/// # Returns
/// `true` when 32-bit programs can run in the guest-stub mode.
pub fn has_32bit() -> bool {
    HAS_32BIT.get().copied().unwrap_or(false)
}

/// Path of the installed trampoline.
pub fn path() -> Option<PathBuf> {
    INSTALLED.get().map(|d| d.join(SHIM_NAME))
}

/// Whether thread `tid` is currently executing the trampoline.
///
/// # Arguments
/// * `tid` - Thread id.
pub fn running(tid: u32) -> bool {
    let Some(me) = path() else { return false };
    std::fs::read_link(format!("/proc/{tid}/exe"))
        .map(|p| p == me)
        .unwrap_or(false)
}

/// Writes the record the trampoline will read for process `tgid`.
///
/// The record is a sequence of netstrings (`<length>:<bytes>,`), each
/// holding a one-byte tag and its value; text values carry their
/// terminating NUL so the trampoline can hand them to `execve` in place.
/// The first field is `v2`.  Then either `A<n>` (leading arguments, the
/// trampoline's own `argv[1..]` follow) or `a<n>` (the complete vector),
/// each followed by `n` fields tagged `-`; `p<path>` to exec; optionally
/// `e<n>` and `n` environment entries tagged `-`; `c<dir>` to enter; `s`
/// for a new session; `d` to die with the parent; `S<program>` (binary,
/// repeatable); `I<fd>` and `J<fd>` status descriptors; `C<fd>` to close;
/// `B<fd>` to wait for a byte on; `u<mask>` the umask, in decimal; `W<text>` lines to
/// print; or, instead of all of the above, `E<code>:<text>` or
/// `O<code>:<text>` to print on stderr or stdout and exit.  In the
/// guest-stub mode `m<fd>`, `x<path>`, `n<name>` and, for a 32-bit program,
/// `w` follow `v2`, and an
/// ordinary exec that keeps the caller's `argv[0]` is `A0` with `k`, so the
/// trampoline passes on its own argument vector whole.
///
/// # Arguments
/// * `tgid` - Process about to exec the trampoline.
/// * `plan` - What it should exec.
/// * `trapped` - The guest-stub mode's additions, if in that mode.
///
/// # Errors
/// Errno from writing the file.
pub fn write_record(tgid: i32, plan: &ExecPlan, trapped: Option<&Trapped>) -> Result<()> {
    let Some(dir) = INSTALLED.get() else {
        return Err(libc::ENOENT);
    };
    let mut rec = Record::default();
    rec.text(b'v', b"2");
    // Where the path the trampoline execs is the program the view resolved itself, not a copy
    // staged for it.
    if let Some((dev, ino)) = plan.identity.filter(|_| plan.exec_path == plan.host_prog) {
        rec.text(b'i', format!("{dev}:{ino}").as_bytes());
    }
    rec.text(b'x', plan.execfn());
    // The guest-stub trampoline opens the program in the view, by its guest path.
    let path = if trapped.is_some() {
        &plan.guest_prog
    } else {
        &plan.exec_path
    };
    if let Some(t) = trapped {
        rec.text(b'm', t.mailbox.to_string().as_bytes());
        rec.text(b'n', &t.name);
        if let Some(mask) = t.mask {
            rec.text(b'M', mask.to_string().as_bytes());
        }
        if t.narrow {
            rec.text(b'w', b"");
        }
    }
    match &plan.trampoline {
        Some(t) => {
            for w in &t.warnings {
                rec.text(b'W', w);
            }
            if let Some((code, text, to_stdout)) = &t.exit {
                let mut v = format!("{code}:").into_bytes();
                v.extend_from_slice(text);
                rec.text(if *to_stdout { b'O' } else { b'E' }, &v);
            } else {
                rec.text(b'a', plan.argv.len().to_string().as_bytes());
                for a in &plan.argv {
                    rec.text(b'-', a);
                }
                rec.text(b'p', path);
                if let Some(env) = &t.env {
                    rec.text(b'e', env.len().to_string().as_bytes());
                    for e in env {
                        rec.text(b'-', e);
                    }
                }
                if let Some(dir) = &t.chdir {
                    rec.text(b'c', dir);
                }
                if t.new_session {
                    rec.text(b's', b"");
                }
                if t.die_with_parent {
                    rec.text(b'd', b"");
                }
                for prog in &t.seccomp_programs {
                    rec.binary(b'S', prog);
                }
                for fd in &t.info_fds {
                    rec.text(b'I', fd.to_string().as_bytes());
                }
                for fd in &t.json_status_fds {
                    rec.text(b'J', fd.to_string().as_bytes());
                }
                for fd in &t.close_fds {
                    rec.text(b'C', fd.to_string().as_bytes());
                }
                for fd in &t.wait_fds {
                    rec.text(b'B', fd.to_string().as_bytes());
                }
                if let Some(mask) = t.umask {
                    rec.text(b'u', mask.to_string().as_bytes());
                }
            }
        }
        None if trapped.is_some() && plan.prefix == 1 => {
            rec.text(b'A', b"0");
            rec.text(b'k', b"");
            rec.text(b'p', path);
        }
        None => {
            rec.text(b'A', plan.prefix.to_string().as_bytes());
            for a in &plan.argv[..plan.prefix] {
                rec.text(b'-', a);
            }
            rec.text(b'p', path);
        }
    }
    // The caller has the turn of its process, so no trampoline is about to read a new record.  One
    // that is there was left by an exec that failed, or takes long: it is replaced in one step.
    let record = dir.join(format!("r{tgid}"));
    let write = |path: &Path| {
        let new = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        new.and_then(|mut f| {
            f.write_all(&rec.bytes).inspect_err(|_| {
                let _ = std::fs::remove_file(path);
            })
        })
    };
    let written = match write(&record) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            static WRITTEN: AtomicU64 = AtomicU64::new(0);
            let n = WRITTEN.fetch_add(1, Ordering::Relaxed);
            let whole = dir.join(format!("r{tgid}.{n}"));
            write(&whole).and_then(|()| std::fs::rename(&whole, &record))
        }
        written => written,
    };
    written.map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
}

/// What a record carries in the guest-stub restricted mode.
#[derive(Clone, Debug)]
pub struct Trapped {
    /// The mailbox descriptor installed in the process.
    pub mailbox: i32,
    /// The process name the kernel would give, at most 15 bytes.
    pub name: Vec<u8>,
    /// The signal mask to start the program with; the stub execs with signals blocked.
    pub mask: Option<u64>,
    /// The program is 32-bit: `e` hands the record to `e32`.
    pub narrow: bool,
}

/// A record under construction.
#[derive(Default)]
struct Record {
    bytes: Vec<u8>,
}

impl Record {
    /// Appends a text field: the tag, the text and a NUL.
    fn text(&mut self, tag: u8, value: &[u8]) {
        self.field(tag, value, true);
    }

    /// Appends a binary field: the tag and the bytes.
    fn binary(&mut self, tag: u8, value: &[u8]) {
        self.field(tag, value, false);
    }

    fn field(&mut self, tag: u8, value: &[u8], nul: bool) {
        let len = 1 + value.len() + usize::from(nul);
        self.bytes.extend_from_slice(len.to_string().as_bytes());
        self.bytes.push(b':');
        self.bytes.push(tag);
        self.bytes.extend_from_slice(value);
        if nul {
            self.bytes.push(0);
        }
        self.bytes.push(b',');
    }
}

/// The alias directory as bytes, for building rewritten paths.
pub fn dir_bytes() -> Option<Vec<u8>> {
    INSTALLED.get().map(|d| d.as_os_str().as_bytes().to_vec())
}
