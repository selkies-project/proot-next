//! Raw kernel ABI not covered (or not covered stably) by the `libc` crate:
//! the seccomp user-notification structures and ioctls, plus small helpers.
//!
//! Layouts are the x86_64 ones from `linux/seccomp.h`; they were checked
//! against the C compiler before being written down here.
#![allow(dead_code)]

/// `errno`-style error: a positive errno value.
pub type Errno = i32;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Errno>;

/// Returns the calling thread's current `errno`.
pub fn errno() -> Errno {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Converts a raw syscall return value into a [`Result`].
///
/// # Arguments
/// * `rc` - Return value of a libc call or raw syscall.
pub fn check(rc: i64) -> Result<i64> {
    if rc < 0 { Err(errno()) } else { Ok(rc) }
}

/// Mirror of `struct seccomp_data`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

/// Mirror of `struct seccomp_notif` (80 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

/// Mirror of `struct seccomp_notif_resp` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

/// Mirror of `struct seccomp_notif_addfd` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SeccompNotifAddfd {
    pub id: u64,
    pub flags: u32,
    pub srcfd: u32,
    pub newfd: u32,
    pub newfd_flags: u32,
}

pub const SECCOMP_IOCTL_NOTIF_RECV: u64 = 0xc050_2100;
pub const SECCOMP_IOCTL_NOTIF_SEND: u64 = 0xc018_2101;
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: u64 = 0x4008_2102;
pub const SECCOMP_IOCTL_NOTIF_ADDFD: u64 = 0x4018_2103;
/// `seccomp(2)`: flags of the listener (Linux 6.6).
pub const SECCOMP_IOCTL_NOTIF_SET_FLAGS: u64 = 0x4008_2104;
/// A notification wakes its receiver on the processor its thread is about to leave.
pub const SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: u64 = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 1 << 3;
/// `seccomp(2)`: once a notification is received, only a fatal signal ends its wait (Linux 5.19).
pub const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u64 = 1 << 5;
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
pub const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1;
pub const SECCOMP_ADDFD_FLAG_SEND: u32 = 2;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_SET_MODE_FILTER: i64 = 1;
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const AUDIT_ARCH_ARM: u32 = 0x4000_0028;

/// Maximum path length we read out of a tracee.
pub const PATH_MAX: usize = 4096;

/// Bytes a 64-bit ABI guarantees below the stack pointer (the red zone).
pub const RED_ZONE_SIZE: u64 = 128;

/// Formats an errno for log messages.
pub fn strerror(e: Errno) -> String {
    std::io::Error::from_raw_os_error(e).to_string()
}

/// Whether `dir` is a directory itself, not a link to one, that this user
/// owns and may write to and no one else may.
pub fn is_private_dir(dir: &std::path::Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|m| is_private(&m))
}

/// [`is_private_dir`] for what `lstat` said.
pub fn is_private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.is_dir() && meta.uid() == unsafe { libc::getuid() } && meta.mode() & 0o222 == 0o200
}

/// Creates `dir` with mode `0700`, or takes the one of that name already
/// there when it is this user's alone ([`is_private_dir`]).
///
/// The names these directories take are predictable, and a shared
/// temporary directory lets anyone take a name first: a directory of
/// another user, or a link, is refused rather than written into. So is one
/// whose parent anyone may write to without the sticky bit, where another
/// user could rename it away.
///
/// # Errors
/// The `mkdir` error, or `PermissionDenied` for a directory that is not
/// this user's alone.
pub fn make_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let parent_shared = dir
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .is_some_and(|m| m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0);
    if !parent_shared {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            // Whatever the umask is.
            Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    if parent_shared || !is_private_dir(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory of this user's alone", dir.display()),
        ));
    }
    Ok(())
}

/// The umask the program was started with, which [`clear_umask`] puts aside.
static LAUNCH_UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// The umask the program was started with.
pub fn launch_umask() -> u32 {
    *LAUNCH_UMASK.get_or_init(|| {
        let mask = unsafe { libc::umask(0) };
        unsafe { libc::umask(mask) };
        mask as u32
    })
}

/// Clears the supervisor's own umask, so that what it creates for a tracee
/// gets the mode the tracee's umask leaves ([`umask_of`]) and no other.
///
/// Called once the first tracee is forked.  What the supervisor creates for
/// itself from then on names its mode, or goes through [`make_dirs`].
pub fn clear_umask() {
    launch_umask();
    unsafe { libc::umask(0) };
}

/// Raises the supervisor's limit on open descriptors as far as it may, once the first tracee has
/// its own: it holds some for every guest, where a shell's usual 1024 are meant for one program.
pub fn raise_descriptor_limit() {
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        limit.rlim_cur = limit.rlim_max;
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    }
}

/// The text of a file of `/proc`, whatever bytes the names in it hold: the kernel cuts a
/// thread's name after 15 bytes, in the middle of a character as well.
///
/// # Errors
/// That of the read.
pub fn proc_text(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// The umask of thread `tid`, or the launch's where it cannot be read.  `ProcTable::umask`
/// remembers it.
///
/// # Arguments
/// * `tid` - Thread id.
pub fn umask_of(tid: u32) -> u32 {
    use std::io::Read;
    // The second line of the file, after a name of at most 64 escaped bytes.
    let mut head = [0u8; 256];
    std::fs::File::open(format!("/proc/{tid}/status"))
        .and_then(|mut f| f.read(&mut head))
        .ok()
        .and_then(|n| {
            head[..n]
                .split(|&b| b == b'\n')
                .find_map(|l| l.strip_prefix(b"Umask:"))
                .and_then(|v| u32::from_str_radix(std::str::from_utf8(v).ok()?.trim(), 8).ok())
        })
        .unwrap_or_else(launch_umask)
}

/// Creates `dir` and its missing parents with the mode the launch's umask gives a directory.
///
/// # Errors
/// The `mkdir` error.
pub fn make_dirs(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o777 & !launch_umask())
        .create(dir)
}

/// Logs to stderr when `verbose` is at least `level`; a stderr that is gone loses the line,
/// where `eprintln!` would panic.
macro_rules! note {
    ($ctx:expr, $level:expr, $($arg:tt)*) => {
        if $ctx.config.verbose >= $level {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "proot: {}", format_args!($($arg)*));
        }
    };
}
pub(crate) use note;

#[cfg(test)]
mod umask_tests {
    use super::{launch_umask, umask_of};

    #[test]
    fn a_threads_umask_is_read_from_proc() {
        assert_eq!(umask_of(std::process::id()), launch_umask());
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "umask 031; echo; read -r _"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn();
        let mut child = child.unwrap();
        std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut [0]).unwrap();
        assert_eq!(umask_of(child.id()), 0o031);
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(umask_of(u32::MAX >> 1), launch_umask(), "no such thread");
    }
}

#[cfg(test)]
mod private_dir_tests {
    use super::{is_private_dir, make_private_dir};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn scratch(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("pn-private-{name}-"))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn a_new_directory_is_made_private_and_taken_again() {
        let tmp = scratch("new");
        let top = tmp.path();
        let d = top.join("dir");
        make_private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        make_private_dir(&d).unwrap();
        assert!(is_private_dir(&d));
    }

    #[test]
    fn a_link_or_a_shared_directory_of_that_name_is_refused() {
        let tmp = scratch("taken");
        let top = tmp.path();
        let elsewhere = top.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = top.join("link");
        symlink(&elsewhere, &link).unwrap();
        assert!(make_private_dir(&link).is_err());
        let shared = top.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(make_private_dir(&shared).is_err());
    }

    #[test]
    fn a_parent_anyone_may_rename_in_is_refused_and_a_sticky_one_taken() {
        let tmp = scratch("parent");
        let top = tmp.path();
        std::fs::set_permissions(top, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(make_private_dir(&top.join("a")).is_err());
        std::fs::set_permissions(top, std::fs::Permissions::from_mode(0o1777)).unwrap();
        make_private_dir(&top.join("b")).unwrap();
        std::fs::set_permissions(top, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
