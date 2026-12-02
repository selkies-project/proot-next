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
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 1 << 3;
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
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::getuid() };
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o222 == 0o200)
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
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let parent_shared = dir
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .is_some_and(|m| m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0);
    if parent_shared || !is_private_dir(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory of this user's alone", dir.display()),
        ));
    }
    Ok(())
}

/// Logs to stderr when `verbose` is at least `level`.
#[macro_export]
macro_rules! note {
    ($ctx:expr, $level:expr, $($arg:tt)*) => {
        if $ctx.config.verbose >= $level { eprintln!("proot: {}", format!($($arg)*)); }
    };
}

#[cfg(test)]
mod private_dir_tests {
    use super::{is_private_dir, make_private_dir};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pn-private-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn a_new_directory_is_made_private_and_taken_again() {
        let top = scratch("new");
        let d = top.join("dir");
        make_private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        make_private_dir(&d).unwrap();
        assert!(is_private_dir(&d));
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_link_or_a_shared_directory_of_that_name_is_refused() {
        let top = scratch("taken");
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
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_parent_anyone_may_rename_in_is_refused_and_a_sticky_one_taken() {
        let top = scratch("parent");
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(make_private_dir(&top.join("a")).is_err());
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o1777)).unwrap();
        make_private_dir(&top.join("b")).unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(top).unwrap();
    }
}
