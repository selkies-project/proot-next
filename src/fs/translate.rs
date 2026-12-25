//! Translating a tracee's `(dirfd, path)` into the object to act on, or
//! into a host path, and back.

use super::Fs;
use super::canon::{Resolved, Start, resolve_from};
use crate::sys::{PATH_MAX, Result, check};
use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;

/// A directory a tracee's relative lookup starts in.
#[derive(Clone, Debug)]
pub struct Base {
    /// Its canonical guest path; the one it had, for a directory that was removed.
    pub guest: Vec<u8>,
    /// The directory itself.
    pub dir: Option<Arc<OwnedFd>>,
    /// Whether it was removed.
    pub removed: bool,
}

/// The guest path of a tracee's working directory.
///
/// Without ptrace the kernel's cwd of every tracee is pinned to the alias
/// directory and the real one is kept in the process table; otherwise it is
/// read from `/proc`.
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `pid` - Tracee thread id.
///
/// # Errors
/// `ENOENT` for one that was removed, as `getcwd` answers it.
pub fn guest_cwd(fs: &Fs, pid: u32) -> Result<Vec<u8>> {
    if let Some(cwd) = fs.virtual_cwd(pid as i32) {
        let cwd = cwd.now(fs);
        return if cwd.removed {
            Err(libc::ENOENT)
        } else {
            Ok(cwd.guest)
        };
    }
    let (host, removed) = split_deleted(read_link(format!("/proc/{pid}/cwd").as_bytes())?);
    if removed {
        return Err(libc::ENOENT);
    }
    Ok(detranslate_path(fs, &host))
}

/// Drops the ` (deleted)` marker `/proc` appends to links of unlinked targets.
pub fn strip_deleted(host: Vec<u8>) -> Vec<u8> {
    split_deleted(host).0
}

/// A `/proc` link's path without the ` (deleted)` marker, and whether it had one.
pub fn split_deleted(mut host: Vec<u8>) -> (Vec<u8>, bool) {
    const MARK: &[u8] = b" (deleted)";
    let deleted = host.len() > MARK.len() + 1 && host.ends_with(MARK);
    if deleted {
        host.truncate(host.len() - MARK.len());
    }
    (host, deleted)
}

/// Reads the guest path of a tracee's open directory descriptor.
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `pid` - Tracee thread id.
/// * `fd` - Descriptor number in the tracee.
///
/// # Errors
/// `EBADF` for a descriptor that is not open, `ENOTDIR` for one that has no path.
pub fn guest_fd_path(fs: &Fs, pid: u32, fd: i32) -> Result<Vec<u8>> {
    Ok(detranslate_path(fs, &strip_deleted(fd_link(pid, fd)?)))
}

/// What the `/proc` link of a tracee's descriptor reads, a path.
///
/// # Errors
/// As [`guest_fd_path`].
fn fd_link(pid: u32, fd: i32) -> Result<Vec<u8>> {
    if fd < 0 {
        return Err(libc::EBADF);
    }
    let link = read_link(format!("/proc/{pid}/fd/{fd}").as_bytes())
        .map_err(|e| if e == libc::ENOENT { libc::EBADF } else { e })?;
    if link.first() != Some(&b'/') {
        // Pipes, sockets and anonymous inodes read like `pipe:[123]`.
        return Err(libc::ENOTDIR);
    }
    Ok(link)
}

/// The guest path of `dirfd` itself, or of the tracee's cwd for `AT_FDCWD`:
/// what an empty path names in the calls that allow one (`AT_EMPTY_PATH`,
/// and `readlinkat` always).
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `pid` - Tracee thread id.
/// * `dirfd` - Descriptor number in the tracee, or `libc::AT_FDCWD`.
pub fn guest_dirfd_path(fs: &Fs, pid: u32, dirfd: i32) -> Result<Vec<u8>> {
    if dirfd == libc::AT_FDCWD {
        guest_cwd(fs, pid)
    } else {
        guest_fd_path(fs, pid, dirfd)
    }
}

/// The directory a relative lookup of a tracee starts in, as an object: the kernel walks
/// from the open directory, which may have been moved, removed, or closed off by its
/// parents' modes since it was opened.
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `pid` - Tracee thread id.
/// * `dirfd` - Descriptor number in the tracee, or `libc::AT_FDCWD`.
///
/// # Errors
/// `EBADF` for a descriptor that is not open, `ENOTDIR` for one on anything but a directory.
pub fn base_dir(fs: &Fs, pid: u32, dirfd: i32) -> Result<Base> {
    let (link, link_path) = if dirfd == libc::AT_FDCWD {
        if let Some(cwd) = fs.virtual_cwd(pid as i32) {
            return Ok(cwd.now(fs));
        }
        let path = format!("/proc/{pid}/cwd");
        (read_link(path.as_bytes())?, path)
    } else {
        (fd_link(pid, dirfd)?, format!("/proc/{pid}/fd/{dirfd}"))
    };
    let seen = fs.cache_generation();
    let (host, removed) = split_deleted(link);
    let guest = detranslate_path(fs, &host);
    // A path the view leads back to this directory names it in the cache too.
    let named = !removed && fs.substitute_guest_to_host(&guest) == host;
    if named && let Some(dir) = fs.cache_get(&guest) {
        return Ok(Base {
            guest,
            dir: Some(dir),
            removed,
        });
    }
    let c = CString::new(link_path).unwrap();
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = check(unsafe { libc::open(c.as_ptr(), flags) } as i64)? as i32;
    let dir = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
    if named {
        fs.cache_put(&guest, dir.clone(), seen);
    }
    Ok(Base {
        guest,
        dir: Some(dir),
        removed,
    })
}

/// Translates a path as seen by a tracee into the object to operate on.
///
/// A relative path is walked from the directory `dirfd` is open on, or the
/// tracee's cwd for `AT_FDCWD` (see [`base_dir`]), inside the guest namespace, on
/// the descriptors the view holds open (see [`resolve_from`]).  An empty path fails
/// with `ENOENT`, as the kernel's lookup fails it; a call that lets it name `dirfd`
/// itself acts on the descriptor instead.
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `pid` - Tracee thread id.
/// * `dirfd` - Base descriptor for relative paths, or `libc::AT_FDCWD`.
/// * `path` - Path bytes as read from the tracee, without NUL.
/// * `deref_final` - Follow a symlink in the final component.
///
/// # Returns
/// The canonical guest path, its host path, and the pinned directory and
/// name to act on.
///
/// # Errors
/// `ENOENT` for an empty path, errno from the walk, or `EBADF` when `dirfd`
/// cannot be resolved.
pub fn translate(fs: &Fs, pid: u32, dirfd: i32, path: &[u8], deref_final: bool) -> Result<Resolved> {
    translate_within(fs, pid, dirfd, path, deref_final, 0)
}

/// [`translate`] held to `openat2`'s `RESOLVE_*` limits.
///
/// # Arguments
/// As [`translate`], and `limits`, the bits.
///
/// # Errors
/// As [`translate`]; `EXDEV` or `ELOOP` where a limit stops the lookup.
pub fn translate_within(
    fs: &Fs,
    pid: u32,
    dirfd: i32,
    path: &[u8],
    deref_final: bool,
    limits: u64,
) -> Result<Resolved> {
    if path.is_empty() {
        return Err(libc::ENOENT);
    }
    let absolute = path.first() == Some(&b'/');
    let start = if absolute && limits & libc::RESOLVE_IN_ROOT == 0 {
        Start {
            limits,
            ..Start::root()
        }
    } else {
        let base = base_dir(fs, pid, dirfd)?;
        Start {
            guest: base.guest,
            dir: base.dir,
            limits,
        }
    };
    resolve_from(fs, pid, &start, path, deref_final)
}

/// Translates a path as seen by a tracee into a textual host path, for the
/// callers that hand the path to a program or to the tracee itself (the
/// exec plan, the ptrace tier's in-place rewrites): the kernel then resolves
/// it again on the host.
///
/// # Arguments
/// As [`translate`].
///
/// # Returns
/// An absolute host path.
pub fn translate_path(fs: &Fs, pid: u32, dirfd: i32, path: &[u8], deref_final: bool) -> Result<Vec<u8>> {
    translate(fs, pid, dirfd, path, deref_final).map(|r| r.host)
}

/// Translates a host path back into the guest's view (for `readlink` on
/// `/proc` magic links and `getcwd`).
///
/// # Arguments
/// * `fs` - Guest filesystem view.
/// * `host` - Absolute host path.
///
/// # Returns
/// The guest path; a host path outside every binding is returned unchanged.
pub fn detranslate_path(fs: &Fs, host: &[u8]) -> Vec<u8> {
    fs.substitute_host_to_guest(host).unwrap_or_else(|| host.to_vec())
}

/// `readlink(2)` on a host path, as bytes.
///
/// # Arguments
/// * `host` - Host path to read.
pub fn read_link(host: &[u8]) -> Result<Vec<u8>> {
    let c = std::ffi::CString::new(host.to_vec()).map_err(|_| libc::EINVAL)?;
    let mut buf = vec![0u8; PATH_MAX];
    let n = unsafe { libc::readlink(c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n < 0 {
        return Err(crate::sys::errno());
    }
    buf.truncate(n as usize);
    Ok(buf)
}
