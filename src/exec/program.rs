//! The files an exec opens, found in the guest's view and judged as the kernel judges them.

use super::elf::{self, FileKind};
use crate::fs::Fs;
use crate::fs::translate::{
    base_dir, detranslate_path, guest_dirfd_path, read_link, split_deleted, translate,
};
use crate::sys::{self, Result, errno};
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, OnceLock};

/// `AT_EXECVE_CHECK` (Linux 6.14): say whether the program may be executed, and do not.
pub const AT_EXECVE_CHECK: i32 = crate::guest_stub::layout::AT_EXECVE_CHECK as i32;

/// How an exec names its program.
#[derive(Clone, Copy)]
pub struct Named<'a> {
    /// Base of a relative path.
    pub dirfd: i32,
    /// The path.
    pub path: &'a [u8],
    /// `AT_*` flags of `execveat`.
    pub flags: i32,
}

impl<'a> Named<'a> {
    /// What `execve` names.
    ///
    /// # Arguments
    /// * `path` - Its path.
    pub fn path(path: &'a [u8]) -> Named<'a> {
        Named {
            dirfd: libc::AT_FDCWD,
            path,
            flags: 0,
        }
    }

    /// Whether the exec only asks if it could be made.
    pub fn is_check(&self) -> bool {
        self.flags & AT_EXECVE_CHECK != 0
    }

    /// The path as the program is told it, which names the program from anywhere.
    ///
    /// Relative to a descriptor it would mean something else to the interpreter of a script,
    /// so it is joined to the directory's; a file named by its descriptor alone goes by the path
    /// it was opened by, or what the kernel calls it.
    ///
    /// # Arguments
    /// * `fs` - The view.
    /// * `pid` - Tracee thread id.
    pub fn name(&self, fs: &Fs, pid: u32) -> Result<Vec<u8>> {
        if self.path.is_empty() {
            return guest_dirfd_path(fs, pid, self.dirfd);
        }
        if self.dirfd == libc::AT_FDCWD || self.path[0] == b'/' {
            return Ok(self.path.to_vec());
        }
        let mut name = base_dir(fs, pid, self.dirfd)?.guest;
        if name != b"/" {
            name.push(b'/');
        }
        name.extend_from_slice(self.path);
        Ok(name)
    }

    /// Finds the program.
    ///
    /// # Arguments
    /// * `fs` - The view.
    /// * `pid` - Tracee thread id.
    ///
    /// # Errors
    /// The errno the kernel refuses the exec with, see [`Program::find`].
    pub fn find(&self, fs: &Fs, pid: u32) -> Result<Program> {
        let known = libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW | AT_EXECVE_CHECK;
        if self.flags & !known != 0 || (self.is_check() && !kernel_checks()) {
            return Err(libc::EINVAL);
        }
        if !self.path.is_empty() {
            let follow = self.flags & libc::AT_SYMLINK_NOFOLLOW == 0;
            return Program::find(fs, pid, self.dirfd, self.path, follow);
        }
        match self.dirfd {
            _ if self.flags & libc::AT_EMPTY_PATH == 0 => Err(libc::ENOENT),
            libc::AT_FDCWD => Err(libc::EACCES),
            fd if fd < 0 => Err(libc::EBADF),
            fd => Program::open_on(fs, format!("/proc/{pid}/fd/{fd}").into_bytes())
                .map_err(|e| if e == libc::ENOENT { libc::EBADF } else { e }),
        }
    }
}

/// Whether the kernel knows [`AT_EXECVE_CHECK`]: it refuses an unknown flag with `EINVAL` before
/// it finds that the vector lies where no process can read it.
fn kernel_checks() -> bool {
    static KNOWN: OnceLock<bool> = OnceLock::new();
    *KNOWN.get_or_init(|| {
        let us = c"/proc/self/exe";
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                libc::AT_FDCWD,
                us.as_ptr(),
                NOWHERE,
                NOWHERE,
                AT_EXECVE_CHECK,
            )
        };
        errno() != libc::EINVAL
    })
}

/// An address no process can read.
const NOWHERE: usize = usize::MAX & !0xfff;

/// A program, or the interpreter of a script.
pub struct Program {
    /// Its host path.
    pub host: Vec<u8>,
    /// Its guest path.
    pub guest: Vec<u8>,
    /// The file, held open where no path but a descriptor's `/proc` link leads to it.
    pub file: Option<Arc<OwnedFd>>,
    /// Its device and inode, what a later walk of `host` has to reach; `None` where `file` is
    /// what it leads to, or they could not be read.
    pub identity: Option<(u64, u64)>,
    /// What it is.
    pub kind: FileKind,
}

impl Program {
    /// Finds what an exec of `path` opens.
    ///
    /// # Arguments
    /// * `fs` - The view.
    /// * `pid` - Tracee thread id.
    /// * `dirfd` - Base of a relative path.
    /// * `path` - The path as the tracee or a `#!` line names it.
    /// * `deref_final` - Follow a symlink in the final component.
    ///
    /// # Errors
    /// The errno the kernel refuses the exec with; `EACCES` as well for a program that may be
    /// run but not read, as neither its interpreter nor its memory could be reached.
    pub fn find(fs: &Fs, pid: u32, dirfd: i32, path: &[u8], deref_final: bool) -> Result<Program> {
        let found = translate(fs, pid, dirfd, path, deref_final)?;
        if found.is_proc_fd_link() || is_held(&found.guest) {
            return Program::open_on(fs, found.host);
        }
        if !deref_final && found.mode_nofollow()? & libc::S_IFMT == libc::S_IFLNK {
            return Err(libc::ELOOP);
        }
        let identity = found.identity().ok();
        let guest = detranslate_path(fs, &found.host);
        Program::at(found.host, guest, identity, None)
    }

    /// The program a descriptor is open on.
    ///
    /// Its `/proc` link stands for the open file, which goes by its own path where that still
    /// leads to it.  A memfd, or a file deleted since, has none; it is held open here and goes by
    /// this process's link to it, as the tracee's descriptor may be closed by the exec.
    ///
    /// # Arguments
    /// * `fs` - The view.
    /// * `link` - Host path of the link.
    ///
    /// # Errors
    /// As [`Program::find`].
    fn open_on(fs: &Fs, link: Vec<u8>) -> Result<Program> {
        let named = read_link(&link)?;
        let open = status(&link)?;
        if open.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(libc::ELOOP);
        }
        let id = |st: &libc::stat| (st.st_dev, st.st_ino);
        let (host, deleted) = split_deleted(named);
        if !deleted && host.first() == Some(&b'/') && status(&host).is_ok_and(|st| id(&st) == id(&open)) {
            let guest = detranslate_path(fs, &host);
            return Program::at(host, guest, Some(id(&open)), None);
        }
        check(&link)?;
        let c = CString::new(link).map_err(|_| libc::ENOENT)?;
        let fd = sys::check(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) } as i64)?;
        let file = Arc::new(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        let ours = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()).into_bytes();
        Program::at(ours.clone(), ours, None, Some(file))
    }

    /// Judges and classifies the file at a host path.
    fn at(
        host: Vec<u8>,
        guest: Vec<u8>,
        identity: Option<(u64, u64)>,
        file: Option<Arc<OwnedFd>>,
    ) -> Result<Program> {
        check(&host)?;
        let kind = elf::classify_file(&host)?;
        Ok(Program {
            host,
            guest,
            file,
            identity,
            kind,
        })
    }
}

/// Whether a guest path names a file held open here, by which a program without a path goes.
pub fn is_held(guest: &[u8]) -> bool {
    guest.starts_with(format!("/proc/{}/fd/", std::process::id()).as_bytes())
}

/// `execve`'s own checks on a file before it looks at the format: a regular one, on a file
/// system that lets programs run, with the permission to be executed.
///
/// # Arguments
/// * `host` - Its host path.
///
/// # Errors
/// `EACCES`, `ETXTBSY`, or the errno of the lookup.
pub fn check(host: &[u8]) -> Result<()> {
    if status(host)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(libc::EACCES);
    }
    let c = CString::new(host.to_vec()).map_err(|_| libc::ENOENT)?;
    if unsafe { libc::access(c.as_ptr(), libc::X_OK) } < 0 {
        return Err(errno());
    }
    if open_for_writing(&c) {
        return Err(libc::ETXTBSY);
    }
    Ok(())
}

/// `stat` of a host path.
fn status(host: &[u8]) -> Result<libc::stat> {
    let c = CString::new(host.to_vec()).map_err(|_| libc::ENOENT)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    sys::check(unsafe { libc::stat(c.as_ptr(), &mut st) } as i64).map(|_| st)
}

/// Whether something has `program` open for writing, but for this process: the supervisor opens
/// files for its guests, and one may have written the program, closed it and be executing it
/// before the thread that opened it here has closed its own descriptor.
fn open_for_writing(program: &CStr) -> bool {
    const TRIES: u32 = 200;
    for _ in 0..TRIES {
        if !is_busy(program) {
            return false;
        }
        if !open_here(program) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_micros(500));
    }
    is_busy(program)
}

/// Whether a descriptor of this process is open on `program`.
fn open_here(program: &CStr) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(fds) = std::fs::read_dir("/proc/self/fd") else {
        return false;
    };
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    let Ok(program) = std::fs::metadata(OsStr::from_bytes(program.to_bytes())).map(id) else {
        return false;
    };
    fds.flatten()
        .any(|fd| std::fs::metadata(fd.path()).is_ok_and(|m| id(m) == program))
}

/// Whether the kernel refuses to execute `program` because something has it open for writing.
///
/// Asked by an exec that cannot succeed, its vector at an address no process can read: since Linux
/// 6.8 the program is opened, and refused, before the vector is read.  Before that the vector is
/// always refused first, and the answer is no.
fn is_busy(program: &CStr) -> bool {
    unsafe { libc::syscall(libc::SYS_execve, program.as_ptr(), NOWHERE, NOWHERE) };
    errno() == libc::ETXTBSY
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_descriptor_closed_late_here_does_not_make_a_program_busy() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"#!/bin/true\n").unwrap();
        let path = CString::new(file.path().as_os_str().as_bytes()).unwrap();
        if !is_busy(&path) {
            eprintln!("skipping: the kernel does not say before Linux 6.8");
            return;
        }
        assert!(open_here(&path));
        let closing = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            file.into_temp_path()
        });
        assert!(!open_for_writing(&path));
        assert!(!open_here(&path));
        drop(closing.join());
    }
}
