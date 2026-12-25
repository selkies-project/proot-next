//! The files an exec opens, found in the guest's view and judged as the kernel judges them.

use super::elf::{self, FileKind};
use crate::fs::Fs;
use crate::fs::translate::translate;
use crate::sys::{Result, errno};
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;

/// A program, or the interpreter of a script.
pub struct Program {
    /// Its host path.
    pub host: Vec<u8>,
    /// Its device and inode.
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
        let identity = found.identity().ok();
        check(&found.host)?;
        let kind = elf::classify_file(&found.host)?;
        Ok(Program {
            host: found.host,
            identity,
            kind,
        })
    }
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
    let c = CString::new(host.to_vec()).map_err(|_| libc::ENOENT)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c.as_ptr(), &mut st) } < 0 {
        return Err(errno());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(libc::EACCES);
    }
    if unsafe { libc::access(c.as_ptr(), libc::X_OK) } < 0 {
        return Err(errno());
    }
    if open_for_writing(&c) {
        return Err(libc::ETXTBSY);
    }
    Ok(())
}

/// An address no process can read.
const NOWHERE: usize = usize::MAX & !0xfff;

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
