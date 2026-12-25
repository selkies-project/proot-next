//! The files an exec opens, found in the guest's view and judged as the kernel judges them.

use super::elf::{self, FileKind};
use crate::fs::Fs;
use crate::fs::translate::translate;
use crate::sys::{Result, errno};
use std::ffi::CString;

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
/// `EACCES`, or the errno of the lookup.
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
    Ok(())
}
