//! Reading and writing tracee memory from the supervisor.
//!
//! `process_vm_readv`/`process_vm_writev` are used when the container allows
//! them; otherwise `/proc/<pid>/mem` is opened per access (the descriptor is
//! not cached because it would silently read the old address space after an
//! `execve`).  That file is a debugger's: it reads and writes whatever the pages'
//! protection, so there a call with a read-only page for its output succeeds.
//!
//! In the guest-stub restricted mode the supervisor cannot reach a guest's
//! memory at all; the stub copies what a syscall uses into the mailbox (see
//! `guest_stub`), whose guest addresses are then served from the
//! supervisor's own mapping of it, and every other address is `EFAULT`.

use crate::abi::Abi;
use crate::guest_stub::{layout, staged_args};
use crate::sys::{PATH_MAX, Result, errno};

/// The kernel's limit on one argument or environment string of an exec
/// (`MAX_ARG_STRLEN`, 32 pages): a longer one fails the exec with `E2BIG`
/// before any supervisor sees it.
pub const MAX_ARG_STRLEN: usize = 32 * 4096;
use std::ffi::CString;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

const MODE_UNPROBED: u8 = 0;
#[allow(dead_code)]
const MODE_PROCESS_VM: u8 = 1;
const MODE_PROC_MEM: u8 = 2;

/// Tracee memory accessor.  Cheap to copy; the probe result is global.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mem;

static MODE: AtomicU8 = AtomicU8::new(MODE_UNPROBED);

/// The mailbox of the guest-stub restricted mode as each ABI's guests map
/// it: its guest address, its length, and the address of the supervisor's
/// mapping of it.
static WINDOWS: OnceLock<Vec<(u64, usize, usize)>> = OnceLock::new();

/// Serves every later access from the mailbox mapped at `local`.
///
/// # Arguments
/// * `guests` - Addresses of the mailbox in the guests, one per ABI.
/// * `len` - Its length.
/// * `local` - The supervisor's mapping of it.
pub fn set_window(guests: &[u64], len: usize, local: *mut u8) {
    let _ = WINDOWS.set(guests.iter().map(|&g| (g, len, local as usize)).collect());
}

/// Where `len` bytes at guest address `addr` lie in the supervisor's mapping
/// of the mailbox, when it is in use.
///
/// # Arguments
/// * `addr` - Guest address.
/// * `len` - Bytes from there.
///
/// # Returns
/// `None` outside the guest-stub mode; otherwise the local address and how
/// many of the bytes lie inside the mailbox.
///
/// # Errors
/// `EFAULT` when `addr` is not in the mailbox.
fn in_window(addr: u64, len: usize) -> Option<Result<(*mut u8, usize)>> {
    let windows = WINDOWS.get()?;
    let Some(&(guest, size, local)) = windows
        .iter()
        .find(|&&(g, size, _)| addr >= g && addr < g + size as u64)
    else {
        return Some(Err(libc::EFAULT));
    };
    let off = (addr - guest) as usize;
    Some(Ok(((local + off) as *mut u8, len.min(size - off))))
}

/// The slot of the mailbox a call's memory is in.
///
/// # Returns
/// Where the mailbox is mapped here, and the slot's number.
fn slot(abi: Abi, nr: i64, args: &[u64; 6]) -> Option<(usize, usize)> {
    let windows = WINDOWS.get()?;
    staged_args(abi, nr).find_map(|i| {
        let &(guest, _, local) = windows
            .iter()
            .find(|&&(g, size, _)| (g + layout::PAGE as u64..g + size as u64).contains(&args[i]))?;
        let off = (args[i] - guest) as usize - layout::PAGE;
        Some((local, off / layout::SLOT_SIZE))
    })
}

impl Mem {
    /// Tells the stub that made a call with arguments `args` from its slot of the mailbox that the
    /// supervisor has it: an `EINTR` is its answer from here, where otherwise the stub makes it
    /// again (see `layout::TAKEN`).  Nothing outside the guest-stub mode.
    ///
    /// # Arguments
    /// * `abi` - The caller's ABI.
    /// * `nr` - Syscall number of that ABI.
    /// * `args` - The call's arguments.
    pub fn taken(&self, abi: Abi, nr: i64, args: &[u64; 6]) {
        if let Some((local, i)) = slot(abi, nr, args) {
            let flag = (local + layout::TAKEN) as *const AtomicU32;
            unsafe { (*flag.add(i)).store(1, Ordering::Release) };
        }
    }

    /// Whether a call comes from a slot of the mailbox that is not its caller's: the child of a
    /// `fork` made by a signal handler, which goes on with the call that handler interrupted.
    ///
    /// # Arguments
    /// * `tid` - The caller.
    /// * `abi` - The caller's ABI.
    /// * `nr` - Syscall number of that ABI.
    /// * `args` - The call's arguments.
    ///
    /// # Returns
    /// `true` where the stub is to stage the call again (see [`layout::NOT_YOURS`]).
    pub fn is_anothers(&self, tid: u32, abi: Abi, nr: i64, args: &[u64; 6]) -> bool {
        slot(abi, nr, args).is_some_and(|(local, i)| {
            let owner = local as *const AtomicU32;
            unsafe { (*owner.add(i)).load(Ordering::Relaxed) != tid }
        })
    }

    /// Reads `buf.len()` bytes at `addr` in `pid`'s address space.
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Virtual address in the tracee.
    /// * `buf` - Destination; a short read returns fewer bytes.
    ///
    /// # Returns
    /// Bytes read.
    ///
    /// # Errors
    /// `EFAULT` for unmapped memory, `ESRCH` when the tracee is gone.
    pub fn read(&self, pid: u32, addr: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(w) = in_window(addr, buf.len()) {
            let (at, n) = w?;
            unsafe { std::ptr::copy_nonoverlapping(at, buf.as_mut_ptr(), n) };
            return Ok(n);
        }
        match self.mode() {
            MODE_PROC_MEM => {
                let fd = open_mem(pid)?;
                let n = unsafe { libc::pread64(fd, buf.as_mut_ptr() as *mut _, buf.len(), addr as i64) };
                let n = if n < 0 { Err(fault()) } else { Ok(n as usize) };
                unsafe { libc::close(fd) };
                n
            }
            _ => {
                let local = libc::iovec {
                    iov_base: buf.as_mut_ptr() as *mut _,
                    iov_len: buf.len(),
                };
                let remote = libc::iovec {
                    iov_base: addr as *mut _,
                    iov_len: buf.len(),
                };
                let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
                if n < 0 {
                    let e = errno();
                    if e == libc::EPERM || e == libc::ENOSYS {
                        return demoted(pid, || self.read(pid, addr, buf)).unwrap_or(Err(e));
                    }
                    Err(e)
                } else {
                    Ok(n as usize)
                }
            }
        }
    }

    /// Writes `buf` at `addr` in `pid`'s address space.
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Virtual address in the tracee.
    /// * `buf` - Bytes to write; a short write is an error.
    pub fn write(&self, pid: u32, addr: u64, buf: &[u8]) -> Result<()> {
        if let Some(w) = in_window(addr, buf.len()) {
            return write_window(w, buf);
        }
        let n = match self.mode() {
            MODE_PROC_MEM => {
                let fd = open_mem(pid)?;
                return written(fd, addr, buf);
            }
            _ => {
                let local = libc::iovec {
                    iov_base: buf.as_ptr() as *mut _,
                    iov_len: buf.len(),
                };
                let remote = libc::iovec {
                    iov_base: addr as *mut _,
                    iov_len: buf.len(),
                };
                let n = unsafe { libc::process_vm_writev(pid as i32, &local, 1, &remote, 1, 0) };
                if n < 0 {
                    let e = errno();
                    if e == libc::EPERM || e == libc::ENOSYS {
                        return demoted(pid, || self.write(pid, addr, buf)).unwrap_or(Err(e));
                    }
                    return Err(e);
                }
                n
            }
        };
        if n as usize != buf.len() {
            Err(libc::EFAULT)
        } else {
            Ok(())
        }
    }

    /// Writes `buf` at `addr` through `/proc/<pid>/mem`, whatever the page's protection.
    ///
    /// `process_vm_writev` honours the mapping's permissions, so a string in
    /// `.rodata` cannot be changed that way; `/proc/<pid>/mem` writes behave
    /// like a debugger's and copy the page privately.  Used for the in-place
    /// argument rewrites of the no-ptrace mode.
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Virtual address in the tracee.
    /// * `buf` - Bytes to write; a short write is an error.
    pub fn write_force(&self, pid: u32, addr: u64, buf: &[u8]) -> Result<()> {
        if let Some(w) = in_window(addr, buf.len()) {
            return write_window(w, buf);
        }
        written(open_mem(pid)?, addr, buf)
    }

    /// Writes `front` at `addr` as [`Mem::write_force`] does, where the memory there holds
    /// exactly `expected`.
    ///
    /// The process runs on meanwhile, and nothing makes the two steps one: they are a read and a
    /// write of one open file, with nothing between them, and no more is written than has to be.
    ///
    /// # Returns
    /// Whether it was written.
    pub fn replace(&self, pid: u32, addr: u64, expected: &[u8], front: &[u8]) -> bool {
        let Ok(fd) = open_mem(pid) else {
            return false;
        };
        let mut now = vec![0u8; expected.len()];
        let read = unsafe { libc::pread64(fd, now.as_mut_ptr() as *mut _, now.len(), addr as i64) };
        if read == now.len() as isize && now == expected {
            return written(fd, addr, front).is_ok();
        }
        unsafe { libc::close(fd) };
        false
    }

    /// Reads a NUL-terminated path of at most `PATH_MAX - 1` bytes.
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Address of the first byte.
    ///
    /// # Returns
    /// The bytes before the NUL.
    ///
    /// # Errors
    /// `ENAMETOOLONG` when no NUL is found within `PATH_MAX`, `EFAULT` otherwise.
    pub fn read_cstr(&self, pid: u32, addr: u64) -> Result<Vec<u8>> {
        self.read_string(pid, addr, PATH_MAX)
    }

    /// Reads a NUL-terminated string of fewer than `max` bytes.
    ///
    /// Reads stop at page boundaries so a short string next to an unmapped
    /// page does not fault.  An argument or environment entry of an exec is
    /// read with [`MAX_ARG_STRLEN`], the kernel's own limit for one such
    /// string; a path with `PATH_MAX`.
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Address of the first byte.
    /// * `max` - Length at which the read gives up.
    ///
    /// # Returns
    /// The bytes before the NUL.
    ///
    /// # Errors
    /// `ENAMETOOLONG` when no NUL is found within `max` bytes, `EFAULT` otherwise.
    pub fn read_string(&self, pid: u32, addr: u64, max: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(256);
        let mut cur = addr;
        let mut chunk = [0u8; 4096];
        while out.len() < max {
            let to_page = (4096 - (cur & 4095) as usize).min(max - out.len());
            let n = self.read(pid, cur, &mut chunk[..to_page])?;
            if n == 0 {
                return Err(libc::EFAULT);
            }
            if let Some(z) = chunk[..n].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..z]);
                return Ok(out);
            }
            out.extend_from_slice(&chunk[..n]);
            cur += n as u64;
        }
        Err(libc::ENAMETOOLONG)
    }

    /// Reads a NUL-terminated array of 8-byte pointers (argv/envp style).
    #[allow(dead_code)]
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Address of the first pointer.
    /// * `max` - Give up (with `E2BIG`) after this many entries.
    pub fn read_ptr_array(&self, pid: u32, addr: u64, max: usize) -> Result<Vec<u64>> {
        self.read_ptr_array_sized(pid, addr, max, 8)
    }

    /// Reads one pointer of `width` bytes (4 or 8).
    pub fn read_ptr(&self, pid: u32, addr: u64, width: usize) -> Result<u64> {
        let mut buf = [0u8; 8];
        match self.read(pid, addr, &mut buf[..width])? {
            n if n == width => Ok(u64::from_le_bytes(buf)),
            _ => Err(libc::EFAULT),
        }
    }

    /// Reads a NUL-terminated pointer array whose entries are `width` bytes (4 or 8).
    ///
    /// # Arguments
    /// * `pid` - Tracee thread id.
    /// * `addr` - Address of the first pointer.
    /// * `max` - Give up (with `E2BIG`) after this many entries.
    /// * `width` - Pointer size of the tracee's ABI.
    pub fn read_ptr_array_sized(&self, pid: u32, addr: u64, max: usize, width: usize) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        let mut cur = addr;
        let mut buf = [0u8; 8 * 64];
        loop {
            let n = self.read(pid, cur, &mut buf)?;
            if n < width {
                return Err(libc::EFAULT);
            }
            let whole = n - n % width;
            for w in buf[..whole].chunks_exact(width) {
                let p = if width == 8 {
                    u64::from_ne_bytes(w.try_into().unwrap())
                } else {
                    u32::from_ne_bytes(w.try_into().unwrap()) as u64
                };
                if p == 0 {
                    return Ok(out);
                }
                out.push(p);
                if out.len() > max {
                    return Err(libc::E2BIG);
                }
            }
            cur += whole as u64;
        }
    }

    fn mode(&self) -> u8 {
        MODE.load(Ordering::Relaxed)
    }
}

/// Goes over to `/proc/<pid>/mem` for good after `process_vm_readv` or `process_vm_writev` was
/// refused, and makes the access again.  Where that file is refused as well it is this process
/// that is closed to the supervisor, and the others are served as before.
///
/// # Arguments
/// * `pid` - Tracee thread id.
/// * `again` - The access.
///
/// # Returns
/// `None` when nothing was changed.
fn demoted<T>(pid: u32, again: impl FnOnce() -> Result<T>) -> Option<Result<T>> {
    let fd = open_mem(pid).ok()?;
    unsafe { libc::close(fd) };
    MODE.store(MODE_PROC_MEM, Ordering::Relaxed);
    Some(again())
}

/// The error of an access to `/proc/<pid>/mem`: an address with nothing behind it is `EIO` there,
/// and one past the user's half of the address space `EINVAL`.
fn fault() -> i32 {
    match errno() {
        libc::EIO | libc::EINVAL => libc::EFAULT,
        e => e,
    }
}

/// Writes `buf` at `addr` of the `/proc/<pid>/mem` open as `fd`, which is closed.
fn written(fd: i32, addr: u64, buf: &[u8]) -> Result<()> {
    let n = unsafe { libc::pwrite64(fd, buf.as_ptr() as *const _, buf.len(), addr as i64) };
    let n = if n < 0 { Err(fault()) } else { Ok(n as usize) };
    unsafe { libc::close(fd) };
    if n? == buf.len() {
        Ok(())
    } else {
        Err(libc::EFAULT)
    }
}

/// Copies `buf` into the mailbox at a place [`in_window`] found.
///
/// # Arguments
/// * `w` - The lookup's result.
/// * `buf` - The bytes to write.
///
/// # Errors
/// `EFAULT` when `buf` runs past the end of the mailbox, or the error of
/// the lookup.
fn write_window(w: Result<(*mut u8, usize)>, buf: &[u8]) -> Result<()> {
    let (at, n) = w?;
    if n != buf.len() {
        return Err(libc::EFAULT);
    }
    unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), at, n) };
    Ok(())
}

fn open_mem(pid: u32) -> Result<i32> {
    let p = CString::new(format!("/proc/{pid}/mem")).unwrap();
    let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 { Err(errno()) } else { Ok(fd) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Through `/proc/<pid>/mem` a bad address is a fault, as in the kernel's own copies.
    #[test]
    fn a_bad_address_is_a_fault_in_the_mem_file() {
        let me = std::process::id();
        let mut there = *b"old";
        let at = std::hint::black_box(there.as_mut_ptr());
        assert_eq!(written(open_mem(me).unwrap(), at as u64, b"new"), Ok(()));
        assert_eq!(unsafe { at.cast::<[u8; 3]>().read_volatile() }, *b"new");
        for addr in [8, 1 << 63, u64::MAX] {
            assert_eq!(
                written(open_mem(me).unwrap(), addr, b"x"),
                Err(libc::EFAULT),
                "{addr:#x}"
            );
        }
        assert!(demoted(u32::MAX >> 1, || Ok(())).is_none(), "no such process");
    }
}
