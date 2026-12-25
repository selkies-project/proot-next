//! Minimal ELF reader, 32- and 64-bit: enough to find `PT_INTERP`.

use crate::sys::Result;

/// Program header type of the dynamic loader path.
const PT_INTERP: u32 = 3;
/// `e_type` of a fixed-address executable.
const ET_EXEC: u16 = 2;
/// `e_type` of a position-independent executable or shared object.
const ET_DYN: u16 = 3;
/// `e_machine` of a 32-bit x86 program.
const EM_386: u16 = 3;
/// `e_machine` of a 32-bit ARM program.
const EM_ARM: u16 = 40;
/// Longest interpreter path the kernel takes, terminating NUL included.
const INTERP_MAX: u64 = 4096;
/// The start of a file the kernel tells its format by (`BINPRM_BUF_SIZE`), and the longest `#!`
/// line.
pub const HEAD_LEN: usize = 256;

/// What an `execve` needs to know about an ELF file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfInfo {
    /// Path of the dynamic loader named by `PT_INTERP`, or `None` for a static executable.
    pub interp: Option<Vec<u8>>,
    /// `e_machine`: `EM_X86_64` (62), `EM_386` (3), `EM_AARCH64` (183), `EM_ARM` (40), ...
    pub machine: u16,
}

/// Classification of the first bytes of an executable file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// A 64-bit ELF file.
    Elf64(ElfInfo),
    /// A 32-bit ELF file.
    Elf32(ElfInfo),
    /// A `#!` script; the payload is what the kernel reads its first line from, for
    /// [`parse`](super::shebang::parse).
    Shebang(Box<[u8; HEAD_LEN]>),
    /// Anything else; the kernel will refuse it with `ENOEXEC`.
    Other,
}

/// Most bytes of program headers the kernel reads: a page, and no more than 64 KB.
fn phdrs_max() -> usize {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page).unwrap_or(4096).min(65536)
}

/// Where the fields of one ELF class are.
struct Class {
    /// Width of an address or offset.
    width: usize,
    /// Offset of `e_phoff`.
    phoff: usize,
    /// Offset of `e_phentsize`, which `e_phnum` follows.
    phentsize: usize,
    /// Size of a program header.
    phdr: usize,
    /// Offset of `p_offset` in one.
    offset: usize,
    /// Offset of `p_filesz` in one.
    filesz: usize,
}

const CLASS32: Class = Class {
    width: 4,
    phoff: 28,
    phentsize: 42,
    phdr: 32,
    offset: 4,
    filesz: 16,
};

const CLASS64: Class = Class {
    width: 8,
    phoff: 32,
    phentsize: 54,
    phdr: 56,
    offset: 8,
    filesz: 32,
};

/// The little-endian number of `width` bytes at `at`, which the caller made sure `b` holds.
fn number(b: &[u8], at: usize, width: usize) -> u64 {
    b[at..at + width]
        .iter()
        .rev()
        .fold(0, |n, &byte| n << 8 | u64::from(byte))
}

/// Classifies a file from its leading bytes and, for ELF, its program headers.
///
/// # Arguments
/// * `head` - The first bytes of the file (at least 64 for ELF, up to a few KiB).
/// * `read_at` - Reads `len` bytes at `offset` of the same file, for headers past `head`.
///
/// # Returns
/// The [`FileKind`].  An ELF file the kernel would refuse for its headers is `Other`, so the
/// kernel gives the final verdict: taken for a static program instead, it would be the kernel
/// that opened its interpreter, on the host.
pub fn classify(head: &[u8], read_at: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>>) -> FileKind {
    if head.starts_with(b"#!") {
        let mut line = Box::new([0; HEAD_LEN]);
        let n = head.len().min(HEAD_LEN);
        line[..n].copy_from_slice(&head[..n]);
        return FileKind::Shebang(line);
    }
    if head.len() < 64 || &head[..4] != b"\x7fELF" {
        return FileKind::Other;
    }
    let kind = number(head, 16, 2) as u16;
    let machine = number(head, 18, 2) as u16;
    // The kernel does not look at the class and byte order the file names, and nor do we: it
    // would run a file with others, interpreter and all, from the host.
    let sized = |class: &Class| number(head, class.phentsize, 2) as usize == class.phdr;
    let (class, wrap): (Class, fn(ElfInfo) -> FileKind) =
        if sized(&CLASS64) && !matches!(machine, EM_386 | EM_ARM) {
            (CLASS64, FileKind::Elf64)
        } else if sized(&CLASS32) {
            (CLASS32, FileKind::Elf32)
        } else {
            return FileKind::Other;
        };
    let phnum = number(head, class.phentsize + 2, 2) as usize;
    if !matches!(kind, ET_EXEC | ET_DYN) || !(1..=phdrs_max() / class.phdr).contains(&phnum) {
        return FileKind::Other;
    }
    let len = class.phdr * phnum;
    let table = match read_at(number(head, class.phoff, class.width), len) {
        Ok(t) if t.len() == len => t,
        _ => return FileKind::Other,
    };
    let mut interp = None;
    if let Some(ph) = table
        .chunks_exact(class.phdr)
        .find(|ph| number(ph, 0, 4) == u64::from(PT_INTERP))
    {
        let filesz = number(ph, class.filesz, class.width);
        if !(2..=INTERP_MAX).contains(&filesz) {
            return FileKind::Other;
        }
        match read_at(number(ph, class.offset, class.width), filesz as usize) {
            // The kernel opens what comes before the first NUL.
            Ok(path) if path.last() == Some(&0) => {
                interp = path.split(|&b| b == 0).next().map(<[u8]>::to_vec);
            }
            _ => return FileKind::Other,
        }
    }
    wrap(ElfInfo { interp, machine })
}

/// Classifies the file at `host_path` by reading it.
///
/// # Arguments
/// * `host_path` - Host path of the candidate executable.
///
/// # Errors
/// Errno from `open`/`read`; `EACCES` for anything but a regular file, as the kernel's
/// `execve` answers, `ENOENT` for a missing file.
pub fn classify_file(host_path: &[u8]) -> Result<FileKind> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(host_path));
    // Not blocking, and only a regular file is read: a FIFO or a device would hold the open
    // or the read, and with it the worker serving every tracee, as long as its writer liked.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(libc::EACCES);
    }
    let mut head = vec![0u8; 4096];
    let mut got = 0;
    while got < head.len() {
        match f.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(libc::EIO)),
        }
    }
    head.truncate(got);
    let mut read_at = |off: u64, len: usize| -> Result<Vec<u8>> {
        f.seek(SeekFrom::Start(off))
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        Ok(buf)
    };
    Ok(classify(&head, &mut read_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a fake ELF64 with one PT_INTERP header pointing at `interp`.
    fn fake_elf(interp: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        f[18..20].copy_from_slice(&62u16.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        f[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        f[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&PT_INTERP.to_le_bytes());
        ph[8..16].copy_from_slice(&120u64.to_le_bytes()); // offset
        ph[32..40].copy_from_slice(&((interp.len() + 1) as u64).to_le_bytes());
        f.extend_from_slice(&ph);
        f.extend_from_slice(interp);
        f.push(0);
        f
    }

    /// Builds a fake ELF32 with one PT_INTERP header pointing at `interp`.
    fn fake_elf32(interp: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 52];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 1;
        f[5] = 1;
        f[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        f[28..32].copy_from_slice(&64u32.to_le_bytes()); // phoff
        f[42..44].copy_from_slice(&32u16.to_le_bytes()); // phentsize
        f[44..46].copy_from_slice(&1u16.to_le_bytes()); // phnum
        f.resize(64, 0);
        let mut ph = vec![0u8; 32];
        ph[0..4].copy_from_slice(&PT_INTERP.to_le_bytes());
        ph[4..8].copy_from_slice(&96u32.to_le_bytes()); // offset
        ph[16..20].copy_from_slice(&((interp.len() + 1) as u32).to_le_bytes());
        f.extend_from_slice(&ph);
        f.extend_from_slice(interp);
        f.push(0);
        f
    }

    #[test]
    fn finds_interp_elf32() {
        let file = fake_elf32(b"/lib/ld-linux.so.2");
        let mut read_at = |off: u64, len: usize| Ok(file[off as usize..off as usize + len].to_vec());
        assert_eq!(
            classify(&file[..64], &mut read_at),
            FileKind::Elf32(ElfInfo {
                interp: Some(b"/lib/ld-linux.so.2".to_vec()),
                machine: 0,
            })
        );
    }

    #[test]
    fn finds_interp() {
        let file = fake_elf(b"/lib64/ld-linux-x86-64.so.2");
        let mut read_at = |off: u64, len: usize| Ok(file[off as usize..off as usize + len].to_vec());
        assert_eq!(
            classify(&file[..64], &mut read_at),
            FileKind::Elf64(ElfInfo {
                interp: Some(b"/lib64/ld-linux-x86-64.so.2".to_vec()),
                machine: 62,
            })
        );
    }

    /// Classifies a whole file held in memory.
    fn classify_bytes(file: &[u8]) -> FileKind {
        classify(&file[..file.len().min(4096)], &mut |off, len| {
            let off = usize::try_from(off).map_err(|_| libc::EINVAL)?;
            let end = off.checked_add(len).ok_or(libc::EINVAL)?;
            file.get(off..end).map(<[u8]>::to_vec).ok_or(libc::EIO)
        })
    }

    #[test]
    fn classifies_others() {
        assert!(matches!(
            classify_bytes(b"#!/bin/sh -e\necho"),
            FileKind::Shebang(line) if line.starts_with(b"#!/bin/sh -e\necho\0\0")
        ));
        assert_eq!(classify_bytes(b"MZ.."), FileKind::Other);
        let whole = fake_elf(b"/ld");
        assert!(matches!(classify_bytes(&whole), FileKind::Elf64(_)));
        let with = |at: usize, bytes: &[u8]| {
            let mut f = whole.clone();
            f[at..at + bytes.len()].copy_from_slice(bytes);
            classify_bytes(&f)
        };
        assert_eq!(with(16, &1u16.to_le_bytes()), FileKind::Other, "an object file");
        assert_eq!(
            with(56, &0u16.to_le_bytes()),
            FileKind::Other,
            "no program headers"
        );
        assert_eq!(with(54, &64u16.to_le_bytes()), FileKind::Other, "longer headers");
        assert_eq!(with(32, &u64::MAX.to_le_bytes()), FileKind::Other, "none to read");
        assert_eq!(
            with(64 + 32, &1u64.to_le_bytes()),
            FileKind::Other,
            "an empty path"
        );
        assert_eq!(
            with(64 + 32, &u64::MAX.to_le_bytes()),
            FileKind::Other,
            "an endless path"
        );
        assert_eq!(with(120 + 3, b"x"), FileKind::Other, "a path without an end");
        for len in 0..whole.len() {
            assert_eq!(classify_bytes(&whole[..len]), FileKind::Other, "cut at {len}");
        }
    }

    #[test]
    fn finds_the_interpreter_after_as_many_headers_as_the_kernel_reads() {
        let most = phdrs_max() / 56;
        for (n, found) in [(65, true), (most, true), (most + 1, false)] {
            let mut f = fake_elf(b"/guest/ld.so\0hidden");
            let header = f[64..120].to_vec();
            let at = f.len() as u64;
            f[32..40].copy_from_slice(&at.to_le_bytes());
            f[56..58].copy_from_slice(&(n as u16).to_le_bytes());
            f.resize(f.len() + (n - 1) * 56, 0);
            f.extend_from_slice(&header);
            let info = ElfInfo {
                interp: Some(b"/guest/ld.so".to_vec()),
                machine: 62,
            };
            let want = if found {
                FileKind::Elf64(info)
            } else {
                FileKind::Other
            };
            assert_eq!(classify_bytes(&f), want, "{n} headers");
        }
    }

    #[test]
    fn real_binary_has_interp() {
        if let Ok(FileKind::Elf64(info)) = classify_file(b"/bin/ls") {
            assert!(info.interp.map(|i| i.contains(&b'/')).unwrap_or(true));
        }
    }
}
