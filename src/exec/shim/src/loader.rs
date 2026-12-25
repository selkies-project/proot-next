//! The exec shim's ELF loader, for the programs of each build's own ABI:
//! ELF64 x86_64 or aarch64, ELF32 i386 or ARM.  The guest-stub restricted
//! mode loads every program with it, and the other modes the dynamically
//! linked programs of the host's machine, through the copy installed as the
//! loader (`layout::LOADER_NAME`).
//!
//! In the guest-stub mode `execve` would reset the stub's `SIGSYS` handler
//! and drop the mailbox; elsewhere exec'ing the guest's dynamic loader with
//! the program as its argument would have the dynamic loader map the program
//! among the libraries.  So the shim maps the program into its own process
//! the way the kernel's `binfmt_elf` would and jumps to it.  A
//! position-independent program with an interpreter goes where the kernel
//! puts one, below the initial break (see [`program_slot`]); one without, an
//! interpreter itself, where `mmap` finds room; a fixed-address one where it
//! asks to be, refusing rather than replacing anything already mapped there
//! (the shim itself is position independent and lies elsewhere).  The
//! program's interpreter is opened through an ordinary `open`, trapped or
//! traced, so the supervisor translates it as it would the kernel's own
//! lookup, and loaded the same way.
//!
//! The new stack is built below the shim's own frames, on the main thread
//! stack: `argc`, the argument and environment pointers, which point at the
//! strings the kernel or the record already hold, and the auxiliary vector,
//! which is the shim's own with the entries that describe the program
//! replaced.  The vDSO, `AT_RANDOM`, the ids and the hardware capabilities
//! therefore stay what the kernel gave.

use crate::stub::failed;
use core::ffi::c_char;

/// The page size the kernel uses, from the shim's auxiliary vector.
///
/// # Returns
/// `AT_PAGESZ`, at least 4096.
fn page() -> usize {
    (unsafe { libc::getauxval(libc::AT_PAGESZ) } as usize).max(4096)
}
/// Most bytes of program headers read on any page size; the kernel takes a page of them at most.
const PHDRS_MAX: usize = 65536;
/// Past the last address a segment may end at, before the load bias.
#[cfg(target_pointer_width = "64")]
const ADDRESS_MAX: usize = 1 << 48;
/// Past the last address a segment may end at, before the load bias.
#[cfg(target_pointer_width = "32")]
const ADDRESS_MAX: usize = usize::MAX - 65535;
/// Longest interpreter path, terminating NUL included.
const INTERP_MAX: usize = 4096;
/// Most auxiliary vector entries carried over.
const AUXV_MAX: usize = 64;
/// Distance kept between the shim's frames and the program's stack.
const STACK_GAP: usize = 16 * 1024;

/// Program header type of a loadable segment.
const PT_LOAD: u32 = 1;
/// Program header type naming the interpreter.
const PT_INTERP: u32 = 3;
/// Program header type locating the program headers themselves.
const PT_PHDR: u32 = 6;
/// Program header type whose flags say whether the stack is executable.
const PT_GNU_STACK: u32 = 0x6474_e551;
/// `personality` flag: readable mappings are executable too.
#[cfg(target_pointer_width = "32")]
const READ_IMPLIES_EXEC: usize = 0x040_0000;
/// Segment flag: executable.
const PF_X: u32 = 1;
/// Segment flag: writable.
const PF_W: u32 = 2;
/// Segment flag: readable.
const PF_R: u32 = 4;
/// ELF type of a fixed-address executable.
const ET_EXEC: u16 = 2;
/// ELF type of a position-independent executable or shared object.
const ET_DYN: u16 = 3;

/// Auxiliary vector terminator.
const AT_NULL: usize = 0;
/// Auxiliary vector: the program headers in memory.
const AT_PHDR: usize = 3;
/// Auxiliary vector: size of one program header.
const AT_PHENT: usize = 4;
/// Auxiliary vector: number of program headers.
const AT_PHNUM: usize = 5;
/// Auxiliary vector: the interpreter's load bias.
const AT_BASE: usize = 7;
/// Auxiliary vector: the program's entry point.
const AT_ENTRY: usize = 9;
/// Auxiliary vector: the path the exec named.
const AT_EXECFN: usize = 31;

/// The ELF class this build loads.
#[cfg(target_pointer_width = "64")]
mod class {
    /// `EI_CLASS` of the files this build loads.
    pub const ELFCLASS: u8 = 2;
    /// `e_machine` of the files this build loads: `EM_X86_64` or `EM_AARCH64`.
    pub const MACHINE: u16 = if cfg!(target_arch = "aarch64") { 183 } else { 62 };
    /// Size of the ELF header.
    pub const EHDR_SIZE: usize = 64;
    /// Size of a program header.
    pub const PHDR_SIZE: usize = 56;
    /// Offset of `e_entry`.
    pub const E_ENTRY: usize = 24;
    /// Offset of `e_phoff`.
    pub const E_PHOFF: usize = 32;
    /// Offset of `e_phentsize`.
    pub const E_PHENTSIZE: usize = 54;
    /// Offset of `e_phnum`.
    pub const E_PHNUM: usize = 56;
    /// Offset of `p_type`.
    pub const P_TYPE: usize = 0;
    /// Offset of `p_flags`.
    pub const P_FLAGS: usize = 4;
    /// Offset of `p_offset`.
    pub const P_OFFSET: usize = 8;
    /// Offset of `p_vaddr`.
    pub const P_VADDR: usize = 16;
    /// Offset of `p_filesz`.
    pub const P_FILESZ: usize = 32;
    /// Offset of `p_memsz`.
    pub const P_MEMSZ: usize = 40;
    /// Offset of `p_align`.
    pub const P_ALIGN: usize = 48;
    /// What the loader says of a file of the other class.
    pub const OTHER_CLASS: &[u8] = b"not a 64-bit program";
}

/// The ELF class this build loads.
#[cfg(target_pointer_width = "32")]
mod class {
    /// `EI_CLASS` of the files this build loads.
    pub const ELFCLASS: u8 = 1;
    /// `e_machine` of the files this build loads: `EM_386` or `EM_ARM`.
    pub const MACHINE: u16 = if cfg!(target_arch = "arm") { 40 } else { 3 };
    /// Size of the ELF header.
    pub const EHDR_SIZE: usize = 52;
    /// Size of a program header.
    pub const PHDR_SIZE: usize = 32;
    /// Offset of `e_entry`.
    pub const E_ENTRY: usize = 24;
    /// Offset of `e_phoff`.
    pub const E_PHOFF: usize = 28;
    /// Offset of `e_phentsize`.
    pub const E_PHENTSIZE: usize = 42;
    /// Offset of `e_phnum`.
    pub const E_PHNUM: usize = 44;
    /// Offset of `p_type`.
    pub const P_TYPE: usize = 0;
    /// Offset of `p_flags`.
    pub const P_FLAGS: usize = 24;
    /// Offset of `p_offset`.
    pub const P_OFFSET: usize = 4;
    /// Offset of `p_vaddr`.
    pub const P_VADDR: usize = 8;
    /// Offset of `p_filesz`.
    pub const P_FILESZ: usize = 16;
    /// Offset of `p_memsz`.
    pub const P_MEMSZ: usize = 20;
    /// Offset of `p_align`.
    pub const P_ALIGN: usize = 28;
    /// What the loader says of a file of the other class.
    pub const OTHER_CLASS: &[u8] = b"not a 32-bit program";
}

use class::*;

/// Why a program could not be loaded: an errno and what was being done.
pub struct Failure {
    /// The errno to report.
    pub errno: i32,
    /// The step that failed.
    pub what: &'static [u8],
}

/// Builds a [`Failure`].
///
/// # Arguments
/// * `errno` - The errno to report.
/// * `what` - The message naming the reason.
///
/// # Returns
/// The failure.
fn fail(errno: i32, what: &'static [u8]) -> Failure {
    Failure { errno, what }
}

/// The fields of one program header the loader uses.
#[derive(Clone, Copy, Default)]
struct Phdr {
    /// `p_type`.
    kind: u32,
    /// `p_flags`.
    flags: u32,
    /// `p_offset`: where the segment starts in the file.
    offset: usize,
    /// `p_vaddr`: where it starts in memory, before the load bias.
    vaddr: usize,
    /// `p_filesz`: bytes from the file.
    filesz: usize,
    /// `p_memsz`: bytes in memory, the rest zero.
    memsz: usize,
    /// `p_align`.
    align: usize,
}

/// Room for the program headers of the program and of its interpreter, too large for a stack.
static mut PHDRS: [[u8; PHDRS_MAX]; 2] = [[0; PHDRS_MAX]; 2];

/// An ELF file's headers.
struct Headers {
    /// `e_type`: [`ET_EXEC`] or [`ET_DYN`].
    kind: u16,
    /// `e_entry`, before the load bias.
    entry: usize,
    /// `e_phoff`: where the program headers start in the file.
    phoff: usize,
    /// The program headers as the file has them, `PHDR_SIZE` bytes each.
    raw: &'static [u8],
}

impl Headers {
    /// The program headers.
    ///
    /// # Returns
    /// Them, in the file's order.
    fn ph(&self) -> impl Iterator<Item = Phdr> {
        self.raw.chunks_exact(PHDR_SIZE).map(|b| Phdr {
            kind: u32_at(b, P_TYPE),
            flags: u32_at(b, P_FLAGS),
            offset: word_at(b, P_OFFSET),
            vaddr: word_at(b, P_VADDR),
            filesz: word_at(b, P_FILESZ),
            memsz: word_at(b, P_MEMSZ),
            align: word_at(b, P_ALIGN),
        })
    }

    /// The first program header of a type.
    ///
    /// # Arguments
    /// * `kind` - Its `p_type`.
    ///
    /// # Returns
    /// The header, if there is one.
    fn first(&self, kind: u32) -> Option<Phdr> {
        self.ph().find(|p| p.kind == kind)
    }
}

/// A mapped ELF image.
struct Image {
    /// Load bias: what was added to every virtual address.
    base: usize,
    /// Entry point in memory.
    entry: usize,
    /// Program headers in memory, 0 when the file maps none.
    phdr: usize,
    /// Number of program headers.
    phnum: usize,
}

/// A raw syscall: through the allow gate when the gates are mapped, as in
/// the guest-stub mode, directly otherwise.
///
/// # Arguments
/// * `nr` - Syscall number.
/// * `a` - Its six arguments.
///
/// # Returns
/// The raw result, a negative errno on failure.
fn sys(nr: isize, a: [usize; 6]) -> isize {
    crate::sc(nr as libc::c_long, a)
}

/// Reads exactly `buf.len()` bytes at `off`.  The offset fits a word on
/// every ABI; on i386 the next argument is its high half, zero, and ARM
/// EABI passes it in an even register pair after a padding argument.
///
/// # Arguments
/// * `fd` - The file.
/// * `buf` - Where to read to; its length is how much.
/// * `off` - Offset in the file.
///
/// # Errors
/// The errno of a failed read; `ENOEXEC` for a short one.
fn pread(fd: i32, buf: &mut [u8], off: usize) -> Result<(), i32> {
    let (fd, at, len) = (fd as usize, buf.as_mut_ptr() as usize, buf.len());
    let args = if cfg!(target_arch = "arm") {
        [fd, at, len, 0, off, 0]
    } else {
        [fd, at, len, off, 0, 0]
    };
    let n = sys(libc::SYS_pread64 as isize, args);
    if n < 0 {
        Err(-n as i32)
    } else if n as usize != buf.len() {
        Err(libc::ENOEXEC)
    } else {
        Ok(())
    }
}

/// A little-endian `u16` of a header buffer.
///
/// # Arguments
/// * `b` - The buffer.
/// * `at` - Offset of the field.
///
/// # Returns
/// The field's value.
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

/// A little-endian `u32` of a header buffer.
///
/// # Arguments
/// * `b` - The buffer.
/// * `at` - Offset of the field.
///
/// # Returns
/// The field's value.
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// A little-endian word of this build's class from a header buffer.
///
/// # Arguments
/// * `b` - The buffer.
/// * `at` - Offset of the field.
///
/// # Returns
/// The field's value.
fn word_at(b: &[u8], at: usize) -> usize {
    const W: usize = core::mem::size_of::<usize>();
    let mut v = [0u8; W];
    v.copy_from_slice(&b[at..at + W]);
    usize::from_le_bytes(v)
}

/// Reads and checks the ELF and program headers of a file.
///
/// # Arguments
/// * `fd` - The file.
/// * `slot` - Which of the two rooms in [`PHDRS`] to read the program headers to.
///
/// # Returns
/// Its headers.
///
/// # Errors
/// `ENOEXEC` for anything but a little-endian ELF executable or shared
/// object of this build's class and machine, with a message naming the
/// reason.
fn headers(fd: i32, slot: usize) -> Result<Headers, Failure> {
    let mut e = [0u8; EHDR_SIZE];
    pread(fd, &mut e, 0).map_err(|n| fail(n, b"cannot read the ELF header"))?;
    if e[..4] != *b"\x7fELF" {
        return Err(fail(libc::ENOEXEC, b"not an ELF file"));
    }
    if e[4] != ELFCLASS {
        return Err(fail(libc::ENOEXEC, OTHER_CLASS));
    }
    if e[5] != 1 || u16_at(&e, 18) != MACHINE {
        return Err(fail(libc::ENOEXEC, b"not a program for this machine"));
    }
    let kind = u16_at(&e, 16);
    if kind != ET_EXEC && kind != ET_DYN {
        return Err(fail(libc::ENOEXEC, b"not an executable"));
    }
    let phoff = word_at(&e, E_PHOFF);
    let phentsize = u16_at(&e, E_PHENTSIZE) as usize;
    let phnum = u16_at(&e, E_PHNUM) as usize;
    if phentsize != PHDR_SIZE || phnum == 0 || phnum > page().min(PHDRS_MAX) / PHDR_SIZE {
        return Err(fail(libc::ENOEXEC, b"unsupported program headers"));
    }
    let raw = unsafe { &mut (&mut *core::ptr::addr_of_mut!(PHDRS))[slot][..phnum * PHDR_SIZE] };
    pread(fd, raw, phoff).map_err(|n| fail(n, b"cannot read the program headers"))?;
    let h = Headers {
        kind,
        entry: word_at(&e, E_ENTRY),
        phoff,
        raw,
    };
    // A segment is mapped over the reservation its memory size makes, so one that is larger in the
    // file would map past it, over whatever lies beyond, and one that ends past the last address
    // would make none; the kernel refuses such an image as well.
    for p in h.ph().filter(|p| p.kind == PT_LOAD) {
        if p.filesz > p.memsz {
            return Err(fail(
                libc::ENOEXEC,
                b"a segment larger in the file than in memory",
            ));
        }
        if p.vaddr.checked_add(p.memsz).is_none_or(|end| end > ADDRESS_MAX) {
            return Err(fail(libc::ENOEXEC, b"a segment past the last address"));
        }
    }
    Ok(h)
}

/// Opens a program or an interpreter to load: without blocking, and a regular file alone, as the kernel's
/// `execve` takes one, so a FIFO named as either is refused with `EACCES` instead of holding the open, and with it
/// the supervisor serving the open, until a writer comes.
///
/// # Returns
/// The descriptor, or a negative errno.
pub fn open_regular(path: *const c_char) -> i32 {
    unsafe {
        let fd = libc::open(path, libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK);
        if fd < 0 {
            return -*libc::__errno_location();
        }
        let mut st: libc::stat = core::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            libc::close(fd);
            return -libc::EACCES;
        }
        fd
    }
}

/// Rounds down to a page.
///
/// # Arguments
/// * `v` - An address or length.
///
/// # Returns
/// `v` rounded down to a page boundary.
fn page_down(v: usize) -> usize {
    v & !(page() - 1)
}

/// Rounds up to a page.
///
/// # Arguments
/// * `v` - An address or length.
///
/// # Returns
/// `v` rounded up to a page boundary.
fn page_up(v: usize) -> usize {
    (v + page() - 1) & !(page() - 1)
}

/// `mmap` through [`sys`], with a page-aligned byte offset.
///
/// # Arguments
/// * `addr` - Address hint, or the fixed address.
/// * `len` - Length in bytes.
/// * `prot` - `PROT_*` flags.
/// * `flags` - `MAP_*` flags.
/// * `fd` - The file, or -1.
/// * `off` - Offset in the file, page-aligned.
///
/// # Returns
/// The mapping's address.
///
/// # Errors
/// The errno the kernel returned.
fn mmap(addr: usize, len: usize, prot: i32, flags: i32, fd: i32, off: usize) -> Result<usize, i32> {
    #[cfg(target_pointer_width = "64")]
    let (nr, off) = (libc::SYS_mmap as isize, off);
    #[cfg(target_pointer_width = "32")]
    let (nr, off) = (libc::SYS_mmap2 as isize, off / 4096);
    let r = sys(nr, [addr, len, prot as usize, flags as usize, fd as usize, off]);
    if failed(r) { Err(-r as i32) } else { Ok(r as usize) }
}

/// `munmap` through [`sys`].
///
/// # Arguments
/// * `addr` - Start of the range.
/// * `len` - Length in bytes.
fn munmap(addr: usize, len: usize) {
    sys(libc::SYS_munmap as isize, [addr, len, 0, 0, 0, 0]);
}

/// `close` through [`sys`].
///
/// # Arguments
/// * `fd` - The descriptor.
fn close(fd: i32) {
    sys(libc::SYS_close as isize, [fd as usize, 0, 0, 0, 0, 0]);
}

/// Most the initial break lies above the kernel's base for position-independent programs when
/// it was moved there, the kernel randomizing it by up to 1 GiB.
#[cfg(target_pointer_width = "64")]
const BRK_SPREAD: usize = 1 << 34;

/// Where the kernel would load a position-independent program with an interpreter, of `span`
/// bytes aligned to `align`.
///
/// The kernel loads such a program at `ELF_ET_DYN_BASE`, two thirds of the default address
/// window, plus a random offset, and starts the break after it, far below the libraries and
/// every later `mmap`.  Programs rely on that distance: a JIT that calls into its own program
/// with a 32-bit displacement when it thinks the target is near breaks when the program lies
/// among the libraries, within a few GiB of its code cache.  The shim was
/// itself exec'd without an interpreter, so the kernel placed it in the `mmap` area and moved
/// its break to `ELF_ET_DYN_BASE` instead, randomized; the program goes right below that break,
/// which then follows the program as it would have.  A kernel that left the break after the
/// shim gets the program at `ELF_ET_DYN_BASE` itself.  The default window is the power of two
/// above the stack, on which the kernel builds it.
///
/// In 32 bits a 32-bit displacement reaches the whole address space, and the compat layouts
/// differ, so 32-bit builds keep the `mmap` placement.
///
/// # Arguments
/// * `span` - Bytes to reserve.
/// * `align` - Alignment of the start, a power of two.
///
/// # Returns
/// The start address, or `None` to leave the placement to `mmap`.
#[cfg(target_pointer_width = "64")]
fn program_slot(span: usize, align: usize) -> Option<usize> {
    let window = stack_pointer().checked_next_power_of_two()?;
    let dyn_base = page_down((window - page()) / 3 * 2);
    let brk = sys(libc::SYS_brk as isize, [0; 6]);
    let brk = if failed(brk) { 0 } else { brk as usize };
    let start = if brk > dyn_base && brk - dyn_base < BRK_SPREAD {
        brk.checked_sub(page() + span)? & !(align - 1)
    } else {
        dyn_base.checked_add(align - 1)? & !(align - 1)
    };
    (start >= 1 << 32).then_some(start)
}

/// Where the kernel would load a position-independent program with an interpreter; 32-bit
/// builds leave it to `mmap`, see the 64-bit version.
///
/// # Arguments
/// * `_span` - Bytes to reserve.
/// * `_align` - Alignment of the start.
///
/// # Returns
/// `None`.
#[cfg(target_pointer_width = "32")]
fn program_slot(_span: usize, _align: usize) -> Option<usize> {
    None
}

/// Reserves `span` bytes at exactly `at`, without replacing anything mapped there.
///
/// # Arguments
/// * `at` - The start, page-aligned.
/// * `span` - Bytes to reserve.
///
/// # Returns
/// `at` once reserved, or `None` when something is in the way.
fn reserve_at(at: usize, span: usize) -> Option<usize> {
    let anon = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    let got = mmap(at, span, libc::PROT_NONE, anon | libc::MAP_FIXED_NOREPLACE, -1, 0).ok()?;
    if got != at {
        munmap(got, span);
        return None;
    }
    Some(at)
}

/// Maps every `PT_LOAD` segment of a file.
///
/// The whole span is reserved first, so segments keep their distances and
/// nothing else lands between them; the reservation of a position-independent
/// file is aligned to its largest segment alignment, as the kernel does, and
/// made where [`program_slot`] says for a program with an interpreter, where
/// `mmap` finds room otherwise or when that slot is taken.  A
/// segment with a bss has the rest of its last file page zeroed, to the end
/// of the page and not only of the segment, as the kernel does too: glibc's
/// dynamic loader allocates its first objects from that tail and takes them
/// to be zero.
///
/// # Arguments
/// * `fd` - The file.
/// * `h` - Its headers.
/// * `program` - The file is the program and has an interpreter.
///
/// # Returns
/// Where the image landed.
///
/// # Errors
/// The errno of a mapping that failed; `EEXIST` when a fixed-address program
/// collides with something already mapped.
fn map(fd: i32, h: &Headers, program: bool) -> Result<Image, Failure> {
    let loads = || h.ph().filter(|p| p.kind == PT_LOAD && p.memsz > 0);
    let lo = loads().map(|p| page_down(p.vaddr)).min();
    let hi = loads().map(|p| page_up(p.vaddr + p.memsz)).max();
    let (Some(lo), Some(hi)) = (lo, hi) else {
        return Err(fail(libc::ENOEXEC, b"no loadable segment"));
    };
    let span = hi - lo;
    let anon = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    let base = if h.kind == ET_DYN {
        let align = loads()
            .map(|p| p.align)
            .filter(|a| a.is_power_of_two())
            .max()
            .unwrap_or(page())
            .max(page());
        let slot = program
            .then(|| program_slot(span, align))
            .flatten()
            .and_then(|at| reserve_at(at, span));
        let start = match slot {
            Some(start) => start,
            None => {
                let slack = align - page();
                let at = mmap(
                    0,
                    span + slack,
                    libc::PROT_NONE,
                    anon | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
                .map_err(|e| fail(e, b"cannot reserve address space"))?;
                let start = (at + align - 1) & !(align - 1);
                if start > at {
                    munmap(at, start - at);
                }
                if at + span + slack > start + span {
                    munmap(start + span, at + span + slack - start - span);
                }
                start
            }
        };
        start - lo
    } else {
        let at = mmap(
            lo,
            span,
            libc::PROT_NONE,
            anon | libc::MAP_NORESERVE | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
        .map_err(|e| fail(e, b"its fixed addresses are already in use"))?;
        if at != lo {
            munmap(at, span);
            return Err(fail(libc::EEXIST, b"its fixed addresses are already in use"));
        }
        0
    };
    for p in loads() {
        let prot = (if p.flags & PF_R != 0 { libc::PROT_READ } else { 0 })
            | (if p.flags & PF_W != 0 { libc::PROT_WRITE } else { 0 })
            | (if p.flags & PF_X != 0 { libc::PROT_EXEC } else { 0 });
        let start = base + p.vaddr;
        let page = page_down(start);
        let file_end = start + p.filesz;
        let mem_end = start + p.memsz;
        let partial = p.memsz > p.filesz && p.filesz > 0 && file_end != page_up(file_end);
        if p.filesz > 0 {
            mmap(
                page,
                page_up(file_end) - page,
                prot | if partial { libc::PROT_WRITE } else { 0 },
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                fd,
                p.offset - (start - page),
            )
            .map_err(|e| fail(e, b"cannot map a segment"))?;
        }
        if partial {
            for a in file_end..page_up(file_end) {
                unsafe { (a as *mut u8).write_volatile(0) };
            }
            if prot & libc::PROT_WRITE == 0 {
                sys(
                    libc::SYS_mprotect as isize,
                    [page, page_up(file_end) - page, prot as usize, 0, 0, 0],
                );
            }
        }
        let anon_start = if p.filesz > 0 { page_up(file_end) } else { page };
        let anon_end = page_up(mem_end);
        if anon_end > anon_start {
            mmap(
                anon_start,
                anon_end - anon_start,
                prot,
                anon | libc::MAP_FIXED,
                -1,
                0,
            )
            .map_err(|e| fail(e, b"cannot map the bss"))?;
        }
    }
    let phdr = match h.first(PT_PHDR) {
        Some(p) => base + p.vaddr,
        None => h
            .ph()
            .find(|p| p.kind == PT_LOAD && p.offset <= h.phoff && h.phoff - p.offset < p.filesz)
            .map(|p| base + p.vaddr + (h.phoff - p.offset))
            .unwrap_or(0),
    };
    Ok(Image {
        base,
        entry: base + h.entry,
        phdr,
        phnum: h.raw.len() / PHDR_SIZE,
    })
}

/// Gives the main thread the executable stack the kernel gives a program that asks for one in
/// its `PT_GNU_STACK`, as one with GCC's nested functions does: its dynamic loader reads the
/// header too, and takes the stack to be so already.  A 32-bit program without the header, from
/// before there was one, gets every readable mapping executable.
///
/// # Arguments
/// * `h` - The program's headers.
/// * `execfn` - Address of the kernel's `AT_EXECFN` string, the last one below the end of the
///   stack but for a terminating word, or 0.
fn set_up_stack(h: &Headers, execfn: usize) {
    let header = h.first(PT_GNU_STACK);
    let executable = match &header {
        Some(p) => p.flags & PF_X != 0,
        None => cfg!(target_pointer_width = "32"),
    };
    if !executable {
        return;
    }
    #[cfg(target_pointer_width = "32")]
    if header.is_none() {
        let now = sys(libc::SYS_personality as isize, [0xffff_ffff, 0, 0, 0, 0, 0]);
        if !failed(now) {
            let new = now as usize | READ_IMPLIES_EXEC;
            sys(libc::SYS_personality as isize, [new, 0, 0, 0, 0, 0]);
        }
    }
    let start = page_down(stack_pointer());
    let end = if execfn == 0 {
        start + page()
    } else {
        page_up(execfn + unsafe { libc::strlen(execfn as *const c_char) } + 1 + core::mem::size_of::<usize>())
    };
    let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC | libc::PROT_GROWSDOWN;
    sys(
        libc::SYS_mprotect as isize,
        [start, end - start, prot as usize, 0, 0, 0],
    );
}

/// Loads the program open on `fd` and its interpreter, then starts it.
///
/// # Arguments
/// * `fd` - The program, opened by the caller; closed here.
/// * `argc` - Number of arguments.
/// * `argv` - The argument vector, `argc` pointers then NULL.
/// * `envp` - The environment, NULL-terminated.
/// * `kernel_envp` - The environment the kernel gave the shim, after which
///   its auxiliary vector lies.
/// * `execfn` - The path to report as `AT_EXECFN`, or NULL to keep the shim's.
///
/// # Returns
/// Only on failure, with the reason.
///
/// # Safety
/// `argv`, `envp` and `kernel_envp` are NULL-terminated vectors of NUL-terminated strings,
/// `argv` holding at least `argc` pointers, and `execfn` is NULL or a NUL-terminated string.
pub unsafe fn run(
    fd: i32,
    argc: usize,
    argv: *const *const c_char,
    envp: *const *const c_char,
    kernel_envp: *const *const c_char,
    execfn: *const c_char,
) -> Failure {
    let prog = headers(fd, 0).and_then(|h| {
        let interp_hdr = h.first(PT_INTERP);
        set_up_stack(&h, unsafe { libc::getauxval(libc::AT_EXECFN) } as usize);
        map(fd, &h, interp_hdr.is_some()).map(|img| (img, interp_hdr))
    });
    let (img, interp_hdr) = match prog {
        Ok(v) => v,
        Err(f) => {
            close(fd);
            return f;
        }
    };
    let mut interp = [0u8; INTERP_MAX];
    if let Some(p) = interp_hdr {
        let n = p.filesz;
        if n == 0 || n > INTERP_MAX || pread(fd, &mut interp[..n], p.offset).is_err() || interp[n - 1] != 0 {
            close(fd);
            return fail(libc::ENOEXEC, b"bad interpreter path");
        }
    }
    close(fd);
    let (start, base) = if interp_hdr.is_some() {
        let ifd = open_regular(interp.as_ptr() as *const c_char);
        if ifd < 0 {
            return fail(-ifd, b"cannot open its interpreter");
        }
        let loaded = headers(ifd, 1).and_then(|ih| map(ifd, &ih, false));
        close(ifd);
        match loaded {
            Ok(i) => (i.entry, i.base),
            Err(f) => return f,
        }
    } else {
        (img.entry, 0)
    };
    let mut aux = [(0usize, 0usize); AUXV_MAX];
    let mut naux = 0;
    let mut kernel_execfn = 0;
    unsafe {
        let mut p = kernel_envp;
        while !(*p).is_null() {
            p = p.add(1);
        }
        let mut a = p.add(1) as *const usize;
        while *a != AT_NULL && naux < AUXV_MAX - 6 {
            let (k, v) = (*a, *a.add(1));
            if k == AT_EXECFN {
                kernel_execfn = v;
            }
            let replaced = matches!(k, AT_PHDR | AT_PHENT | AT_PHNUM | AT_BASE | AT_ENTRY)
                || (k == AT_EXECFN && !execfn.is_null());
            if !replaced {
                aux[naux] = (k, v);
                naux += 1;
            }
            a = a.add(2);
        }
    }
    for entry in [
        (AT_PHDR, img.phdr),
        (AT_PHENT, PHDR_SIZE),
        (AT_PHNUM, img.phnum),
        (AT_BASE, base),
        (AT_ENTRY, img.entry),
    ] {
        aux[naux] = entry;
        naux += 1;
    }
    if !execfn.is_null() {
        aux[naux] = (AT_EXECFN, unsafe { execfn_in_place(kernel_execfn, execfn) });
        naux += 1;
    }
    unsafe { enter(start, argc, argv, envp, &aux[..naux]) }
}

/// Writes the path to report as `AT_EXECFN` over the kernel's string, the shim's padded path
/// (`layout::padded_path`), so the auxiliary vector the kernel keeps names the program too.
///
/// # Arguments
/// * `kernel` - Address of the kernel's `AT_EXECFN` string, or 0.
/// * `execfn` - The path to report.
///
/// # Returns
/// The address of the path: the kernel's string, or `execfn` where that is shorter.
///
/// # Safety
/// `execfn` must be a NUL-terminated string, and `kernel`, unless 0, one in writable memory.
unsafe fn execfn_in_place(kernel: usize, execfn: *const c_char) -> usize {
    let n = unsafe { libc::strlen(execfn) } + 1;
    if kernel == 0 || unsafe { libc::strlen(kernel as *const c_char) } + 1 < n {
        return execfn as usize;
    }
    unsafe { core::ptr::copy_nonoverlapping(execfn.cast::<u8>(), kernel as *mut u8, n) };
    kernel
}

/// Builds the initial stack and jumps to `entry`.
///
/// # Arguments
/// * `entry` - Where to start: the interpreter's entry, or the program's.
/// * `argc` - Number of arguments.
/// * `argv` - The argument pointers.
/// * `envp` - The environment pointers, NULL-terminated.
/// * `aux` - The auxiliary vector, without its terminator.
///
/// # Safety
/// Everything the pointers name must stay mapped; nothing of the shim's
/// stack below the current frame survives.
unsafe fn enter(
    entry: usize,
    argc: usize,
    argv: *const *const c_char,
    envp: *const *const c_char,
    aux: &[(usize, usize)],
) -> ! {
    let mut envc = 0;
    while !unsafe { *envp.add(envc) }.is_null() {
        envc += 1;
    }
    let words = 1 + argc + 1 + envc + 1 + 2 * (aux.len() + 1);
    let sp = stack_pointer();
    let top = (sp - STACK_GAP - words * core::mem::size_of::<usize>()) & !15;
    let w = top as *mut usize;
    let mut i = 0;
    unsafe {
        w.add(i).write(argc);
        i += 1;
        for k in 0..argc {
            w.add(i).write(*argv.add(k) as usize);
            i += 1;
        }
        w.add(i).write(0);
        i += 1;
        for k in 0..envc {
            w.add(i).write(*envp.add(k) as usize);
            i += 1;
        }
        w.add(i).write(0);
        i += 1;
        for &(k, v) in aux {
            w.add(i).write(k);
            w.add(i + 1).write(v);
            i += 2;
        }
        w.add(i).write(AT_NULL);
        w.add(i + 1).write(0);
        jump(top, entry)
    }
}

/// The current stack pointer.
///
/// # Returns
/// The caller's stack pointer.
#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack))
    };
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!("mov {}, esp", out(reg) sp, options(nomem, nostack))
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack))
    };
    sp
}

/// Switches to the stack at `top` and jumps to `entry` with the registers
/// the ELF entry convention wants: the frame pointer, the link register on
/// ARM, and the termination function to register (`rdx`, `edx`, `x0`,
/// `r0`) zero.  On 32-bit ARM `bx` enters a Thumb entry point in Thumb.
///
/// # Arguments
/// * `top` - The initial stack, `argc` first.
/// * `entry` - Where to start.
///
/// # Safety
/// `top` must hold a complete initial stack.
#[inline(always)]
unsafe fn jump(top: usize, entry: usize) -> ! {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "mov rsp, rsi",
            "xor ebp, ebp",
            "xor edx, edx",
            "jmp rdi",
            in("rsi") top,
            in("rdi") entry,
            options(noreturn),
        )
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!(
            "mov esp, ecx",
            "xor ebp, ebp",
            "xor edx, edx",
            "jmp eax",
            in("ecx") top,
            in("eax") entry,
            options(noreturn),
        )
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "mov sp, x9",
            "mov x29, xzr",
            "mov x30, xzr",
            "mov x0, xzr",
            "br x10",
            in("x9") top,
            in("x10") entry,
            options(noreturn),
        )
    }
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!(
            "mov sp, r1",
            "mov r0, #0",
            "mov lr, #0",
            "bx r2",
            in("r1") top,
            in("r2") entry,
            options(noreturn),
        )
    }
}
