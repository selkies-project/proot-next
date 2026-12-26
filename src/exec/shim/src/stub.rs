//! The guest stub: a `SIGSYS` handler that serves the syscalls the filter
//! traps in the guest-stub restricted mode, where the supervisor cannot
//! reach a guest's memory.  One source for the x86_64, i386, aarch64 and
//! 32-bit ARM builds of the shim; what differs between them is in [`arch`].
//!
//! The handler copies the memory a trapped syscall reads into a mailbox slot
//! (see [`layout`]), makes the call from the notify gate so the supervisor
//! answers it from the copy, copies what it wrote back to the caller's
//! buffers, and stores the result in the saved result register.  The
//! caller's other registers are never touched, so the call returns exactly
//! as a syscall does.  Four cases never reach the supervisor's ordinary
//! handlers:
//!
//! * `execve` and `execveat` are planned by the supervisor from a staged
//!   copy of the path and vectors, which answers with a mailbox descriptor
//!   it installed; the stub then execs the shim (`e` in the alias directory,
//!   the kernel working directory of every guest, by [`layout::SHIM_PATH`])
//!   through the allow gate with the caller's own vectors.  The new shim maps
//!   the mailbox again and loads the program itself, so the stub is in place
//!   from its first instruction.
//! * `rt_sigprocmask` is emulated on the mask saved in the signal frame,
//!   which `rt_sigreturn` restores, with `SIGSYS` kept unblocked: the kernel
//!   kills a process whose trap finds `SIGSYS` blocked.
//! * `rt_sigaction` strips `SIGSYS` from every handler's mask for the same
//!   reason, and for `SIGSYS` itself records the program's handler instead
//!   of installing it; a `SIGSYS` that is not one of the filter's traps is
//!   passed on to it.
//! * i386 `socketcall` carries `bind` and `connect` in an argument array
//!   that points to the address, both of which are staged.
//!
//! The handler runs with `SA_NODEFER` so a signal handler that interrupts it
//! can make trapped syscalls of its own, each in a slot of its own.  It
//! makes every syscall of its own through the allow gate and uses no libc,
//! since the thread pointer belongs to the program.

use crate::layout::{self, Len, MaskAt, Produced, Stage};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// `si_code` of a `SIGSYS` raised by a seccomp filter.
const SYS_SECCOMP: i32 = 1;
/// The signal the filter's traps raise.
const SIGSYS: usize = 31;
/// `sa_flags` bit naming `sa_restorer`.
const SA_RESTORER: usize = 0x0400_0000;
/// `SIG_DFL`.
const SIG_DFL: usize = 0;
/// `SIG_IGN`.
const SIG_IGN: usize = 1;
/// Mask bit of `SIGSYS`.
const SIGSYS_BIT: u64 = 1 << (SIGSYS - 1);
/// Every signal but `SIGSYS`, which the stub's handler runs with blocked: one handled while a call
/// is staged could fork, and the child would go on staging it in its parent's slot.
const HELD_BACK: u64 = !SIGSYS_BIT;
/// Mask bits the kernel never lets a thread block.
const UNBLOCKABLE: u64 = (1 << (libc::SIGKILL - 1)) | (1 << (libc::SIGSTOP - 1));
/// Size of the alternate signal stack given to the main thread.
const ALT_STACK_SIZE: usize = 64 * 1024;
/// Size of the kernel's signal set.
const SIGSET_SIZE: usize = 8;

/// What differs between the x86_64 and the i386 stub.
#[cfg(target_arch = "x86_64")]
mod arch {
    /// Offset of the general registers in a signal frame's `ucontext`.
    pub const UC_GREGS: usize = 40;
    /// Offset of the saved signal mask in a signal frame's `ucontext`.
    pub const UC_SIGMASK: usize = 296;
    /// Saved registers of the syscall arguments, in argument order: `rdi`,
    /// `rsi`, `rdx`, `r10`, `r8`, `r9`.
    pub const ARG_REGS: [usize; 6] = [8, 9, 12, 2, 0, 1];
    /// Saved register of the result, `rax`.
    pub const RET_REG: usize = 13;
    /// Offset of the syscall number in a `SIGSYS` `siginfo_t`.
    pub const SI_SYSCALL: usize = 24;
    /// Offset of the ABI the syscall was made by, after it.
    pub const SI_ARCH: usize = 28;
    /// The audit number of this build's ABI.
    pub const AUDIT_ARCH: u32 = 0xc000_003e;
    /// `mmap`, whose offset is in bytes.
    pub const SYS_MMAP: isize = libc::SYS_mmap as isize;

    /// The call of this ABI that does what an i386 one without memory does: `fork`, `umask`,
    /// `fchdir`, and a `clone` that is a `fork`.
    ///
    /// # Arguments
    /// * `nr` - The i386 number.
    /// * `g` - The saved registers, with the arguments in `ebx`, `ecx`, `edx`, `esi` and `edi`.
    ///
    /// # Returns
    /// Its number and arguments, or `None` for any other call.
    ///
    /// # Safety
    /// `g` must be valid.
    pub unsafe fn by_int80(nr: isize, g: *const usize) -> Option<(isize, [usize; 6])> {
        const RBX: usize = 11;
        const RDX: usize = 12;
        const RDI: usize = 8;
        let low = |r: usize| unsafe { g.add(r).read() } & 0xffff_ffff;
        Some(match nr {
            2 => (libc::SYS_fork as isize, [0; 6]),
            60 => (libc::SYS_umask as isize, [low(RBX), 0, 0, 0, 0, 0]),
            133 => (libc::SYS_fchdir as isize, [low(RBX), 0, 0, 0, 0, 0]),
            120 if low(RBX) & libc::CLONE_SETTLS as usize == 0 => {
                (libc::SYS_clone as isize, [low(RBX), 0, low(RDX), low(RDI), 0, 0])
            }
            _ => return None,
        })
    }

    core::arch::global_asm!(
        ".globl proot_stub_restore",
        ".type proot_stub_restore, @function",
        "proot_stub_restore:",
        "mov eax, 15",
        "syscall",
        ".globl proot_stub_resume",
        ".type proot_stub_resume, @function",
        "proot_stub_resume:",
        "mov rdi, [rsp]",
        "mov rsi, [rsp + 8]",
        "mov rdx, [rsp + 16]",
        "mov r10, [rsp + 24]",
        "mov r8, [rsp + 32]",
        "mov r9, [rsp + 40]",
        "mov r12, [rsp + 48]",
        "mov rcx, [rsp + 56]",
        "mov rsp, [rsp + 64]",
        "jmp rcx",
    );

    /// Has the interrupted thread go on at the allow gate, and from there at
    /// `proot_stub_resume`, which puts back what is kept at the new stack
    /// pointer: the arguments, `r12`, the program counter and the stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    /// * `keep` - The new stack pointer, with [`super::KEEP`] bytes above it.
    ///
    /// # Safety
    /// Both must be valid; the registers still have the caller's arguments.
    pub unsafe fn detour(g: *mut usize, keep: usize) {
        const R12: usize = 4;
        const RSP: usize = 15;
        const RIP: usize = 16;
        let w = keep as *mut usize;
        unsafe {
            for (i, r) in ARG_REGS.into_iter().chain([R12, RIP, RSP]).enumerate() {
                w.add(i).write(g.add(r).read());
            }
            g.add(R12).write(super::proot_stub_resume as *const () as usize);
            g.add(RIP).write(super::layout::ALLOW_GATE);
            g.add(RSP).write(keep);
        }
    }

    /// The interrupted stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    ///
    /// # Safety
    /// `g` must be valid.
    pub unsafe fn stack(g: *const usize) -> usize {
        unsafe { g.add(15).read() }
    }

    /// Makes a syscall from the gate at `at`.
    ///
    /// # Arguments
    /// * `at` - [`super::layout::ALLOW_GATE`] or [`super::layout::NOTIFY_GATE`].
    /// * `nr` - Syscall number.
    /// * `a` - Its six arguments.
    ///
    /// # Returns
    /// The raw result, a negative errno on failure.
    ///
    /// # Safety
    /// The gates must be mapped, and the arguments valid for the syscall.
    #[inline(always)]
    pub unsafe fn gate(at: usize, nr: isize, a: [usize; 6]) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "lea r12, [rip + 2f]",
                "jmp {at}",
                "2:",
                at = in(reg) at,
                inlateout("rax") nr => ret,
                in("rdi") a[0],
                in("rsi") a[1],
                in("rdx") a[2],
                in("r10") a[3],
                in("r8") a[4],
                in("r9") a[5],
                out("r12") _,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        ret
    }
}

/// What differs between the x86_64 and the i386 stub.
#[cfg(target_arch = "x86")]
mod arch {
    /// Offset of the general registers in a signal frame's `ucontext`.
    pub const UC_GREGS: usize = 20;
    /// Offset of the saved signal mask in a signal frame's `ucontext`.
    pub const UC_SIGMASK: usize = 108;
    /// Saved registers of the syscall arguments, in argument order: `ebx`,
    /// `ecx`, `edx`, `esi`, `edi`, `ebp`.
    pub const ARG_REGS: [usize; 6] = [8, 10, 9, 5, 4, 6];
    /// Saved register of the result, `eax`.
    pub const RET_REG: usize = 11;
    /// Offset of the syscall number in a `SIGSYS` `siginfo_t`.
    pub const SI_SYSCALL: usize = 16;
    /// `mmap2`, whose offset is in pages.
    pub const SYS_MMAP: isize = libc::SYS_mmap2 as isize;

    core::arch::global_asm!(
        ".globl proot_stub_restore",
        ".type proot_stub_restore, @function",
        "proot_stub_restore:",
        "mov eax, 173",
        "int 0x80",
        ".globl proot_stub_resume",
        ".type proot_stub_resume, @function",
        "proot_stub_resume:",
        "mov ebx, [esp]",
        "mov edx, [esp + 8]",
        "mov esi, [esp + 12]",
        "mov edi, [esp + 16]",
        "mov ebp, [esp + 28]",
        "mov ecx, [esp + 24]",
        "mov [ebp], ecx",
        "mov ecx, [esp + 4]",
        "mov ebp, [esp + 20]",
        "mov esp, [esp + 28]",
        "ret",
        ".globl proot_stub_gate",
        ".type proot_stub_gate, @function",
        "proot_stub_gate:",
        "push ebp",
        "push ebx",
        "push esi",
        "push edi",
        "mov eax, [esp + 28]",
        "mov ebx, [eax]",
        "mov ecx, [eax + 4]",
        "mov edx, [eax + 8]",
        "mov esi, [eax + 12]",
        "mov edi, [eax + 16]",
        "mov ebp, [eax + 20]",
        "mov eax, [esp + 24]",
        "call dword ptr [esp + 20]",
        "pop edi",
        "pop esi",
        "pop ebx",
        "pop ebp",
        "ret",
    );

    unsafe extern "C" {
        /// Loads the six arguments from `a` and `nr`, calls the gate at `at`
        /// and returns its result, saving the registers the C ABI preserves.
        ///
        /// # Arguments
        /// * `at` - The gate.
        /// * `nr` - Syscall number.
        /// * `a` - Its six arguments.
        ///
        /// # Returns
        /// The raw result, a negative errno on failure.
        fn proot_stub_gate(at: usize, nr: isize, a: *const usize) -> isize;
    }

    /// Makes a syscall from the gate at `at`.
    ///
    /// # Arguments
    /// * `at` - [`super::layout::ALLOW_GATE`] or [`super::layout::NOTIFY_GATE`].
    /// * `nr` - Syscall number.
    /// * `a` - Its six arguments.
    ///
    /// # Returns
    /// The raw result, a negative errno on failure.
    ///
    /// # Safety
    /// The gates must be mapped, and the arguments valid for the syscall.
    #[inline(always)]
    pub unsafe fn gate(at: usize, nr: isize, a: [usize; 6]) -> isize {
        unsafe { proot_stub_gate(at, nr, a.as_ptr()) }
    }

    /// Has the interrupted thread go on at the allow gate, and from there at
    /// `proot_stub_resume`, which puts back what is kept above the new stack
    /// pointer: the arguments and the program counter, by way of the word below
    /// the stack pointer they are returned to with.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    /// * `keep` - The new stack pointer, with [`super::KEEP`] bytes above it.
    ///
    /// # Safety
    /// Both must be valid; the registers still have the caller's arguments.
    pub unsafe fn detour(g: *mut usize, keep: usize) {
        const ESP: usize = 7;
        const EIP: usize = 14;
        let w = keep as *mut usize;
        unsafe {
            w.write(super::proot_stub_resume as *const () as usize);
            for (i, r) in ARG_REGS.into_iter().chain([EIP]).enumerate() {
                w.add(1 + i).write(g.add(r).read());
            }
            w.add(8).write(g.add(ESP).read() - 4);
            g.add(EIP).write(super::layout::ALLOW_GATE);
            g.add(ESP).write(keep);
        }
    }

    /// The interrupted stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    ///
    /// # Safety
    /// `g` must be valid.
    pub unsafe fn stack(g: *const usize) -> usize {
        unsafe { g.add(7).read() }
    }
}

/// What differs between the aarch64 stub and the others.
#[cfg(target_arch = "aarch64")]
mod arch {
    /// Offset of `x0` in a signal frame's `ucontext`: after `uc_flags`,
    /// `uc_link`, `uc_stack`, a 128-byte `uc_sigmask` and, 16-byte aligned,
    /// `fault_address`.
    pub const UC_GREGS: usize = 184;
    /// Offset of the saved signal mask in a signal frame's `ucontext`.
    pub const UC_SIGMASK: usize = 40;
    /// Saved registers of the syscall arguments, `x0` to `x5`.
    pub const ARG_REGS: [usize; 6] = [0, 1, 2, 3, 4, 5];
    /// Saved register of the result, `x0`.
    pub const RET_REG: usize = 0;
    /// Offset of the syscall number in a `SIGSYS` `siginfo_t`.
    pub const SI_SYSCALL: usize = 24;
    /// `mmap`, whose offset is in bytes.
    pub const SYS_MMAP: isize = libc::SYS_mmap as isize;

    core::arch::global_asm!(
        ".globl proot_stub_restore",
        ".type proot_stub_restore, %function",
        "proot_stub_restore:",
        "mov x8, #139",
        "svc #0",
        ".globl proot_stub_resume",
        ".type proot_stub_resume, %function",
        "proot_stub_resume:",
        "ldp x1, x2, [sp, #8]",
        "ldp x3, x4, [sp, #24]",
        "ldr x5, [sp, #40]",
        "ldr x17, [sp, #64]",
        "ldr x16, [sp, #48]",
        "str x16, [x17]",
        "ldr x16, [sp, #56]",
        "str x16, [x17, #8]",
        "mov sp, x17",
        "ldp x16, x17, [sp], #16",
        "br x17",
    );

    /// Makes a syscall from the gate at `at`.
    ///
    /// # Arguments
    /// * `at` - [`super::layout::ALLOW_GATE`] or [`super::layout::NOTIFY_GATE`].
    /// * `nr` - Syscall number.
    /// * `a` - Its six arguments.
    ///
    /// # Returns
    /// The raw result, a negative errno on failure.
    ///
    /// # Safety
    /// The gates must be mapped, and the arguments valid for the syscall.
    #[inline(always)]
    pub unsafe fn gate(at: usize, nr: isize, a: [usize; 6]) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "adr x16, 2f",
                "br {at}",
                "2:",
                at = in(reg) at,
                inlateout("x0") a[0] => ret,
                in("x1") a[1],
                in("x2") a[2],
                in("x3") a[3],
                in("x4") a[4],
                in("x5") a[5],
                in("x8") nr,
                out("x16") _,
                options(nostack),
            );
        }
        ret
    }

    /// Has the interrupted thread go on at the allow gate, and from there at
    /// `proot_stub_resume`, which puts back what is kept at the new stack
    /// pointer: the arguments, `x16` and the program counter, by way of the 16
    /// bytes below the stack pointer.  `x17` is lost, as in any call.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    /// * `keep` - The new stack pointer, with [`super::KEEP`] bytes above it.
    ///
    /// # Safety
    /// Both must be valid; the registers still have the caller's arguments.
    pub unsafe fn detour(g: *mut usize, keep: usize) {
        const X16: usize = 16;
        const SP: usize = 31;
        const PC: usize = 32;
        let w = keep as *mut usize;
        unsafe {
            for (i, r) in ARG_REGS.into_iter().chain([X16, PC]).enumerate() {
                w.add(i).write(g.add(r).read());
            }
            w.add(8).write(g.add(SP).read() - 16);
            g.add(X16).write(super::proot_stub_resume as *const () as usize);
            g.add(PC).write(super::layout::ALLOW_GATE);
            g.add(SP).write(keep);
        }
    }

    /// The interrupted stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    ///
    /// # Safety
    /// `g` must be valid.
    pub unsafe fn stack(g: *const usize) -> usize {
        unsafe { g.add(31).read() }
    }

    /// Makes code just written at `start` visible to instruction fetch:
    /// cleans the data cache and invalidates the instruction cache over it,
    /// line by line, as `__clear_cache` does.
    ///
    /// # Arguments
    /// * `start` - First byte written.
    /// * `len` - Bytes written.
    pub fn sync_code(start: usize, len: usize) {
        let ctr: usize;
        unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
        let dline = 4 << ((ctr >> 16) & 0xf);
        let iline = 4 << (ctr & 0xf);
        let mut a = start & !(dline - 1);
        while a < start + len {
            unsafe { core::arch::asm!("dc cvau, {}", in(reg) a, options(nostack)) };
            a += dline;
        }
        unsafe { core::arch::asm!("dsb ish", options(nostack)) };
        let mut a = start & !(iline - 1);
        while a < start + len {
            unsafe { core::arch::asm!("ic ivau, {}", in(reg) a, options(nostack)) };
            a += iline;
        }
        unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
    }
}

/// What differs between the 32-bit ARM stub and the others.
#[cfg(target_arch = "arm")]
mod arch {
    /// Offset of `r0` in a signal frame's `ucontext`: after `uc_flags`,
    /// `uc_link`, `uc_stack` and the `trap_no`, `error_code` and `oldmask`
    /// words that start `struct sigcontext`.
    pub const UC_GREGS: usize = 32;
    /// Offset of the saved signal mask in a signal frame's `ucontext`.
    pub const UC_SIGMASK: usize = 104;
    /// Saved registers of the syscall arguments, `r0` to `r5`.
    pub const ARG_REGS: [usize; 6] = [0, 1, 2, 3, 4, 5];
    /// Saved register of the result, `r0`.
    pub const RET_REG: usize = 0;
    /// Offset of the syscall number in a `SIGSYS` `siginfo_t`.
    pub const SI_SYSCALL: usize = 16;
    /// `mmap2`, whose offset is in pages.
    pub const SYS_MMAP: isize = libc::SYS_mmap2 as isize;
    /// The ARM private `cacheflush` call.
    const SYS_CACHEFLUSH: isize = 0x0f_0002;

    core::arch::global_asm!(
        ".arm",
        ".globl proot_stub_restore",
        ".type proot_stub_restore, %function",
        "proot_stub_restore:",
        "mov r7, #173",
        "svc #0",
        ".globl proot_stub_resume",
        ".type proot_stub_resume, %function",
        "proot_stub_resume:",
        "ldr r1, [sp, #32]",
        "ldr r2, [sp, #24]",
        "str r2, [r1]",
        "ldr r2, [sp, #28]",
        "str r2, [r1, #4]",
        "mov lr, r1",
        "ldr r1, [sp, #4]",
        "ldr r2, [sp, #8]",
        "ldr r3, [sp, #12]",
        "ldr r4, [sp, #16]",
        "ldr r5, [sp, #20]",
        "mov sp, lr",
        "ldr lr, [sp], #4",
        "ldr pc, [sp], #4",
        ".globl proot_stub_gate",
        ".type proot_stub_gate, %function",
        "proot_stub_gate:",
        "push {{r4, r5, r7, lr}}",
        "mov r12, r0",
        "mov r7, r1",
        "ldr r0, [r2]",
        "ldr r1, [r2, #4]",
        "ldr r3, [r2, #12]",
        "ldr r4, [r2, #16]",
        "ldr r5, [r2, #20]",
        "ldr r2, [r2, #8]",
        "blx r12",
        "pop {{r4, r5, r7, pc}}",
    );

    unsafe extern "C" {
        /// Loads the six arguments from `a` and `nr`, calls the gate at `at`
        /// and returns its result, saving the registers the C ABI preserves.
        ///
        /// # Arguments
        /// * `at` - The gate.
        /// * `nr` - Syscall number.
        /// * `a` - Its six arguments.
        ///
        /// # Returns
        /// The raw result, a negative errno on failure.
        fn proot_stub_gate(at: usize, nr: isize, a: *const usize) -> isize;
    }

    /// Makes a syscall from the gate at `at`.
    ///
    /// # Arguments
    /// * `at` - [`super::layout::ALLOW_GATE`] or [`super::layout::NOTIFY_GATE`].
    /// * `nr` - Syscall number.
    /// * `a` - Its six arguments.
    ///
    /// # Returns
    /// The raw result, a negative errno on failure.
    ///
    /// # Safety
    /// The gates must be mapped, and the arguments valid for the syscall.
    #[inline(always)]
    pub unsafe fn gate(at: usize, nr: isize, a: [usize; 6]) -> isize {
        unsafe { proot_stub_gate(at, nr, a.as_ptr()) }
    }

    /// Has the interrupted thread go on at the allow gate, in the A32 instruction
    /// set, and from there at `proot_stub_resume`, which puts back what is kept
    /// at the new stack pointer: the arguments, `lr` and the program counter, by
    /// way of the 8 bytes below the stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    /// * `keep` - The new stack pointer, with [`super::KEEP`] bytes above it.
    ///
    /// # Safety
    /// Both must be valid; the registers still have the caller's arguments.
    pub unsafe fn detour(g: *mut usize, keep: usize) {
        const SP: usize = 13;
        const LR: usize = 14;
        const PC: usize = 15;
        const CPSR: usize = 16;
        /// The Thumb bit and the state of an `it` block.
        const THUMB: usize = 0x20;
        const IT: usize = 0x0600_fc00;
        let w = keep as *mut usize;
        unsafe {
            let cpsr = g.add(CPSR).read();
            for (i, r) in ARG_REGS.into_iter().chain([LR]).enumerate() {
                w.add(i).write(g.add(r).read());
            }
            w.add(7).write(g.add(PC).read() | usize::from(cpsr & THUMB != 0));
            w.add(8).write(g.add(SP).read() - 8);
            g.add(CPSR).write(cpsr & !(THUMB | IT));
            g.add(LR).write(super::proot_stub_resume as *const () as usize);
            g.add(PC).write(super::layout::ALLOW_GATE);
            g.add(SP).write(keep);
        }
    }

    /// The interrupted stack pointer.
    ///
    /// # Arguments
    /// * `g` - The saved registers.
    ///
    /// # Safety
    /// `g` must be valid.
    pub unsafe fn stack(g: *const usize) -> usize {
        unsafe { g.add(13).read() }
    }

    /// Makes code just written at `start` visible to instruction fetch,
    /// through the kernel's `cacheflush`.
    ///
    /// # Arguments
    /// * `start` - First byte written.
    /// * `len` - Bytes written.
    pub fn sync_code(start: usize, len: usize) {
        unsafe { libc::syscall(SYS_CACHEFLUSH as libc::c_long, start, start + len, 0) };
    }
}

/// Makes code just written at `start` visible to instruction fetch; x86
/// keeps its caches coherent itself.
///
/// # Arguments
/// * `_start` - First byte written.
/// * `_len` - Bytes written.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn sync_code(_start: usize, _len: usize) {}

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
use arch::sync_code;

unsafe extern "C" {
    /// Calls `rt_sigreturn`; the restorer of the stub's handler.
    fn proot_stub_restore();
    /// Where the gate returns to after an [`arch::detour`].
    fn proot_stub_resume();
}

/// The kernel's `struct sigaction` as `rt_sigaction` reads it: handler,
/// flags, restorer, then the 64-bit mask as two words, which keeps it at
/// `3 * sizeof(long)` on both ABIs.
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelAction {
    /// The handler, or `SIG_DFL`, `SIG_IGN`.
    handler: usize,
    /// `SA_*` flags.
    flags: usize,
    /// Where the handler returns to, with `SA_RESTORER`.
    restorer: usize,
    /// Signals blocked while the handler runs, low word first.
    mask: [u32; 2],
}

impl KernelAction {
    /// The default action.
    const DEFAULT: KernelAction = KernelAction {
        handler: SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: [0, 0],
    };

    /// The signal mask.
    ///
    /// # Returns
    /// The mask as one 64-bit set.
    fn mask(&self) -> u64 {
        self.mask[0] as u64 | ((self.mask[1] as u64) << 32)
    }

    /// Replaces the signal mask.
    ///
    /// # Arguments
    /// * `m` - The new mask as one 64-bit set.
    fn set_mask(&mut self, m: u64) {
        self.mask = [m as u32, (m >> 32) as u32];
    }
}

/// Room for what [`arch::detour`] keeps, and behind it for a signal mask and the structure
/// [`MaskAt::Pair`] names.
const KEEP: usize = 12 * core::mem::size_of::<usize>();

/// Bytes below a stack pointer that the x86_64 ABI has a function use.
const RED_ZONE: usize = 128;

/// How far below a variable of [`wait`] the stack it and what it calls use ends, amply.
const BELOW: usize = 4096;

/// Counts, in a process's own memory, the forks that led to it: a trapped call that a signal
/// handler interrupted to fork goes on in the child too, where its slot is the parent's.
static FORKS: AtomicU32 = AtomicU32::new(0);

/// The program's own `SIGSYS` action.
static mut CHAINED: KernelAction = KernelAction::DEFAULT;

/// Alternate signal stack of the main thread.
static mut ALT_STACK: [u8; ALT_STACK_SIZE] = [0; ALT_STACK_SIZE];

/// Makes a syscall the filter lets through untouched.
///
/// # Arguments
/// * `nr` - Syscall number.
/// * `a` - Its six arguments.
///
/// # Returns
/// The raw result, a negative errno on failure.
pub fn sys(nr: isize, a: [usize; 6]) -> isize {
    unsafe { arch::gate(layout::ALLOW_GATE, nr, a) }
}

/// Makes a syscall the filter sends to the supervisor.
///
/// # Arguments
/// * `nr` - Syscall number.
/// * `a` - Its six arguments.
///
/// # Returns
/// The raw result, a negative errno on failure.
fn notify(nr: isize, a: [usize; 6]) -> isize {
    unsafe { arch::gate(layout::NOTIFY_GATE, nr, a) }
}

/// A negative errno as a syscall result.
///
/// # Arguments
/// * `e` - The errno.
///
/// # Returns
/// `-e`.
fn err(e: i32) -> isize {
    -(e as isize)
}

/// Whether a raw syscall result is an error: -4095 to -1.  On i386 an
/// address above 2 GiB is negative as a signed word too.
///
/// # Arguments
/// * `r` - The raw result.
///
/// # Returns
/// `true` for an error.
pub fn failed(r: isize) -> bool {
    (-4095..0).contains(&r)
}

/// Maps the gate page.
///
/// Harmless where the filter knows no gates: a syscall made from one is
/// then an ordinary syscall.
///
/// # Returns
/// `true` once the gates can be called.
pub fn map_gates() -> bool {
    unsafe {
        let page = libc::mmap(
            layout::GATE_ADDR as *mut libc::c_void,
            layout::PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        if page == libc::MAP_FAILED {
            return false;
        }
        if page as usize != layout::GATE_ADDR {
            libc::munmap(page, layout::PAGE);
            return false;
        }
        for at in [layout::ALLOW_GATE, layout::NOTIFY_GATE] {
            core::ptr::copy_nonoverlapping(
                layout::GATE_CODE.as_ptr(),
                at as *mut u8,
                layout::GATE_CODE.len(),
            );
        }
        sync_code(layout::GATE_ADDR, layout::PAGE);
        libc::mprotect(page, layout::PAGE, libc::PROT_READ | libc::PROT_EXEC) == 0
    }
}

/// Maps the mailbox from `mail_fd`, which it closes, and arms the handler.
///
/// The main thread gets an alternate signal stack; other threads take the
/// trap on their own stack unless they set one.  A `SIG_IGN` inherited
/// across the exec is kept as the program's action, and `SIGSYS` is
/// unblocked.
///
/// # Arguments
/// * `mail_fd` - Descriptor of the mailbox memfd, installed by the supervisor.
///
/// # Returns
/// `Ok` once armed.
///
/// # Errors
/// The errno of the step that failed.
pub fn install(mail_fd: i32) -> Result<(), i32> {
    let mail = sys(
        arch::SYS_MMAP,
        [
            layout::MAIL_ADDR,
            layout::MAIL_SIZE,
            (libc::PROT_READ | libc::PROT_WRITE) as usize,
            (libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE) as usize,
            mail_fd as usize,
            0,
        ],
    );
    sys(libc::SYS_close as isize, [mail_fd as usize, 0, 0, 0, 0, 0]);
    if failed(mail) {
        return Err(-mail as i32);
    }
    if mail as usize != layout::MAIL_ADDR {
        sys(
            libc::SYS_munmap as isize,
            [mail as usize, layout::MAIL_SIZE, 0, 0, 0, 0],
        );
        return Err(libc::EEXIST);
    }
    let stack = [core::ptr::addr_of_mut!(ALT_STACK) as usize, 0, ALT_STACK_SIZE];
    sys(
        libc::SYS_sigaltstack as isize,
        [stack.as_ptr() as usize, 0, 0, 0, 0, 0],
    );
    let act = KernelAction {
        handler: handler as *const () as usize,
        flags: (libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_NODEFER | libc::SA_RESTART) as usize
            | SA_RESTORER,
        restorer: proot_stub_restore as *const () as usize,
        mask: [HELD_BACK as u32, (HELD_BACK >> 32) as u32],
    };
    let mut old = KernelAction::DEFAULT;
    let rc = sys(
        libc::SYS_rt_sigaction as isize,
        [
            SIGSYS,
            &act as *const KernelAction as usize,
            &mut old as *mut KernelAction as usize,
            SIGSET_SIZE,
            0,
            0,
        ],
    );
    if rc < 0 {
        return Err(-rc as i32);
    }
    if old.handler == SIG_IGN {
        unsafe { core::ptr::addr_of_mut!(CHAINED).write(old) };
    }
    let unblock = SIGSYS_BIT;
    sys(
        libc::SYS_rt_sigprocmask as isize,
        [
            libc::SIG_UNBLOCK as usize,
            &unblock as *const u64 as usize,
            0,
            SIGSET_SIZE,
            0,
            0,
        ],
    );
    Ok(())
}

/// Tells the supervisor that the exec it planned for this process happened.
pub fn hello() {
    tell(layout::HELLO_RUNS);
}

/// Tells the supervisor `what` became of the exec it planned last for this process.
fn tell(what: u64) {
    notify(
        layout::HELLO as isize,
        [layout::HELLO_MARK as usize, what as usize, 0, 0, 0, 0],
    );
}

/// The mailbox's slot owners.
///
/// # Returns
/// One thread id or 0 per slot, in the mailbox's first page.
fn owners() -> &'static [AtomicU32; layout::SLOTS] {
    unsafe { &*(layout::MAIL_ADDR as *const [AtomicU32; layout::SLOTS]) }
}

/// Per slot, the complement of the address of the signal frame it was claimed in, or 0.
///
/// # Returns
/// The words, in the mailbox's first page.
fn frames() -> &'static [[AtomicUsize; 8 / core::mem::size_of::<usize>()]; layout::SLOTS] {
    unsafe {
        &*((layout::MAIL_ADDR + layout::FRAMES)
            as *const [[AtomicUsize; 8 / core::mem::size_of::<usize>()]; layout::SLOTS])
    }
}

/// Makes a syscall that needs no memory and that the filter sends to the
/// supervisor.
///
/// A `fork` returns here in the child too, on its copy of the stack.
///
/// # Arguments
/// * `nr` - Syscall number.
/// * `a` - Its six arguments.
///
/// # Returns
/// The raw result, a negative errno on failure.
fn ask(nr: isize, a: [usize; 6]) -> isize {
    let ret = notify(nr, a);
    #[cfg(target_arch = "aarch64")]
    let forks = nr == libc::SYS_clone as isize;
    #[cfg(not(target_arch = "aarch64"))]
    let forks = nr == libc::SYS_clone as isize || nr == libc::SYS_fork as isize;
    if ret == 0 && forks {
        FORKS.fetch_add(1, Ordering::Relaxed);
    }
    ret
}

/// Whether a syscall may wait in the kernel, or for the supervisor, as long as a peer likes: an
/// open does for a FIFO's other end, a `connect` for room in the queue.
///
/// # Arguments
/// * `nr` - Syscall number.
///
/// # Returns
/// `true` where signals have to reach the program meanwhile.
fn may_wait(nr: isize) -> bool {
    const OPENAT2: i64 = 437;
    let nr = nr as i64;
    #[cfg(target_arch = "aarch64")]
    let older = false;
    #[cfg(not(target_arch = "aarch64"))]
    let older = nr == libc::SYS_open as i64 || nr == libc::SYS_creat as i64;
    #[cfg(target_arch = "x86")]
    let older = older || nr == layout::SOCKETCALL_I386;
    older || nr == libc::SYS_openat as i64 || nr == OPENAT2 || nr == libc::SYS_connect as i64
}

/// Sets the calling thread's signal mask.
///
/// # Arguments
/// * `mask` - The mask.
pub fn set_mask(mask: u64) {
    sys(
        libc::SYS_rt_sigprocmask as isize,
        [
            libc::SIG_SETMASK as usize,
            &mask as *const u64 as usize,
            0,
            SIGSET_SIZE,
            0,
            0,
        ],
    );
}

/// The signal frame a handler runs in.
#[derive(Clone, Copy)]
struct Frame {
    /// Address of its `ucontext`, which tells it from the frames of other handlers.
    base: usize,
    /// Where it ends: all from the handler's own stack pointer up to here is the handler's.
    end: usize,
    /// The program's signal mask.
    mask: u64,
}

impl Frame {
    /// The frame of the calling handler.
    ///
    /// # Arguments
    /// * `uc` - Its `ucontext`.
    ///
    /// # Safety
    /// `uc` must be the one the kernel passed the handler.
    unsafe fn of(uc: *mut u8) -> Frame {
        const WORD: usize = core::mem::size_of::<usize>();
        // The alternate stack as it was when the signal came: its address, flags and size.
        let stack = unsafe { uc.add(2 * WORD) } as *const usize;
        let (low, size) = unsafe { (stack.read(), stack.add(2).read()) };
        let sp = unsafe { arch::stack(uc.add(arch::UC_GREGS) as *const usize) };
        let end = if size != 0 && !(low..=low + size).contains(&sp) {
            low + size
        } else {
            sp
        };
        Frame {
            base: uc as usize,
            end,
            mask: unsafe { (uc.add(arch::UC_SIGMASK) as *const u64).read_unaligned() },
        }
    }
}

/// How many slots a thread may hold when every slot is taken, for calls that signal handlers
/// interrupted, before it loses the first of them.
const HELD: usize = 3;

/// How often a thread looks for a free slot before it takes one of its own.
const PATIENCE: usize = 1000;

/// A slot of the mailbox, the calling thread's until it is released.
#[derive(Clone, Copy)]
struct Slot {
    /// Its number.
    index: usize,
    /// The frame of the handler that claimed it.
    frame: Frame,
    /// [`FORKS`] when it was claimed.
    forks: u32,
}

impl Slot {
    /// Claims a free slot for the calling thread, waiting for one if none is.
    ///
    /// A handler that a jump out of a signal handler left for good has not released its slot.
    /// The slot is taken over once the calling handler's frame lies where that one's was.
    /// Nothing less tells: a thread whose signal handlers switch between stacks goes on later
    /// with calls of which the frames may be anywhere.  With every slot taken, one whose owner
    /// thread no longer exists is taken back, and a thread that holds more than [`HELD`] gives
    /// up the first.
    ///
    /// # Arguments
    /// * `frame` - The calling handler's.
    ///
    /// # Returns
    /// The slot.
    fn claim(frame: Frame) -> Slot {
        let mut tid = sys(libc::SYS_gettid as isize, [0; 6]) as u32;
        let owners = owners();
        let within = (&owners as *const _ as usize)..frame.end;
        let slot = |index| Slot {
            index,
            frame,
            forks: FORKS.load(Ordering::Relaxed),
        };
        let take = |i: usize, left: usize| {
            frames()[i][0]
                .compare_exchange(left, !frame.base, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        };
        let mut looks = 0;
        loop {
            let start = tid as usize % layout::SLOTS;
            let mut held = 0;
            let mut first = None;
            for k in 0..layout::SLOTS {
                let i = (start + k) % layout::SLOTS;
                let owner = owners[i].load(Ordering::Relaxed);
                if owner == 0
                    && owners[i]
                        .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                {
                    frames()[i][0].store(!frame.base, Ordering::Relaxed);
                    return slot(i);
                }
                if owner == tid {
                    let left = frames()[i][0].load(Ordering::Relaxed);
                    if within.contains(&!left) && take(i, left) {
                        return slot(i);
                    }
                    held += 1;
                    first = first.or(Some((i, left)));
                }
            }
            looks += 1;
            if let Some((i, left)) = first
                && held > HELD
                && looks > PATIENCE
                && take(i, left)
            {
                return slot(i);
            }
            for (owner, from) in owners.iter().zip(frames()) {
                let o = owner.load(Ordering::Relaxed);
                if o != 0 && sys(libc::SYS_kill as isize, [o as usize, 0, 0, 0, 0, 0]) == err(libc::ESRCH) {
                    from[0].store(0, Ordering::Relaxed);
                    let _ = owner.compare_exchange(o, 0, Ordering::Relaxed, Ordering::Relaxed);
                }
            }
            // Signals reach the program while it waits, and one may have it fork.
            set_mask(frame.mask);
            sys(libc::SYS_sched_yield as isize, [0; 6]);
            set_mask(HELD_BACK);
            tid = sys(libc::SYS_gettid as isize, [0; 6]) as u32;
        }
    }

    /// Whether the slot is still that of the handler that claimed it: not in the child of a
    /// `fork` made by a signal handler since, nor when it was taken over.
    ///
    /// # Returns
    /// `false` where the call has to be staged again, in another slot.
    fn is_ours(self) -> bool {
        self.forks == FORKS.load(Ordering::Relaxed)
            && frames()[self.index][0].load(Ordering::Relaxed) == !self.frame.base
    }

    /// Gives the slot back.
    fn release(self) {
        if self.is_ours() {
            frames()[self.index][0].store(0, Ordering::Relaxed);
            owners()[self.index].store(0, Ordering::Release);
        }
    }

    /// Makes a syscall whose memory is in the slot and that the filter sends to
    /// the supervisor.
    ///
    /// Signals are let through only for one that [`may_wait`].  One handled
    /// before the supervisor has received the notification ends the call with
    /// `EINTR` where the handler has no `SA_RESTART`, an answer an `open` of a
    /// regular file never gives: nothing has been done then, and the call is made
    /// again.  One the supervisor has and that does wait has its flag at
    /// [`layout::TAKEN`] set, and `EINTR` is its answer.
    ///
    /// # Arguments
    /// * `nr` - Syscall number.
    /// * `a` - Its six arguments.
    ///
    /// # Returns
    /// The raw result, a negative errno on failure, or `None` where the slot is
    /// not this process's and the call was not made.
    fn notify(self, nr: isize, a: [usize; 6]) -> Option<isize> {
        let taken = unsafe {
            &(*((layout::MAIL_ADDR + layout::TAKEN) as *const [AtomicU32; layout::SLOTS]))[self.index]
        };
        let waits = may_wait(nr);
        while self.is_ours() {
            taken.store(0, Ordering::Relaxed);
            if waits {
                set_mask(self.frame.mask);
            }
            let ret = notify(nr, a);
            if waits {
                set_mask(HELD_BACK);
            }
            if ret == err(layout::NOT_YOURS) {
                break;
            }
            if ret != err(libc::EINTR) || taken.load(Ordering::Acquire) != 0 {
                return Some(ret);
            }
        }
        None
    }
}

/// Hands out the space of one slot.
struct Bump {
    /// The next free byte.
    cur: usize,
    /// The end of the slot.
    end: usize,
}

impl Bump {
    /// The whole of a slot.
    ///
    /// # Arguments
    /// * `slot` - The slot.
    ///
    /// # Returns
    /// The slot's space, all of it free.
    fn new(slot: Slot) -> Bump {
        let cur = layout::slot_addr(slot.index);
        Bump {
            cur,
            end: cur + layout::SLOT_SIZE,
        }
    }

    /// Bytes still free.
    ///
    /// # Returns
    /// The room left in the slot.
    fn room(&self) -> usize {
        self.end - self.cur
    }

    /// Takes `len` bytes, 16-byte aligned.
    ///
    /// # Arguments
    /// * `len` - Bytes to take.
    ///
    /// # Returns
    /// Their address, or `None` when the slot is full.
    fn take(&mut self, len: usize) -> Option<usize> {
        if len > self.room() {
            return None;
        }
        let at = self.cur;
        self.cur = ((self.cur + len + 15) & !15).min(self.end);
        Some(at)
    }
}

/// Why the caller's memory could not be staged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unstaged {
    /// It does not fit.
    Full,
    /// Some of it cannot be read.
    Fault,
}

/// Reads the caller's memory.  A pointer the kernel would refuse with `EFAULT` must not fault
/// here instead, so the kernel is asked about every page before it is touched.
struct Reader {
    /// The last page seen to be readable.
    page: usize,
}

impl Reader {
    /// A reader that knows no page.
    ///
    /// # Returns
    /// The reader.
    fn new() -> Reader {
        Reader { page: usize::MAX }
    }

    /// Whether the page of `addr` can be read: `rt_sigprocmask` copies a set in before it
    /// refuses a `how` there is none of.
    ///
    /// # Arguments
    /// * `addr` - An address of the caller's.
    ///
    /// # Returns
    /// `true` when it can.
    fn page_ok(&mut self, addr: usize) -> bool {
        let page = addr & !(layout::PAGE - 1);
        if page == self.page {
            return true;
        }
        // Not the first of the page: there is no set where its address is NULL.
        let set = page + SIGSET_SIZE;
        let ok = sys(
            libc::SYS_rt_sigprocmask as isize,
            [usize::MAX, set, 0, SIGSET_SIZE, 0, 0],
        ) != err(libc::EFAULT);
        if ok {
            self.page = page;
        }
        ok
    }

    /// Whether `len` bytes at `addr` can be read.
    ///
    /// # Arguments
    /// * `addr` - An address of the caller's.
    /// * `len` - Bytes from there.
    ///
    /// # Returns
    /// `true` when all can.
    fn all_ok(&mut self, addr: usize, len: usize) -> bool {
        let mut at = addr;
        while at - addr < len {
            if !self.page_ok(at) {
                return false;
            }
            at = (at & !(layout::PAGE - 1)).wrapping_add(layout::PAGE);
            if at == 0 {
                return false;
            }
        }
        true
    }

    /// Copies the NUL-terminated string at `src` to `dst`.
    ///
    /// # Arguments
    /// * `src` - The string in the caller's memory.
    /// * `dst` - Where to copy it.
    /// * `max` - Room at `dst`, terminating NUL included.
    ///
    /// # Returns
    /// The bytes copied, NUL included.
    ///
    /// # Errors
    /// [`Unstaged::Full`] when no NUL came within `max`.
    unsafe fn copy_str(&mut self, src: usize, dst: usize, max: usize) -> Result<usize, Unstaged> {
        for i in 0..max {
            let at = src.wrapping_add(i);
            if !self.page_ok(at) {
                return Err(Unstaged::Fault);
            }
            let b = unsafe { (at as *const u8).read_volatile() };
            unsafe { ((dst + i) as *mut u8).write(b) };
            if b == 0 {
                return Ok(i + 1);
            }
        }
        Err(Unstaged::Full)
    }

    /// Copies `len` bytes in.
    ///
    /// # Arguments
    /// * `src` - Where from, in the caller's memory.
    /// * `dst` - Where to.
    /// * `len` - How many.
    ///
    /// # Errors
    /// [`Unstaged::Fault`] when some cannot be read.
    unsafe fn copy(&mut self, src: usize, dst: usize, len: usize) -> Result<(), Unstaged> {
        if !self.all_ok(src, len) {
            return Err(Unstaged::Fault);
        }
        unsafe { copy(src, dst, len) };
        Ok(())
    }

    /// Reads word `i` of the array at `array`.
    ///
    /// # Arguments
    /// * `array` - An array in the caller's memory.
    /// * `i` - The index.
    ///
    /// # Returns
    /// The word.
    ///
    /// # Errors
    /// [`Unstaged::Fault`] when it cannot be read.
    unsafe fn word(&mut self, array: usize, i: usize) -> Result<usize, Unstaged> {
        const W: usize = core::mem::size_of::<usize>();
        let at = array.wrapping_add(i * W);
        if !self.all_ok(at, W) {
            return Err(Unstaged::Fault);
        }
        Ok(unsafe { (at as *const usize).read_unaligned() })
    }
}

/// Copies bytes.
///
/// # Arguments
/// * `src` - Where from.
/// * `dst` - Where to.
/// * `len` - How many.
unsafe fn copy(src: usize, dst: usize, len: usize) {
    for i in 0..len {
        unsafe {
            (dst as *mut u8)
                .add(i)
                .write((src as *const u8).add(i).read_volatile())
        };
    }
}

/// Whether `process_vm_writev` is refused here, as some seccomp profiles do.
static NO_WRITEV: AtomicBool = AtomicBool::new(false);

/// Copies what a call wrote back to the caller's buffer, through the kernel where it lets a
/// process name itself to `process_vm_writev`, so a buffer that cannot be written is an error.
///
/// # Arguments
/// * `src` - Where from.
/// * `dst` - The caller's buffer.
/// * `len` - How many bytes.
///
/// # Returns
/// `false` when some could not be written.
unsafe fn give(src: usize, dst: usize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if !NO_WRITEV.load(Ordering::Relaxed) {
        let (from, to) = ([src, len], [dst, len]);
        let me = sys(libc::SYS_getpid as isize, [0; 6]) as usize;
        let r = sys(
            libc::SYS_process_vm_writev as isize,
            [me, from.as_ptr() as usize, 1, to.as_ptr() as usize, 1, 0],
        );
        if r == len as isize {
            return true;
        }
        if r >= 0 || r == err(libc::EFAULT) {
            return false;
        }
        NO_WRITEV.store(true, Ordering::Relaxed);
    }
    unsafe { copy(src, dst, len) };
    true
}

/// The length a [`Len`] names.
///
/// # Arguments
/// * `len` - The length's description.
/// * `a` - The syscall's arguments.
///
/// # Returns
/// The length in bytes.
fn length(len: Len, a: &[usize; 6]) -> usize {
    match len {
        Len::Fixed(n) => n,
        Len::Arg(i) => a[i],
        Len::Int(i) => (a[i] as i32).max(0) as usize,
        Len::Elems(i, size) => a[i].saturating_mul(size),
    }
}

/// The handler installed for `SIGSYS`.
///
/// # Arguments
/// * `sig` - The signal number.
/// * `si` - The kernel's `siginfo_t`.
/// * `uc` - The kernel's `ucontext_t`, whose saved registers and mask take effect on return.
unsafe extern "C" fn handler(sig: i32, si: *mut u8, uc: *mut u8) {
    unsafe {
        let data = (si.add(4) as *const i32).read();
        let code = (si.add(8) as *const i32).read();
        if code != SYS_SECCOMP || data != layout::TAG as i32 {
            chain(sig, si, uc);
            return;
        }
        let nr = (si.add(arch::SI_SYSCALL) as *const i32).read() as isize;
        let g = uc.add(arch::UC_GREGS) as *mut usize;
        #[cfg(target_arch = "x86_64")]
        if (si.add(arch::SI_ARCH) as *const u32).read() != arch::AUDIT_ARCH {
            // `int $0x80` from 64-bit code: another table of numbers, other argument registers,
            // and memory staged for it would have to lie below 4 GiB.
            let ret = match arch::by_int80(nr, g) {
                Some((nr, a)) => ask(nr, a),
                None => err(libc::ENOSYS),
            };
            g.add(arch::RET_REG).write(ret as usize);
            return;
        }
        let mut a = [0usize; 6];
        for (i, r) in arch::ARG_REGS.iter().enumerate() {
            a[i] = g.add(*r).read();
        }
        if let Some(at) = layout::masked_wait(nr as i64) {
            wait(uc, a, at);
            return;
        }
        let frame = Frame::of(uc);
        let ret = match nr {
            n if n == libc::SYS_rt_sigprocmask as isize => sigprocmask(uc.add(arch::UC_SIGMASK), a),
            n if n == libc::SYS_rt_sigaction as isize => sigaction(a),
            n if n == libc::SYS_execve as isize || n == libc::SYS_execveat as isize => exec(frame, nr, a),
            n if n == libc::SYS_getsockname as isize => getsockname(frame, a),
            #[cfg(target_arch = "x86")]
            n if n as i64 == layout::SOCKETCALL_I386 => socketcall(frame, a),
            _ => match layout::staging(nr as i64) {
                Some(spec) => forward(frame, nr, a, spec),
                None => ask(nr, a),
            },
        };
        g.add(arch::RET_REG).write(ret as usize);
    }
}

/// Stages a syscall's memory, has the supervisor serve it, and copies its
/// output back.
///
/// # Arguments
/// * `frame` - The handler's.
/// * `nr` - Syscall number.
/// * `args` - Its arguments as the caller passed them.
/// * `spec` - Its memory, from [`layout::staging`].
///
/// # Returns
/// The syscall's result.
unsafe fn forward(frame: Frame, nr: isize, args: [usize; 6], spec: &[(usize, Stage)]) -> isize {
    let mut a = args;
    let slot = Slot::claim(frame);
    let mut room = Bump::new(slot);
    let mut from = Reader::new();
    let mut outs = [(0usize, 0usize, 0usize, Produced::Whole); 3];
    let mut nouts = 0;
    let mut ret = 0isize;
    for &(i, stage) in spec {
        let p = a[i];
        if p == 0 {
            continue;
        }
        match stage {
            Stage::Path => {
                let Some(dst) = room.take(layout::PATH_AREA) else {
                    ret = err(libc::ENAMETOOLONG);
                    break;
                };
                match unsafe { from.copy_str(p, dst, layout::PATH_AREA) } {
                    Ok(_) => a[i] = dst,
                    Err(e) => {
                        ret = err(if e == Unstaged::Full {
                            libc::ENAMETOOLONG
                        } else {
                            libc::EFAULT
                        });
                        break;
                    }
                }
            }
            Stage::In { len, max, too_big } => {
                let n = length(len, &a);
                if n > max {
                    ret = err(too_big);
                    break;
                }
                let Some(dst) = room.take(n) else {
                    ret = err(too_big);
                    break;
                };
                if unsafe { from.copy(p, dst, n) }.is_err() {
                    ret = err(libc::EFAULT);
                    break;
                }
                a[i] = dst;
            }
            Stage::Out(len, produced) => {
                let want = length(len, &a);
                if want == 0 && matches!(len, Len::Int(_)) {
                    ret = err(libc::EINVAL);
                    break;
                }
                let unit = match len {
                    Len::Elems(_, size) => size,
                    _ => 1,
                };
                let n = want.min(room.room() / unit * unit);
                if n < want {
                    match len {
                        Len::Arg(k) | Len::Int(k) => a[k] = n,
                        Len::Elems(k, size) => a[k] = n / size,
                        Len::Fixed(_) => {}
                    }
                }
                let dst = room.take(n).unwrap_or(p);
                a[i] = dst;
                outs[nouts] = (p, dst, n, produced);
                nouts += 1;
            }
        }
    }
    if ret == 0 {
        ret = match slot.notify(nr, a) {
            Some(ret) => ret,
            None => return unsafe { forward(frame, nr, args, spec) },
        };
        if ret >= 0 {
            for &(to, from, n, produced) in &outs[..nouts] {
                let done = match produced {
                    Produced::Whole if ret == 0 => n,
                    Produced::Whole => 0,
                    Produced::Ret => (ret as usize).min(n),
                    Produced::RetElems(size) => (ret as usize).saturating_mul(size).min(n),
                };
                if from != to && !unsafe { give(from, to, done) } {
                    ret = err(libc::EFAULT);
                }
            }
        }
    }
    slot.release();
    ret
}

/// `getsockname`: the address has the length at argument 2, which the call sets.
///
/// # Arguments
/// * `frame` - The handler's.
/// * `args` - Its arguments as the caller passed them.
///
/// # Returns
/// The call's result.
unsafe fn getsockname(frame: Frame, args: [usize; 6]) -> isize {
    let mut a = args;
    let (address, length) = (a[1], a[2]);
    let slot = Slot::claim(frame);
    let mut room = Bump::new(slot);
    let mut ret = err(libc::EFAULT);
    if let (Some(len), Some(name)) = (room.take(4), room.take(layout::SOCKADDR_MAX))
        && unsafe { Reader::new().copy(length, len, 4) }.is_ok()
    {
        let space = unsafe { (len as *const u32).read() } as usize;
        (a[1], a[2]) = (name, len);
        ret = match slot.notify(libc::SYS_getsockname as isize, a) {
            Some(ret) => ret,
            None => return unsafe { getsockname(frame, args) },
        };
        if ret == 0 {
            // The whole length is told, however much of the address there was space for.
            let whole = unsafe { (len as *const u32).read() } as usize;
            let given = space.min(whole).min(layout::SOCKADDR_MAX);
            if !unsafe { give(name, address, given) && give(len, length, 4) } {
                ret = err(libc::EFAULT);
            }
        }
    }
    slot.release();
    ret
}

/// i386 `socketcall`: `bind` and `connect` have their argument array and
/// the address it points to staged; other calls are not trapped.
///
/// # Arguments
/// * `frame` - The handler's.
/// * `a` - The call number and the address of its argument array.
///
/// # Returns
/// The call's result.
#[cfg(target_arch = "x86")]
unsafe fn socketcall(frame: Frame, a: [usize; 6]) -> isize {
    const BIND: usize = 2;
    const CONNECT: usize = 3;
    let (call, args) = (a[0], a[1]);
    if (call != BIND && call != CONNECT) || args == 0 {
        return sys(layout::SOCKETCALL_I386 as isize, a);
    }
    let mut from = Reader::new();
    let (Ok(fd), Ok(addr), Ok(len)) =
        (unsafe { (from.word(args, 0), from.word(args, 1), from.word(args, 2)) })
    else {
        return err(libc::EFAULT);
    };
    if len > layout::SOCKADDR_MAX {
        return err(libc::EINVAL);
    }
    let slot = Slot::claim(frame);
    let mut room = Bump::new(slot);
    let staged = match (addr, room.take(len)) {
        (0, _) | (_, None) => addr,
        (_, Some(dst)) => {
            if unsafe { from.copy(addr, dst, len) }.is_err() {
                slot.release();
                return err(libc::EFAULT);
            }
            dst
        }
    };
    let ret = match room.take(3 * core::mem::size_of::<usize>()) {
        Some(arr) => {
            let w = arr as *mut usize;
            unsafe {
                w.write(fd);
                w.add(1).write(staged);
                w.add(2).write(len);
            }
            match slot.notify(layout::SOCKETCALL_I386 as isize, [call, arr, 0, 0, 0, 0]) {
                Some(ret) => ret,
                None => return unsafe { socketcall(frame, a) },
            }
        }
        None => err(libc::EINVAL),
    };
    slot.release();
    ret
}

/// Stages a vector of strings (`argv`, `envp`).
///
/// # Arguments
/// * `room` - The slot's space.
/// * `from` - Reads the caller's memory.
/// * `vec` - The caller's NULL-terminated pointer array, or 0.
/// * `first` - Stage only its first entry.
///
/// # Returns
/// Address of the staged array (0 for a NULL vector).
///
/// # Errors
/// Why it could not be staged.
unsafe fn stage_vector(
    room: &mut Bump,
    from: &mut Reader,
    vec: usize,
    first: bool,
) -> Result<usize, Unstaged> {
    if vec == 0 {
        return Ok(0);
    }
    let mut n = 0;
    while !(first && n == 1) && unsafe { from.word(vec, n) }? != 0 {
        n += 1;
    }
    let arr = room
        .take((n + 1) * core::mem::size_of::<usize>())
        .ok_or(Unstaged::Full)? as *mut usize;
    for i in 0..n {
        let s = unsafe { from.word(vec, i) }?;
        let len = unsafe { from.copy_str(s, room.cur, room.room()) }?;
        unsafe { arr.add(i).write(room.cur) };
        room.take(len);
    }
    unsafe { arr.add(n).write(0) };
    Ok(arr as usize)
}

/// `execve`/`execveat`: the supervisor plans the exec from a staged copy,
/// then the stub execs the shim with the caller's own vectors.
///
/// Vectors too large for the slot are staged as `argv[0]` alone with
/// [`layout::EXEC_TRUNCATED`] set, which is enough for an ordinary exec
/// since the shim receives the vectors from the kernel.
///
/// # Arguments
/// * `frame` - The handler's.
/// * `nr` - The `execve` or `execveat` number.
/// * `a` - The caller's arguments.
///
/// # Returns
/// The error of a refused or failed exec; a successful one does not return.
unsafe fn exec(frame: Frame, nr: isize, a: [usize; 6]) -> isize {
    let (path, argv, envp) = if nr == libc::SYS_execveat as isize {
        (1, 2, 3)
    } else {
        (0, 1, 2)
    };
    let slot = Slot::claim(frame);
    let mut room = Bump::new(slot);
    let mut from = Reader::new();
    let mut b = a;
    b[layout::EXEC_MASK_ARG] = room.take(16).unwrap_or(0);
    unsafe { (b[layout::EXEC_MASK_ARG] as *mut u64).write(frame.mask) };
    if a[path] != 0 {
        let dst = room.take(layout::PATH_AREA).unwrap_or(0);
        if let Err(e) = unsafe { from.copy_str(a[path], dst, layout::PATH_AREA) } {
            slot.release();
            return err(if e == Unstaged::Full {
                libc::ENAMETOOLONG
            } else {
                libc::EFAULT
            });
        }
        b[path] = dst;
    }
    let mark = room.cur;
    let full = unsafe {
        stage_vector(&mut room, &mut from, a[argv], false)
            .and_then(|v| stage_vector(&mut room, &mut from, a[envp], false).map(|e| (v, e)))
    };
    let staged = match full {
        Err(Unstaged::Full) => {
            room.cur = mark;
            b[layout::EXEC_MASK_ARG] |= layout::EXEC_TRUNCATED;
            unsafe { stage_vector(&mut room, &mut from, a[argv], true) }.map(|v| (v, 0))
        }
        staged => staged,
    };
    let (v, e) = match staged {
        Ok(staged) => staged,
        Err(e) => {
            slot.release();
            return err(if e == Unstaged::Full {
                libc::E2BIG
            } else {
                libc::EFAULT
            });
        }
    };
    b[argv] = v;
    b[envp] = e;
    let Some(mail) = slot.notify(nr, b) else {
        return unsafe { exec(frame, nr, a) };
    };
    slot.release();
    let checked = nr == libc::SYS_execveat as isize && a[4] & layout::AT_EXECVE_CHECK != 0;
    if mail < 0 || checked {
        return mail;
    }
    // The signals held back so far are handled here.  The child of a handler that forked goes on too,
    // and the answer was its parent's.  From here until the exec they wait once more, for the
    // program the trampoline starts, which gets the mask from the record.
    set_mask(frame.mask);
    set_mask(HELD_BACK);
    if FORKS.load(Ordering::Relaxed) != slot.forks {
        sys(libc::SYS_close as isize, [mail as usize, 0, 0, 0, 0, 0]);
        return unsafe { exec(frame, nr, a) };
    }
    let rc = sys(
        libc::SYS_execve as isize,
        [layout::SHIM_PATH.as_ptr() as usize, a[argv], a[envp], 0, 0, 0],
    );
    // No other call says so: a handler that ran meanwhile may have made some.
    tell(layout::HELLO_REFUSED);
    sys(libc::SYS_close as isize, [mail as usize, 0, 0, 0, 0, 0]);
    rc
}

/// Has the program make a syscall that waits under a signal mask itself, once the handler has
/// returned, from the allow gate and with `SIGSYS` out of the mask: a handler that runs
/// meanwhile has the mask, and a call of its own trapped with `SIGSYS` blocked would end the
/// process.
///
/// Made here, the wait would have the program's handlers run on what the alternate stack has
/// left.  The registers go to the program's stack instead, where [`arch::detour`] finds them.
///
/// # Arguments
/// * `uc` - The signal frame's `ucontext`.
/// * `a` - The arguments.
/// * `at` - Where the mask is among them.
unsafe fn wait(uc: *mut u8, a: [usize; 6], at: MaskAt) {
    const WORD: usize = core::mem::size_of::<usize>();
    let mut from = Reader::new();
    let (mask, size) = match at {
        MaskAt::Arg(i) => (a[i], a[i + 1]),
        MaskAt::Pair(i) => match unsafe { (from.word(a[i], 0), from.word(a[i], 1)) } {
            (Ok(mask), Ok(size)) => (mask, size),
            _ => (0, 0),
        },
    };
    let g = unsafe { uc.add(arch::UC_GREGS) } as *mut usize;
    let whole = KEEP + SIGSET_SIZE + 2 * WORD;
    let sp = unsafe { arch::stack(g) };
    let beside = if unsafe { Frame::of(uc) }.end != sp {
        sp
    } else {
        // The frame is on the stack the program goes on with.  Nothing takes the place below it
        // until it is left, as signals are held back.
        (&from as *const Reader as usize) - BELOW
    };
    let keep = (beside - RED_ZONE - whole) & !15;
    unsafe { arch::detour(g, keep) };
    // What the kernel would refuse, it is left to.
    if mask != 0 && size == SIGSET_SIZE && from.all_ok(mask, SIGSET_SIZE) {
        let copy = keep + KEEP;
        let pair = (copy + SIGSET_SIZE) as *mut usize;
        unsafe {
            let own = (mask as *const u64).read_unaligned() & !SIGSYS_BIT;
            (copy as *mut u64).write_unaligned(own);
            pair.write(copy);
            pair.add(1).write(size);
            g.add(arch::ARG_REGS[at.arg()]).write(match at {
                MaskAt::Arg(_) => copy,
                MaskAt::Pair(_) => pair as usize,
            });
        }
    }
}

/// `rt_sigprocmask`, applied to the mask the signal frame restores.
///
/// # Arguments
/// * `mask` - The saved mask in the frame.
/// * `a` - `how`, `set`, `oldset`, `sigsetsize`.
///
/// # Returns
/// 0, or `-EINVAL` or `-EFAULT` as the kernel would answer: programs that walk stacks ask it
/// whether an address can be read by a call with a `how` there is none of.
unsafe fn sigprocmask(mask: *mut u8, a: [usize; 6]) -> isize {
    let [how, set, old, size, ..] = a;
    if size != SIGSET_SIZE {
        return err(libc::EINVAL);
    }
    let mask = mask as *mut u64;
    let cur = unsafe { mask.read_unaligned() };
    if set != 0 {
        if !Reader::new().all_ok(set, SIGSET_SIZE) {
            return err(libc::EFAULT);
        }
        let s = unsafe { (set as *const u64).read_unaligned() };
        let new = match how as i32 {
            libc::SIG_BLOCK => cur | s,
            libc::SIG_UNBLOCK => cur & !s,
            libc::SIG_SETMASK => s,
            _ => return err(libc::EINVAL),
        };
        unsafe { mask.write_unaligned(new & !(UNBLOCKABLE | SIGSYS_BIT)) };
    }
    if old != 0 && !unsafe { give(&cur as *const u64 as usize, old, SIGSET_SIZE) } {
        return err(libc::EFAULT);
    }
    0
}

/// `rt_sigaction`, keeping `SIGSYS` out of every handler's mask and the
/// stub's handler in place for `SIGSYS`.
///
/// # Arguments
/// * `a` - `signum`, `act`, `oldact`, `sigsetsize`.
///
/// # Returns
/// The kernel's answer, or 0 for `SIGSYS`.
unsafe fn sigaction(a: [usize; 6]) -> isize {
    let [sig, act, old, size, ..] = a;
    if size != SIGSET_SIZE {
        return err(libc::EINVAL);
    }
    let whole = core::mem::size_of::<KernelAction>();
    if act != 0 && !Reader::new().all_ok(act, whole) {
        return err(libc::EFAULT);
    }
    if sig == SIGSYS {
        let chained = core::ptr::addr_of_mut!(CHAINED);
        let new = (act != 0).then(|| unsafe { (act as *const KernelAction).read_unaligned() });
        let was = unsafe { chained.read() };
        if let Some(new) = new {
            unsafe { chained.write(new) };
        }
        if old != 0 && !unsafe { give(&was as *const KernelAction as usize, old, whole) } {
            return err(libc::EFAULT);
        }
        return 0;
    }
    if act == 0 {
        return sys(libc::SYS_rt_sigaction as isize, a);
    }
    let mut own = unsafe { (act as *const KernelAction).read_unaligned() };
    own.set_mask(own.mask() & !SIGSYS_BIT);
    sys(
        libc::SYS_rt_sigaction as isize,
        [sig, &own as *const KernelAction as usize, old, size, 0, 0],
    )
}

/// Passes a `SIGSYS` that is not one of the filter's traps to the program's
/// own action: its handler, nothing for `SIG_IGN`, or death by the signal
/// for `SIG_DFL`.
///
/// # Arguments
/// * `sig` - The signal number.
/// * `si` - The kernel's `siginfo_t`.
/// * `uc` - The kernel's `ucontext_t`.
unsafe fn chain(sig: i32, si: *mut u8, uc: *mut u8) {
    let chained = core::ptr::addr_of_mut!(CHAINED);
    let act = unsafe { chained.read() };
    match act.handler {
        SIG_IGN => {}
        SIG_DFL => {
            let dfl = KernelAction {
                flags: SA_RESTORER,
                restorer: proot_stub_restore as *const () as usize,
                ..KernelAction::DEFAULT
            };
            sys(
                libc::SYS_rt_sigaction as isize,
                [SIGSYS, &dfl as *const KernelAction as usize, 0, SIGSET_SIZE, 0, 0],
            );
            let mask = unsafe { uc.add(arch::UC_SIGMASK) } as *mut u64;
            unsafe { mask.write_unaligned(mask.read_unaligned() & !SIGSYS_BIT) };
            let pid = sys(libc::SYS_getpid as isize, [0; 6]) as usize;
            let tid = sys(libc::SYS_gettid as isize, [0; 6]) as usize;
            sys(libc::SYS_tgkill as isize, [pid, tid, SIGSYS, 0, 0, 0]);
        }
        h => {
            // As the kernel would have it run.
            let mask = unsafe { (uc.add(arch::UC_SIGMASK) as *const u64).read_unaligned() };
            set_mask((mask | act.mask()) & !SIGSYS_BIT);
            if act.flags & libc::SA_RESETHAND as usize != 0 {
                unsafe { chained.write(KernelAction::DEFAULT) };
            }
            if act.flags & libc::SA_SIGINFO as usize != 0 {
                let f: unsafe extern "C" fn(i32, *mut u8, *mut u8) = unsafe { core::mem::transmute(h) };
                unsafe { f(sig, si, uc) };
            } else {
                let f: unsafe extern "C" fn(i32) = unsafe { core::mem::transmute(h) };
                unsafe { f(sig) };
            }
        }
    }
}
