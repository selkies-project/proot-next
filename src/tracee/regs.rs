//! Architecture view of a tracee's registers at a syscall-entry stop.
//!
//! Two hosts are supported: x86_64 (also serving i386 tracees) and aarch64.
//! Both expose the same [`Regs`] API; the differences are confined to the
//! `arch` module selected at compile time.

use crate::abi::Abi;
use crate::sys::{RED_ZONE_SIZE, Result};

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::super::ptrace;
    use crate::abi::Abi;
    use crate::sys::Result;

    pub type Raw = libc::user_regs_struct;

    pub fn fetch(pid: i32) -> Result<Raw> {
        ptrace::getregs(pid)
    }

    pub fn store(pid: i32, cur: &Raw, _orig: &Raw) -> Result<()> {
        ptrace::setregs(pid, cur)
    }

    /// `0x23` is the 32-bit compat code segment, `0x33` the 64-bit one.
    pub fn abi(r: &Raw) -> Abi {
        if r.cs == 0x23 { Abi::I386 } else { Abi::X86_64 }
    }

    pub fn sysnum(r: &Raw) -> i64 {
        r.orig_rax as i64
    }

    pub fn set_sysnum(r: &mut Raw, nr: i64) {
        r.orig_rax = nr as u64;
    }

    /// The result a skipped syscall returns: `rax`, `eax` for i386.
    pub fn set_ret(r: &mut Raw, v: i64) {
        r.rax = v as u64;
    }

    pub fn arg(r: &Raw, i: usize) -> u64 {
        match abi(r) {
            Abi::I386 => {
                (match i {
                    0 => r.rbx,
                    1 => r.rcx,
                    2 => r.rdx,
                    3 => r.rsi,
                    4 => r.rdi,
                    _ => r.rbp,
                }) & 0xffff_ffff
            }
            _ => match i {
                0 => r.rdi,
                1 => r.rsi,
                2 => r.rdx,
                3 => r.r10,
                4 => r.r8,
                _ => r.r9,
            },
        }
    }

    pub fn set_arg(r: &mut Raw, i: usize, v: u64) {
        match abi(r) {
            Abi::I386 => {
                let v = v & 0xffff_ffff;
                match i {
                    0 => r.rbx = v,
                    1 => r.rcx = v,
                    2 => r.rdx = v,
                    3 => r.rsi = v,
                    4 => r.rdi = v,
                    _ => r.rbp = v,
                }
            }
            _ => match i {
                0 => r.rdi = v,
                1 => r.rsi = v,
                2 => r.rdx = v,
                3 => r.r10 = v,
                4 => r.r8 = v,
                _ => r.r9 = v,
            },
        }
    }

    /// The result register at the return of a syscall.
    pub fn ret(r: &Raw) -> i64 {
        match abi(r) {
            Abi::I386 => r.rax as i32 as i64,
            _ => r.rax as i64,
        }
    }

    /// Puts a thread stopped at a syscall's return back on the instruction that made it, `syscall`
    /// or `int $0x80`, for syscall `nr`: a `sysenter` returns past an `int $0x80` too, by which
    /// the kernel restarts it.
    pub fn repeat(r: &mut Raw, nr: i64) {
        r.rip = r.rip.wrapping_sub(2);
        returned(r, nr);
    }

    /// Makes registers saved at a syscall's entry those of its return with `v`.
    pub fn returned(r: &mut Raw, v: i64) {
        r.rax = v as u64;
        r.orig_rax = u64::MAX;
    }

    pub fn sp(r: &Raw) -> u64 {
        r.rsp
    }

    pub fn ip(r: &Raw) -> u64 {
        r.rip
    }

    pub fn same(a: &Raw, b: &Raw) -> bool {
        let n = std::mem::size_of::<Raw>();
        unsafe {
            std::slice::from_raw_parts(a as *const _ as *const u8, n)
                == std::slice::from_raw_parts(b as *const _ as *const u8, n)
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::super::ptrace;
    use crate::abi::Abi;
    use crate::sys::Result;

    /// `struct user_pt_regs` for a 64-bit tracee, or the 18-word `struct
    /// user_regs` (r0..r15, cpsr, orig_r0) the kernel reports for a 32-bit one.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq)]
    pub struct Raw {
        pub regs: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
        /// The tracee is AArch32: `regs[0..18]` hold the 32-bit view instead.
        pub compat: bool,
        /// Syscall number override, written through `NT_ARM_SYSTEM_CALL` on store.
        pub sysnum_override: Option<i32>,
    }

    const NT_PRSTATUS: u32 = 1;
    const NT_ARM_SYSTEM_CALL: u32 = 0x404;
    const REGS64_LEN: usize = 34 * 8;
    const REGS32_LEN: usize = 18 * 4;

    pub fn fetch(pid: i32) -> Result<Raw> {
        let mut r = Raw {
            regs: [0; 31],
            sp: 0,
            pc: 0,
            pstate: 0,
            compat: false,
            sysnum_override: None,
        };
        let mut buf = [0u8; REGS64_LEN];
        let n = ptrace::getregset(pid, NT_PRSTATUS, buf.as_mut_ptr(), REGS64_LEN)?;
        if n == REGS32_LEN {
            r.compat = true;
            for (i, w) in buf[..REGS32_LEN].as_chunks::<4>().0.iter().enumerate() {
                r.regs[i] = u32::from_ne_bytes(*w) as u64;
            }
            r.sp = r.regs[13];
            r.pc = r.regs[15];
            r.pstate = r.regs[16];
        } else {
            for (i, w) in buf[..31 * 8].as_chunks::<8>().0.iter().enumerate() {
                r.regs[i] = u64::from_ne_bytes(*w);
            }
            r.sp = u64::from_ne_bytes(buf[248..256].try_into().unwrap());
            r.pc = u64::from_ne_bytes(buf[256..264].try_into().unwrap());
            r.pstate = u64::from_ne_bytes(buf[264..272].try_into().unwrap());
        }
        Ok(r)
    }

    pub fn store(pid: i32, cur: &Raw, orig: &Raw) -> Result<()> {
        if let Some(nr) = cur.sysnum_override {
            let mut v = nr;
            ptrace::setregset(pid, NT_ARM_SYSTEM_CALL, &mut v as *mut i32 as *mut u8, 4)?;
        }
        if cur.regs != orig.regs || cur.sp != orig.sp || cur.pc != orig.pc {
            if cur.compat {
                let mut buf = [0u8; REGS32_LEN];
                for i in 0..18 {
                    buf[i * 4..i * 4 + 4].copy_from_slice(&(cur.regs[i] as u32).to_ne_bytes());
                }
                ptrace::setregset(pid, NT_PRSTATUS, buf.as_mut_ptr(), REGS32_LEN)?;
            } else {
                let mut buf = [0u8; REGS64_LEN];
                for i in 0..31 {
                    buf[i * 8..i * 8 + 8].copy_from_slice(&cur.regs[i].to_ne_bytes());
                }
                buf[248..256].copy_from_slice(&cur.sp.to_ne_bytes());
                buf[256..264].copy_from_slice(&cur.pc.to_ne_bytes());
                buf[264..272].copy_from_slice(&cur.pstate.to_ne_bytes());
                ptrace::setregset(pid, NT_PRSTATUS, buf.as_mut_ptr(), REGS64_LEN)?;
            }
        }
        Ok(())
    }

    pub fn abi(r: &Raw) -> Abi {
        if r.compat { Abi::Arm } else { Abi::Aarch64 }
    }

    /// The syscall number lives in x8 (AArch64) or r7 (AArch32) at entry.
    pub fn sysnum(r: &Raw) -> i64 {
        if let Some(n) = r.sysnum_override {
            return n as i64;
        }
        if r.compat {
            r.regs[7] as i64
        } else {
            r.regs[8] as i64
        }
    }

    pub fn set_sysnum(r: &mut Raw, nr: i64) {
        r.sysnum_override = Some(nr as i32);
    }

    /// The result a skipped syscall returns: `x0`, `r0` for a compat tracee.
    pub fn set_ret(r: &mut Raw, v: i64) {
        r.regs[0] = if r.compat {
            v as u64 & 0xffff_ffff
        } else {
            v as u64
        };
    }

    /// Arguments are x0..x5 or r0..r5 on both ABIs.
    pub fn arg(r: &Raw, i: usize) -> u64 {
        let v = r.regs[i.min(5)];
        if r.compat { v & 0xffff_ffff } else { v }
    }

    pub fn set_arg(r: &mut Raw, i: usize, v: u64) {
        r.regs[i.min(5)] = if r.compat { v & 0xffff_ffff } else { v };
        if r.compat && i == 0 {
            // orig_r0 is what the kernel re-reads for a restarted syscall.
            r.regs[17] = v & 0xffff_ffff;
        }
    }

    /// The result register at the return of a syscall.
    pub fn ret(r: &Raw) -> i64 {
        if r.compat {
            r.regs[0] as i32 as i64
        } else {
            r.regs[0] as i64
        }
    }

    /// Puts a thread stopped at a syscall's return back on the instruction that made it; the
    /// number is still in its register.
    pub fn repeat(r: &mut Raw, _nr: i64) {
        const THUMB: u64 = 1 << 5;
        let len = if r.compat && r.pstate & THUMB != 0 { 2 } else { 4 };
        r.pc = r.pc.wrapping_sub(len);
        if r.compat {
            r.regs[15] = r.pc;
        }
        r.sysnum_override = None;
    }

    /// Makes registers saved at a syscall's entry those of its return with `v`.
    pub fn returned(r: &mut Raw, v: i64) {
        set_ret(r, v);
        r.sysnum_override = None;
    }

    pub fn sp(r: &Raw) -> u64 {
        r.sp
    }

    pub fn ip(r: &Raw) -> u64 {
        r.pc
    }

    pub fn same(a: &Raw, b: &Raw) -> bool {
        a == b
    }
}

/// The address argument of a syscall the supervisor replaced at its entry, and where it was made.
#[derive(Clone, Copy)]
pub struct Moved {
    nr: i64,
    ip: u64,
    guest: [u64; 2],
    placed: [u64; 2],
}

/// Registers of a tracee stopped at syscall entry, with pending edits.
#[derive(Clone)]
pub struct Regs {
    pid: i32,
    orig: arch::Raw,
    cur: arch::Raw,
    /// Bytes already handed out below the red zone by [`Regs::alloc_stack`].
    scratch_used: u64,
}

impl Regs {
    /// Fetches the registers of `pid`.
    pub fn fetch(pid: i32) -> Result<Regs> {
        let r = arch::fetch(pid)?;
        Ok(Regs {
            pid,
            orig: r,
            cur: r,
            scratch_used: 0,
        })
    }

    /// Thread id these registers belong to.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// ABI the tracee made this syscall through.
    pub fn abi(&self) -> Abi {
        arch::abi(&self.cur)
    }

    /// Whether a 64-bit program enters this syscall by the 32-bit ABI, through `int 0x80`.  Its
    /// arguments are cut to 32 bits, so they cannot name what is written on its stack.
    pub fn crosses_abi(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            self.abi() == Abi::X86_64
                && super::ptrace::syscall_arch(self.pid)
                    .is_ok_and(|arch| arch != crate::sys::AUDIT_ARCH_X86_64)
        }
        #[cfg(not(target_arch = "x86_64"))]
        false
    }

    /// Whether the thread, stopped for a signal, was in a wait without a timeout that the signal
    /// ended with `EINTR`, which the kernel never restarts by itself.
    ///
    /// Always false on aarch64, where the result has replaced the first argument.
    pub fn wait_ended(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            let forever = |i: usize| (self.arg(i) as i32) < 0;
            let none = |i: usize| self.arg(i) == 0;
            let waits = match (self.abi(), self.sysnum()) {
                // epoll_wait, epoll_pwait
                (Abi::X86_64, 232 | 281) | (Abi::I386, 256 | 319) => forever(3),
                // epoll_pwait2
                (_, 441) => none(3),
                // rt_sigtimedwait, and with 64-bit times
                (Abi::X86_64, 128) | (Abi::I386, 177 | 421) => none(2),
                // semop
                (Abi::X86_64, 65) => true,
                // semtimedop, and with 64-bit times
                (Abi::X86_64, 220) | (Abi::I386, 420) => none(3),
                // ipc: semop and semtimedop
                (Abi::I386, 117) => match self.arg(0) {
                    1 => true,
                    4 => none(4),
                    _ => false,
                },
                _ => false,
            };
            waits && self.result() == Err(libc::EINTR)
        }
        #[cfg(not(target_arch = "x86_64"))]
        false
    }

    /// Whether the thread, stopped for a signal, leaves a syscall that is made again after it only
    /// if no handler runs, or one with `SA_RESTART` (`ERESTARTSYS`).
    ///
    /// Always false on aarch64, where the kernel shows no tracer which kind of restart it plans.
    pub fn restarts_if_asked(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            self.sysnum() >= 0 && arch::ret(&self.cur) == -512
        }
        #[cfg(not(target_arch = "x86_64"))]
        false
    }

    /// The syscall the thread is in, as a notification has it.
    pub fn call(&self) -> crate::procs::Call {
        (self.sysnum(), std::array::from_fn(|i| self.arg(i)))
    }

    /// Has the syscall of [`Regs::restarts_if_asked`] made again whatever handler runs
    /// (`ERESTARTNOINTR`).
    pub fn restart_always(&mut self) {
        arch::set_ret(&mut self.cur, -513);
    }

    /// Has the thread make the call of [`Regs::wait_ended`] again.
    pub fn wait_again(&mut self) {
        let nr = self.sysnum();
        arch::repeat(&mut self.cur, nr);
    }

    /// Syscall number being entered, in the tracee's own ABI numbering.
    pub fn sysnum(&self) -> i64 {
        arch::sysnum(&self.cur)
    }

    /// Skips the syscall and makes it fail with `errno`: a tracer that sets the
    /// number to `-1` at the entry or seccomp stop has the tracee see whatever
    /// it put in the result register (seccomp(2), `SECCOMP_RET_TRACE`), which
    /// is `ENOSYS` left alone.
    pub fn fail(&mut self, errno: i32) {
        self.skip(-i64::from(errno));
    }

    /// Skips the syscall as [`Regs::fail`] does, with the result `value`.
    pub fn skip(&mut self, value: i64) {
        arch::set_sysnum(&mut self.cur, -1);
        arch::set_ret(&mut self.cur, value);
    }

    /// Syscall argument `i` (0..6), in the register order of the tracee's ABI.
    pub fn arg(&self, i: usize) -> u64 {
        arch::arg(&self.cur, i)
    }

    /// Sets syscall argument `i` (0..6) in the register the tracee's ABI uses.
    pub fn set_arg(&mut self, i: usize, v: u64) {
        arch::set_arg(&mut self.cur, i, v);
    }

    /// Has the thread map `len` bytes of private memory in place of the syscall it is entering.
    pub fn map_instead(&mut self, len: usize) {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let args = [
            0,
            len as u64,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            flags as u64,
            u64::MAX,
            0,
        ];
        let nr = self.abi().mmap_nr();
        arch::set_sysnum(&mut self.cur, nr);
        for (i, v) in args.into_iter().enumerate() {
            arch::set_arg(&mut self.cur, i, v);
        }
    }

    /// Has the thread wait a moment in place of the syscall it is entering.
    pub fn pause_instead(&mut self) {
        let (nr, args) = self.abi().pause();
        arch::set_sysnum(&mut self.cur, nr);
        for (i, v) in args.into_iter().enumerate() {
            arch::set_arg(&mut self.cur, i, v);
        }
    }

    /// The result of the syscall the thread is returning from.
    ///
    /// # Errors
    /// The errno it failed with.
    pub fn result(&self) -> Result<u64> {
        match arch::ret(&self.cur) {
            e @ -4095..0 => Err(-e as i32),
            _ if self.abi().ptr_size() == 4 => Ok(arch::ret(&self.cur) as u32 as u64),
            v => Ok(v as u64),
        }
    }

    /// Has the thread, stopped at the return of a syscall made in place of the one it was
    /// entering with `entry`, make that one from the start.
    pub fn make_again(&mut self, entry: &Regs) {
        self.cur = entry.cur;
        arch::repeat(&mut self.cur, entry.sysnum());
    }

    /// Has the thread, stopped as for [`Regs::make_again`], see that syscall fail with `errno`.
    pub fn fail_instead(&mut self, entry: &Regs, errno: i32) {
        self.cur = entry.cur;
        arch::returned(&mut self.cur, -i64::from(errno));
    }

    /// Current stack pointer.
    pub fn sp(&self) -> u64 {
        arch::sp(&self.cur)
    }

    /// Current instruction pointer.
    pub fn ip(&self) -> u64 {
        arch::ip(&self.cur)
    }

    /// Reserves `size` bytes of scratch space below the tracee's stack pointer.
    ///
    /// The stack pointer itself is left untouched: we take no exit stop that
    /// could restore it, and the memory below `sp` minus the red zone is
    /// unused while the thread sits in the syscall instruction.  (aarch64 has
    /// no red zone; skipping one is harmless.)  Successive reservations stack
    /// downwards.  For `execve` the kernel discards the whole stack anyway.
    ///
    /// # Arguments
    /// * `size` - Bytes to reserve; the result is 16-byte aligned.
    ///
    /// # Returns
    /// The address of the reserved block in the tracee.
    pub fn alloc_stack(&mut self, size: u64) -> u64 {
        let sp = self.sp();
        let base = sp.saturating_sub(RED_ZONE_SIZE + self.scratch_used);
        let addr = base.saturating_sub(size) & !0xf;
        self.scratch_used = sp - addr;
        addr
    }

    /// What [`Regs::restore`] undoes of the edits: the second and third argument, an address and
    /// its length, where the syscall still runs.
    pub fn moved(&self) -> Option<Moved> {
        let args = |r: &arch::Raw| [arch::arg(r, 1), arch::arg(r, 2)];
        let (guest, placed) = (args(&self.orig), args(&self.cur));
        (guest != placed && self.sysnum() >= 0).then(|| Moved {
            nr: self.sysnum(),
            ip: self.ip(),
            guest,
            placed,
        })
    }

    /// Gives the guest its own arguments back at the stop for a signal that interrupted the
    /// syscall they were replaced in.  Its handler's frame goes over the scratch space they
    /// point to, so a restart has to come through the entry stop again with the guest's.
    /// Elsewhere, where the registers are not that syscall's any more, nothing changes.
    pub fn restore(&mut self, moved: &Moved) {
        // A restart is prepared with the instruction pointer back on the syscall on aarch64.
        let back = moved.ip.wrapping_sub(self.ip());
        if self.sysnum() == moved.nr
            && matches!(back, 0 | 2 | 4)
            && [self.arg(1), self.arg(2)] == moved.placed
        {
            self.set_arg(1, moved.guest[0]);
            self.set_arg(2, moved.guest[1]);
        }
    }

    /// Writes the modified registers back if anything changed.
    pub fn commit(&self) -> Result<()> {
        if arch::same(&self.cur, &self.orig) {
            return Ok(());
        }
        arch::store(self.pid, &self.cur, &self.orig)
    }
}
