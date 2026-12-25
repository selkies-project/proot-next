//! PRoot reimplemented in Rust.
//!
//! The program runs a command inside a guest root filesystem without any
//! privilege.  Path-taking syscalls are routed through seccomp user
//! notification and answered by a small pool of supervisor threads; only the
//! syscalls that must change the tracee's own state in place (`execve`,
//! `chdir`, unix socket `bind`/`connect`) take a ptrace stop.  Everything else
//! runs untraced at native speed.  Where ptrace is filtered out, those few
//! syscalls are served through notifications too, with in-place rewrites
//! (`syscall::direct`).
//!
//! The binary behaves like bubblewrap when invoked through a name ending in
//! `bwrap`, busybox style, so a symlink is enough to make it a drop-in.
//!
//! The library holds the whole program; the `proot` binary only parses its
//! command line and launches.  Its public surface is what the binary and the
//! benchmarks under `benches/` call: the command-line front ends and the
//! launcher, and the guest filesystem view, the configuration and the
//! syscall ABIs whose per-call work the benchmarks time.

pub mod abi;
mod access;
pub mod cli;
pub mod config;
mod exec;
pub mod fs;
mod guest_stub;
pub mod launch;
mod procs;
mod scratch;
mod seccomp;
mod signals;
mod state;
mod sys;
mod syscall;
mod tracee;
mod tracer;

use sys::note;
