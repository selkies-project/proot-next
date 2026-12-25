//! PRoot command-line front end (the subset proot-apps and users rely on).

pub mod bwrap;
pub mod host;
pub mod layout;

use crate::config::{Binding, Config, trim_slashes};
use crate::fs::canon::lexical_clean;
use crate::fs::translate::translate;
use host::Host;
use layout::failed;
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;

/// Why parsing stopped.
#[derive(Debug)]
pub enum CliError {
    /// Print `text` on stdout and exit with `code` (`--help`, `--version`).
    Exit { code: i32, text: String },
    /// A usage error with its message.
    Usage(String),
    /// A failure in bubblewrap's own words, prefix included, for an exit status of 1.
    Bwrap(String),
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
Usage:
  proot [option] ... [command]

Regular options:
  -r *path*, --rootfs=*path*    Use *path* as the new guest root file-system, default is /.
  -b *path*, --bind=*path*      Make the content of *path* accessible in the guest rootfs (host:guest).
  -w *path*, --cwd=*path*       Set the initial working directory to *path*.
  --kill-on-exit                Kill all processes on command exit (always on; accepted for compatibility).
  -v *value*, --verbose=*value* Set the level of debug information to *value*.
  -V, --version                 Print version, copyright, license and contact, then exit.
  -h, --help                    Print the version and the command-line usage, then exit.

Extension options:
  -k *string*, --kernel-release=*string*  Make current kernel appear as kernel release *string*.
  -0, --root-id                 Make current user appear as \"root\": ids read as 0, ownership changes succeed.
  -i *uid:gid*, --change-id=*uid:gid*  Make current user and group appear as *uid* and *gid*, as -0 does with 0:0.
  -l, --link2symlink            Accepted and ignored.

Alias options:
  -R *path*                     Alias: -r *path* + a couple of recommended -b.
  -S *path*                     Alias: -0 -r *path* + a couple of recommended -b.

Environment: PROOT_THREADS (default 4) and PROOT_SPIN_US (default 200) tune the supervisor pool;
PROOT_NO_PTRACE=1 forces the mode used where ptrace is filtered out; PROOT_USERNS=1 forces, and
PROOT_USERNS=0 rules out, the user namespace used where Yama's ptrace_scope is 2; where neither
works the guest-stub mode is the fallback (x86_64 and aarch64 hosts), which PROOT_GUEST_STUB=0
rules out and PROOT_GUEST_STUB=force takes anywhere.
";

/// Host paths bound into the guest by `-R` and `-S`, when they exist.
const RECOMMENDED_R: &[&str] = &[
    "/etc/host.conf",
    "/etc/hosts",
    "/etc/hosts.equiv",
    "/etc/mtab",
    "/etc/netgroup",
    "/etc/networks",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/dev/",
    "/sys/",
    "/proc/",
    "/tmp/",
    "/run/",
    "/var/run/dbus/system_bus_socket",
];
const RECOMMENDED_S: &[&str] = &[
    "/etc/host.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/dev/",
    "/sys/",
    "/proc/",
    "/tmp/",
    "/run/shm",
];

/// Parses PRoot-style arguments (without `argv[0]`).
///
/// Host-side paths (the root, the host side of a binding) are resolved
/// through `host` into host paths; the working directory and the command
/// stay guest paths.
///
/// # Arguments
/// * `args` - Command-line arguments.
/// * `host` - The process the command line is interpreted for.
///
/// # Returns
/// The configuration to launch.
///
/// # Errors
/// [`CliError::Exit`] after `--help`/`--version`, [`CliError::Usage`] otherwise.
pub fn parse(args: Vec<OsString>, host: &dyn Host) -> Result<Config, CliError> {
    let mut cfg = Config {
        root: host.host_path(b"/"),
        root_read_only: host.read_only(b"/"),
        ..Config::default()
    };
    let mut it = args.into_iter().peekable();
    let mut cwd_set = false;
    let mut missing = Vec::new();
    while let Some(a) = it.peek().cloned() {
        let s = a.as_bytes();
        if s.is_empty() || s[0] != b'-' || s == b"-" {
            break;
        }
        it.next();
        if s == b"--" {
            break;
        }
        // Split "--opt=value" and recognise "--opt value" / "-o value".
        let (opt, inline): (Vec<u8>, Option<Vec<u8>>) = match s.iter().position(|&c| c == b'=') {
            Some(i) if s.starts_with(b"--") => (s[..i].to_vec(), Some(s[i + 1..].to_vec())),
            _ => (s.to_vec(), None),
        };
        let value =
            |it: &mut std::iter::Peekable<std::vec::IntoIter<OsString>>| -> Result<Vec<u8>, CliError> {
                if let Some(v) = inline.clone() {
                    return Ok(v);
                }
                it.next().map(|v| v.as_bytes().to_vec()).ok_or_else(|| {
                    CliError::Usage(format!("missing value for {}", String::from_utf8_lossy(&opt)))
                })
            };
        match &opt[..] {
            b"-r" | b"--rootfs" => {
                let path = value(&mut it)?;
                cfg.root = host.host_path(&path);
                cfg.root_read_only = host.read_only(&path);
            }
            b"-R" | b"-S" => {
                let path = value(&mut it)?;
                cfg.root = host.host_path(&path);
                cfg.root_read_only = host.read_only(&path);
                let list = if opt == b"-R" {
                    RECOMMENDED_R
                } else {
                    RECOMMENDED_S
                };
                for p in list {
                    if host.exists(p.as_bytes()) {
                        cfg.bindings.push(bind(host, p.as_bytes(), None));
                    }
                }
                if let Some(home) = host.var(b"HOME").filter(|h| host.exists(h)) {
                    cfg.bindings.push(bind(host, &home, None));
                }
                if opt == b"-S" {
                    cfg.pretend((0, 0));
                }
            }
            b"-b" | b"--bind" | b"-m" | b"--mount" => {
                let v = value(&mut it)?;
                let (source, guest) = match v.iter().position(|&c| c == b':') {
                    Some(i) => (&v[..i], Some(&v[i + 1..])),
                    None => (&v[..], None),
                };
                if let Err(e) = host.is_dir(source) {
                    missing.push((cfg.bindings.len(), failed("proot: can't bind", source, e)));
                }
                cfg.bindings.push(bind(host, source, guest));
            }
            b"-w" | b"--cwd" | b"--pwd" => {
                cfg.cwd = value(&mut it)?;
                cwd_set = true;
            }
            b"--kill-on-exit" => cfg.kill_on_exit = true,
            b"-v" | b"--verbose" => {
                let v = value(&mut it)?;
                cfg.verbose = String::from_utf8_lossy(&v)
                    .parse()
                    .map_err(|_| CliError::Usage("bad verbosity".into()))?;
            }
            b"-k" | b"--kernel-release" => cfg.kernel_release = Some(value(&mut it)?),
            b"-0" | b"--root-id" => cfg.pretend((0, 0)),
            b"-i" | b"--change-id" => {
                let v = value(&mut it)?;
                let ids = parse_ids(&v).ok_or_else(|| {
                    CliError::Usage(format!(
                        "{} takes uid:gid, not {}",
                        String::from_utf8_lossy(&opt),
                        String::from_utf8_lossy(&v)
                    ))
                })?;
                cfg.pretend(ids);
            }
            b"-l" | b"--link2symlink" | b"-n" | b"--netcoop" | b"-p" | b"--port" | b"--mixed-mode" => {
                if matches!(&opt[..], b"-p" | b"--port" | b"--mixed-mode") {
                    value(&mut it)?;
                }
                eprintln!(
                    "proot: option {} is accepted but not implemented yet",
                    String::from_utf8_lossy(&opt)
                );
            }
            b"-q" | b"--qemu" => return Err(CliError::Usage("qemu support is not implemented".into())),
            b"-V" | b"--version" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!(
                        "proot-next {VERSION}\nA Rust reimplementation of PRoot (seccomp user notification + ptrace).\n"
                    ),
                });
            }
            b"-h" | b"--help" | b"--usage" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!("proot-next {VERSION}\n\n{USAGE}"),
                });
            }
            _ => {
                return Err(CliError::Usage(format!(
                    "unknown option {}",
                    String::from_utf8_lossy(&opt)
                )));
            }
        }
    }
    pass_over_missing(&mut cfg, missing, host);
    cfg.command = it
        .map(|a| CString::new(a.as_bytes()).unwrap_or_default())
        .collect();
    if cfg.command.is_empty() {
        let shell = host.var(b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec());
        cfg.command = vec![CString::new(shell).unwrap_or_default()];
    }
    if !cwd_set {
        // PRoot: the initial cwd is the host cwd, as a guest path, when it is visible there.
        cfg.cwd = host.cwd();
        cfg.cwd_default = true;
    }
    Ok(cfg)
}

/// Warns of the bindings whose host side does not exist, as PRoot does, and drops those that
/// would hide something of the rootfs.  The others stay: what they name may appear later, and
/// is found at the first lookup that sees it.
///
/// # Arguments
/// * `cfg` - The launch.
/// * `missing` - Position in its bindings of each, and the warning.
/// * `host` - The process the command line is interpreted for.
fn pass_over_missing(cfg: &mut Config, missing: Vec<(usize, String)>, host: &dyn Host) {
    if missing.is_empty() {
        return;
    }
    let mut without = Config {
        root: cfg.root.clone(),
        root_read_only: cfg.root_read_only,
        bindings: cfg.bindings.clone(),
        ..Config::default()
    };
    for (i, _) in missing.iter().rev() {
        without.bindings.remove(*i);
    }
    host.carry(&mut without);
    let view = crate::fs::Fs::new(&without);
    for (i, warning) in missing.into_iter().rev() {
        let guest = &cfg.bindings[i].guest;
        let there = translate(&view, std::process::id(), libc::AT_FDCWD, guest, false)
            .is_ok_and(|r| r.mode_nofollow().is_ok());
        if there {
            cfg.bindings.remove(i);
        }
        if std::env::var_os("PROOT_IGNORE_MISSING_BINDINGS").is_none() {
            cfg.warnings.insert(0, warning);
        }
    }
}

/// A binding of `path`, as `host` names it, at `guest` (the same path by default).  A relative
/// guest path starts at the working directory, and a `!` after it, which has PRoot not follow
/// a symlink there, is no part of the name: a binding never follows one here.
fn bind(host: &dyn Host, path: &[u8], guest: Option<&[u8]>) -> Binding {
    let path = trim_slashes(path.to_vec());
    let guest = guest.map_or(&path[..], |g| g.strip_suffix(b"!").unwrap_or(g));
    let guest = match guest.first() {
        Some(b'/') => guest.to_vec(),
        _ => lexical_clean(&[&host.cwd()[..], b"/", guest].concat()),
    };
    Binding {
        read_only: host.read_only(&path),
        host: trim_slashes(host.host_path(&path)),
        guest: trim_slashes(guest),
    }
}

/// The ids of `-i`, `uid:gid`; the highest stands for none in the calls that set them.
fn parse_ids(v: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(v).ok()?;
    let (uid, gid) = text.split_once(':')?;
    let id = |v: &str| v.parse().ok().filter(|&n: &u32| n != u32::MAX);
    Some((id(uid)?, id(gid)?))
}
