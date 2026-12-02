//! bubblewrap-compatible front end, selected when `argv[0]` ends in `bwrap`.
//!
//! bubblewrap describes a container as an ordered list of operations: bind
//! mounts, directories, symlinks, generated files, environment edits, and
//! namespace or capability changes.  Without namespaces the description is
//! materialized instead: a fresh private root directory receives every
//! `--dir`, `--symlink`, `--tmpfs` and data-file entry, each bind becomes a
//! [`Binding`] (read-only ones flagged), and the options that only make sense
//! with namespaces are accepted and ignored.  The result is an ordinary
//! [`Config`] that the launcher runs like any PRoot invocation.
//!
//! Known no-ops: every `--unshare-*`, `--share-net`, `--disable-userns`,
//! `--assert-userns-disabled`, `--userns*`, `--pidns`, `--uid`, `--gid`,
//! `--cap-add`, `--cap-drop`, `--as-pid-1`, `--lock-file`, `--sync-fd`,
//! `--block-fd`, `--userns-block-fd`, `--exec-label`, `--file-label`,
//! `--mqueue` (created as a plain directory), `--size`, `--level-prefix`,
//! `--not-a-security-boundary`.  `--hostname` is recorded for a future
//! `uname` handler.  Overlay options are refused.

use super::CliError;
use super::host::Host;
use crate::config::{Binding, Config, trim_slashes};
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Version string pressure-vessel and flatpak parse from `bwrap --version`.
pub const BWRAP_VERSION: &str = "bubblewrap 0.9.0 (proot-next)";

const FLAGS: &[&str] = &[
    "--unshare-all",
    "--share-net",
    "--unshare-user",
    "--unshare-user-try",
    "--unshare-ipc",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-uts",
    "--unshare-cgroup",
    "--unshare-cgroup-try",
    "--disable-userns",
    "--assert-userns-disabled",
    "--clearenv",
    "--new-session",
    "--die-with-parent",
    "--as-pid-1",
    "--level-prefix",
    "--not-a-security-boundary",
    "--help",
    "--version",
];
const ONE_ARG: &[&str] = &[
    "--args",
    "--argv0",
    "--userns",
    "--userns2",
    "--pidns",
    "--uid",
    "--gid",
    "--hostname",
    "--chdir",
    "--unsetenv",
    "--lock-file",
    "--sync-fd",
    "--remount-ro",
    "--exec-label",
    "--file-label",
    "--proc",
    "--dev",
    "--tmpfs",
    "--mqueue",
    "--dir",
    "--seccomp",
    "--add-seccomp-fd",
    "--block-fd",
    "--userns-block-fd",
    "--info-fd",
    "--json-status-fd",
    "--cap-add",
    "--cap-drop",
    "--perms",
    "--size",
    "--tmp-overlay",
    "--ro-overlay",
    "--overlay-src",
];
const TWO_ARGS: &[&str] = &[
    "--setenv",
    "--bind",
    "--bind-try",
    "--dev-bind",
    "--dev-bind-try",
    "--ro-bind",
    "--ro-bind-try",
    "--bind-fd",
    "--ro-bind-fd",
    "--file",
    "--bind-data",
    "--ro-bind-data",
    "--symlink",
    "--chmod",
];
const THREE_ARGS: &[&str] = &["--overlay"];

/// One parsed operation: the option, its arguments, and the `--perms` mode
/// that applied to it (only for options that create an entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub option: String,
    pub args: Vec<Vec<u8>>,
    pub perms: Option<u32>,
}

/// Parses bubblewrap-style arguments (without `argv[0]`) into a launchable config.
///
/// # Arguments
/// * `args` - Command-line arguments as bubblewrap would receive them.
/// * `host` - The process the command line is interpreted for: bind sources
///   are its paths, descriptors are its descriptors, the environment is its.
///
/// # Returns
/// A [`Config`] whose root is a freshly materialized directory.
///
/// # Errors
/// [`CliError::Exit`] after `--help`/`--version`, [`CliError::Usage`] for
/// unknown options, missing arguments, unreadable descriptors or overlays.
pub fn parse(args: Vec<OsString>, host: &dyn Host) -> Result<Config, CliError> {
    let (ops, command) = parse_ops(args.into_iter().map(|a| a.into_vec()).collect(), host)?;
    for op in &ops {
        match op.option.as_str() {
            "--help" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!(
                        "{BWRAP_VERSION}\n\nusage: bwrap [OPTIONS...] [--] COMMAND [ARGS...]\n\nbubblewrap-compatible front end of proot-next: binds and generated entries are\nmaterialized in a private root and the command runs under ptrace/seccomp\ntranslation instead of namespaces.\n"
                    ),
                });
            }
            "--version" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!("{BWRAP_VERSION}\n"),
                });
            }
            _ => {}
        }
    }
    if command.is_empty() {
        return Err(CliError::Usage("bwrap: COMMAND is required".into()));
    }
    let root = make_root()?;
    let root_bytes = root.as_os_str().as_bytes().to_vec();
    let mut cfg = Config {
        root: root_bytes.clone(),
        cleanup_dirs: vec![root_bytes],
        cwd: b"/".to_vec(),
        ..Config::default()
    };
    let mut env: BTreeMap<Vec<u8>, Vec<u8>> = host.vars().into_iter().collect();
    let mut argv0: Option<Vec<u8>> = None;
    if let Err(e) = apply_ops(&ops, &root, &mut cfg, &mut env, &mut argv0, host) {
        let _ = fs::remove_dir_all(&root);
        return Err(e);
    }
    if !ops.iter().any(|op| op.option == "--chdir") {
        // bubblewrap stays in the caller's working directory where the
        // sandbox has it (see [`start_dir`]).
        cfg.cwd = host.cwd();
        cfg.cwd_default = true;
    }
    cfg.env = Some(
        env.into_iter()
            .map(|(mut k, v)| {
                k.push(b'=');
                k.extend_from_slice(&v);
                CString::new(k).unwrap_or_default()
            })
            .collect(),
    );
    cfg.command = command
        .into_iter()
        .map(|a| CString::new(a).unwrap_or_default())
        .collect();
    cfg.argv0 = argv0.map(|a| CString::new(a).unwrap_or_default());
    cfg.bwrap_mode = true;
    Ok(cfg)
}

/// The directory a launch starts the command in, given which guest paths
/// are directories of its view: `config.cwd` where the view has it, and in
/// bwrap mode without `--chdir`, then `$HOME` of the command's environment, as
/// bubblewrap goes on to.  `None` leaves the command at `/`.
///
/// # Arguments
/// * `config` - The launch, its `cwd` a guest path.
/// * `is_dir` - Whether a guest path is a directory of the view.
pub fn start_dir(config: &Config, is_dir: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    if is_dir(&config.cwd) {
        return Some(config.cwd.clone());
    }
    if !(config.bwrap_mode && config.cwd_default) {
        return None;
    }
    let home = config.env.as_deref().and_then(|env| var(env, b"HOME"))?;
    is_dir(&home).then_some(home)
}

/// `env` with `PWD` naming `dir`, as bubblewrap exports it once it has entered
/// the directory the command starts in; a program reads its working directory
/// from it, as Proton's protonfixes does to find the game's library.
pub fn with_pwd(env: &[CString], dir: &[u8]) -> Vec<CString> {
    let mut pwd = b"PWD=".to_vec();
    pwd.extend_from_slice(dir);
    env.iter()
        .filter(|e| !e.as_bytes().starts_with(b"PWD="))
        .cloned()
        .chain(CString::new(pwd).ok())
        .collect()
}

/// The value of `name` in an environment of `NAME=value` entries.
fn var(env: &[CString], name: &[u8]) -> Option<Vec<u8>> {
    env.iter().find_map(|e| {
        let e = e.as_bytes();
        (e.len() > name.len() && e.starts_with(name) && e[name.len()] == b'=')
            .then(|| e[name.len() + 1..].to_vec())
    })
}

/// The most arguments a command line takes, `--args` included, as bubblewrap's `MAX_ARGS`.
const MAX_ARGS: usize = 9000;

/// Splits the command line into operations and the command.
///
/// `--args FD` is spliced in place as bubblewrap does, and `--perms` is
/// attached to the next entry-creating option.
///
/// # Arguments
/// * `args` - Raw argument bytes, `argv[0]` excluded.
/// * `host` - The process whose descriptor `--args` names.
///
/// # Returns
/// The operations in order and the command (possibly empty).
///
/// # Errors
/// [`CliError::Usage`] on an unknown option or a missing argument.
pub fn parse_ops(mut args: Vec<Vec<u8>>, host: &dyn Host) -> Result<(Vec<Op>, Vec<Vec<u8>>), CliError> {
    let mut ops = Vec::new();
    let mut perms: Option<u32> = None;
    let mut i = 0;
    // Arguments taken in all, spliced ones included, held to bubblewrap's own bound, which
    // also ends an `--args` whose arguments name its own descriptor again.
    let mut parsed = args.len();
    while i < args.len() {
        let arg = args[i].clone();
        if arg == b"--" {
            i += 1;
            break;
        }
        if !arg.starts_with(b"--") {
            break;
        }
        let name = String::from_utf8_lossy(&arg).into_owned();
        if name == "--args" {
            let fd = parse_fd(args.get(i + 1).map(|v| v.as_slice()), "--args")?;
            let data = host
                .read_fd(fd)
                .map_err(|e| CliError::Usage(format!("--args: cannot read fd {fd}: {e}")))?;
            let spliced: Vec<Vec<u8>> = data
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
            parsed += spliced.len();
            if parsed > MAX_ARGS {
                return Err(CliError::Usage(format!(
                    "bwrap: Exceeded maximum number of arguments {MAX_ARGS}"
                )));
            }
            args.splice(i..i + 2, spliced);
            continue;
        }
        let count = if FLAGS.contains(&name.as_str()) {
            0
        } else if ONE_ARG.contains(&name.as_str()) {
            1
        } else if TWO_ARGS.contains(&name.as_str()) {
            2
        } else if THREE_ARGS.contains(&name.as_str()) {
            3
        } else {
            return Err(CliError::Usage(format!("bwrap: Unknown option {name}")));
        };
        if i + count >= args.len() {
            return Err(CliError::Usage(format!(
                "bwrap: {name} takes {count} argument(s)"
            )));
        }
        let values: Vec<Vec<u8>> = args[i + 1..i + 1 + count].to_vec();
        i += 1 + count;
        if name == "--perms" {
            let s = String::from_utf8_lossy(&values[0]).into_owned();
            perms = Some(
                u32::from_str_radix(&s, 8).map_err(|_| CliError::Usage(format!("bwrap: bad --perms {s}")))?,
            );
            continue;
        }
        let creates = matches!(
            name.as_str(),
            "--dir" | "--tmpfs" | "--symlink" | "--file" | "--bind-data" | "--ro-bind-data" | "--mqueue"
        );
        ops.push(Op {
            option: name,
            args: values,
            perms: if creates { perms.take() } else { None },
        });
    }
    Ok((ops, args[i..].to_vec()))
}

/// Applies the operations: creates entries under `root`, fills bindings and
/// environment.  Pure mapping lives in [`map_op`]; this does the filesystem work.
fn apply_ops(
    ops: &[Op],
    root: &Path,
    cfg: &mut Config,
    env: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    argv0: &mut Option<Vec<u8>>,
    host: &dyn Host,
) -> Result<(), CliError> {
    for op in ops {
        let a = |n: usize| -> &[u8] { &op.args[n] };
        match op.option.as_str() {
            "--bind" | "--dev-bind" | "--ro-bind" | "--bind-try" | "--dev-bind-try" | "--ro-bind-try" => {
                let src = a(0);
                let dest = a(1);
                if !host.exists(src) {
                    if op.option.ends_with("-try") {
                        continue;
                    }
                    return Err(CliError::Usage(format!(
                        "bwrap: Can't find source path {}: No such file or directory",
                        String::from_utf8_lossy(src)
                    )));
                }
                ensure_mount_point(root, dest, host.is_dir(src));
                cfg.bindings.push(bind(
                    &host.host_path(src),
                    dest,
                    op.option.starts_with("--ro-bind"),
                ));
            }
            "--bind-fd" | "--ro-bind-fd" => {
                let fd = parse_fd(Some(a(0)), &op.option)?;
                let src = host
                    .fd_path(fd)
                    .map_err(|e| CliError::Usage(format!("bwrap: {}: fd {fd}: {e}", op.option)))?;
                ensure_mount_point(root, a(1), Path::new(os(&src)).is_dir());
                cfg.bindings.push(bind(&src, a(1), op.option == "--ro-bind-fd"));
            }
            "--remount-ro" => {
                let dest = trim_slashes(a(0).to_vec());
                match cfg.bindings.iter_mut().rev().find(|b| b.guest == dest) {
                    Some(b) => b.read_only = true,
                    None => {
                        let host = under_root(root, &dest);
                        cfg.bindings.push(Binding {
                            host,
                            guest: dest,
                            read_only: true,
                        });
                    }
                }
            }
            "--proc" => {
                ensure_mount_point(root, a(0), true);
                cfg.bindings.push(bind(b"/proc", a(0), false));
            }
            "--dev" => {
                ensure_mount_point(root, a(0), true);
                cfg.bindings.push(bind(b"/dev", a(0), false));
            }
            "--dir" | "--tmpfs" | "--mqueue" => {
                let p = under_root_path(root, a(0));
                fs::create_dir_all(&p).map_err(|e| usage(&op.option, a(0), e))?;
                set_mode(&p, op.perms.unwrap_or(0o755));
            }
            "--symlink" => {
                let link = entry_under_root(root, a(1));
                if let Some(parent) = link.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                match fs::symlink_metadata(&link) {
                    Ok(m)
                        if m.file_type().is_symlink()
                            && fs::read_link(&link).ok().as_deref() == Some(Path::new(os(a(0)))) => {}
                    Ok(_) => {
                        return Err(CliError::Usage(format!(
                            "bwrap: Can't make symlink at {}: File exists",
                            String::from_utf8_lossy(a(1))
                        )));
                    }
                    Err(_) => std::os::unix::fs::symlink(os(a(0)), &link)
                        .map_err(|e| usage("--symlink", a(1), e))?,
                }
            }
            "--file" | "--bind-data" | "--ro-bind-data" => {
                let fd = parse_fd(Some(a(0)), &op.option)?;
                let data = host
                    .read_fd(fd)
                    .map_err(|e| CliError::Usage(format!("bwrap: {}: fd {fd}: {e}", op.option)))?;
                let p = under_root_path(root, a(1));
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let mode = op.perms.unwrap_or(0o666 & !umask());
                fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(mode)
                    .open(&p)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, &data))
                    .map_err(|e| usage(&op.option, a(1), e))?;
                set_mode(&p, mode);
                if op.option == "--ro-bind-data" {
                    let dest = trim_slashes(a(1).to_vec());
                    cfg.bindings.push(Binding {
                        host: p.as_os_str().as_bytes().to_vec(),
                        guest: dest,
                        read_only: true,
                    });
                }
            }
            "--chmod" => {
                let s = String::from_utf8_lossy(a(0)).into_owned();
                let mode = u32::from_str_radix(&s, 8)
                    .map_err(|_| CliError::Usage(format!("bwrap: bad --chmod {s}")))?;
                set_mode(&under_root_path(root, a(1)), mode);
            }
            _ => map_op(op, cfg, env, argv0, host)?,
        }
    }
    Ok(())
}

/// Applies an operation that touches only the configuration (no filesystem work).
///
/// # Arguments
/// * `op` - Parsed operation.
/// * `cfg` - Configuration being built.
/// * `env` - Environment being built for the command.
/// * `argv0` - Receives `--argv0`.
/// * `host` - The process whose descriptors `--seccomp` and `--add-seccomp-fd` name.
///
/// # Errors
/// [`CliError::Usage`] for unreadable descriptors and unsupported overlays.
pub fn map_op(
    op: &Op,
    cfg: &mut Config,
    env: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    argv0: &mut Option<Vec<u8>>,
    host: &dyn Host,
) -> Result<(), CliError> {
    let a = |n: usize| -> &[u8] { &op.args[n] };
    match op.option.as_str() {
        "--chdir" => cfg.cwd = a(0).to_vec(),
        "--setenv" => {
            env.insert(a(0).to_vec(), a(1).to_vec());
        }
        "--unsetenv" => {
            env.remove(a(0));
        }
        "--clearenv" => env.clear(),
        "--argv0" => *argv0 = Some(a(0).to_vec()),
        "--die-with-parent" => cfg.kill_on_exit = true,
        "--new-session" => cfg.new_session = true,
        "--hostname" => cfg.hostname = Some(a(0).to_vec()),
        "--seccomp" | "--add-seccomp-fd" => {
            let fd = parse_fd(Some(a(0)), &op.option)?;
            let data = host
                .read_fd(fd)
                .map_err(|e| CliError::Usage(format!("bwrap: {}: fd {fd}: {e}", op.option)))?;
            if op.option == "--seccomp" {
                cfg.seccomp_programs.clear();
            }
            cfg.seccomp_programs.push(data);
        }
        "--info-fd" => cfg.info_fds.push(parse_fd(Some(a(0)), "--info-fd")?),
        "--json-status-fd" => cfg
            .json_status_fds
            .push(parse_fd(Some(a(0)), "--json-status-fd")?),
        "--overlay" | "--tmp-overlay" | "--ro-overlay" | "--overlay-src" => {
            return Err(CliError::Usage(format!(
                "bwrap: {} is not supported without namespaces",
                op.option
            )));
        }
        // Namespaces, capabilities, ids, labels and synchronisation: nothing to do here.
        _ => {}
    }
    Ok(())
}

/// Creates the private root for this launch.
///
/// Lives under `$XDG_RUNTIME_DIR` when it is this user's alone, else under
/// a `0700` per-user directory in the temporary directory or, where that
/// name is taken or the temporary directory is shared without the sticky
/// bit, in `~/.cache`.
///
/// # Errors
/// [`CliError::Usage`] when no suitable directory can be created.
fn make_root() -> Result<PathBuf, CliError> {
    let mut base = match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(d) if d.is_absolute() && crate::sys::is_private_dir(&d) => d,
        _ => {
            let name = format!("proot-next-{}", unsafe { libc::getuid() });
            let mut candidates = vec![std::env::temp_dir().join(&name)];
            if let Some(home) = std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute())
            {
                candidates.push(home.join(".cache").join(&name));
            }
            let mut refused = Vec::new();
            let found = candidates
                .into_iter()
                .find(|d| match crate::sys::make_private_dir(d) {
                    Ok(()) => true,
                    Err(e) => {
                        refused.push(e.to_string());
                        false
                    }
                });
            found.ok_or_else(|| {
                CliError::Usage(format!("bwrap: {}; set XDG_RUNTIME_DIR", refused.join("; ")))
            })?
        }
    };
    base.push("bwrap");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .map_err(|e| CliError::Usage(format!("bwrap: cannot create {}: {e}", base.display())))?;
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64).rotate_left(32);
    for _ in 0..64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let root = base.join(format!("{}-{:08x}", std::process::id(), seed as u32));
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => return Ok(root),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(CliError::Usage(format!(
                    "bwrap: cannot create {}: {e}",
                    root.display()
                )));
            }
        }
    }
    Err(CliError::Usage(
        "bwrap: cannot find a free root directory name".into(),
    ))
}

/// Creates the mount point for `dest` inside the fresh root, so listings of
/// the parent show it and lexical path walks find a directory there.
fn ensure_mount_point(root: &Path, dest: &[u8], is_dir: bool) {
    let p = under_root_path(root, dest);
    if p == root {
        return;
    }
    if is_dir {
        let _ = fs::create_dir_all(&p);
    } else {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p);
    }
}

/// Where the guest path `guest` lies in the fresh root. A `..` goes no higher than the root,
/// as in a root of its own, a path without a leading slash starts there too, and a symlink
/// made there is followed within it, as the guest follows it: the host's kernel would take
/// an absolute one out of the root.
fn under_root_path(root: &Path, guest: &[u8]) -> PathBuf {
    /// As many links as the kernel follows in a lookup.
    const MAX_LINKS: usize = 40;
    let parts = |path: &Path| -> Vec<std::ffi::OsString> {
        let named = path.components().filter_map(|part| match part {
            std::path::Component::Normal(_) | std::path::Component::ParentDir => {
                Some(part.as_os_str().to_os_string())
            }
            _ => None,
        });
        named.rev().collect()
    };
    let mut ahead = parts(Path::new(os(guest)));
    let mut inside = PathBuf::new();
    let mut links = 0;
    while let Some(part) = ahead.pop() {
        if part == ".." {
            inside.pop();
            continue;
        }
        let at = inside.join(part);
        match fs::read_link(root.join(&at)) {
            Ok(target) if links < MAX_LINKS => {
                links += 1;
                if target.is_absolute() {
                    inside = PathBuf::new();
                }
                ahead.extend(parts(&target));
            }
            _ => inside = at,
        }
    }
    if inside.as_os_str().is_empty() {
        return root.to_path_buf();
    }
    root.join(inside)
}

/// [`under_root_path`] of the entry `guest` itself, which is not followed where it is a symlink.
fn entry_under_root(root: &Path, guest: &[u8]) -> PathBuf {
    let path = Path::new(os(guest));
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => under_root_path(root, parent.as_os_str().as_bytes()).join(name),
        _ => under_root_path(root, guest),
    }
}

fn under_root(root: &Path, guest: &[u8]) -> Vec<u8> {
    under_root_path(root, guest).as_os_str().as_bytes().to_vec()
}

fn bind(host: &[u8], guest: &[u8], read_only: bool) -> Binding {
    Binding {
        host: trim_slashes(host.to_vec()),
        guest: trim_slashes(guest.to_vec()),
        read_only,
    }
}

fn os(b: &[u8]) -> &std::ffi::OsStr {
    std::ffi::OsStr::from_bytes(b)
}

fn set_mode(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

fn umask() -> u32 {
    let m = unsafe { libc::umask(0) };
    unsafe { libc::umask(m) };
    m as u32
}

fn usage(option: &str, path: &[u8], e: std::io::Error) -> CliError {
    CliError::Usage(format!("bwrap: {option} {}: {e}", String::from_utf8_lossy(path)))
}

fn parse_fd(v: Option<&[u8]>, option: &str) -> Result<i32, CliError> {
    let v = v.ok_or_else(|| CliError::Usage(format!("bwrap: {option} takes an argument")))?;
    String::from_utf8_lossy(v).parse::<i32>().map_err(|_| {
        CliError::Usage(format!(
            "bwrap: {option}: not a descriptor: {}",
            String::from_utf8_lossy(v)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::host::Local;

    fn v(s: &[&str]) -> Vec<Vec<u8>> {
        s.iter().map(|x| x.as_bytes().to_vec()).collect()
    }

    /// An `--args` whose arguments name its own descriptor again ends at bubblewrap's bound,
    /// rather than being read without end.
    #[test]
    fn args_that_name_their_own_descriptor_end() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("proot-args-self-{}", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        let fd = f.as_raw_fd();
        write!(f, "--args\0{fd}\0").unwrap();
        let fd = fd.to_string();
        // Reads a descriptor from its start each time, as a nested launch's tracee does
        // through `/proc/<pid>/fd`.
        struct Reopens;
        impl crate::cli::host::Host for Reopens {
            fn exists(&self, path: &[u8]) -> bool {
                Local.exists(path)
            }
            fn is_dir(&self, path: &[u8]) -> bool {
                Local.is_dir(path)
            }
            fn host_path(&self, path: &[u8]) -> Vec<u8> {
                Local.host_path(path)
            }
            fn cwd(&self) -> Vec<u8> {
                Local.cwd()
            }
            fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
                Local.var(name)
            }
            fn vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
                Local.vars()
            }
            fn read_fd(&self, fd: i32) -> std::io::Result<Vec<u8>> {
                std::fs::read(format!("/proc/self/fd/{fd}"))
            }
            fn fd_path(&self, fd: i32) -> std::io::Result<Vec<u8>> {
                Local.fd_path(fd)
            }
        }
        let parsed = parse_ops(v(&["--args", &fd, "--", "/bin/true"]), &Reopens);
        drop(f);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(parsed, Err(CliError::Usage(m)) if m.contains("maximum number of arguments")));
    }

    #[test]
    fn splits_ops_and_command_with_perms() {
        let (ops, cmd) = parse_ops(
            v(&[
                "--perms",
                "0700",
                "--dir",
                "/x",
                "--ro-bind",
                "/usr",
                "/usr",
                "--",
                "/bin/sh",
                "-c",
                "--die-with-parent",
            ]),
            &Local,
        )
        .unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(
            ops[0],
            Op {
                option: "--dir".into(),
                args: v(&["/x"]),
                perms: Some(0o700)
            }
        );
        assert_eq!(ops[1].perms, None);
        assert_eq!(cmd, v(&["/bin/sh", "-c", "--die-with-parent"]));
    }

    #[test]
    fn maps_config_only_options() {
        let mut cfg = Config::default();
        let mut env = BTreeMap::new();
        let mut argv0 = None;
        for op in [
            Op {
                option: "--die-with-parent".into(),
                args: vec![],
                perms: None,
            },
            Op {
                option: "--new-session".into(),
                args: vec![],
                perms: None,
            },
            Op {
                option: "--chdir".into(),
                args: v(&["/app"]),
                perms: None,
            },
            Op {
                option: "--setenv".into(),
                args: v(&["FOO", "bar"]),
                perms: None,
            },
            Op {
                option: "--unshare-all".into(),
                args: vec![],
                perms: None,
            },
            Op {
                option: "--hostname".into(),
                args: v(&["box"]),
                perms: None,
            },
        ] {
            map_op(&op, &mut cfg, &mut env, &mut argv0, &Local).unwrap();
        }
        assert!(cfg.kill_on_exit && cfg.new_session);
        assert_eq!(cfg.cwd, b"/app".to_vec());
        assert_eq!(env.get(b"FOO".as_slice()), Some(&b"bar".to_vec()));
        assert_eq!(cfg.hostname, Some(b"box".to_vec()));
    }

    #[test]
    fn ro_bind_is_read_only_and_root_is_private() {
        let cfg = parse(
            vec![
                "--ro-bind".into(),
                "/usr".into(),
                "/usr".into(),
                "--symlink".into(),
                "usr/lib".into(),
                "/lib".into(),
                "--".into(),
                "/bin/true".into(),
            ],
            &Local,
        )
        .unwrap();
        let b = cfg.bindings.iter().find(|b| b.guest == b"/usr").unwrap();
        assert!(b.read_only && b.host == b"/usr");
        let root = Path::new(os(&cfg.root));
        assert!(root.join("usr").is_dir());
        assert_eq!(fs::read_link(root.join("lib")).unwrap(), Path::new("usr/lib"));
        assert_eq!(cfg.cleanup_dirs, vec![cfg.root.clone()]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn destinations_stay_inside_the_fresh_root() {
        let root = Path::new("/tmp/fresh-root");
        for (guest, inside) in [
            ("/", ""),
            ("/..", ""),
            ("/../../outside", "outside"),
            ("/run/../x", "x"),
            ("/a/../../b", "b"),
            ("//scratch//dir/", "scratch/dir"),
            ("relative/x", "relative/x"),
        ] {
            let want = if inside.is_empty() {
                root.to_path_buf()
            } else {
                root.join(inside)
            };
            assert_eq!(under_root_path(root, guest.as_bytes()), want, "{guest}");
        }
    }

    #[test]
    fn links_are_followed_within_the_fresh_root() {
        use std::os::unix::fs::symlink;
        let top = std::env::temp_dir().join(format!("bwrap-links-{}", std::process::id()));
        let root = top.join("root");
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        fs::create_dir_all(top.join("outside")).unwrap();
        symlink(top.join("outside"), root.join("h")).unwrap();
        symlink("usr/lib", root.join("lib")).unwrap();
        symlink("/usr", root.join("abs")).unwrap();
        symlink("../../../..", root.join("up")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        let at = |guest: &str| under_root_path(&root, guest.as_bytes());
        assert_eq!(at("/lib/x"), root.join("usr/lib/x"));
        assert_eq!(at("/abs/lib/x"), root.join("usr/lib/x"));
        assert_eq!(at("/lib/../x"), root.join("usr/x"));
        assert_eq!(at("/up/x"), root.join("x"));
        assert!(at("/h/x").starts_with(&root));
        assert_ne!(at("/h/x"), root.join("h/x"), "through the link");
        assert!(at("/loop/x").starts_with(&root));
        assert_eq!(entry_under_root(&root, b"/lib"), root.join("lib"));
        assert_eq!(entry_under_root(&root, b"/abs/lib"), root.join("usr/lib"));
        fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn unknown_option_is_an_error() {
        assert!(matches!(
            parse_ops(v(&["--bogus", "x"]), &Local),
            Err(CliError::Usage(_))
        ));
    }
}
