//! bubblewrap-compatible front end, selected when `argv[0]` ends in `bwrap`.
//!
//! bubblewrap describes a container as an ordered list of operations: bind
//! mounts, directories, symlinks, generated files, environment edits, and
//! namespace or capability changes.  Without namespaces the filesystem part
//! is materialized instead (see [`super::layout`]): a private root directory,
//! and a [`crate::config::Binding`] for each mount.  The result is an
//! ordinary [`Config`] that the launcher runs like any PRoot invocation.
//!
//! The command line is read, and refused, as bubblewrap 0.13 does it, with
//! its messages and its exit status of 1: programs that start it know them.
//! What only a namespace can give is checked and then has no effect: every
//! `--unshare-*`, `--share-net`, `--disable-userns`,
//! `--assert-userns-disabled`, `--userns`, `--userns2`, `--pidns`,
//! `--cap-add`, `--cap-drop`, `--as-pid-1`, `--exec-label`,
//! `--file-label`, `--size`, `--not-a-security-boundary`.  Overlay options
//! are refused.

use super::CliError;
use super::host::Host;
use super::layout::{Layout, failed, show};
use crate::config::Config;
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

/// Version string pressure-vessel and flatpak parse from `bwrap --version`.
pub const BWRAP_VERSION: &str = "bubblewrap 0.9.0 (proot-next)";

const HELP: &str = "\
usage: bwrap [OPTIONS...] [--] COMMAND [ARGS...]

bubblewrap-compatible front end of proot-next: binds and generated entries are
materialized in a private root and the command runs under ptrace/seccomp
translation instead of namespaces.
";

/// The most arguments a command line takes, `--args` included, as bubblewrap's `MAX_ARGS`.
const MAX_ARGS: usize = 9000;

/// The largest `--size`, half of what a `size_t` holds.
const MAX_TMPFS_BYTES: u64 = u64::MAX >> 1;

/// The names `--cap-add` and `--cap-drop` take, besides `ALL`.
const CAPABILITIES: &[&str] = &[
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
];

/// Where a bind takes its source from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Path(Vec<u8>),
    Fd(i32),
}

/// One operation on the filesystem, in the order of the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Bind {
        source: Source,
        dest: Vec<u8>,
        read_only: bool,
        /// Passed over where the source does not exist (the `-try` options).
        optional: bool,
    },
    RemountRo(Vec<u8>),
    Proc(Vec<u8>),
    Dev(Vec<u8>),
    Tmpfs {
        dest: Vec<u8>,
        mode: u32,
    },
    Dir {
        dest: Vec<u8>,
        mode: u32,
    },
    File {
        fd: i32,
        dest: Vec<u8>,
        perms: Option<u32>,
    },
    Data {
        fd: i32,
        dest: Vec<u8>,
        mode: u32,
        read_only: bool,
    },
    Symlink {
        target: Vec<u8>,
        dest: Vec<u8>,
    },
    Chmod {
        dest: Vec<u8>,
        mode: u32,
    },
}

/// A command line as read so far.
struct Parser<'a> {
    host: &'a dyn Host,
    config: Config,
    env: BTreeMap<Vec<u8>, Vec<u8>>,
    ops: Vec<Op>,
    /// `--perms` and `--size` for the option that follows, and the sources of `--overlay`.
    perms: Option<u32>,
    size: Option<u64>,
    overlay_sources: usize,
    chdir: Option<Vec<u8>>,
    seccomp_fd: Option<i32>,
    seccomp_fds: Vec<i32>,
    uid: Option<u32>,
    gid: Option<u32>,
    /// Every value option given, for those that must not, or need not, come twice.
    given: std::collections::BTreeSet<&'static str>,
    level_prefix: bool,
    /// Options that would shut something off from the sandbox, had they an effect here.
    ineffective: Vec<&'static str>,
    /// Arguments taken in all, those of `--args` included.
    count: usize,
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
/// [`CliError::Exit`] after `--help`/`--version`, [`CliError::Bwrap`] with
/// bubblewrap's message for everything it refuses.
pub fn parse(args: Vec<OsString>, host: &dyn Host) -> Result<Config, CliError> {
    let args: Vec<Vec<u8>> = args.into_iter().map(|a| a.into_vec()).collect();
    let mut parser = Parser::new(args.len(), host);
    let parsed = parser.read(args).and_then(|command| parser.finish(command));
    match parsed {
        Err(CliError::Bwrap(text)) if parser.level_prefix => Err(CliError::Bwrap(format!("<3>{text}"))),
        Err(e) => Err(e),
        Ok(()) => Ok(parser.config),
    }
}

/// A failure with bubblewrap's prefix.
fn die<T>(text: impl std::fmt::Display) -> Result<T, CliError> {
    Err(CliError::Bwrap(format!("bwrap: {text}")))
}

impl<'a> Parser<'a> {
    fn new(count: usize, host: &'a dyn Host) -> Parser<'a> {
        Parser {
            host,
            config: Config::default(),
            env: host.vars().into_iter().collect(),
            ops: Vec::new(),
            perms: None,
            size: None,
            overlay_sources: 0,
            chdir: None,
            seccomp_fd: None,
            seccomp_fds: Vec::new(),
            uid: None,
            gid: None,
            given: Default::default(),
            level_prefix: false,
            ineffective: Vec::new(),
            count,
        }
    }

    /// Reads a whole command line and returns the command.
    fn read(&mut self, args: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, CliError> {
        if self.count > MAX_ARGS {
            return die(format_args!("Exceeded maximum number of arguments {MAX_ARGS}"));
        }
        let used = self.options(&args, false)?;
        if self.overlay_sources > 0 {
            return self.stray_overlay_source();
        }
        Ok(args[used..].to_vec())
    }

    /// Reads options up to the command, or to the end of an `--args` file, whose own command,
    /// if it has one, is not used.
    ///
    /// # Returns
    /// The number of arguments taken.
    fn options(&mut self, args: &[Vec<u8>], in_file: bool) -> Result<usize, CliError> {
        let mut i = 0;
        while let Some(option) = args.get(i) {
            let rest = &args[i + 1..];
            match &option[..] {
                b"--" => return Ok(i + 1),
                o if o.first() != Some(&b'-') => return Ok(i),
                _ => {}
            }
            i += 1 + self.option(option, rest, in_file)?;
            if option != b"--perms" && option != b"--size" {
                if self.perms.is_some() {
                    return die("--perms must be followed by an option that creates a file");
                }
                if self.size.is_some() {
                    return die("--size must be followed by --tmpfs");
                }
            }
            if option != b"--overlay-src" && self.overlay_sources > 0 {
                return self.stray_overlay_source();
            }
        }
        Ok(i)
    }

    fn stray_overlay_source<T>(&self) -> Result<T, CliError> {
        die(
            "--overlay-src must be followed by another --overlay-src or one of --overlay, --tmp-overlay, or --ro-overlay",
        )
    }

    /// Reads one option.
    ///
    /// # Returns
    /// The number of its values.
    fn option(&mut self, option: &[u8], rest: &[Vec<u8>], in_file: bool) -> Result<usize, CliError> {
        let name = String::from_utf8_lossy(option);
        let name = &*name;
        // How bubblewrap words a missing value depends on the option.
        let value = || match rest.first() {
            Some(v) => Ok(v),
            None if matches!(name, "--argv0" | "--chdir" | "--remount-ro") => {
                die(format_args!("{name} takes one argument"))
            }
            None => die(format_args!("{name} takes an argument")),
        };
        let two = || match rest {
            [a, b, ..] => Ok((a, b)),
            _ => die(format_args!(
                "{} takes two arguments",
                name.replace("--ro-bind-fd", "--bind-fd")
            )),
        };
        let path = |v: &Vec<u8>| {
            if v.is_empty() {
                return die(format_args!("{name} does not take an empty path argument"));
            }
            Ok(v.clone())
        };
        match name {
            "--help" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!("{BWRAP_VERSION}\n\n{HELP}"),
                });
            }
            "--version" => {
                return Err(CliError::Exit {
                    code: 0,
                    text: format!("{BWRAP_VERSION}\n"),
                });
            }
            "--level-prefix" => self.level_prefix = true,
            "--unshare-all" => {
                self.ineffective.push("--unshare-all");
                self.given
                    .extend(["--unshare-user", "--unshare-pid", "--unshare-uts"]);
            }
            "--unshare-user" => _ = self.given.insert("--unshare-user"),
            "--unshare-user-try" => {
                self.given.extend(["--unshare-user", "--unshare-user-try"]);
            }
            "--unshare-pid" => {
                self.ineffective.push("--unshare-pid");
                self.given.insert("--unshare-pid");
            }
            "--unshare-net" => self.ineffective.push("--unshare-net"),
            "--unshare-ipc" => self.ineffective.push("--unshare-ipc"),
            "--unshare-uts" => _ = self.given.insert("--unshare-uts"),
            "--disable-userns" => _ = self.given.insert("--disable-userns"),
            "--as-pid-1" => _ = self.given.insert("--as-pid-1"),
            "--share-net"
            | "--unshare-cgroup"
            | "--unshare-cgroup-try"
            | "--assert-userns-disabled"
            | "--not-a-security-boundary" => {}
            "--clearenv" => self.env.clear(),
            "--new-session" => self.config.new_session = true,
            "--die-with-parent" => self.config.die_with_parent = true,
            "--args" => {
                if in_file {
                    return die("--args not supported in arguments file");
                }
                let data = self.take(fd(value()?)?).map_err(|e| {
                    CliError::Bwrap(format!("bwrap: {}", failed("Can't read --args", b"data", e)))
                })?;
                let mut list: Vec<Vec<u8>> = data.split(|&b| b == 0).map(<[u8]>::to_vec).collect();
                // What a NUL ends is an argument; so is a last one without.
                if list.last().is_some_and(Vec::is_empty) {
                    list.pop();
                }
                self.count += list.len();
                if self.count > MAX_ARGS {
                    return die(format_args!("Exceeded maximum number of arguments {MAX_ARGS}"));
                }
                self.options(&list, true)?;
                return Ok(1);
            }
            "--argv0" => {
                let v = value()?;
                if self.config.argv0.is_some() {
                    return die("--argv0 used multiple times");
                }
                self.config.argv0 = Some(CString::new(v.clone()).unwrap_or_default());
                return Ok(1);
            }
            "--chdir" => {
                let v = value()?;
                self.only_last("--chdir");
                self.chdir = Some(path(v)?);
                return Ok(1);
            }
            "--umask" => {
                let v = value()?;
                let mask = v
                    .first()
                    .is_some_and(u8::is_ascii_digit)
                    .then(|| octal(v))
                    .flatten();
                let Some(mask) = mask.filter(|&m| m <= 0o777) else {
                    return die("--umask takes an octal argument <= 0777");
                };
                self.only_last("--umask");
                self.config.umask = Some(mask);
                return Ok(1);
            }
            "--setenv" => {
                let (key, v) = two()?;
                if key.is_empty() || key.contains(&b'=') {
                    return die("setenv failed");
                }
                self.env.insert(key.clone(), v.clone());
                return Ok(2);
            }
            "--unsetenv" => {
                let v = value()?;
                if v.is_empty() || v.contains(&b'=') {
                    return die("unsetenv failed");
                }
                self.env.remove(v);
                return Ok(1);
            }
            "--hostname" => {
                let v = value()?.clone();
                self.only_last("--hostname");
                self.config.hostname = Some(v);
                return Ok(1);
            }
            "--uid" | "--gid" => {
                let v = value()?;
                let id = decimal(v)
                    .and_then(|n| i32::try_from(n).ok())
                    .and_then(|n| u32::try_from(n).ok());
                if id.is_none() {
                    return die(format_args!("Invalid {}: {}", &name[2..], show(v)));
                }
                if name == "--uid" {
                    self.only_last("--uid");
                    self.uid = id;
                } else {
                    self.only_last("--gid");
                    self.gid = id;
                }
                return Ok(1);
            }
            "--cap-add" | "--cap-drop" => {
                let v = value()?;
                let known = show(v).to_ascii_lowercase();
                if known != "all" && !CAPABILITIES.contains(&&*known) {
                    return die(format_args!("unknown cap: {}", show(v)));
                }
                if name == "--cap-drop" {
                    self.ineffective.push("--cap-drop");
                }
                return Ok(1);
            }
            "--exec-label" | "--file-label" => {
                value()?;
                return Ok(1);
            }
            "--lock-file" => {
                let v = path(value()?)?;
                self.config.lock_files.push(v);
                return Ok(1);
            }
            "--sync-fd" => {
                let fd = fd(value()?)?;
                self.config.sync_fds.push(fd);
                return Ok(1);
            }
            "--block-fd" => {
                let fd = fd(value()?)?;
                self.only_last("--block-fd");
                self.config.block_fd = Some(fd);
                return Ok(1);
            }
            "--userns-block-fd" => {
                let fd = fd(value()?)?;
                self.only_last("--userns-block-fd");
                self.config.userns_block_fd = Some(fd);
                return Ok(1);
            }
            "--info-fd" => {
                let fd = fd(value()?)?;
                self.only_last("--info-fd");
                self.config.info_fds = vec![fd];
                return Ok(1);
            }
            "--json-status-fd" => {
                let fd = fd(value()?)?;
                self.only_last("--json-status-fd");
                self.config.json_status_fds = vec![fd];
                return Ok(1);
            }
            "--userns" | "--userns2" | "--pidns" => {
                let fd = fd(value()?)?;
                self.config.consumed_fds.push(fd);
                match name {
                    "--userns" => self.only_last("--userns"),
                    "--userns2" => self.only_last("--userns2"),
                    _ => self.only_last("--pidns"),
                }
                return Ok(1);
            }
            "--seccomp" => {
                let v = value()?;
                if !self.seccomp_fds.is_empty() {
                    return die("--seccomp cannot be combined with --add-seccomp-fd");
                }
                self.only_last("--seccomp");
                self.seccomp_fd = Some(fd(v)?);
                return Ok(1);
            }
            "--add-seccomp-fd" => {
                let v = value()?;
                if self.seccomp_fd.is_some() {
                    return die("--add-seccomp-fd cannot be combined with --seccomp");
                }
                self.seccomp_fds.push(fd(v)?);
                return Ok(1);
            }
            "--perms" => {
                let v = value()?;
                if self.perms.is_some() {
                    return die("--perms given twice for the same action");
                }
                let Some(mode) = octal(v).filter(|&m| m <= 0o7777) else {
                    return die("--perms takes an octal argument <= 07777");
                };
                self.perms = Some(mode);
                return Ok(1);
            }
            "--size" => {
                let v = value()?;
                if self.size.is_some() {
                    return die("--size given twice for the same action");
                }
                let Some(size) = size(v).filter(|&n| n > 0) else {
                    return die("--size takes a non-zero number of bytes");
                };
                if size > MAX_TMPFS_BYTES {
                    return die(format_args!("--size (for tmpfs) is limited to {MAX_TMPFS_BYTES}"));
                }
                self.size = Some(size);
                self.ineffective.push("--size");
                return Ok(1);
            }
            "--bind" | "--bind-try" | "--dev-bind" | "--dev-bind-try" | "--ro-bind" | "--ro-bind-try" => {
                let (source, dest) = two()?;
                self.ops.push(Op::Bind {
                    source: Source::Path(path(source)?),
                    dest: path(dest)?,
                    read_only: name.starts_with("--ro-bind"),
                    optional: name.ends_with("-try"),
                });
                return Ok(2);
            }
            "--bind-fd" | "--ro-bind-fd" => {
                let (source, dest) = two()?;
                self.ops.push(Op::Bind {
                    source: Source::Fd(fd(source)?),
                    dest: path(dest)?,
                    read_only: name == "--ro-bind-fd",
                    optional: false,
                });
                return Ok(2);
            }
            "--remount-ro" => {
                let dest = path(value()?)?;
                self.ops.push(Op::RemountRo(dest));
                return Ok(1);
            }
            "--proc" => {
                let dest = path(value()?)?;
                self.ops.push(Op::Proc(dest));
                return Ok(1);
            }
            "--dev" => {
                let dest = path(value()?)?;
                self.ops.push(Op::Dev(dest));
                return Ok(1);
            }
            "--tmpfs" | "--mqueue" => {
                let dest = path(value()?)?;
                let mode = if name == "--mqueue" {
                    0o1777
                } else {
                    self.size = None;
                    self.perms.take().unwrap_or(0o755)
                };
                self.ops.push(Op::Tmpfs { dest, mode });
                return Ok(1);
            }
            "--dir" => {
                let dest = path(value()?)?;
                let mode = self.perms.take().unwrap_or(0o755);
                self.ops.push(Op::Dir { dest, mode });
                return Ok(1);
            }
            "--file" | "--bind-data" | "--ro-bind-data" => {
                let (v, dest) = two()?;
                let (fd, dest) = (fd(v)?, path(dest)?);
                let perms = self.perms.take();
                self.ops.push(if name == "--file" {
                    Op::File { fd, dest, perms }
                } else {
                    Op::Data {
                        fd,
                        dest,
                        mode: perms.unwrap_or(0o600),
                        read_only: name == "--ro-bind-data",
                    }
                });
                return Ok(2);
            }
            "--symlink" => {
                let (target, dest) = two()?;
                self.ops.push(Op::Symlink {
                    target: path(target)?,
                    dest: path(dest)?,
                });
                return Ok(2);
            }
            "--chmod" => {
                let (v, dest) = two()?;
                let Some(mode) = octal(v).filter(|&m| m <= 0o7777) else {
                    return die("--chmod takes an octal argument <= 07777");
                };
                self.ops.push(Op::Chmod {
                    dest: path(dest)?,
                    mode,
                });
                return Ok(2);
            }
            "--overlay-src" => {
                value()?;
                self.overlay_sources += 1;
                return Ok(1);
            }
            "--overlay" | "--tmp-overlay" | "--ro-overlay" => {
                if name == "--overlay" && rest.len() < 3 {
                    return die("--overlay takes three arguments");
                }
                value()?;
                if name == "--ro-overlay" && self.overlay_sources < 2 {
                    return die("--ro-overlay requires at least two --overlay-src");
                }
                if self.overlay_sources < 1 {
                    return die(format_args!("{name} requires at least one --overlay-src"));
                }
                return die(format_args!("{name} is not supported without namespaces"));
            }
            _ => return die(format_args!("Unknown option {name}")),
        }
        Ok(0)
    }

    /// Notes a value option, and that an earlier one of its name has no effect.
    fn only_last(&mut self, name: &'static str) {
        if !self.given.insert(name) {
            let level = if self.level_prefix { "<4>" } else { "" };
            self.config.warnings.push(format!(
                "{level}bwrap: Only the last {name} option will take effect"
            ));
        }
    }

    /// Reads a descriptor to its end; the command does not get it.
    fn take(&mut self, fd: i32) -> crate::sys::Result<Vec<u8>> {
        let data = self
            .host
            .read_fd(fd)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        self.config.consumed_fds.push(fd);
        Ok(data)
    }

    /// The checks of a complete command line, then its operations.
    fn finish(&mut self, command: Vec<Vec<u8>>) -> Result<(), CliError> {
        let given = |name: &str| self.given.contains(name);
        if self.config.userns_block_fd.is_some() && !given("--unshare-user") {
            return die("--userns-block-fd requires --unshare-user");
        }
        if self.config.userns_block_fd.is_some() && self.config.info_fds.is_empty() {
            return die("--userns-block-fd requires --info-fd");
        }
        if given("--userns") && given("--unshare-user") {
            let option = if given("--unshare-user-try") {
                "--unshare-user-try"
            } else {
                "--unshare-user"
            };
            return die(format_args!("--userns is not compatible with {option}"));
        }
        if given("--disable-userns") && !given("--unshare-user") {
            return die("--disable-userns requires --unshare-user");
        }
        if given("--disable-userns") && self.config.userns_block_fd.is_some() {
            return die("--disable-userns is not compatible with --userns-block-fd");
        }
        if command.is_empty() {
            return Err(CliError::Bwrap(HELP.trim_end().into()));
        }
        // Anyone but root gets a user namespace without asking.
        let userns = given("--unshare-user") || given("--userns") || unsafe { libc::getuid() } != 0;
        for id in ["--uid", "--gid"] {
            if given(id) && !userns {
                return die(format_args!(
                    "Specifying {id} requires --unshare-user or --userns"
                ));
            }
        }
        let own = unsafe { (libc::getuid(), libc::getgid()) };
        let ids = (self.uid.unwrap_or(own.0), self.gid.unwrap_or(own.1));
        if ids != own {
            self.config.pretend(ids);
        }
        if given("--hostname") && !given("--unshare-uts") {
            return die("Specifying --hostname requires --unshare-uts");
        }
        if given("--as-pid-1") && !given("--unshare-pid") {
            return die("Specifying --as-pid-1 requires --unshare-pid");
        }
        if given("--as-pid-1") && !self.config.lock_files.is_empty() {
            return die("Specifying --as-pid-1 and --lock-file is not permitted");
        }
        if self.config.verbose > 0 {
            self.ineffective.sort_unstable();
            self.ineffective.dedup();
            let notes = self.ineffective.iter();
            self.config.warnings.extend(
                notes.map(|option| format!("proot: {option} has no effect: there are no namespaces")),
            );
        }
        // bubblewrap returns with the command, and a pid namespace ends with bubblewrap.
        self.config.kill_on_exit = self.config.die_with_parent && given("--unshare-pid");
        self.command(command);
        for fd in self.seccomp_fd.into_iter().chain(self.seccomp_fds.clone()) {
            let program = self.take(fd).map_err(|e| {
                CliError::Bwrap(format!("bwrap: {}", failed("Can't read seccomp", b"data", e)))
            })?;
            if !program.len().is_multiple_of(8) {
                return die("Invalid seccomp data, must be multiple of 8");
            }
            self.config.seccomp_programs.push(program);
        }
        let dir = make_dir()?;
        let root = dir.join("root");
        let made = fs::DirBuilder::new()
            .mode(0o755)
            .create(&root)
            .map_err(|e| CliError::Bwrap(format!("bwrap: Creating newroot failed: {e}")));
        self.config.root = root.as_os_str().as_bytes().to_vec();
        self.config.cleanup_dirs = vec![dir.as_os_str().as_bytes().to_vec()];
        let applied = made.and_then(|()| self.apply(dir.clone()));
        if applied.is_err() {
            crate::scratch::remove(&dir);
        }
        applied
    }

    /// Fills in the command, its environment and the directory it starts in.
    fn command(&mut self, command: Vec<Vec<u8>>) {
        let cstring = |bytes: Vec<u8>| CString::new(bytes).unwrap_or_default();
        self.config.command = command.into_iter().map(cstring).collect();
        let env = std::mem::take(&mut self.env).into_iter();
        self.config.env = Some(env.map(|(k, v)| cstring([&k[..], b"=", &v].concat())).collect());
        self.config.bwrap_mode = true;
        match self.chdir.take() {
            Some(dir) if dir.starts_with(b"/") => self.config.cwd = dir,
            Some(dir) => self.config.cwd = [b"/", &dir[..]].concat(),
            None => {
                // bubblewrap stays in the caller's working directory where the
                // sandbox has it (see [`start_dir`]).
                self.config.cwd = self.host.cwd();
                self.config.cwd_default = true;
            }
        }
    }

    /// Carries the operations out, once every source is found and every descriptor read.
    fn apply(&mut self, dir: PathBuf) -> Result<(), CliError> {
        let bwrap = |text: String| CliError::Bwrap(format!("bwrap: {text}"));
        let mut steps = Vec::new();
        for mut op in std::mem::take(&mut self.ops) {
            let mount = match &mut op {
                Op::Bind {
                    source,
                    optional,
                    read_only,
                    ..
                } => match self.source(source) {
                    Ok(found) => {
                        *read_only |= match source {
                            Source::Path(path) => self.host.read_only(path),
                            Source::Fd(_) => self.host.read_only_host(&found.0),
                        };
                        Some(found)
                    }
                    Err((_, libc::ENOENT)) if *optional => continue,
                    Err((path, e)) => return Err(bwrap(failed("Can't find source path", &path, e))),
                },
                _ => None,
            };
            let data = match &op {
                Op::File { fd, dest, .. } | Op::Data { fd, dest, .. } => self
                    .take(*fd)
                    .map_err(|e| bwrap(failed("Can't write data to file", dest, e)))?,
                _ => Vec::new(),
            };
            steps.push((op, mount, data));
        }
        let mut layout = Layout::new(&mut self.config, self.host, dir);
        for (op, mount, data) in steps {
            match &op {
                Op::Bind { dest, read_only, .. } => {
                    let (path, is_dir) = mount.unwrap_or_default();
                    layout.mount(path, dest, is_dir, *read_only)
                }
                Op::RemountRo(dest) => layout.remount_read_only(dest),
                Op::Proc(dest) => layout.mount(self.host.host_path(b"/proc"), dest, true, false),
                Op::Dev(dest) => {
                    // The terminal on stdout, by its name.
                    let terminal = self.host.fd_path(1).ok().filter(|t| t.starts_with(b"/dev/pts/"));
                    layout.devices(dest, terminal)
                }
                Op::Tmpfs { dest, mode } => layout.tmpfs(dest, *mode),
                Op::Dir { dest, mode } => layout.dir(dest, *mode),
                Op::File { dest, perms, .. } => layout.file(dest, &data, *perms),
                Op::Data {
                    dest,
                    mode,
                    read_only,
                    ..
                } => layout.data(dest, &data, *mode, *read_only),
                Op::Symlink { target, dest } => layout.symlink(target, dest),
                Op::Chmod { dest, mode } => layout.chmod(dest, *mode),
            }
            .map_err(bwrap)?;
        }
        Ok(())
    }

    /// The host path of a bind's source and whether it is a directory, or the source as a
    /// message names it and why it is not there.
    fn source(&mut self, source: &Source) -> Result<(Vec<u8>, bool), (Vec<u8>, i32)> {
        match source {
            Source::Path(path) => match self.host.is_dir(path) {
                Ok(is_dir) => Ok((self.host.host_path(path), is_dir)),
                Err(e) => Err((path.clone(), e)),
            },
            Source::Fd(fd) => {
                let named = |e: std::io::Error| {
                    let errno = e.raw_os_error().unwrap_or(libc::EIO);
                    (format!("/proc/self/fd/{fd}").into_bytes(), errno)
                };
                let path = self.host.fd_path(*fd).map_err(named)?;
                let is_dir = fs::metadata(std::ffi::OsStr::from_bytes(&path))
                    .map_err(named)?
                    .is_dir();
                self.config.consumed_fds.push(*fd);
                Ok((path, is_dir))
            }
        }
    }
}

/// A number as C's `strtol` takes it in base 10, with nothing after it.
fn decimal(v: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(v).ok()?;
    text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r'])
        .parse()
        .ok()
}

/// A mode as C's `strtoul` takes it in base 8, with nothing after it.
fn octal(v: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(v).ok()?;
    u32::from_str_radix(
        text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']),
        8,
    )
    .ok()
}

/// A size as C's `strtoull` takes it in base 0, starting with a digit.
fn size(v: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(v).ok()?;
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (digits, radix) = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&text[2..], 16),
        [b'0', _, ..] => (&text[1..], 8),
        _ => (text, 10),
    };
    u64::from_str_radix(digits, radix).ok()
}

/// A descriptor number.
fn fd(v: &[u8]) -> Result<i32, CliError> {
    match decimal(v).and_then(|n| i32::try_from(n).ok()) {
        Some(n) if n >= 0 => Ok(n),
        _ => die(format_args!("Invalid fd: {}", show(v))),
    }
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

/// Creates the private directory of this launch, which holds its root.
///
/// Lives under `$XDG_RUNTIME_DIR` when it is this user's alone, else under
/// a `0700` per-user directory in the temporary directory or, where that
/// name is taken or the temporary directory is shared without the sticky
/// bit, in `~/.cache`.
///
/// # Errors
/// [`CliError::Usage`] when no suitable directory can be created.
fn make_dir() -> Result<PathBuf, CliError> {
    let mut base = match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(d) if d.is_absolute() && crate::sys::is_private_dir(&d) => d,
        _ => {
            let name = format!("proot-next-u{}", unsafe { libc::getuid() });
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
                CliError::Bwrap(format!("bwrap: {}; set XDG_RUNTIME_DIR", refused.join("; ")))
            })?
        }
    };
    base.push("bwrap");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .map_err(|e| CliError::Bwrap(format!("bwrap: cannot create {}: {e}", base.display())))?;
    // What lies in it is told from the caller's own directories by its real path.
    let base = base.canonicalize().unwrap_or(base);
    crate::scratch::sweep(&base, crate::scratch::is_created);
    crate::scratch::create(&base).map_err(|e| {
        CliError::Bwrap(format!(
            "bwrap: cannot create a directory in {}: {e}",
            base.display()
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

    /// Reads a command line, without carrying it out.
    fn read(args: &[&str]) -> Result<(Parser<'static>, Vec<Vec<u8>>), String> {
        let mut parser = Parser::new(args.len(), &Local);
        match parser.read(v(args)) {
            Ok(command) => Ok((parser, command)),
            Err(CliError::Bwrap(text)) => Err(text),
            Err(e) => panic!("{e:?}"),
        }
    }

    #[test]
    fn splits_operations_and_command() {
        let line = "--perms 0700 --dir /x --tmpfs /y -- /bin/sh -c --die-with-parent";
        let (parser, command) = read(&line.split(' ').collect::<Vec<_>>()).unwrap();
        let dir = |mode, dest: &str| (mode, dest.as_bytes().to_vec());
        let (x, y) = (dir(0o700, "/x"), dir(0o755, "/y"));
        assert_eq!(
            parser.ops,
            [
                Op::Dir { mode: x.0, dest: x.1 },
                Op::Tmpfs { mode: y.0, dest: y.1 }
            ]
        );
        assert_eq!(command, v(&["/bin/sh", "-c", "--die-with-parent"]));
        assert!(!parser.config.die_with_parent);
    }

    #[test]
    fn refuses_what_bubblewrap_refuses() {
        for (line, message) in [
            ("--bogus x", "Unknown option --bogus"),
            ("-x", "Unknown option -x"),
            ("--dir", "--dir takes an argument"),
            ("--chdir", "--chdir takes one argument"),
            ("--bind /a", "--bind takes two arguments"),
            ("--ro-bind-fd 1", "--bind-fd takes two arguments"),
            ("--info-fd x", "Invalid fd: x"),
            ("--sync-fd -1", "Invalid fd: -1"),
            ("--uid -1 x", "Invalid uid: -1"),
            ("--cap-add CAP_X x", "unknown cap: CAP_X"),
            (
                "--perms 0700 --bind / / x",
                "--perms must be followed by an option that creates a file",
            ),
            ("--perms 8 --dir /x x", "--perms takes an octal argument <= 07777"),
            ("--size 0 --tmpfs /x x", "--size takes a non-zero number of bytes"),
            ("--size 9 --dir /x x", "--size must be followed by --tmpfs"),
            ("--umask 1000 x", "--umask takes an octal argument <= 0777"),
            ("--umask +1 x", "--umask takes an octal argument <= 0777"),
            ("--setenv A=B c x", "setenv failed"),
            ("--argv0 a --argv0 b x", "--argv0 used multiple times"),
            (
                "--seccomp 1 --add-seccomp-fd 2 x",
                "--add-seccomp-fd cannot be combined with --seccomp",
            ),
            ("--overlay a b c", "--overlay requires at least one --overlay-src"),
        ] {
            let args: Vec<&str> = line.split(' ').collect();
            assert_eq!(read(&args).err(), Some(format!("bwrap: {message}")), "{line}");
        }
        let empty = read(&["--bind-try", "", "/x", "true"]);
        assert!(
            empty
                .err()
                .unwrap()
                .contains("does not take an empty path argument")
        );
    }

    #[test]
    fn numbers_are_read_as_c_reads_them() {
        assert_eq!(
            (decimal(b" 9"), decimal(b"+9"), decimal(b"9 ")),
            (Some(9), Some(9), None)
        );
        assert_eq!(
            (octal(b"0755"), octal(b""), octal(b"9")),
            (Some(0o755), None, None)
        );
        assert_eq!(
            (size(b"0x10"), size(b"010"), size(b"0")),
            (Some(16), Some(8), Some(0))
        );
        assert_eq!((size(b" 1"), size(b"18446744073709551616")), (None, None));
    }

    /// The arguments of a file end with the file: a `--` or a command in it does not reach the
    /// command line's own, and an empty one is an argument.
    #[test]
    fn an_arguments_file_holds_options_alone() {
        use std::io::{Seek, Write};
        use std::os::fd::AsRawFd;
        let mut f = tempfile::tempfile().unwrap();
        write!(f, "--setenv\0E\0\0--dir\0/x\0--\0ls\0-l").unwrap();
        f.rewind().unwrap();
        let fd = f.as_raw_fd().to_string();
        let (parser, command) = read(&["--args", &fd, "--dir", "/y", "true"]).unwrap();
        assert_eq!(parser.ops.len(), 2);
        assert_eq!(parser.env.get(&b"E"[..]), Some(&Vec::new()));
        assert_eq!(command, v(&["true"]));
        assert_eq!(parser.config.consumed_fds, [f.as_raw_fd()]);
        f.set_len(0).unwrap();
        f.rewind().unwrap();
        write!(f, "--args\0{fd}\0").unwrap();
        f.rewind().unwrap();
        let nested = read(&["--args", &fd, "true"]).err().unwrap();
        assert!(nested.ends_with("--args not supported in arguments file"));
        assert!(
            read(&vec!["--clearenv"; MAX_ARGS + 1])
                .err()
                .unwrap()
                .contains("maximum number")
        );
    }

    #[test]
    fn maps_options_to_the_configuration() {
        let line =
            "--die-with-parent --new-session --chdir app --setenv FOO bar --unshare-all --hostname box true";
        let config = parse(line.split(' ').map(OsString::from).collect(), &Local).unwrap();
        fs::remove_dir_all(std::ffi::OsStr::from_bytes(&config.cleanup_dirs[0])).unwrap();
        assert!(config.die_with_parent && config.kill_on_exit && config.new_session && config.bwrap_mode);
        assert_eq!(config.cwd, b"/app");
        assert_eq!(config.hostname.as_deref(), Some(&b"box"[..]));
        assert!(config.env.unwrap().contains(&CString::new("FOO=bar").unwrap()));
    }

    #[test]
    fn the_root_is_private() {
        use std::path::Path;
        let line = "--ro-bind /usr /usr --symlink usr/lib /lib -- /bin/true";
        let config = parse(line.split(' ').map(OsString::from).collect(), &Local).unwrap();
        let bind = config.bindings.iter().find(|b| b.guest == b"/usr").unwrap();
        assert!(bind.read_only && bind.host == b"/usr");
        let root = Path::new(std::ffi::OsStr::from_bytes(&config.root));
        assert!(root.join("usr").is_dir());
        assert_eq!(fs::read_link(root.join("lib")).unwrap(), Path::new("usr/lib"));
        let dir = Path::new(std::ffi::OsStr::from_bytes(&config.cleanup_dirs[0]));
        assert_eq!(root.parent(), Some(dir));
        fs::remove_dir_all(dir).unwrap();
    }
}
