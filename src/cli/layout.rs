//! The filesystem a bwrap command line describes, built up operation by
//! operation.
//!
//! bubblewrap mounts and creates in order, each operation on what the ones
//! before it left: a file made inside a bind is made in the bound directory,
//! and a mount hides whatever was mounted or made beneath it.  Here the
//! mounts are entries of a binding table over a private root, so every
//! operation resolves its path through the table as it stands (as the guest
//! will, see [`crate::fs::translate`]) and acts on the directory that walk
//! pinned.

use super::host::Host;
use crate::config::{Binding, Config};
use crate::fs::Fs;
use crate::fs::binding::{is_prefix, resolve_host};
use crate::fs::canon::Resolved;
use crate::fs::translate::translate;
use crate::sys::{Errno, Result, check, errno, strerror};
use std::ffi::CString;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

/// Mode of a directory made on the way to an operation's path.
const PARENT_MODE: u32 = 0o755;

/// What a path of the layout is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dir,
    Symlink,
    Other,
}

/// A layout under construction: `config.root` and `config.bindings` as the
/// operations so far left them.
pub struct Layout<'a> {
    config: &'a mut Config,
    host: &'a dyn Host,
    /// Directory of this launch, which holds the root and what is mounted over it.
    dir: PathBuf,
    /// Entries made in `dir`, which are named by number.
    made: usize,
    /// The table as a view, until the next change of it.
    view: Option<Fs>,
}

impl<'a> Layout<'a> {
    /// Starts with an empty root.
    ///
    /// # Arguments
    /// * `config` - The launch, its `root` an empty private directory.
    /// * `host` - The process the command line is interpreted for.
    /// * `dir` - A private directory for what the operations mount.
    pub fn new(config: &'a mut Config, host: &'a dyn Host, dir: PathBuf) -> Layout<'a> {
        config.root = resolve_host(&config.root);
        Layout {
            config,
            host,
            dir,
            made: 0,
            view: None,
        }
    }

    /// The table as it stands.  A nested launch's binds bring the requester's own beneath
    /// them, read-only ones included (see [`Host::carry`]).
    fn view(&mut self) -> &Fs {
        let (config, host) = (&*self.config, self.host);
        self.view.get_or_insert_with(|| {
            let mut now = Config {
                root: config.root.clone(),
                bindings: config.bindings.clone(),
                cleanup_dirs: config.cleanup_dirs.clone(),
                ..Config::default()
            };
            host.carry(&mut now);
            Fs::settled(now)
        })
    }

    /// Resolves `path` in the layout; a missing last component is a name in its parent.
    fn resolve(&mut self, path: &[u8], follow: bool) -> Result<Resolved> {
        translate(self.view(), std::process::id(), libc::AT_FDCWD, path, follow)
    }

    /// Resolves `path` and says what is there, `None` for nothing.
    fn look(&mut self, path: &[u8], follow: bool) -> Result<(Resolved, Option<Kind>)> {
        let at = self.resolve(path, follow)?;
        let kind = match at.mode_nofollow() {
            Ok(mode) => Some(match mode & libc::S_IFMT {
                libc::S_IFDIR => Kind::Dir,
                libc::S_IFLNK => Kind::Symlink,
                _ => Kind::Other,
            }),
            Err(libc::ENOENT) => None,
            Err(e) => return Err(e),
        };
        Ok((at, kind))
    }

    /// Fails with `EROFS` where `at` lies under a read-only mount.
    fn writable(&mut self, at: &Resolved) -> Result<()> {
        let read_only = self
            .view()
            .binding_for_guest(&at.guest)
            .is_some_and(|b| b.read_only);
        if read_only { Err(libc::EROFS) } else { Ok(()) }
    }

    /// Makes one directory with exactly `mode`.
    fn make_dir(&mut self, at: &Resolved, mode: u32) -> Result<()> {
        self.writable(at)?;
        let (dir, name, _) = at.at(true)?;
        check(unsafe { libc::mkdirat(dir, name.as_ptr(), mode) }.into())?;
        set_mode(at, mode)
    }

    /// Makes the directories `dest` lies in, where missing.
    ///
    /// # Arguments
    /// * `dest` - Path of an operation; one without a leading slash starts at the root too.
    /// * `mode` - Mode of the directories made.
    /// * `mount_point` - `dest` is for a mount, which stands without its parents: those
    ///   missing from a bound directory, or that cannot be made, are passed over.
    ///
    /// # Returns
    /// The canonical path of `dest` with its last component as given.
    fn make_parents(&mut self, dest: &[u8], mode: u32, mount_point: bool) -> Result<Vec<u8>> {
        let mut parts: Vec<&[u8]> = dest
            .split(|&c| c == b'/')
            .filter(|p| !p.is_empty() && *p != b".")
            .collect();
        let last = match parts.last() {
            Some(&p) if p != b".." => parts.pop(),
            _ => None,
        };
        let mut at = b"/".to_vec();
        for part in parts {
            if part == b".." {
                at.truncate(at.iter().rposition(|&c| c == b'/').unwrap_or(0).max(1));
                continue;
            }
            let path = join(&at, part);
            at = match self.look(&path, true) {
                Ok((next, Some(Kind::Dir))) => next.guest,
                Ok((_, Some(_))) => return Err(libc::ENOTDIR),
                Ok((next, None)) => {
                    if !mount_point {
                        self.make_dir(&next, mode)?;
                    } else if self.is_private(&next) {
                        let _ = self.make_dir(&next, mode);
                    }
                    next.guest
                }
                Err(_) if mount_point => path,
                Err(e) => return Err(e),
            };
        }
        Ok(match last {
            Some(name) => join(&at, name),
            None => at,
        })
    }

    /// Whether `at` lies in this launch's own directory, not in one the command line bound.
    fn is_private(&self, at: &Resolved) -> bool {
        is_prefix(self.dir.as_os_str().as_bytes(), &at.host)
    }

    /// [`Self::make_parents`] worded as bubblewrap words its failure.
    fn parents(&mut self, dest: &[u8], mode: u32) -> std::result::Result<Vec<u8>, String> {
        self.make_parents(dest, mode, false)
            .map_err(|e| failed("Can't mkdir parents for", dest, e))
    }

    /// Mounts host path `source` at `dest`.
    ///
    /// Everything mounted at or beneath `dest` goes, as a mount hides it.  The mount point is
    /// made where the layout's own directories lack it; one missing from a bound directory is
    /// left to [`crate::fs::glue`], which removes it again, and one that cannot be made does
    /// not keep the binding from answering for its path.
    ///
    /// # Errors
    /// bubblewrap's message where `dest` is a directory and the source is not, or the reverse.
    pub fn mount(
        &mut self,
        source: Vec<u8>,
        dest: &[u8],
        dir: bool,
        read_only: bool,
    ) -> std::result::Result<(), String> {
        let path = self
            .make_parents(dest, PARENT_MODE, true)
            .map_err(|e| failed("Can't mkdir parents for", dest, e))?;
        let guest = match self.look(&path, true) {
            Ok((_, Some(Kind::Dir))) if !dir => {
                return Err(format!("Destination is not a file {}", show(dest)));
            }
            Ok((_, Some(Kind::Symlink | Kind::Other))) if dir => {
                return Err(format!("Destination is not a directory {}", show(dest)));
            }
            Ok((at, Some(_))) => at.guest,
            Ok((at, None)) => {
                if self.is_private(&at) {
                    let _ = if dir {
                        self.make_dir(&at, PARENT_MODE)
                    } else {
                        self.writable(&at).and_then(|()| create(&at, 0o444)).map(|_| ())
                    };
                }
                at.guest
            }
            Err(_) => path,
        };
        self.config.bindings.retain(|b| !is_prefix(&guest, &b.guest));
        self.config.bindings.push(Binding {
            host: resolve_host(&source),
            guest,
            read_only,
        });
        self.view = None;
        Ok(())
    }

    /// Mounts an empty directory of its own at `dest`, for `--tmpfs`.
    pub fn tmpfs(&mut self, dest: &[u8], mode: u32) -> std::result::Result<(), String> {
        let path = self.next_entry();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)))
            .map_err(|e| failed("Can't mount tmpfs on", dest, io_errno(&e)))?;
        self.mount(path.as_os_str().as_bytes().to_vec(), dest, true, false)
    }

    /// Mounts a file of its own holding `data` at `dest`, for `--bind-data` and `--ro-bind-data`.
    pub fn data(
        &mut self,
        dest: &[u8],
        data: &[u8],
        mode: u32,
        read_only: bool,
    ) -> std::result::Result<(), String> {
        let path = self.next_entry();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(data))
            .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)))
            .map_err(|e| failed("Can't write data to file", dest, io_errno(&e)))?;
        self.mount(path.as_os_str().as_bytes().to_vec(), dest, false, read_only)
    }

    /// Mounts at `dest` what bubblewrap's `--dev` gives: a directory of its own with the
    /// harmless devices, the links to a process's own descriptors, and an empty `shm`, none of
    /// the machine's others.  The terminals are the host's, as there is no instance of `devpts`
    /// to be had without a namespace.
    ///
    /// # Arguments
    /// * `dest` - Where to mount it.
    /// * `terminal` - Host path of the terminal the launch writes to, for `console`.
    pub fn devices(&mut self, dest: &[u8], terminal: Option<Vec<u8>>) -> std::result::Result<(), String> {
        self.tmpfs(dest, 0o755)?;
        for name in ["null", "zero", "full", "random", "urandom", "tty", "ptmx"] {
            let node = [b"/dev/", name.as_bytes()].concat();
            // A container may lack one, which bubblewrap would refuse.
            if self.host.exists(&node) {
                self.mount(
                    self.host.host_path(&node),
                    &join(dest, name.as_bytes()),
                    false,
                    false,
                )?;
            }
        }
        for (name, target) in [
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
            ("fd", "/proc/self/fd"),
            ("core", "/proc/kcore"),
        ] {
            self.symlink(target.as_bytes(), &join(dest, name.as_bytes()))?;
        }
        self.dir(&join(dest, b"shm"), 0o755)?;
        if self.host.exists(b"/dev/pts") {
            self.mount(self.host.host_path(b"/dev/pts"), &join(dest, b"pts"), true, false)?;
        }
        if let Some(terminal) = terminal {
            self.mount(terminal, &join(dest, b"console"), false, false)?;
        }
        Ok(())
    }

    fn next_entry(&mut self) -> PathBuf {
        self.made += 1;
        self.dir.join(self.made.to_string())
    }

    /// Makes a directory; one already there is left as it is.
    pub fn dir(&mut self, dest: &[u8], mode: u32) -> std::result::Result<(), String> {
        let path = self.parents(dest, parent_mode(Some(mode)))?;
        let create = |e| failed("Can't create file", dest, e);
        match self.look(&path, true).map_err(create)? {
            (_, Some(Kind::Dir)) => Ok(()),
            (_, Some(_)) => Err(format!("Destination is not a directory {}", show(dest))),
            (at, None) => self.make_dir(&at, mode).map_err(create),
        }
    }

    /// Writes `data` to a file; one already there keeps its mode.
    pub fn file(&mut self, dest: &[u8], data: &[u8], perms: Option<u32>) -> std::result::Result<(), String> {
        let path = self.parents(dest, parent_mode(perms))?;
        let failed_to = |e| failed("Can't create file", dest, e);
        let (at, kind) = self.look(&path, true).map_err(failed_to)?;
        if kind == Some(Kind::Dir) {
            return Err(failed_to(libc::EISDIR));
        }
        self.writable(&at).map_err(failed_to)?;
        let fd = match kind {
            None => create(&at, perms.unwrap_or(0o666)),
            Some(_) => open(&at, libc::O_WRONLY | libc::O_TRUNC, 0),
        };
        std::fs::File::from(fd.map_err(failed_to)?)
            .write_all(data)
            .map_err(|e| failed("Can't write data to file", dest, io_errno(&e)))
    }

    /// Makes a symlink; one already there with the same target is left as it is.
    pub fn symlink(&mut self, target: &[u8], dest: &[u8]) -> std::result::Result<(), String> {
        let path = self.parents(dest, PARENT_MODE)?;
        let failed_to = |e| failed("Can't make symlink at", dest, e);
        let (at, kind) = self.look(&path, false).map_err(failed_to)?;
        if kind == Some(Kind::Symlink) {
            let now = read_link(&at).map_err(failed_to)?;
            if now == target {
                return Ok(());
            }
            return Err(format!(
                "Can't make symlink at {}: existing destination is {}",
                show(dest),
                show(&now)
            ));
        }
        if kind.is_some() {
            return Err(format!(
                "Can't make symlink at {}: destination exists and is not a symlink",
                show(dest)
            ));
        }
        let make = |at: &Resolved| -> Result<()> {
            let (dir, name, _) = at.at(true)?;
            let target = CString::new(target).map_err(|_| libc::EINVAL)?;
            check(unsafe { libc::symlinkat(target.as_ptr(), dir, name.as_ptr()) }.into()).map(|_| ())
        };
        self.writable(&at).and_then(|()| make(&at)).map_err(failed_to)?;
        self.view = None;
        Ok(())
    }

    /// Changes the mode of what `dest` names, itself no symlink.
    pub fn chmod(&mut self, dest: &[u8], mode: u32) -> std::result::Result<(), String> {
        let at = match self.look(&join(b"/", dest), false) {
            Ok((at, Some(_))) => at,
            Ok((_, None)) => return Err(failed("Can't open", dest, libc::ENOENT)),
            Err(e) => return Err(failed("Can't open", dest, e)),
        };
        self.writable(&at)
            .and_then(|()| set_mode(&at, mode))
            .map_err(|e| failed(&format!("Can't chmod 0{mode:o}"), dest, e))
    }

    /// Makes the mount at `dest` read-only, and no other: one beneath it stays as it is.  A
    /// directory that is no mount of the layout becomes one of itself.
    pub fn remount_read_only(&mut self, dest: &[u8]) -> std::result::Result<(), String> {
        let at = match self.look(&join(b"/", dest), true) {
            Ok((at, Some(_))) => at,
            Ok((_, None)) => return Err(failed("Can't create file", dest, libc::ENOENT)),
            Err(e) => return Err(failed("Can't mkdir parents for", dest, e)),
        };
        match self.config.bindings.iter_mut().find(|b| b.guest == at.guest) {
            Some(b) => b.read_only = true,
            None => self.config.bindings.push(Binding {
                host: at.host,
                guest: at.guest,
                read_only: true,
            }),
        }
        self.view = None;
        Ok(())
    }
}

/// `path` below the canonical directory `dir`.
fn join(dir: &[u8], path: &[u8]) -> Vec<u8> {
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(path);
    out
}

/// The mode of the directories made on the way to a file or directory of mode `perms`: open
/// to the group and to others only where it is.
fn parent_mode(perms: Option<u32>) -> u32 {
    let Some(perms) = perms else {
        return PARENT_MODE;
    };
    let mut mode = PARENT_MODE;
    if perms & 0o070 == 0 {
        mode &= !0o050;
    }
    if perms & 0o007 == 0 {
        mode &= !0o005;
    }
    mode
}

fn open(at: &Resolved, flags: i32, mode: u32) -> Result<OwnedFd> {
    let (dir, name, nofollow) = at.at(true)?;
    let flags = flags | libc::O_CLOEXEC | libc::O_NOCTTY | if nofollow { libc::O_NOFOLLOW } else { 0 };
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(errno());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Creates a file with exactly `mode`.
fn create(at: &Resolved, mode: u32) -> Result<OwnedFd> {
    let fd = open(at, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)?;
    check(unsafe { libc::fchmod(fd.as_raw_fd(), mode) }.into())?;
    Ok(fd)
}

fn set_mode(at: &Resolved, mode: u32) -> Result<()> {
    let (fd, _) = at.object(false)?;
    let path = crate::fs::canon::fd_path(&fd);
    check(unsafe { libc::chmod(path.as_ptr(), mode) }.into()).map(|_| ())
}

fn read_link(at: &Resolved) -> Result<Vec<u8>> {
    let (dir, name, _) = at.at(true)?;
    let mut buf = vec![0u8; crate::sys::PATH_MAX];
    let n = unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    buf.truncate(check(n as i64)? as usize);
    Ok(buf)
}

fn io_errno(e: &std::io::Error) -> Errno {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// A path for a message.
pub fn show(path: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(path)
}

/// `what path: reason`, the reason as C words it.
pub fn failed(what: &str, path: &[u8], e: Errno) -> String {
    let text = strerror(e);
    let reason = text.split(" (os error").next().unwrap_or(&text);
    format!("{what} {}: {reason}", show(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::host::Local;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    /// A layout's directory: `dir/root` empty, `dir/host` for the test's sources.
    fn scratch() -> (tempfile::TempDir, Config) {
        let tmp = tempfile::Builder::new()
            .prefix("proot-layout-")
            .tempdir()
            .unwrap();
        let top = tmp.path().canonicalize().unwrap();
        for d in ["run/root", "host/sub", "other"] {
            fs::create_dir_all(top.join(d)).unwrap();
        }
        fs::write(top.join("host/a"), "a").unwrap();
        let config = Config {
            root: bytes(&top.join("run/root")),
            ..Config::default()
        };
        (tmp, config)
    }

    fn bytes(p: &Path) -> Vec<u8> {
        p.as_os_str().as_bytes().to_vec()
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_mount_hides_what_was_mounted_beneath_it() {
        let (tmp, mut config) = scratch();
        let top = tmp.path().canonicalize().unwrap();
        let mut l = Layout::new(&mut config, &Local, top.join("run"));
        l.mount(bytes(&top.join("host")), b"/x/in", true, false).unwrap();
        l.mount(bytes(&top.join("other")), b"/x", true, true).unwrap();
        l.mount(bytes(&top.join("host")), b"/xy", true, false).unwrap();
        l.tmpfs(b"/x/deeper", 0o755).unwrap();
        let guests: Vec<&[u8]> = config.bindings.iter().map(|b| &b.guest[..]).collect();
        assert_eq!(guests, [&b"/x"[..], b"/xy", b"/x/deeper"]);
        assert!(!top.join("other/deeper").exists(), "left to glue");
    }

    #[test]
    fn entries_are_made_in_what_covers_them() {
        let (tmp, mut config) = scratch();
        let top = tmp.path().canonicalize().unwrap();
        let mut l = Layout::new(&mut config, &Local, top.join("run"));
        l.mount(bytes(&top.join("host")), b"/x", true, false).unwrap();
        l.mount(bytes(&top.join("other")), b"/ro", true, true).unwrap();
        l.dir(b"/x/new/er", 0o700).unwrap();
        l.file(b"/x/a", b"data", Some(0o640)).unwrap();
        l.symlink(b"a", b"/x/l").unwrap();
        l.symlink(b"a", b"/x/l").unwrap();
        l.tmpfs(b"/x/sub", 0o1777).unwrap();
        l.file(b"/x/sub/f", b"f", None).unwrap();
        assert!(
            l.symlink(b"b", b"/x/l")
                .unwrap_err()
                .ends_with("destination is a")
        );
        assert!(
            l.dir(b"/ro/d", 0o755)
                .unwrap_err()
                .ends_with("Read-only file system")
        );
        assert!(
            l.dir(b"/x/a", 0o755)
                .unwrap_err()
                .starts_with("Destination is not")
        );
        let host = top.join("host");
        assert_eq!(fs::read(host.join("a")).unwrap(), b"data");
        assert_eq!(
            (mode(&host.join("new")), mode(&host.join("new/er"))),
            (0o700, 0o700)
        );
        assert_eq!(fs::read_link(host.join("l")).unwrap(), Path::new("a"));
        assert!(!host.join("sub/f").exists(), "the tmpfs covers it");
        assert_eq!(
            (mode(&top.join("run/1")), mode(&top.join("run/1/f"))),
            (0o1777, 0o666)
        );
    }

    /// A symlink of a bound directory is followed as the guest follows it, never to the host
    /// path it would name outside, and a `..` goes no higher than the root.
    #[test]
    fn links_and_dots_stay_inside() {
        let (tmp, mut config) = scratch();
        let top = tmp.path().canonicalize().unwrap();
        symlink(top.join("other"), top.join("host/out")).unwrap();
        symlink("loop", top.join("host/loop")).unwrap();
        let mut l = Layout::new(&mut config, &Local, top.join("run"));
        l.mount(bytes(&top.join("host")), b"/x", true, false).unwrap();
        l.dir(b"/x/out/in", 0o755).ok();
        l.dir(b"/../../up", 0o755).unwrap();
        l.symlink(b"/up", b"/abs").unwrap();
        l.dir(b"/abs/in", 0o755).unwrap();
        l.dir(b"relative/x/", 0o755).unwrap();
        assert!(l.dir(b"/x/loop/in", 0o755).is_err());
        assert!(!top.join("other/in").exists());
        let root = top.join("run/root");
        assert!(root.join("up/in").is_dir() && root.join("relative/x").is_dir());
        assert!(!top.join("up").exists());
    }

    #[test]
    fn remounting_leaves_the_mounts_beneath() {
        let (tmp, mut config) = scratch();
        let top = tmp.path().canonicalize().unwrap();
        let mut l = Layout::new(&mut config, &Local, top.join("run"));
        l.mount(bytes(&top.join("host")), b"/x", true, false).unwrap();
        l.remount_read_only(b"/").unwrap();
        l.remount_read_only(b"/x/sub").unwrap();
        assert!(l.remount_read_only(b"/none").is_err());
        assert!(l.dir(b"/y", 0o755).is_err());
        l.dir(b"/x/y", 0o755).unwrap();
        let read_only: Vec<bool> = config.bindings.iter().map(|b| b.read_only).collect();
        assert_eq!(read_only, [false, true, true]);
    }
}
