//! The directories a launch makes for itself outside the rootfs, and those
//! a launch that was killed left behind.
//!
//! A supervisor ended by `SIGKILL` removes nothing.  Each directory holds a
//! file its supervisor keeps locked, so the next launch can tell one that is
//! in use, by a process it may not even see from its own pid namespace, from
//! one whose supervisor is gone, and remove that.  A directory without the
//! file is none of these and left alone.

use std::fs::{DirBuilder, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Name of the locked file.
const LOCK: &str = "lock";

/// The directories in use, with their locks.
static CLAIMED: Mutex<Vec<(PathBuf, File)>> = Mutex::new(Vec::new());

/// Marks `dir`, just made, as in use until [`remove`] or the end of the process.
///
/// Where it cannot be locked it goes unmarked, and stays if the supervisor is killed.
pub fn claim(dir: &Path) {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(LOCK));
    // Whatever the umask is, a later launch has to be able to open it.
    if let Ok(file) = lock
        && file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .is_ok()
        && locks(&file)
    {
        claimed().push((dir.to_path_buf(), file));
    }
}

fn claimed() -> std::sync::MutexGuard<'static, Vec<(PathBuf, File)>> {
    CLAIMED.lock().unwrap_or_else(|e| e.into_inner())
}

fn locks(file: &File) -> bool {
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Removes a directory of this launch.
pub fn remove(dir: &Path) {
    remove_tree(dir);
    claimed().retain(|(d, _)| d != dir);
}

/// Removes the directories in `base` whose supervisor is gone.
///
/// # Arguments
/// * `base` - A directory launches make theirs in.
/// * `ours` - Whether a name is one they give.
pub fn sweep(base: &Path, ours: impl Fn(&str) -> bool) {
    let uid = unsafe { libc::getuid() };
    for entry in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if !entry.file_name().to_str().is_some_and(&ours) {
            continue;
        }
        let dir = entry.path();
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && m.uid() == uid) {
            continue;
        }
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(LOCK));
        // An open lock file of the launch making the directory now is empty and locked, or not
        // locked yet for a moment: it is left the time to.
        if let Ok(file) = lock
            && file.metadata().is_ok_and(|m| settled(&m))
            && locks(&file)
        {
            remove_tree(&dir);
        }
    }
}

/// Whether a lock file is older than the moment between its creation and its lock.
fn settled(meta: &std::fs::Metadata) -> bool {
    let age = meta.modified().map(|t| t.elapsed());
    matches!(age, Ok(Ok(age)) if age.as_secs() >= 2)
}

/// Removes a directory and all in it, those closed to their owner too: a guest, or `--perms`,
/// makes such.
pub fn remove_tree(dir: &Path) {
    let Err(e) = std::fs::remove_dir_all(dir) else {
        return;
    };
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        open_up(dir);
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn open_up(dir: &Path) {
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            open_up(&entry.path());
        }
    }
}

/// Creates a private directory with a new name in `base` and claims it.
///
/// # Errors
/// The `mkdir` error.
pub fn create(base: &Path) -> std::io::Result<PathBuf> {
    let pid = std::process::id();
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ u64::from(pid).rotate_left(32);
    loop {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let dir = base.join(format!("{pid}-{:08x}", seed as u32));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                claim(&dir);
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Creates a private directory in the one this user has in `base`, `proot-next-u<uid>`, and removes
/// from there those whose supervisor is gone.
///
/// # Errors
/// Where `base` cannot hold a directory of this user's alone ([`crate::sys::make_private_dir`]).
pub fn create_own(base: &Path) -> std::io::Result<PathBuf> {
    let own = base.join(format!("proot-next-u{}", unsafe { libc::getuid() }));
    let mut tries = 0;
    loop {
        let made = crate::sys::make_private_dir(&own).and_then(|()| {
            sweep(&own, is_created);
            create(&own)
        });
        // A launch that ended in between may have removed the empty directory, at any step.
        let gone = |e: &std::io::Error| {
            use std::io::ErrorKind::{NotFound, PermissionDenied};
            matches!(e.kind(), NotFound | PermissionDenied)
                && std::fs::symlink_metadata(&own).map_or(true, |m| crate::sys::is_private(&m))
        };
        if tries == 100 || !made.as_ref().is_err_and(gone) {
            return made;
        }
        tries += 1;
    }
}

/// Removes a directory [`create_own`] made, and the one it lies in where that is empty now.
pub fn remove_own(dir: &Path) {
    remove(dir);
    let own = |d: &&Path| {
        d.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("proot-next-u"))
    };
    if let Some(own) = dir.parent().filter(own) {
        let _ = std::fs::remove_dir(own);
    }
}

/// Whether `name` is one [`create`] gives.
pub fn is_created(name: &str) -> bool {
    let digits = |s: &str, hex: bool| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_digit() || hex && b.is_ascii_hexdigit())
    };
    name.split_once('-')
        .is_some_and(|(pid, seed)| digits(pid, false) && seed.len() == 8 && digits(seed, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn age(dir: &Path) {
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        File::open(dir.join(LOCK)).unwrap().set_modified(then).unwrap();
    }

    #[test]
    fn only_what_nobody_holds_is_swept() {
        let tmp = tempfile::tempdir().unwrap();
        let held = create(tmp.path()).unwrap();
        let left = create(tmp.path()).unwrap();
        let closed = left.join("closed/in");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::set_permissions(left.join("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        // Its supervisor is gone, and the lock with it.
        claimed().retain(|(d, _)| *d != left);
        let other = tmp.path().join("1-0123abcd");
        std::fs::create_dir(&other).unwrap();
        sweep(tmp.path(), is_created);
        assert!(left.exists(), "it may be a launch about to lock it");
        age(&held);
        age(&left);
        // A program another test starts just now has the lock too until its exec.
        for _ in 0..100 {
            sweep(tmp.path(), is_created);
            if !left.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!left.exists() && held.exists() && other.exists());
        remove(&held);
        assert!(!held.exists());
    }

    /// Launches that end while others begin remove the directory they share only once it is empty.
    #[test]
    fn a_directory_of_ones_own_is_shared_and_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let dir = create_own(tmp.path()).unwrap();
                        assert!(dir.join(LOCK).exists());
                        remove_own(&dir);
                    }
                });
            }
        });
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
