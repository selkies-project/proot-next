//! The addresses guests bound their unix sockets to.
//!
//! The kernel keeps the path a socket was bound by, which is the host's, or one through a
//! descriptor of the supervisor's, and `getsockname` answers with it.  A program that hands
//! that name to its clients (Python's `multiprocessing` does) sends them to a path the guest
//! does not have.  What the guest asked for is kept here by the socket's inode and answers
//! instead.

use crate::fs::Fs;
use crate::fs::translate::{detranslate_path, read_link};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

/// One bound socket.
#[derive(Clone, Debug)]
struct Name {
    /// `sun_path` as the guest gave it.
    guest: Vec<u8>,
    /// `sun_path` as the kernel was given it.
    kernel: Vec<u8>,
    /// The directory `kernel` names through its descriptor: held open, no other socket gets
    /// the same path by a descriptor of the same number.
    _parent: Option<Arc<OwnedFd>>,
    /// Counts the binds, the latest of those by one path being the one that stands there.
    bind: u64,
}

/// The names of the unix sockets guests bound by a path the kernel got another for.
#[derive(Debug, Default)]
pub struct SocketNames {
    by_inode: Mutex<HashMap<u64, Name>>,
}

impl SocketNames {
    /// Records that socket `inode` is bound to `guest`, by the path `kernel`, and forgets the
    /// sockets that are gone.
    ///
    /// # Arguments
    /// * `parent` - The directory `kernel` names by a descriptor, if it does.
    pub fn bound(&self, inode: u64, guest: &[u8], kernel: &[u8], parent: Option<Arc<OwnedFd>>) {
        let mut names = self.by_inode.lock().unwrap();
        if !names.is_empty() {
            let live = paths();
            names.retain(|inode, _| live.contains_key(inode));
        }
        let name = Name {
            guest: guest.to_vec(),
            kernel: kernel.to_vec(),
            _parent: parent,
            bind: names.values().map(|n| n.bind + 1).max().unwrap_or(0),
        };
        names.insert(inode, name);
    }

    /// Whether no socket was bound that way.
    pub fn is_empty(&self) -> bool {
        self.by_inode.lock().unwrap().is_empty()
    }

    /// The path the guest knows socket `inode` by: the one it was bound to, or, for a
    /// connection a listener accepted, the listener's.
    ///
    /// # Returns
    /// `None` for a socket without a path, whose address is the kernel's to give.
    pub fn of(&self, fs: &Fs, inode: u64) -> Option<Vec<u8>> {
        // The table also says that the bind was made, and not refused.
        let kernel = paths().remove(&inode)?;
        let names = self.by_inode.lock().unwrap();
        let name = names.get(&inode).filter(|n| n.kernel == kernel).or_else(|| {
            let same = names.values().filter(|n| n.kernel == kernel);
            same.max_by_key(|n| n.bind)
        });
        Some(name.map_or_else(|| detranslate_path(fs, &kernel), |n| n.guest.clone()))
    }
}

/// The paths of the bound unix sockets of this network namespace, by inode.
fn paths() -> HashMap<u64, Vec<u8>> {
    let table = std::fs::read("/proc/net/unix").unwrap_or_default();
    table
        .split(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            // Seven columns, the inode last and padded, then the path, which may hold blanks.
            let path = line.windows(2).position(|w| w == b" /")? + 1;
            let inode = line[..path].split(|&b| b == b' ').rfind(|c| !c.is_empty())?;
            Some((
                std::str::from_utf8(inode).ok()?.parse().ok()?,
                line[path..].to_vec(),
            ))
        })
        .collect()
}

/// The inode of the unix socket thread `tid` has at `fd`, `None` for any other descriptor.
pub fn unix_socket(tid: u32, fd: i32) -> Option<u64> {
    let link = format!("/proc/{tid}/fd/{fd}");
    let name = read_link(link.as_bytes()).ok()?;
    let inode = name.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    let c = CString::new(link).ok()?;
    let mut protocol = [0u8; 16];
    let attribute = c"system.sockprotoname";
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            attribute.as_ptr(),
            protocol.as_mut_ptr().cast(),
            protocol.len(),
        )
    };
    // A kernel that does not tell leaves it to the table of unix sockets.
    if n >= 0 && !protocol.starts_with(b"UNIX") {
        return None;
    }
    std::str::from_utf8(inode).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn a_socket_is_known_by_the_path_the_guest_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("a b");
        let bytes = host.as_os_str().as_encoded_bytes();
        let listener = std::os::unix::net::UnixListener::bind(&host).unwrap();
        let client = std::os::unix::net::UnixStream::connect(&host).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let me = std::process::id();
        let inode = |fd: i32| unix_socket(me, fd).unwrap();
        let fs = Fs::new(&crate::config::Config::default());
        let names = SocketNames::default();
        assert_eq!(names.of(&fs, inode(listener.as_raw_fd())), Some(bytes.to_vec()));
        names.bound(inode(listener.as_raw_fd()), b"/guest/s", bytes, None);
        for s in [listener.as_raw_fd(), accepted.as_raw_fd()] {
            assert_eq!(names.of(&fs, inode(s)), Some(b"/guest/s".to_vec()));
        }
        assert_eq!(names.of(&fs, inode(client.as_raw_fd())), None, "bound to nothing");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(unix_socket(me, tcp.as_raw_fd()), None);
        assert_eq!(unix_socket(me, -1), None);
    }
}
