//! Answers a signal kept from the thread they were for.
//!
//! Before Linux 5.19 a signal ends a call the supervisor has received. The call was carried out,
//! and the thread then makes it again, by the kernel's restart, the tracer's or the stub's: a
//! second `mkdir` would find its own directory there and answer `EEXIST`, and a second `chdir` to
//! `..` go up once more. The answer that could not be delivered is kept for a moment and given to
//! the same call of the same thread. Later kernels hold the signal back, and nothing is kept.

use super::notify::Req;
use super::nr::*;
use crate::procs::Call;
use crate::sys::Result;
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long an answer is kept: a call made again comes as soon as the signal's handler returns.
const KEPT: Duration = Duration::from_secs(1);

/// Bytes of a `sockaddr_un`, and of `openat2`'s first `struct open_how`.
const SOCKADDR_UN: u64 = 110;
const OPEN_HOW: u64 = 24;

/// What tells a call from another of the same thread: its number and arguments, and what those of
/// them that are addresses lead to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    call: Call,
    texts: Vec<Vec<u8>>,
}

impl Made {
    /// The call of a notification, `None` for one that may be carried out twice, or that waits.
    ///
    /// # Arguments
    /// * `r` - The notification.
    /// * `nr` - Canonical syscall number.
    pub(super) fn of(r: &Req, nr: i64) -> Option<Made> {
        let paths: &[usize] = match nr {
            OPEN | CREAT | MKDIR | RMDIR | UNLINK | MKNOD | CHDIR | CHROOT => &[0],
            OPENAT | OPENAT2 | MKDIRAT | MKNODAT | UNLINKAT => &[1],
            RENAME | LINK | SYMLINK | SETXATTR | LSETXATTR | REMOVEXATTR | LREMOVEXATTR => &[0, 1],
            RENAMEAT | RENAMEAT2 | LINKAT => &[1, 3],
            SYMLINKAT => &[0, 2],
            BIND => &[],
            _ => return None,
        };
        let mut texts: Vec<Vec<u8>> = paths.iter().map(|&i| r.path(i)).collect::<Result<_>>().ok()?;
        match nr {
            BIND => texts.push(r.read(r.arg(1), r.arg(2).min(SOCKADDR_UN) as usize).ok()?),
            OPENAT2 => texts.push(r.read(r.arg(2), OPEN_HOW as usize).ok()?),
            _ => {}
        }
        Some(Made {
            call: r.call(),
            texts,
        })
    }
}

/// An answer that was not delivered.
#[derive(Debug)]
pub enum Answer {
    /// The call's result, or its errno.
    Value(Result<i64>),
    /// The descriptor an open is answered with, and whether it is to close on exec.
    Fd(OwnedFd, bool),
}

/// The calls being carried out and the answers kept, by thread.
#[derive(Debug, Default)]
struct Calls {
    underway: Vec<(i32, Made)>,
    kept: HashMap<i32, (Made, Answer, Instant)>,
}

/// See the module's description.
#[derive(Debug, Default)]
pub struct Undelivered {
    calls: Mutex<Calls>,
    ended: Condvar,
}

impl Undelivered {
    /// Begins to carry out `made` for thread `tid`, to be ended by [`Undelivered::end`].
    ///
    /// Where the same call of the thread is still being carried out for a notification that was
    /// withdrawn, that one is waited for.  Another call that names the same path as an answer kept
    /// ends the wait for it, as `made` may then do its work anew; one that does not may be the
    /// signal handler's.
    ///
    /// # Returns
    /// The answer, where the call was carried out already.
    pub fn begin(&self, tid: i32, made: &Made) -> Option<Answer> {
        let mut calls = self.calls.lock().unwrap();
        while calls.underway.iter().any(|(t, m)| *t == tid && m == made) {
            calls = self.ended.wait(calls).unwrap();
        }
        calls.underway.push((tid, made.clone()));
        let (was, _, at) = calls.kept.get(&tid)?;
        if at.elapsed() < KEPT && !was.texts.iter().any(|t| made.texts.contains(t)) {
            return None;
        }
        let (was, answer, at) = calls.kept.remove(&tid)?;
        (was == *made && at.elapsed() < KEPT).then_some(answer)
    }

    /// Ends what [`Undelivered::begin`] began, with the answer where it was not delivered.
    pub fn end(&self, tid: i32, made: Made, undelivered: Option<Answer>) {
        let mut calls = self.calls.lock().unwrap();
        if let Some(i) = calls.underway.iter().position(|(t, m)| *t == tid && *m == made) {
            calls.underway.swap_remove(i);
        }
        if let Some(answer) = undelivered {
            calls.kept.retain(|_, (_, _, at)| at.elapsed() < KEPT);
            calls.kept.insert(tid, (made, answer, Instant::now()));
        }
        drop(calls);
        self.ended.notify_all();
    }

    /// Forgets the threads for which `gone` holds.
    pub fn forget(&self, gone: impl Fn(i32) -> bool) {
        self.calls.lock().unwrap().kept.retain(|&tid, _| !gone(tid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(nr: i64, name: &[u8]) -> Made {
        Made {
            call: (nr, [0x1000, 0o755, 0, 0, 0, 0]),
            texts: vec![name.to_vec()],
        }
    }

    /// An answer goes to the same call of the same thread, once, and to no other: not where the
    /// buffer holds another name by then, nor after another call on the same path.  One a signal
    /// handler makes in between does not count.
    #[test]
    fn an_answer_is_for_its_own_call() {
        let calls = Undelivered::default();
        let make = |tid, made: &Made, undelivered| {
            let had = calls.begin(tid, made);
            calls.end(tid, made.clone(), undelivered);
            had.map(|answer| match answer {
                Answer::Value(v) => v,
                Answer::Fd(..) => panic!("a descriptor"),
            })
        };
        let a = call(MKDIR, b"a");
        let ok = || Some(Answer::Value(Ok(0)));
        assert_eq!(make(7, &a, ok()), None);
        assert_eq!(make(8, &a, None), None);
        assert_eq!(make(7, &call(OPEN, b"log"), None), None);
        assert_eq!(make(7, &call(MKDIR, b"b"), None), None);
        assert_eq!(make(7, &a, None), Some(Ok(0)));
        assert_eq!(make(7, &a, Some(Answer::Value(Err(libc::EACCES)))), None);
        assert_eq!(make(7, &call(RMDIR, b"a"), None), None);
        assert_eq!(make(7, &a, ok()), None);
        calls.forget(|tid| tid == 7);
        assert_eq!(make(7, &a, None), None);
    }

    /// A call made again while the first is being carried out waits for its answer.
    #[test]
    fn a_call_made_again_waits_for_the_first() {
        let calls = Undelivered::default();
        let a = call(MKDIR, b"a");
        assert!(calls.begin(7, &a).is_none());
        std::thread::scope(|s| {
            let again = s.spawn(|| {
                let had = calls.begin(7, &a);
                calls.end(7, a.clone(), None);
                matches!(had, Some(Answer::Value(Ok(5))))
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!again.is_finished());
            calls.end(7, a.clone(), Some(Answer::Value(Ok(5))));
            assert!(again.join().unwrap());
        });
    }
}
