//! Path strings of tracees that stand rewritten for a call under way (no ptrace).
//!
//! The string is the program's own memory, which its other threads, and those a `vfork`ed
//! child shares it with, read at the same time: a program that spawns one constant path from
//! several threads would exec the alias it finds there.  What a string holds for the program is
//! kept here while any call has it rewritten, answers every read of it, and is put back by the
//! last of those calls.

use crate::tracee::mem::Mem;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Where a rewritten string is: the process whose memory it is counted under, and its address.
pub type Place = (i32, u64);

/// One rewritten string.
#[derive(Debug)]
struct Rewrite {
    /// The program's bytes: the string and its NUL.
    original: Vec<u8>,
    /// What stands over the front of them.
    written: Vec<u8>,
    /// Calls that have not consumed it yet.
    users: usize,
}

/// How long, and how many, strings put back are remembered for a child to come.
const PAST_TTL: Duration = Duration::from_secs(2);
const PAST_MAX: usize = 256;

/// A string put back.
#[derive(Debug)]
struct Past {
    /// When.
    at: Instant,
    /// Where.
    place: Place,
    /// The program's bytes.
    original: Vec<u8>,
    /// What stood over the front of them.
    written: Vec<u8>,
}

/// Low bits of [`Rewrites::changes`], the number of strings.
const COUNT_BITS: u32 = 24;
const COUNT_MASK: u64 = (1 << COUNT_BITS) - 1;

/// The rewritten strings of every tracee.
#[derive(Debug, Default)]
pub struct Rewrites {
    strings: Mutex<HashMap<Place, Rewrite>>,
    /// Their number, and above it one for each time any was written or put back, so that a
    /// read during which neither happened costs nothing.
    changes: AtomicU64,
    /// Strings put back lately, by when: a process forked while one stood rewritten has the
    /// rewritten bytes in its own memory.
    past: Mutex<VecDeque<Past>>,
}

impl Rewrites {
    /// Writes `written` over the string `original` at `place` for a call of thread `tid`.
    /// Each call that returned `Ok` is to be ended with [`Rewrites::release`].
    ///
    /// # Errors
    /// The errno of the write.
    pub fn write(&self, tid: u32, place: Place, original: &[u8], written: &[u8]) -> crate::sys::Result<()> {
        let mut strings = self.strings.lock().unwrap();
        self.changing(strings.len() + 1);
        // Over what another call wrote, the string's own bytes go behind this one's.
        let bytes = match strings.get(&place) {
            Some(before) => {
                let rest = before.original.get(written.len()..before.written.len());
                [written, rest.unwrap_or_default()].concat()
            }
            None => written.to_vec(),
        };
        if let Err(e) = Mem.write_force(tid, place.1, &bytes) {
            self.changing(strings.len());
            return Err(e);
        }
        let rewrite = strings.entry(place).or_insert_with(|| Rewrite {
            original: original.to_vec(),
            written: Vec::new(),
            users: 0,
        });
        rewrite.written = written.to_vec();
        rewrite.users += 1;
        Ok(())
    }

    /// Records that a string is about to be written, or was put back, and how many stand
    /// rewritten.  Called with the strings locked.
    fn changing(&self, count: usize) {
        let before = self.changes.load(Ordering::SeqCst) >> COUNT_BITS;
        self.changes
            .store((before + 1) << COUNT_BITS | count as u64, Ordering::SeqCst);
    }

    /// Reads a program's string as the program has it.
    ///
    /// # Arguments
    /// * `place` - Where the string is, asked for only while any stands rewritten.
    /// * `read` - Reads what the memory holds.
    ///
    /// # Errors
    /// What `read` fails with.
    pub fn read(
        &self,
        place: impl Fn() -> Place,
        read: impl Fn() -> crate::sys::Result<Vec<u8>>,
    ) -> crate::sys::Result<Vec<u8>> {
        let before = self.changes.load(Ordering::SeqCst);
        let bytes = read()?;
        if before & COUNT_MASK == 0 && self.changes.load(Ordering::SeqCst) == before {
            return Ok(bytes);
        }
        let place = place();
        // Nothing is written or put back while this reads.
        let strings = self.strings.lock().unwrap();
        let bytes = read()?;
        Ok(match strings.get(&place) {
            Some(r) if r.written.strip_suffix(b"\0") == Some(&bytes) => {
                r.original[..r.original.len() - 1].to_vec()
            }
            _ => bytes,
        })
    }

    /// Ends one call's use of the string at `place`, and puts the program's bytes back after
    /// the last one, where the memory still holds exactly what was written, the rest of the
    /// string after it: a buffer that was freed or reused since is left alone, as writing into
    /// it would corrupt whatever lives there now.
    ///
    /// # Returns
    /// `false` when the bytes were due and not put back.
    pub fn release(&self, place: Place) -> bool {
        let mut strings = self.strings.lock().unwrap();
        let Some(rewrite) = strings.get_mut(&place) else {
            return true;
        };
        rewrite.users -= 1;
        if rewrite.users > 0 {
            return true;
        }
        let Rewrite {
            original, written, ..
        } = strings.remove(&place).unwrap();
        let back = put_back(place, &original, &written);
        let mut past = self.past.lock().unwrap();
        while past
            .front()
            .is_some_and(|p| past.len() >= PAST_MAX || p.at.elapsed() > PAST_TTL)
        {
            past.pop_front();
        }
        past.push_back(Past {
            at: Instant::now(),
            place,
            original,
            written,
        });
        // Only now: a read that finds none rewritten takes the memory as it is.
        self.changing(strings.len());
        back
    }

    /// Puts back, in a new process, the strings of its parent that stood rewritten when it was
    /// forked, copied with the rest of the parent's memory.
    ///
    /// # Arguments
    /// * `parent` - The process whose memory it got a copy of.
    /// * `child` - The new process.
    pub fn mend(&self, parent: i32, child: i32) {
        let mend = |place: &Place, original: &[u8], written: &[u8]| {
            if place.0 == parent {
                put_back((child, place.1), original, written);
            }
        };
        let strings = self.strings.lock().unwrap();
        for (place, r) in strings.iter() {
            mend(place, &r.original, &r.written);
        }
        for p in self.past.lock().unwrap().iter() {
            mend(&p.place, &p.original, &p.written);
        }
    }

    /// Forgets the strings of a process that is gone, or whose memory an exec replaced.
    pub fn forget(&self, pid: i32) {
        if self.changes.load(Ordering::SeqCst) & COUNT_MASK == 0 {
            return;
        }
        let mut strings = self.strings.lock().unwrap();
        strings.retain(|(owner, _), _| *owner != pid);
        self.changing(strings.len());
    }
}

/// Writes a string's own bytes back where the memory holds exactly what was written over them.
///
/// # Returns
/// Whether it did.
fn put_back(place: Place, original: &[u8], written: &[u8]) -> bool {
    let (front, rest) = original.split_at(written.len());
    Mem.replace(place.0 as u32, place.1, &[written, rest].concat(), front)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_two_calls_rewrote_reads_as_the_programs_and_is_put_back_by_the_last() {
        let r = Rewrites::default();
        let me = std::process::id();
        let string = *b"/bin/true\0";
        let place = (me as i32, string.as_ptr() as u64);
        let now = || unsafe { std::ptr::read_volatile(&string) };
        let holds = |at: u64| r.read(|| (me as i32, at), || Mem.read_cstr(me, at)).unwrap();
        assert_eq!(holds(place.1), b"/bin/true", "nothing rewritten");
        r.write(me, place, b"/bin/true\0", b"e\0").unwrap();
        assert_eq!(&now()[..2], b"e\0");
        assert_eq!(holds(place.1), b"/bin/true");
        assert_eq!(holds(place.1 + 5), b"true", "another string is as it stands");
        r.write(me, place, b"/bin/true\0", b"e\0").unwrap();
        assert!(r.release(place));
        assert_eq!(&now()[..2], b"e\0", "one call still needs it");
        assert!(r.release(place));
        assert_eq!(&now(), b"/bin/true\0");
        assert_eq!(r.changes.load(Ordering::SeqCst) & COUNT_MASK, 0);
        assert_eq!(holds(place.1), b"/bin/true");
        for (first, second) in [(&b"xy/true\0"[..], &b"e\0"[..]), (b"e\0", b"xy/true\0")] {
            r.write(me, place, b"/bin/true\0", first).unwrap();
            r.write(me, place, b"/bin/true\0", second).unwrap();
            assert!(r.release(place) && r.release(place));
            assert_eq!(&now(), b"/bin/true\0", "replacements of two lengths");
        }
        assert!(r.write(me, (me as i32, 8), b"x\0", b"e\0").is_err());
        assert_eq!(r.changes.load(Ordering::SeqCst) & COUNT_MASK, 0);
    }
}
