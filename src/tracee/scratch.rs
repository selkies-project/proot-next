//! Room in the tracees' memory for what a rewritten exec names.
//!
//! The path and vector the kernel is to exec have to lie in the tracee's memory, and nothing of
//! it is known to be free: what is below the stack pointer belongs to the program's allocator
//! where the thread runs on a small stack of its own (a goroutine's, `posix_spawn`'s), to the
//! parent where the memory is a `vfork` parent's, and is unmapped past what the main stack has
//! grown to, which the kernel does not extend for a write from outside.  So the tracer has the
//! tracee map an area for it, by an `mmap` made in place of the exec (see `tracer`), and keeps
//! the area for the next one: a `vfork` child's exec leaves the area in its parent's memory,
//! whose later children take it again.

use std::collections::HashMap;

/// Least size of an area: most execs fit, so one area serves a process's children one after the other.
const AREA_MIN: usize = 32 * 1024;

/// One area.
#[derive(Clone, Debug)]
struct Area {
    addr: u64,
    len: usize,
    /// The thread whose exec it holds.
    user: Option<i32>,
}

/// The areas mapped so far, by the process whose memory they are in.
#[derive(Debug, Default)]
pub struct Scratch {
    areas: HashMap<i32, Vec<Area>>,
    /// The process whose memory a `vfork` child runs in.
    lender: HashMap<i32, i32>,
}

impl Scratch {
    /// The process whose memory `tgid` runs in.
    fn memory(&self, tgid: i32) -> i32 {
        self.lender.get(&tgid).copied().unwrap_or(tgid)
    }

    /// Bytes to map for an area of `need`.
    pub fn size(need: usize) -> usize {
        need.max(AREA_MIN)
    }

    /// Takes a free area of at least `need` bytes for an exec.
    ///
    /// # Arguments
    /// * `tgid` - The process.
    /// * `tid` - The thread making the exec.
    /// * `need` - Bytes to hold.
    ///
    /// # Returns
    /// The area's address, or `None` where one has to be mapped.
    pub fn take(&mut self, tgid: i32, tid: i32, need: usize) -> Option<u64> {
        let area = self
            .areas
            .get_mut(&self.memory(tgid))?
            .iter_mut()
            .find(|a| a.user.is_none() && a.len >= need)?;
        area.user = Some(tid);
        Some(area.addr)
    }

    /// Adds an area `tid` mapped, taken by it.
    pub fn add(&mut self, tgid: i32, tid: i32, addr: u64, len: usize) {
        let user = Some(tid);
        self.areas
            .entry(self.memory(tgid))
            .or_default()
            .push(Area { addr, len, user });
    }

    /// Forgets the area at `addr`, which the program unmapped.
    pub fn drop_area(&mut self, tgid: i32, addr: u64) {
        if let Some(areas) = self.areas.get_mut(&self.memory(tgid)) {
            areas.retain(|a| a.addr != addr);
        }
    }

    /// Frees what thread `tid` took: its exec is over, by a success, a failure or its exit.
    pub fn release(&mut self, tid: i32) {
        for area in self.areas.values_mut().flatten().filter(|a| a.user == Some(tid)) {
            area.user = None;
        }
    }

    /// Records that process `child` runs in the memory of `parent` until it execs.
    pub fn share(&mut self, parent: i32, child: i32) {
        self.lender.insert(child, self.memory(parent));
    }

    /// Records that process `child` got a copy of the memory of `parent`, its areas in it.
    pub fn copy(&mut self, parent: i32, child: i32) {
        if let Some(areas) = self.areas.get(&self.memory(parent)) {
            let free = areas.iter().map(|a| Area { user: None, ..*a }).collect();
            self.areas.insert(child, free);
        }
    }

    /// Forgets the memory of a process that is gone, or that an exec replaced.
    pub fn forget(&mut self, tgid: i32) {
        self.lender.remove(&tgid);
        self.areas.remove(&tgid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vfork_childs_area_stays_with_its_parent_for_the_next() {
        let mut s = Scratch::default();
        s.share(10, 11);
        assert_eq!(s.take(11, 11, 100), None);
        s.add(11, 11, 0x1000, Scratch::size(100));
        s.share(10, 12);
        assert_eq!(s.take(12, 12, 100), None, "held by the first child");
        s.release(11);
        s.forget(11);
        assert_eq!(s.take(12, 12, AREA_MIN + 1), None, "too small");
        assert_eq!(s.take(12, 12, 100), Some(0x1000));
        s.release(12);
        s.drop_area(12, 0x1000);
        assert_eq!(s.take(10, 10, 100), None);
    }

    #[test]
    fn a_forked_child_has_the_areas_at_the_same_addresses_free() {
        let mut s = Scratch::default();
        s.add(10, 10, 0x1000, AREA_MIN);
        s.copy(10, 11);
        assert_eq!(s.take(11, 11, 1), Some(0x1000));
        assert_eq!(s.take(10, 10, 1), None);
        s.forget(11);
        assert_eq!(s.take(11, 11, 1), None);
    }
}
