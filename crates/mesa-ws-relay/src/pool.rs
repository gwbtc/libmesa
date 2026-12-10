//! Fixed UDP lane-port pool (doc/26 §3.4).
//!
//! Hands out the least-recently-freed port. A freed port stays out of use for
//! the quarantine period, so a ship still sending to guest A's old lane cannot
//! reach guest B, who would otherwise inherit A's port.

use std::collections::VecDeque;

use crate::PortRange;

/// Least-recently-freed port pool with quarantine.
#[derive(Clone, Debug)]
pub struct PortPool {
    /// Free ports in the order they become usable. `None` marks a port that was
    /// never handed out. Entries are pushed in non-decreasing time order, so if
    /// the front is quarantined, every later entry is too.
    free: VecDeque<(u16, Option<u64>)>,
    quarantine_ms: u64,
}

impl PortPool {
    /// All ports of `range`, never used, lowest first.
    pub fn new(range: PortRange, quarantine_ms: u64) -> Self {
        Self {
            free: (range.first..=range.last).map(|p| (p, None)).collect(),
            quarantine_ms,
        }
    }

    /// The least-recently-freed port whose quarantine has expired at `now_ms`.
    pub fn alloc(&mut self, now_ms: u64) -> Option<u16> {
        let &(port, freed) = self.free.front()?;
        if let Some(at) = freed {
            if now_ms < at.saturating_add(self.quarantine_ms) {
                return None;
            }
        }
        self.free.pop_front();
        Some(port)
    }

    /// Return `port`, freed at `now_ms`. It becomes usable again at
    /// `now_ms + quarantine`.
    pub fn free(&mut self, port: u16, now_ms: u64) {
        debug_assert!(self.free.iter().all(|&(p, _)| p != port), "double free");
        // Keep the queue in time order even if the caller's clock jitters.
        let at = self
            .free
            .back()
            .and_then(|&(_, t)| t)
            .map_or(now_ms, |t| t.max(now_ms));
        self.free.push_back((port, Some(at)));
    }

    /// Number of ports not currently handed out (quarantined or not).
    pub fn available(&self) -> usize {
        self.free.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(first: u16, last: u16) -> PortRange {
        PortRange { first, last }
    }

    #[test]
    fn least_recently_freed_order() {
        let mut pool = PortPool::new(range(100, 103), 0);
        assert_eq!(pool.alloc(0), Some(100));
        assert_eq!(pool.alloc(0), Some(101));
        assert_eq!(pool.alloc(0), Some(102));
        pool.free(101, 5);
        pool.free(100, 6);
        // Never-used 103 first, then 101 (freed earlier), then 100.
        assert_eq!(pool.alloc(10), Some(103));
        assert_eq!(pool.alloc(10), Some(101));
        assert_eq!(pool.alloc(10), Some(100));
        assert_eq!(pool.alloc(10), None);
    }

    #[test]
    fn not_lowest_free() {
        let mut pool = PortPool::new(range(100, 101), 0);
        assert_eq!(pool.alloc(0), Some(100));
        assert_eq!(pool.alloc(0), Some(101));
        pool.free(100, 1);
        pool.free(101, 2);
        assert_eq!(pool.alloc(3), Some(100));
        pool.free(100, 4);
        // A lowest-free pool would hand out 100 again here.
        assert_eq!(pool.alloc(5), Some(101));
    }

    #[test]
    fn quarantine_holds_freed_port() {
        let mut pool = PortPool::new(range(100, 100), 120_000);
        assert_eq!(pool.alloc(0), Some(100));
        assert_eq!(pool.alloc(0), None);
        pool.free(100, 1_000);
        assert_eq!(pool.alloc(1_000), None);
        assert_eq!(pool.alloc(120_999), None);
        assert_eq!(pool.alloc(121_000), Some(100));
    }

    #[test]
    fn quarantine_does_not_block_fresh_ports() {
        let mut pool = PortPool::new(range(100, 101), 120_000);
        assert_eq!(pool.alloc(0), Some(100));
        pool.free(100, 10);
        assert_eq!(pool.alloc(20), Some(101), "never-used port is free at once");
        assert_eq!(pool.alloc(20), None, "100 is still quarantined");
        assert_eq!(pool.available(), 1);
    }

    #[test]
    fn zero_quarantine_reuses_at_once() {
        let mut pool = PortPool::new(range(100, 100), 0);
        assert_eq!(pool.alloc(0), Some(100));
        pool.free(100, 7);
        assert_eq!(pool.alloc(7), Some(100));
    }
}
