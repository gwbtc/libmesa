//! Two-dimensional token bucket: packets per second and bytes per second.
//!
//! Tokens are kept in thousandths so refill is exact integer arithmetic on a
//! millisecond clock. The burst allowance is one second's worth of each rate.

/// A packets-and-bytes token bucket on a caller-supplied millisecond clock.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    pps: u64,
    bps: u64,
    /// Thousandths of a packet.
    packets: u64,
    /// Thousandths of a byte.
    bytes: u64,
    last_ms: u64,
}

impl TokenBucket {
    /// A full bucket allowing `pps` packets and `bps` bytes per second.
    pub fn new(pps: u64, bps: u64) -> Self {
        Self {
            pps,
            bps,
            packets: pps.saturating_mul(1000),
            bytes: bps.saturating_mul(1000),
            last_ms: 0,
        }
    }

    /// Take one packet of `bytes` bytes at `now_ms`. Returns `false`, taking
    /// nothing, when either dimension lacks the tokens. A clock that goes
    /// backwards refills nothing.
    pub fn take(&mut self, now_ms: u64, bytes: usize) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        let packet_cap = self.pps.saturating_mul(1000);
        let byte_cap = self.bps.saturating_mul(1000);
        self.packets = self
            .packets
            .saturating_add(elapsed.saturating_mul(self.pps))
            .min(packet_cap);
        self.bytes = self
            .bytes
            .saturating_add(elapsed.saturating_mul(self.bps))
            .min(byte_cap);
        let need = (bytes as u64).saturating_mul(1000);
        if self.packets >= 1000 && self.bytes >= need {
            self.packets -= 1000;
            self.bytes -= need;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_rate_burst_then_refill() {
        let mut b = TokenBucket::new(10, 1_000_000);
        for _ in 0..10 {
            assert!(b.take(0, 100));
        }
        assert!(!b.take(0, 100), "burst is one second of packets");
        assert!(!b.take(99, 100), "0.99 of a packet is not a packet");
        assert!(b.take(100, 100), "100 ms refills one packet at 10 pps");
        assert!(!b.take(100, 100));
        assert!(b.take(10_000, 100));
        // Refill is capped at one second's worth.
        let mut n = 1;
        while b.take(10_000, 100) {
            n += 1;
        }
        assert_eq!(n, 10);
    }

    #[test]
    fn byte_rate_limits_independently() {
        let mut b = TokenBucket::new(1000, 3000);
        assert!(b.take(0, 1472));
        assert!(b.take(0, 1472));
        assert!(!b.take(0, 1472), "only 56 bytes left");
        assert!(b.take(0, 56));
        assert!(!b.take(0, 1));
        // 3000 B/s = 3 bytes per ms.
        assert!(!b.take(10, 31));
        assert!(b.take(10, 30));
    }

    #[test]
    fn failed_take_consumes_nothing() {
        let mut b = TokenBucket::new(1, 100);
        assert!(!b.take(0, 101));
        assert!(b.take(0, 100), "the failed take left the bucket full");
    }

    #[test]
    fn clock_going_backwards_refills_nothing() {
        let mut b = TokenBucket::new(1, 10_000);
        assert!(b.take(5_000, 1));
        assert!(!b.take(1_000, 1));
        assert!(!b.take(5_999, 1));
        assert!(b.take(6_000, 1));
    }

    /// The relay chains a per-session bucket and a global one; the global one
    /// is shared, so two sessions together cannot exceed it.
    #[test]
    fn global_bucket_bounds_sessions_together() {
        let mut global = TokenBucket::new(5, 1_000_000);
        let mut a = TokenBucket::new(4, 1_000_000);
        let mut b = TokenBucket::new(4, 1_000_000);
        let mut passed = 0;
        for _ in 0..4 {
            for s in [&mut a, &mut b] {
                if s.take(0, 10) && global.take(0, 10) {
                    passed += 1;
                }
            }
        }
        assert_eq!(passed, 5);
    }
}
