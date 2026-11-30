use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The cluster clock: system time plus an offset toward a reference node, with
/// a monotonic floor.
///
/// `now_micros` never returns a value at or below one it returned before, or
/// one passed to `observe`. This keeps LWW timestamps increasing when the offset
/// is corrected downward, and makes a local write that follows an applied remote
/// write get a later timestamp than that remote write.
pub struct ClusterClock {
    offset_ms: AtomicI64,
    /// The largest timestamp issued by `now_micros` or passed to `observe`.
    last_micros: AtomicI64,
}

impl ClusterClock {
    pub fn new(offset_ms: i64) -> Self {
        Self {
            offset_ms: AtomicI64::new(offset_ms),
            last_micros: AtomicI64::new(0),
        }
    }

    /// Sets the offset in milliseconds that is added to the local system time.
    /// Offset = (reference node's system time - local system time).
    pub fn set_offset(&self, offset_ms: i64) {
        self.offset_ms.store(offset_ms, Ordering::Relaxed);
    }

    pub fn get_offset(&self) -> i64 {
        self.offset_ms.load(Ordering::Relaxed)
    }

    /// Raises the monotonic floor to `ts_micros` if it is higher. Called with
    /// timestamps already stored locally at startup and with each applied
    /// remote fact.
    pub fn observe(&self, ts_micros: i64) {
        self.last_micros.fetch_max(ts_micros, Ordering::Relaxed);
    }

    /// The local system time in microseconds since the Unix epoch, without the
    /// offset or the monotonic floor.
    pub fn system_micros() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|e| e.duration())
            .as_micros() as i64
    }

    /// Returns the current cluster time in microseconds. This is the LWW
    /// timestamp stamped onto every mutating row and replicated fact. If system
    /// time plus offset is not above the floor, returns the floor plus one.
    pub fn now_micros(&self) -> i64 {
        let wall = Self::system_micros() + self.offset_ms.load(Ordering::Relaxed) * 1000;
        let mut prev = self.last_micros.load(Ordering::Relaxed);
        loop {
            let next = wall.max(prev + 1);
            match self.last_micros.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }
}

/// Picks the clock reference node: the lowest location id among this node and
/// its known peers. Every node computes the same answer from the same
/// membership, and the reference node never adjusts its own clock, so offsets
/// cannot feed back into each other.
pub fn reference_location<'a>(
    local_id: &'a str,
    peer_ids: impl IntoIterator<Item = &'a str>,
) -> &'a str {
    peer_ids
        .into_iter()
        .fold(local_id, |min, id| if id < min { id } else { min })
}

/// Computes this node's offset in milliseconds toward a reference node, given
/// the reference's system time, the request round-trip time, and the local
/// system time when the response arrived. Assumes the reference sampled its
/// clock halfway through the round trip.
pub fn offset_toward(
    reference_system_micros: i64,
    rtt_micros: i64,
    local_system_micros_at_receipt: i64,
) -> i64 {
    (reference_system_micros + rtt_micros / 2 - local_system_micros_at_receipt) / 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_offset_returns_approx_unix_micros() {
        let clock = ClusterClock::new(0);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        let t = clock.now_micros();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        assert!(t >= before, "clock went backwards vs before");
        assert!(t <= after, "clock jumped ahead of after");
    }

    #[test]
    fn positive_offset_shifts_time_forward() {
        let clock = ClusterClock::new(1000); // +1 second
        let now_raw = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        let t = clock.now_micros();
        // Should be roughly now + 1_000_000 µs; allow 100 ms slop.
        assert!(t >= now_raw + 900_000);
        assert!(t <= now_raw + 1_100_000);
    }

    #[test]
    fn negative_offset_shifts_time_backward() {
        let clock = ClusterClock::new(-1000); // -1 second
        let now_raw = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        let t = clock.now_micros();
        assert!(t >= now_raw - 1_100_000);
        assert!(t <= now_raw - 900_000);
    }

    #[test]
    fn set_offset_updates_immediately() {
        let clock = ClusterClock::new(0);
        assert_eq!(clock.get_offset(), 0);
        clock.set_offset(500);
        assert_eq!(clock.get_offset(), 500);
        clock.set_offset(-200);
        assert_eq!(clock.get_offset(), -200);
    }

    #[test]
    fn now_micros_is_monotone_under_zero_offset() {
        // Without artificial delays, two sequential calls should be non-decreasing.
        let clock = ClusterClock::new(0);
        let t1 = clock.now_micros();
        let t2 = clock.now_micros();
        assert!(t2 >= t1);
    }

    #[test]
    fn large_positive_offset() {
        // 86_400_000 ms = 1 day; make sure arithmetic doesn't overflow.
        let clock = ClusterClock::new(86_400_000);
        let t = clock.now_micros();
        assert!(t > 0);
    }

    #[test]
    fn now_micros_reflects_updated_offset() {
        let clock = ClusterClock::new(0);
        let t0 = clock.now_micros();
        clock.set_offset(10_000); // +10 seconds
        let t1 = clock.now_micros();
        // t1 should be at least 9.9 s ahead of t0.
        assert!(
            t1 - t0 >= 9_900_000,
            "offset change not reflected: t1={t1}, t0={t0}"
        );
    }

    #[test]
    fn now_micros_does_not_go_backwards_when_offset_drops() {
        let clock = ClusterClock::new(100_000); // +100 s
        let before = clock.now_micros();
        clock.set_offset(0);
        let after = clock.now_micros();
        assert!(
            after > before,
            "clock went backwards after offset drop: {after} <= {before}"
        );
    }

    #[test]
    fn now_micros_is_strictly_increasing() {
        let clock = ClusterClock::new(0);
        let mut prev = clock.now_micros();
        for _ in 0..1000 {
            let t = clock.now_micros();
            assert!(t > prev);
            prev = t;
        }
    }

    #[test]
    fn observe_raises_floor() {
        let clock = ClusterClock::new(0);
        let future = ClusterClock::system_micros() + 60_000_000;
        clock.observe(future);
        assert!(clock.now_micros() > future);
    }

    #[test]
    fn observe_lower_value_has_no_effect() {
        let clock = ClusterClock::new(0);
        let t0 = clock.now_micros();
        clock.observe(0);
        assert!(clock.now_micros() > t0);
    }

    #[test]
    fn reference_location_is_lowest_id() {
        assert_eq!(reference_location("bll", ["benrazer", "home"]), "benrazer");
        assert_eq!(reference_location("a", ["b", "c"]), "a");
        assert_eq!(reference_location("solo", std::iter::empty()), "solo");
    }

    #[test]
    fn offset_toward_accounts_for_half_rtt() {
        // Reference reads 10_000_000 µs mid-flight; RTT 2 ms; we receive at
        // 9_000_000 µs local. Reference time at receipt = 10_001_000, so the
        // offset is +1001 ms.
        assert_eq!(offset_toward(10_000_000, 2_000, 9_000_000), 1001);
        assert_eq!(offset_toward(5_000_000, 0, 5_000_000), 0);
    }

    #[test]
    fn repeated_sync_to_reference_system_time_is_stable() {
        // Regression test for the runaway offset: syncing repeatedly to a
        // reference's system time (not its adjusted clock) gives the same
        // offset every round instead of growing by rtt/2 each time.
        let skew_micros = 5_000_000; // reference system clock 5 s ahead
        let rtt = 40_000;
        let mut offsets = Vec::new();
        for round in 0..10 {
            let local_receipt = 1_000_000_000 + round * 300_000_000;
            let reference_system = local_receipt - rtt / 2 + skew_micros;
            offsets.push(offset_toward(reference_system, rtt, local_receipt));
        }
        assert!(
            offsets.iter().all(|&o| o == 5000),
            "offsets drifted: {offsets:?}"
        );
    }
}
