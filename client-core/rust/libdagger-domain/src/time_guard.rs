#![forbid(unsafe_code)]
//! Pure, IO-free time-tampering guard, canonical signed-timestamp encoding,
//! and bounded `RCv1` replay-cache state machine.
//!
//! Zero external dependencies (`std` only). Cryptographic verification (`ML-DSA-87`
//! and constant-time `HMAC-SHA384`) runs in Zone Z2 `libdagger-adapters`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

/// Domain-separation label for canonical signed timestamps.
pub const TIME_GUARD_DOMAIN: &[u8] = b"ckodex.libdagger.signed-timestamp";

/// Wire format version for canonical signed timestamp bytes.
pub const TIME_GUARD_FORMAT_VERSION: u8 = 1;

/// Maximum allowed symmetric clock skew (seconds) between `issued_at` and injected `now`.
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Maximum allowed single forward jump (seconds) of the guarded high-water clock.
pub const MAX_FORWARD_JUMP_SECS: i64 = 3_600;

/// Moving replay-detection window (seconds).
pub const REPLAY_WINDOW_SECS: i64 = 600;

/// Upper bound on entries accepted in `ReplayCache` and `RCv1` snapshots.
pub const MAX_SNAPSHOT_ENTRIES: usize = 1_000_000;

/// Minimum supported UTC timestamp second (`-9999-01-01T00:00:00Z`, matching `jiff::Timestamp::MIN`).
pub const UTC_TIMESTAMP_MIN_SECS: i64 = -377_705_116_800;

/// Maximum supported UTC timestamp second (`9999-12-31T23:59:59Z`, matching `jiff::Timestamp::MAX`).
pub const UTC_TIMESTAMP_MAX_SECS: i64 = 253_402_300_799;

/// Magic header for canonical sorted `RCv1` replay-cache snapshots.
pub const REPLAY_SNAPSHOT_MAGIC: &[u8; 4] = b"RCv1";

/// Fixed byte width of one `RCv1` entry: `nonce[16] || issued_secs_i64_be[8]`.
pub const REPLAY_SNAPSHOT_ENTRY_LEN: usize = 24;

/// Canonical UTC instant (seconds since Unix epoch + subsecond nanoseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    secs: i64,
    nanos: u32,
}

impl UtcTimestamp {
    pub const MIN: Self = Self {
        secs: UTC_TIMESTAMP_MIN_SECS,
        nanos: 0,
    };
    pub const MAX: Self = Self {
        secs: UTC_TIMESTAMP_MAX_SECS,
        nanos: 999_999_999,
    };

    /// Constructs a validated UTC timestamp within `[MIN, MAX]` and `nanos < 1_000_000_000`.
    pub fn new(secs: i64, nanos: u32) -> Result<Self, TimeRejectReason> {
        if !(UTC_TIMESTAMP_MIN_SECS..=UTC_TIMESTAMP_MAX_SECS).contains(&secs)
            || nanos >= 1_000_000_000
        {
            return Err(TimeRejectReason::Malformed);
        }
        Ok(Self { secs, nanos })
    }

    /// Constructs a validated whole-second UTC timestamp.
    pub fn from_second(secs: i64) -> Result<Self, TimeRejectReason> {
        Self::new(secs, 0)
    }

    #[must_use]
    pub const fn as_second(self) -> i64 {
        self.secs
    }

    #[must_use]
    pub const fn subsec_nanosecond(self) -> u32 {
        self.nanos
    }
}

/// Opaque caller-facing error. Every failure collapses here so callers gain zero oracle signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSecurityError {
    Rejected,
}

impl fmt::Display for TimeSecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time security verification failed")
    }
}

impl std::error::Error for TimeSecurityError {}

/// Internal rejection reasons intended strictly for private audit sinks, never callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeRejectReason {
    Malformed,
    BadSignature,
    Skew,
    ClockRollback,
    ClockJump,
    Replay,
    CacheFull,
    Internal,
}

/// Errors returned by strict `RCv1` replay-cache snapshot encoding/decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    BadMagic,
    Truncated,
    TrailingBytes,
    TooMany,
    NotSorted,
    BadTimestamp,
    AuthenticationFailed,
    Internal,
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "replay snapshot error: {self:?}")
    }
}

impl std::error::Error for SnapshotError {}

fn put_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) -> Result<(), TimeRejectReason> {
    let len = u32::try_from(field.len()).map_err(|_| TimeRejectReason::Malformed)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
    Ok(())
}

/// Builds injective, length-prefixed, domain-separated canonical bytes for signing.
/// Equivalent zoned renderings of one UTC instant always encode identically.
pub fn canonical_timestamp_bytes(
    domain: &[u8],
    issuer: &[u8],
    subject: &[u8],
    issued_at: UtcTimestamp,
    nonce: &[u8; 16],
) -> Result<Vec<u8>, TimeRejectReason> {
    if domain.is_empty() || domain.len() > 255 {
        return Err(TimeRejectReason::Malformed);
    }
    let mut out = Vec::with_capacity(
        16 + domain
            .len()
            .saturating_add(issuer.len())
            .saturating_add(subject.len())
            .saturating_add(28),
    );
    put_len_prefixed(&mut out, domain)?;
    out.push(TIME_GUARD_FORMAT_VERSION);
    put_len_prefixed(&mut out, issuer)?;
    put_len_prefixed(&mut out, subject)?;
    out.extend_from_slice(&issued_at.as_second().to_be_bytes());
    out.extend_from_slice(&issued_at.subsec_nanosecond().to_be_bytes());
    out.extend_from_slice(nonce);
    Ok(out)
}

/// Enforces the symmetric skew window `|issued - now| <= MAX_CLOCK_SKEW_SECS`.
pub fn check_clock_skew(issued: UtcTimestamp, now: UtcTimestamp) -> Result<(), TimeRejectReason> {
    let diff = issued
        .as_second()
        .checked_sub(now.as_second())
        .ok_or(TimeRejectReason::Skew)?;
    if diff.unsigned_abs() > MAX_CLOCK_SKEW_SECS.unsigned_abs() {
        return Err(TimeRejectReason::Skew);
    }
    Ok(())
}

/// Monotonic high-water clock guard rejecting rollbacks and large forward jumps.
/// Persist `high_water_secs()` across restarts for cross-reboot protection.
pub struct ClockGuard {
    high_water: Mutex<i64>,
}

impl ClockGuard {
    #[must_use]
    pub fn new(initial: UtcTimestamp) -> Self {
        Self {
            high_water: Mutex::new(initial.as_second()),
        }
    }

    pub fn high_water_secs(&self) -> Result<i64, TimeRejectReason> {
        self.high_water
            .lock()
            .map(|hw| *hw)
            .map_err(|_| TimeRejectReason::Internal)
    }

    /// Accepts iff `0 <= now - high_water <= MAX_FORWARD_JUMP_SECS`.
    /// Rejected readings never mutate the stored high-water mark.
    pub fn check_and_advance(&self, now: UtcTimestamp) -> Result<(), TimeRejectReason> {
        let mut hw = self
            .high_water
            .lock()
            .map_err(|_| TimeRejectReason::Internal)?;
        let n = now.as_second();
        if n < *hw {
            return Err(TimeRejectReason::ClockRollback);
        }
        let jump = n.checked_sub(*hw).ok_or(TimeRejectReason::ClockJump)?;
        if jump > MAX_FORWARD_JUMP_SECS {
            return Err(TimeRejectReason::ClockJump);
        }
        *hw = n;
        Ok(())
    }
}

/// Bounded replay-detection cache storing seen nonces inside a moving window.
pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; 16], i64>>,
    max_entries: usize,
}

impl ReplayCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(MAX_SNAPSHOT_ENTRIES)
    }

    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            max_entries,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Purges expired and implausibly future-dated entries, rejects duplicates,
    /// and fails closed with `CacheFull` once `max_entries` is reached.
    pub fn check_and_insert(
        &self,
        nonce: [u8; 16],
        issued_secs: i64,
        now_secs: i64,
    ) -> Result<(), TimeRejectReason> {
        if !(UTC_TIMESTAMP_MIN_SECS..=UTC_TIMESTAMP_MAX_SECS).contains(&issued_secs) {
            return Err(TimeRejectReason::Malformed);
        }
        let mut m = self.seen.lock().map_err(|_| TimeRejectReason::Internal)?;
        m.retain(|_, t| {
            let age = now_secs.saturating_sub(*t);
            (-MAX_CLOCK_SKEW_SECS..=REPLAY_WINDOW_SECS).contains(&age)
        });
        if m.contains_key(&nonce) {
            return Err(TimeRejectReason::Replay);
        }
        if m.len() >= self.max_entries {
            return Err(TimeRejectReason::CacheFull);
        }
        m.insert(nonce, issued_secs);
        Ok(())
    }

    /// Encodes the cache into canonical `RCv1` bytes sorted strictly by nonce.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SnapshotError> {
        let m = self.seen.lock().map_err(|_| SnapshotError::Internal)?;
        if m.len() > self.max_entries || m.len() > MAX_SNAPSHOT_ENTRIES {
            return Err(SnapshotError::TooMany);
        }
        let cap = m
            .len()
            .checked_mul(REPLAY_SNAPSHOT_ENTRY_LEN)
            .and_then(|v| v.checked_add(8))
            .ok_or(SnapshotError::TooMany)?;
        let mut entries: Vec<(&[u8; 16], &i64)> = m.iter().collect();
        entries.sort_by_key(|(n, _)| **n);
        let count = u32::try_from(entries.len()).map_err(|_| SnapshotError::TooMany)?;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(REPLAY_SNAPSHOT_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());
        for (n, t) in entries {
            out.extend_from_slice(n);
            out.extend_from_slice(&t.to_be_bytes());
        }
        Ok(out)
    }

    /// Decodes a canonical `RCv1` snapshot using `MAX_SNAPSHOT_ENTRIES`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotError> {
        Self::from_bytes_with_cap(bytes, MAX_SNAPSHOT_ENTRIES)
    }

    /// Strictly validates magic, count cap, exact byte length BEFORE allocation,
    /// strictly ascending nonces, and UTC timestamp bounds.
    pub fn from_bytes_with_cap(bytes: &[u8], max_entries: usize) -> Result<Self, SnapshotError> {
        let rest = bytes
            .strip_prefix(REPLAY_SNAPSHOT_MAGIC.as_slice())
            .ok_or(SnapshotError::BadMagic)?;
        let (cnt, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(SnapshotError::Truncated)?;
        let count =
            usize::try_from(u32::from_be_bytes(*cnt)).map_err(|_| SnapshotError::TooMany)?;
        if count > max_entries || count > MAX_SNAPSHOT_ENTRIES {
            return Err(SnapshotError::TooMany);
        }
        let need = count
            .checked_mul(REPLAY_SNAPSHOT_ENTRY_LEN)
            .ok_or(SnapshotError::TooMany)?;
        if rest.len() < need {
            return Err(SnapshotError::Truncated);
        }
        if rest.len() > need {
            return Err(SnapshotError::TrailingBytes);
        }

        let mut map = HashMap::with_capacity(count);
        let mut prev: Option<[u8; 16]> = None;
        let (chunks, _) = rest.as_chunks::<REPLAY_SNAPSHOT_ENTRY_LEN>();
        for chunk in chunks {
            let (n_slice, t_slice) = chunk.split_at(16);
            let nonce: [u8; 16] = n_slice.try_into().map_err(|_| SnapshotError::Internal)?;
            let issued =
                i64::from_be_bytes(t_slice.try_into().map_err(|_| SnapshotError::Internal)?);
            if !(UTC_TIMESTAMP_MIN_SECS..=UTC_TIMESTAMP_MAX_SECS).contains(&issued) {
                return Err(SnapshotError::BadTimestamp);
            }
            if let Some(p) = prev
                && nonce <= p
            {
                return Err(SnapshotError::NotSorted);
            }
            prev = Some(nonce);
            map.insert(nonce, issued);
        }
        Ok(Self {
            seen: Mutex::new(map),
            max_entries,
        })
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    const T0: i64 = 1_800_000_000;

    fn ts(s: i64) -> UtcTimestamp {
        UtcTimestamp::from_second(s).unwrap()
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
        fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
            let span = (hi as i128 - lo as i128 + 1) as u128;
            (lo as i128 + (self.next() as u128 % span) as i128) as i64
        }
    }

    struct Model {
        hw: i64,
    }
    impl Model {
        fn step(&mut self, n: i64) -> Result<(), TimeRejectReason> {
            if n < self.hw {
                return Err(TimeRejectReason::ClockRollback);
            }
            if n.checked_sub(self.hw)
                .is_none_or(|d| d > MAX_FORWARD_JUMP_SECS)
            {
                return Err(TimeRejectReason::ClockJump);
            }
            self.hw = n;
            Ok(())
        }
    }

    fn header(count: u32) -> Vec<u8> {
        let mut v = REPLAY_SNAPSHOT_MAGIC.to_vec();
        v.extend_from_slice(&count.to_be_bytes());
        v
    }

    fn entry(n: u8, t: i64) -> Vec<u8> {
        let mut v = vec![n; 16];
        v.extend_from_slice(&t.to_be_bytes());
        v
    }

    #[test]
    fn clock_guard_accepts_rejects_and_never_poisons() {
        let g = ClockGuard::new(ts(T0));
        assert_eq!(g.check_and_advance(ts(T0)), Ok(()));
        assert_eq!(g.check_and_advance(ts(T0 + 5)), Ok(()));
        assert_eq!(g.high_water_secs(), Ok(T0 + 5));
        assert_eq!(
            g.check_and_advance(ts(T0 + 4)),
            Err(TimeRejectReason::ClockRollback)
        );
        assert_eq!(
            g.check_and_advance(ts(T0 - 86_400)),
            Err(TimeRejectReason::ClockRollback)
        );
        assert_eq!(g.high_water_secs(), Ok(T0 + 5));
        assert_eq!(
            g.check_and_advance(ts(T0 + 5 + MAX_FORWARD_JUMP_SECS)),
            Ok(())
        );
        let hw = g.high_water_secs().unwrap();
        assert_eq!(
            g.check_and_advance(ts(hw + MAX_FORWARD_JUMP_SECS + 1)),
            Err(TimeRejectReason::ClockJump)
        );
        assert_eq!(g.high_water_secs(), Ok(hw));
        let same_sec = UtcTimestamp::new(hw, 900_000_000).unwrap();
        assert_eq!(g.check_and_advance(same_sec), Ok(()));

        let g_ext = ClockGuard::new(UtcTimestamp::MIN);
        assert_eq!(
            g_ext.check_and_advance(UtcTimestamp::MAX),
            Err(TimeRejectReason::ClockJump)
        );
        let g_pre = ClockGuard::new(ts(-1_000));
        assert_eq!(g_pre.check_and_advance(ts(-999)), Ok(()));
        assert_eq!(
            g_pre.check_and_advance(ts(-1_001)),
            Err(TimeRejectReason::ClockRollback)
        );
        let g_zero = ClockGuard::new(ts(0));
        assert_eq!(g_zero.check_and_advance(ts(0)), Ok(()));
        assert_eq!(
            g_zero.check_and_advance(ts(-1)),
            Err(TimeRejectReason::ClockRollback)
        );

        let restarted = ClockGuard::new(ts(hw));
        assert_eq!(
            restarted.check_and_advance(ts(hw - 1)),
            Err(TimeRejectReason::ClockRollback)
        );
    }

    #[test]
    fn clock_guard_poisoned_lock_and_concurrency() {
        let poisoned = Arc::new(ClockGuard::new(ts(T0)));
        let p2 = Arc::clone(&poisoned);
        let _ = thread::spawn(move || {
            let _held = p2.high_water.lock().unwrap();
            panic!("poison mutex");
        })
        .join();
        assert_eq!(
            poisoned.check_and_advance(ts(T0 + 1)),
            Err(TimeRejectReason::Internal)
        );

        let g = Arc::new(ClockGuard::new(ts(T0)));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let gc = Arc::clone(&g);
                thread::spawn(move || gc.check_and_advance(ts(T0 + i)))
            })
            .collect();
        for h in handles {
            match h.join().unwrap() {
                Ok(()) | Err(TimeRejectReason::ClockRollback) => {}
                other => panic!("unexpected result: {other:?}"),
            }
        }
        assert_eq!(g.high_water_secs(), Ok(T0 + 7));
    }

    #[test]
    fn clock_guard_and_canonical_bytes_model_properties() {
        let mut rng = Lcg(0xC0DE_11F5_2026_0001);
        for _ in 0..512 {
            let start = rng.range_i64(-10_000_000, 2_000_000_000);
            let live = ClockGuard::new(ts(start));
            let mut model = Model { hw: start };
            let mut cur = start;
            let mut best = start;
            let steps = rng.range_i64(1, 30) as usize;
            for _ in 0..steps {
                let d = match rng.next() % 4 {
                    0 => rng.range_i64(-3, 3),
                    1 => rng.range_i64(MAX_FORWARD_JUMP_SECS - 2, MAX_FORWARD_JUMP_SECS + 2),
                    2 => rng.range_i64(-50_000, 50_000),
                    _ => -1,
                };
                cur = cur
                    .saturating_add(d)
                    .clamp(UTC_TIMESTAMP_MIN_SECS, UTC_TIMESTAMP_MAX_SECS);
                let prev = live.high_water_secs().unwrap();
                let res = live.check_and_advance(ts(cur));
                assert_eq!(res, model.step(cur));
                if res.is_err() {
                    assert_eq!(live.high_water_secs().unwrap(), prev);
                } else {
                    best = best.max(cur);
                }
                assert!(live.high_water_secs().unwrap() >= prev);
                assert_eq!(live.high_water_secs().unwrap(), model.hw);
                assert_eq!(live.high_water_secs().unwrap(), best);
            }
            let restarted = ClockGuard::new(ts(live.high_water_secs().unwrap()));
            let probe = cur
                .saturating_sub(1)
                .clamp(UTC_TIMESTAMP_MIN_SECS, UTC_TIMESTAMP_MAX_SECS);
            assert_eq!(
                live.check_and_advance(ts(probe)),
                restarted.check_and_advance(ts(probe))
            );
        }

        // Skew symmetry
        assert!(check_clock_skew(ts(T0 + MAX_CLOCK_SKEW_SECS), ts(T0)).is_ok());
        assert!(check_clock_skew(ts(T0 - MAX_CLOCK_SKEW_SECS), ts(T0)).is_ok());
        assert_eq!(
            check_clock_skew(ts(T0 + MAX_CLOCK_SKEW_SECS + 1), ts(T0)),
            Err(TimeRejectReason::Skew)
        );
        assert_eq!(
            check_clock_skew(ts(T0 - MAX_CLOCK_SKEW_SECS - 1), ts(T0)),
            Err(TimeRejectReason::Skew)
        );

        // Injective length-prefixed canonical bytes
        let a =
            canonical_timestamp_bytes(TIME_GUARD_DOMAIN, b"ab", b"c", ts(T0), &[1; 16]).unwrap();
        let b =
            canonical_timestamp_bytes(TIME_GUARD_DOMAIN, b"a", b"bc", ts(T0), &[1; 16]).unwrap();
        assert_ne!(a, b);
        let c = canonical_timestamp_bytes(b"other/domain", b"ab", b"c", ts(T0), &[1; 16]).unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn replay_cache_snapshot_boundaries_and_fuzz() {
        // Count parsing boundaries (zero allocation on huge count)
        assert!(ReplayCache::from_bytes(&header(0)).is_ok());
        assert_eq!(
            ReplayCache::from_bytes(&header(u32::MAX)).err(),
            Some(SnapshotError::TooMany)
        );
        assert_eq!(
            ReplayCache::from_bytes(&header((MAX_SNAPSHOT_ENTRIES + 1) as u32)).err(),
            Some(SnapshotError::TooMany)
        );
        assert_eq!(
            ReplayCache::from_bytes(&header(MAX_SNAPSHOT_ENTRIES as u32)).err(),
            Some(SnapshotError::Truncated)
        );
        assert_eq!(
            ReplayCache::from_bytes(b"RCv1\x00\x00").err(),
            Some(SnapshotError::Truncated)
        );
        let mut short = header(1);
        short.extend(entry(1, T0));
        short.pop();
        assert_eq!(
            ReplayCache::from_bytes(&short).err(),
            Some(SnapshotError::Truncated)
        );
        let mut trail = header(0);
        trail.push(0);
        assert_eq!(
            ReplayCache::from_bytes(&trail).err(),
            Some(SnapshotError::TrailingBytes)
        );
        let mut unsorted = header(2);
        unsorted.extend(entry(2, T0));
        unsorted.extend(entry(1, T0));
        assert_eq!(
            ReplayCache::from_bytes(&unsorted).err(),
            Some(SnapshotError::NotSorted)
        );
        let mut dup = header(2);
        dup.extend(entry(1, T0));
        dup.extend(entry(1, T0));
        assert_eq!(
            ReplayCache::from_bytes(&dup).err(),
            Some(SnapshotError::NotSorted)
        );
        for bad_t in [i64::MAX, i64::MIN] {
            let mut b = header(1);
            b.extend(entry(1, bad_t));
            assert_eq!(
                ReplayCache::from_bytes(&b).err(),
                Some(SnapshotError::BadTimestamp)
            );
        }

        // Bounded CacheFull + expiry + future-dated eviction
        let bounded = ReplayCache::with_max_entries(4);
        for i in 0u8..4 {
            assert_eq!(bounded.check_and_insert([i; 16], T0, T0), Ok(()));
        }
        assert_eq!(
            bounded.check_and_insert([0; 16], T0, T0),
            Err(TimeRejectReason::Replay)
        );
        assert_eq!(
            bounded.check_and_insert([9; 16], T0, T0),
            Err(TimeRejectReason::CacheFull)
        );
        let snap = bounded.to_bytes().unwrap();
        let back = ReplayCache::from_bytes_with_cap(&snap, 4).unwrap();
        assert_eq!(back.to_bytes().unwrap(), snap);

        // Future-dated entry evicted on next purge
        let fut = ReplayCache::with_max_entries(4);
        fut.seen
            .lock()
            .unwrap()
            .insert([9; 16], T0 + MAX_CLOCK_SKEW_SECS + 1);
        assert_eq!(fut.check_and_insert([1; 16], T0, T0), Ok(()));
        assert!(!fut.seen.lock().unwrap().contains_key(&[9; 16]));
        // Expired entry allows nonce reuse
        assert_eq!(
            fut.check_and_insert(
                [1; 16],
                T0 + REPLAY_WINDOW_SECS + 1,
                T0 + REPLAY_WINDOW_SECS + 1
            ),
            Ok(())
        );

        // Deterministic byte-fuzz: never panics; any accepted input re-encodes identically
        let mut rng = Lcg(0xF022_5EED_1234_5678);
        for _ in 0..1_000 {
            let mut buf = snap.clone();
            let mutations = (rng.next() % 3) + 1;
            for _ in 0..mutations {
                if !buf.is_empty() {
                    let idx = (rng.next() as usize) % buf.len();
                    buf[idx] ^= (rng.next() as u8) | 1;
                }
            }
            if let Ok(c) = ReplayCache::from_bytes(&buf) {
                assert_eq!(c.to_bytes().unwrap(), buf);
            }
        }
    }
}
