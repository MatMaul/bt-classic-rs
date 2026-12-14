//! Time types for a sans-IO core.
//!
//! The stack never reads a clock. The caller supplies a monotonic
//! [`Instant`] on every ingress or application call, and the stack uses the
//! same value when it schedules work.
//!
//! `Instant` is a 64-bit microsecond counter. Deadlines are compared with
//! wrapping arithmetic so the helpers remain correct across counter wrap. As
//! with any wrapping-time scheme, the caller must not let more than half the
//! counter range elapse between updates.
//!
//! `Instant` intentionally does not implement [`Ord`]: raw counter ordering is
//! wrong across the wrap boundary. Select deadlines with [`Instant::reached`]
//! or [`earliest`] instead.

/// A point in time, in microseconds since an arbitrary epoch.
///
/// Ordering by the raw counter is not wrap-safe, so this type implements only
/// equality. Use [`Instant::reached`] or [`earliest`] to compare deadlines.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("Instant({} us)", _0)]
pub struct Instant(u64);

impl Instant {
    /// The instant at the arbitrary epoch (zero microseconds).
    pub const ZERO: Self = Self(0);

    /// Creates an instant from a microsecond counter.
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    /// Returns the microsecond counter.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// Returns `self + duration`, wrapping at the end of the counter range.
    #[must_use]
    pub const fn wrapping_add(self, duration: Duration) -> Self {
        Self(self.0.wrapping_add(duration.0))
    }

    /// Returns `self - duration`, wrapping at the start of the counter range.
    #[must_use]
    pub const fn wrapping_sub(self, duration: Duration) -> Self {
        Self(self.0.wrapping_sub(duration.0))
    }

    /// Returns the duration elapsed since `earlier`, wrapping correctly.
    #[must_use]
    pub const fn elapsed_since(self, earlier: Self) -> Duration {
        Duration(self.0.wrapping_sub(earlier.0))
    }

    /// Returns whether `now` has reached `deadline`.
    ///
    /// The comparison is wrap-safe for deadlines less than half the counter
    /// range away from `now`.
    #[must_use]
    pub const fn reached(now: Self, deadline: Self) -> bool {
        now.0.wrapping_sub(deadline.0) < (1u64 << 63)
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Instant {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "Instant({} us)", self.0);
    }
}

/// A duration in microseconds.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Debug)]
#[debug("Duration({} us)", _0)]
pub struct Duration(u64);

impl Duration {
    /// A zero-length duration.
    pub const ZERO: Self = Self(0);

    /// The largest representable duration.
    pub const MAX: Self = Self(u64::MAX);

    /// Creates a duration from microseconds.
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    /// Creates a duration from milliseconds.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000))
    }

    /// Creates a duration from seconds.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000))
    }

    /// Returns the duration in microseconds.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// Returns the duration in whole milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0 / 1_000
    }

    /// Returns the duration in whole seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0 / 1_000_000
    }
}

/// Returns the earliest of a set of optional deadlines.
///
/// `None` entries are ignored, so an iterator of independent profile deadlines
/// can be combined directly. The comparison is wrap-safe, matching
/// [`Instant::reached`].
///
/// ```
/// use bt_core::{Instant, Duration};
///
/// let a = Instant::from_micros(10);
/// let b = a.wrapping_add(Duration::from_micros(5));
/// assert_eq!(bt_core::earliest([Some(b), None, Some(a)]), Some(a));
/// assert_eq!(bt_core::earliest([None, None]), None);
/// ```
pub fn earliest(deadlines: impl IntoIterator<Item = Option<Instant>>) -> Option<Instant> {
    deadlines.into_iter().flatten().reduce(|current, deadline| {
        if Instant::reached(current, deadline) {
            deadline
        } else {
            current
        }
    })
}

#[cfg(feature = "defmt")]
impl defmt::Format for Duration {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "Duration({} us)", self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_comparison_is_wrap_safe() {
        let before = Instant::from_micros(u64::MAX - 10);
        let deadline = before.wrapping_add(Duration::from_micros(20));
        assert!(!Instant::reached(before, deadline));
        assert!(Instant::reached(deadline, deadline));

        let after = deadline.wrapping_add(Duration::from_micros(1));
        assert!(Instant::reached(after, deadline));
    }

    #[test]
    fn elapsed_across_wrap() {
        let before = Instant::from_micros(u64::MAX - 4);
        let after = before.wrapping_add(Duration::from_micros(10));
        assert_eq!(after.elapsed_since(before), Duration::from_micros(10));
    }
}
