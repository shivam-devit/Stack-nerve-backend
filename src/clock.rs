//! Time source. All authentication and session decisions take "now" from a [`Clock`],
//! so expiry rules (120-minute absolute, 30-minute idle) are testable without waiting.

use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};

use time::{Duration, OffsetDateTime};

pub trait Clock: Send + Sync + fmt::Debug {
    /// Current UTC time, truncated to microseconds (PostgreSQL `timestamptz` precision),
    /// so values round-trip through the database unchanged (required for audit digests).
    fn now(&self) -> OffsetDateTime;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        truncate_to_micros(OffsetDateTime::now_utc())
    }
}

pub fn truncate_to_micros(value: OffsetDateTime) -> OffsetDateTime {
    let micros: u32 = value.nanosecond() / 1_000;
    value.replace_nanosecond(micros * 1_000).unwrap_or(value)
}

/// Manually advanced clock for tests and deterministic tooling.
#[derive(Debug)]
pub struct ManualClock {
    unix_micros: AtomicI64,
}

impl ManualClock {
    pub fn new(start: OffsetDateTime) -> Self {
        Self {
            unix_micros: AtomicI64::new(to_micros(truncate_to_micros(start))),
        }
    }

    pub fn advance(&self, by: Duration) {
        let micros: i64 = i64::try_from(by.whole_microseconds()).unwrap_or(i64::MAX);
        self.unix_micros.fetch_add(micros, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> OffsetDateTime {
        let micros: i64 = self.unix_micros.load(Ordering::SeqCst);
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }
}

fn to_micros(value: OffsetDateTime) -> i64 {
    i64::try_from(value.unix_timestamp_nanos() / 1_000).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_and_truncates() {
        let start = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_456_789).unwrap();
        let clock = ManualClock::new(start);
        assert_eq!(clock.now().nanosecond() % 1_000, 0);
        clock.advance(Duration::minutes(30));
        assert_eq!(
            clock.now() - truncate_to_micros(start),
            Duration::minutes(30)
        );
    }
}
