//! Time conventions: every persisted or transmitted timestamp is UTC Unix milliseconds (`i64`).

use std::time::{SystemTime, UNIX_EPOCH};

/// Number of 100 ns intervals between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
pub const FILETIME_UNIX_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// Current UTC time in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        // Clock set before 1970: report a negative offset rather than panicking.
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// Converts a Windows FILETIME value (100 ns ticks since 1601-01-01 UTC) to Unix milliseconds.
/// Returns `None` for values before the Unix epoch (including the "unset" value 0).
pub fn filetime_to_unix_ms(filetime_100ns: u64) -> Option<i64> {
    let since_unix = filetime_100ns.checked_sub(FILETIME_UNIX_EPOCH_DIFF_100NS)?;
    i64::try_from(since_unix / 10_000).ok()
}

/// Combines the two 32-bit halves of a FILETIME.
pub const fn filetime_parts_to_u64(low: u32, high: u32) -> u64 {
    ((high as u64) << 32) | (low as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epoch_maps_to_zero() {
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_DIFF_100NS), Some(0));
    }

    #[test]
    fn filetime_before_unix_epoch_is_none() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(
            filetime_to_unix_ms(FILETIME_UNIX_EPOCH_DIFF_100NS - 1),
            None
        );
    }

    #[test]
    fn filetime_known_value() {
        // 2024-01-01T00:00:00Z = 1_704_067_200_000 ms
        let ft = FILETIME_UNIX_EPOCH_DIFF_100NS + 1_704_067_200_000 * 10_000;
        assert_eq!(filetime_to_unix_ms(ft), Some(1_704_067_200_000));
    }

    #[test]
    fn filetime_parts_combine() {
        assert_eq!(filetime_parts_to_u64(0xFFFF_FFFF, 0x1), 0x1_FFFF_FFFF);
    }

    #[test]
    fn now_is_after_2024() {
        assert!(now_unix_ms() > 1_704_067_200_000);
    }
}
