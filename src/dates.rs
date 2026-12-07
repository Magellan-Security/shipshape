//! Just enough date handling for "how old is this": no time zones, day precision.

use std::time::{SystemTime, UNIX_EPOCH};

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 }, m, d)
}

/// Parse the `YYYY-MM-DD` prefix of an ISO 8601 timestamp into days since the epoch.
pub fn parse_days(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    // Digits only: `parse` would also take a sign.
    if ![0, 1, 2, 3, 5, 6, 8, 9].iter().all(|i| b[*i].is_ascii_digit()) {
        return None;
    }
    let y: i64 = ts.get(0..4)?.parse().ok()?;
    let m: i64 = ts.get(5..7)?.parse().ok()?;
    let d: i64 = ts.get(8..10)?.parse().ok()?;
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let last = match m {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 31,
    };
    if !(1..=12).contains(&m) || !(1..=last).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `2026-11-21T20:15:03Z`
pub fn iso(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// Whole days between a timestamp and `now_days`; None when it does not parse.
pub fn age_days(ts: &str, now_days: i64) -> Option<i64> {
    parse_days(ts).map(|d| now_days - d)
}

/// "3 days", "7 months", "2.5 years"
pub fn human_age(days: i64) -> String {
    match days {
        d if d < 0 => "in the future".into(),
        0 => "less than a day".into(),
        1 => "1 day".into(),
        d if d < 60 => format!("{d} days"),
        d if d < 730 => format!("{} months", d / 30),
        d => format!("{:.1} years", d as f64 / 365.25),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        assert_eq!(parse_days("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_days("2000-03-01"), Some(11_017));
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_795_306_503), "2026-11-22T00:15:03Z");
        assert_eq!(parse_days("2026-11-22T00:15:03Z"), Some(1_795_306_503 / 86_400));
        assert_eq!(parse_days("not a date"), None);
        assert_eq!(parse_days("2023-03-14T16:51:35.000-04:00"), parse_days("2023-03-14"));
    }

    #[test]
    fn ages() {
        assert_eq!(age_days("2026-01-01T00:00:00Z", parse_days("2026-01-31").unwrap()), Some(30));
        assert_eq!(human_age(45), "45 days");
        assert_eq!(human_age(400), "13 months");
        assert_eq!(human_age(1096), "3.0 years");
    }
}
