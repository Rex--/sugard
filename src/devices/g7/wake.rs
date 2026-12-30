//! Pure `WakeScheduler` computing sleep windows to Dexcom G7's 5-minute wake-up cycle.

pub const G7_WAKE_PERIOD_S: i64 = 300;
pub const G7_WAKE_LEAD_S: i64 = 45;

/// Compute seconds to sleep before scanning for the next G7 5-minute advertisement.
pub fn sleep_seconds_until_next_wake(reading_age_s: u32) -> u64 {
    let age_s = reading_age_s as i64;
    let rem_to_next = G7_WAKE_PERIOD_S - (age_s % G7_WAKE_PERIOD_S);
    (rem_to_next - G7_WAKE_LEAD_S).max(0) as u64
}
