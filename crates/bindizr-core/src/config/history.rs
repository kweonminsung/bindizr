//! Age limit for saved zone versions and record changes.

use serde::{Deserialize, Serialize};

/// Age limit for the zone versions and record changes used by diff, rollback,
/// and IXFR. A secondary behind the retained record changes receives AXFR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryConfig {
    /// The scheduler prunes versions and record changes older than this many days.
    /// Use `0` to keep them indefinitely.
    #[serde(default = "default_history_max_days")]
    pub max_days: u32,
}

impl Default for HistoryConfig {
    /// Build the default zone history: a year.
    fn default() -> Self {
        Self {
            max_days: default_history_max_days(),
        }
    }
}

/// Return the default days of zone history kept.
fn default_history_max_days() -> u32 {
    365
}
