//! SOA monitoring settings and closed incident age limit.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

/// Periodic secondary checks. A zero interval pauses observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncLogConfig {
    /// Seconds between completed rounds; zero pauses SOA monitoring.
    pub interval_secs: u32,
    /// Seconds of continuous serial disagreement before opening an incident.
    pub lag_grace_secs: u32,
    /// Consecutive failed probes required to open an incident.
    pub failure_threshold: NonZeroU32,
    /// Days to keep a closed incident; zero keeps the full history.
    pub max_days: u32,
}

impl Default for SyncLogConfig {
    /// Set the default sampling interval, confirmation period, and closed incident age limit.
    fn default() -> Self {
        Self {
            interval_secs: 60,
            lag_grace_secs: 300,
            failure_threshold: const { NonZeroU32::new(3).unwrap() },
            max_days: 90,
        }
    }
}
