use bindizr_service::types::SecondaryStatus::{Ahead, InSync, Lagging, Reachable, Unreachable};

use super::*;

/// Verify that serial lag is displayed using wraparound-aware secondary status.
#[test]
fn secondary_status_row_displays_serial_lag_across_wraparound() {
    for (zone_serial, visible_serial, status, lag) in [
        (10, Some(10), InSync, "0"),
        (11, Some(10), Lagging, "1"),
        (10, Some(11), Ahead, "-1"),
        (0, Some(u32::MAX), Lagging, "1"),
        (u32::MAX, Some(0), Ahead, "-1"),
        (0x7fff_ffff, Some(0), Lagging, "2147483647"),
        (0, Some(0x7fff_ffff), Ahead, "-2147483647"),
        (0, Some(0x8000_0000), Reachable, "-"),
        (0x8000_0000, Some(0), Reachable, "-"),
        (0, None, Unreachable, "-"),
    ] {
        let secondary = SecondaryStatusResponse {
            address: "127.0.0.1:53".to_string(),
            status,
            visible_serial: visible_serial.map(Serial::from),
            error: None,
            last_transfer: None,
        };
        let row = SecondaryStatusRow::from_secondary(&secondary, Serial::from(zone_serial));

        assert_eq!(
            row.lag, lag,
            "{zone_serial} vs {visible_serial:?}: {status}"
        );
    }
}
