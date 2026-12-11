use bindizr_core::dns::Serial;
use bindizr_core::model::secondary::SecondaryId;
use bindizr_service::types::{SecondaryResponse, SecondaryStatusResponse, ZoneStatusResponse};
use tabled::Tabled;

use crate::cli::output::display;

#[derive(Debug, Clone, PartialEq, Eq, Tabled)]
pub(crate) struct SecondaryRow {
    #[tabled(rename = "ID")]
    pub(crate) id: SecondaryId,
    #[tabled(rename = "NAME")]
    pub(crate) name: String,
    #[tabled(rename = "ADDRESS")]
    pub(crate) address: String,
    #[tabled(rename = "ENABLED", display = "display::display_yes_no")]
    pub(crate) enabled: bool,
    #[tabled(rename = "NOTIFY-TSIG-KEY")]
    pub(crate) notify_tsig_key_name: String,
    #[tabled(rename = "CREATED-AT")]
    pub(crate) created_at: String,
}

impl From<&SecondaryResponse> for SecondaryRow {
    /// Build a CLI table row from the secondary response.
    fn from(secondary: &SecondaryResponse) -> Self {
        Self {
            id: secondary.id,
            name: secondary.name.clone(),
            address: secondary.address.clone(),
            enabled: secondary.enabled,
            notify_tsig_key_name: display::display_option(&secondary.notify_tsig_key_name),
            created_at: display::display_time(secondary.created_at),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Tabled)]
pub(crate) struct SecondaryStatusRow {
    #[tabled(rename = "ADDRESS")]
    pub(crate) address: String,
    #[tabled(rename = "STATUS")]
    pub(crate) status: String,
    #[tabled(rename = "VISIBLE-SERIAL")]
    pub(crate) visible_serial: String,
    #[tabled(rename = "LAG")]
    pub(crate) lag: String,
    #[tabled(rename = "LAST-TRANSFER")]
    pub(crate) last_transfer: String,
}

impl SecondaryStatusRow {
    /// Build one row per secondary, with the lag behind the zone serial that its
    /// `status` was classified against.
    pub(crate) fn rows_from_status(status: &ZoneStatusResponse) -> Vec<Self> {
        status
            .secondaries
            .iter()
            .map(|secondary| Self::from_secondary(secondary, status.serial))
            .collect()
    }

    /// Build a CLI table row from a secondary server's status.
    fn from_secondary(secondary: &SecondaryStatusResponse, zone_serial: Serial) -> Self {
        let detail = match secondary.error.as_deref() {
            Some(error) if secondary.is_unreachable() => {
                format!("{} ({error})", secondary.status)
            }
            _ => secondary.status.to_string(),
        };
        Self {
            address: secondary.address.clone(),
            status: detail,
            visible_serial: display::display_option(&secondary.visible_serial),
            lag: display::display_serial_lag(
                zone_serial,
                secondary.visible_serial,
                secondary.status,
            ),
            last_transfer: secondary.last_transfer.as_ref().map_or_else(
                || display::MISSING_CELL.to_string(),
                display::display_transfer,
            ),
        }
    }
}

#[cfg(test)]
mod tests;
