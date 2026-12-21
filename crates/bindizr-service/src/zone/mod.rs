//! Business logic for creating, updating, and querying DNS zones.

mod catalog_zone;
mod create;
mod delete;
pub(crate) mod diff;
mod export;
mod get;
pub(crate) mod history;
mod import;
mod notify_serial;
pub(crate) mod parent_ns_addrs;
mod status;
mod transfer;
mod update;
mod validation;
mod version;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::ActivityTarget;
pub use catalog_zone::validate_catalog_zone_name;
pub(crate) use catalog_zone::{CATALOG_SOA_REFRESH, refresh_catalog_tx};
pub use create::create;
pub(crate) use create::create_tx;
pub use delete::delete;
pub use export::export;
pub use get::{count_all, get_by_name, list_by_filter, list_enabled, probe_table};
pub(crate) use get::{
    find_served_by_name, find_served_by_name_tx, lookup_by_name, lookup_by_name_tx,
};
pub use history::{diff_versions, get_version, list_versions, rollback};
pub use import::{import, import_many};
pub(crate) use notify_serial::bump_serial_for_notify;
pub use status::get_status;
pub use transfer::{
    IxfrPlan, TransferAccess, TransferContent, authorize_ixfr_plan_by_name,
    authorize_soa_content_by_name, authorize_transfer_by_name, authorize_transfer_content_by_name,
    refresh_catalog_content,
};
pub use update::update;
pub(crate) use update::update_tx;
pub use validation::normalize_name;
pub(crate) use validation::{
    normalize_mname, normalize_rname, reject_catalog_zone_name, validate_name,
    validate_record_changes_tx,
};
pub(crate) use version::{
    advance_serial_tx, save_soa_replacement_changes_tx, save_version_tx, sign_and_save_version_tx,
};

/// Identify the canonical zone affected by an operation.
pub(crate) fn build_activity_target(zone_name: &ZoneName) -> ActivityTarget {
    ActivityTarget {
        zone_name: Some(zone_name.to_string()),
        ..Default::default()
    }
}
