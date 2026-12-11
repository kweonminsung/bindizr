//! Table rows for CLI output, each built from the typed daemon response so
//! the column set is all this module decides: a cell shared or assembled from
//! several fields comes from `display`, one field's label from the row's `From`.

mod dnssec;
mod history;
mod import;
mod logs;
mod record;
mod role;
mod secondary;
mod token;
mod tsig_key;
mod zone;

pub(crate) use dnssec::{DnssecKeyRow, DnssecPolicyRow};
pub(crate) use history::{RollbackSummaryRow, VersionRecordRow, VersionRow};
pub(crate) use import::{ImportSummaryRow, ImportZonesRow};
pub(crate) use logs::{AccessLogRow, ActivityLogRow, SyncLogRow, TransferLogRow};
pub(crate) use record::RecordRow;
pub(crate) use role::{RoleGrantRow, RoleRow};
pub(crate) use secondary::{SecondaryRow, SecondaryStatusRow};
pub(crate) use token::ApiTokenRow;
pub(crate) use tsig_key::TsigKeyRow;
pub(crate) use zone::ZoneRow;

#[cfg(test)]
mod tests;
