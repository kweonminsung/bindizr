/// Table label for the rows deleted by scheduled pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrunedTable {
    ZoneRecordChanges,
    ZoneVersions,
    ActivityLog,
    AccessLog,
    TransferLog,
    SyncLog,
}

impl PrunedTable {
    pub(crate) const ALL: [Self; 6] = [
        Self::ZoneRecordChanges,
        Self::ZoneVersions,
        Self::ActivityLog,
        Self::AccessLog,
        Self::TransferLog,
        Self::SyncLog,
    ];

    /// Return the canonical text representation.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ZoneRecordChanges => "zone_record_changes",
            Self::ZoneVersions => "zone_versions",
            Self::ActivityLog => "activity_log",
            Self::AccessLog => "access_log",
            Self::TransferLog => "transfer_log",
            Self::SyncLog => "sync_log",
        }
    }
}

#[cfg(test)]
mod tests;
