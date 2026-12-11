/// Table label for the rows deleted by scheduled pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrunedTable {
    RecordChange,
    Version,
    Activity,
    Access,
    Transfer,
    Sync,
}

impl PrunedTable {
    pub(crate) const ALL: [Self; 6] = [
        Self::RecordChange,
        Self::Version,
        Self::Activity,
        Self::Access,
        Self::Transfer,
        Self::Sync,
    ];

    /// Return the canonical text representation.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::RecordChange => "zone_record_changes",
            Self::Version => "zone_versions",
            Self::Activity => "activity_log",
            Self::Access => "access_log",
            Self::Transfer => "transfer_log",
            Self::Sync => "sync_log",
        }
    }
}

#[cfg(test)]
mod tests;
